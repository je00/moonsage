"""新设备上手：批准新设备（docs/client/客户端设计.md 7.4）和下载客户端（8.3）。

新设备自己生成钥匙，二维码里是这一页的地址，# 后面带着登记码（公钥、预共享密钥、设备名、一次性取档案令牌；
没有私钥）。# 后面的东西不发给服务器、不进日志；页面上的脚本把它放进表单，管理员点「预览批准」才交上来。
批准走变更任务：登记公钥（首次握手 5 分钟确认），档案挂到一次性令牌下，新设备经前门自己取。
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import FileResponse, Http404, HttpResponse, HttpResponseBadRequest, HttpResponseForbidden
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

from control_plane.client import AgentError
from lib.server_kit_bootstrap import BootstrapError, decode_device_code
from lib.server_kit_client_packages import (
    APP_MANIFEST, CLIENT_MANIFEST, SYNC_COMMAND, Source, nofollow_opener, read_manifest_file, read_source,
)

from .services import preview_network_device_approve_task, reveal_clash_resource

NODE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")


def _can_manage(user) -> bool:
    return bool(user.is_superuser or user.is_staff)


@login_required
@never_cache
def device_approve(request):
    # 不另设 Referrer-Policy：# 后面本来就不进 Referer；设成 no-referrer 反而让表单提交带 Origin: null，过不了 CSRF。
    return render(request, "dashboard/network_device_approve.html", {
        "active_page": "nodes", "can_manage": _can_manage(request.user),
    })


@login_required
@require_POST
@never_cache
def device_approve_preview(request):
    if not _can_manage(request.user):
        return HttpResponseForbidden("只有管理员可以批准新设备。")
    try:
        device = decode_device_code(request.POST.get("code", "").strip())
    except BootstrapError as error:
        return HttpResponseBadRequest(str(error))
    name = request.POST.get("name", "").strip() or device.name
    if not NODE_PATTERN.fullmatch(name):
        return HttpResponseBadRequest("设备名称只能用字母、数字、点、下划线和连字符。")
    try:
        # 地址留空：登记时按网段自动分配下一个空闲地址，和现有新增节点一样。
        task = preview_network_device_approve_task(
            name, "", device.public_key, device.preshared_key, device.profile_token, request.user.get_username(),
        )
    except AgentError as error:
        messages.error(request, str(error) or "新设备核验失败，未创建变更任务。")
        return redirect("network-device-approve")
    return render(request, "dashboard/network_task_confirm.html", {
        "task": task, "target_type": "node", "operation": "approve", "active_page": "nodes",
    })


@login_required
@require_POST
@never_cache
def offline_profile_download(request, node):
    if not _can_manage(request.user):
        return HttpResponseForbidden("只有管理员可以下载设备档案。")
    if not NODE_PATTERN.fullmatch(node):
        raise Http404
    try:
        profile = reveal_clash_resource("offline_profile", node, request.user.get_username())
    except AgentError as error:
        raise Http404("当前没有可供下载的离线档案。") from error
    return HttpResponse(profile["value"], content_type="application/json", headers={
        "Content-Disposition": f'attachment; filename="moonsage-{node}.json"',
        "X-Content-Type-Options": "nosniff",
    })


# ------------------------------------------------------------------ 下载客户端
# 设计 8.3、docs/oss-ci-release-方案.md 第六节：安装包不带任何秘密。清单和包都在 VPS 的包目录
# （SERVER_KIT_CLIENT_PACKAGES_DIR），由 root 跑 `moonsage-server client-packages sync` 从 GitHub 发布页
# 取来、核过 sha256 才换进去（lib/server_kit_client_packages.py）；Web 进程不出网，只读这几份文件。
# 客户端包照旧在这里核 sha256 再发，对不上、文件不在就不发；App 安装包太大不缓存，只给版本、sha256 和下载链接。
#
# 防掉包靠这一页显示的 sha256（来自清单），不靠包里自带的 SHA256SUMS：整包连 SHA256SUMS 一起换掉照样核得过。
# 所以每个包配一条命令，在设备上先拿这里的 sha256 核下载的文件，核过了才解包、才以 root 跑里面的安装脚本（设计 8.1）。
LINUX_PLATFORM_PATTERN = re.compile(r"linux-(amd64|arm64)\Z")
DARWIN_PLATFORM_PATTERN = re.compile(r"darwin-(amd64|arm64)\Z")
WINDOWS_PLATFORM_PATTERN = re.compile(r"windows-(amd64|arm64)\Z")


def _packages_dir() -> Path:
    return Path(settings.SERVER_KIT_CLIENT_PACKAGES_DIR)


def package_manifest() -> list[dict]:
    """包目录里客户端清单格式对的条目；整份读不出来当没有包（页面显示怎么同步）。"""
    manifest = read_manifest_file(_packages_dir() / CLIENT_MANIFEST, "client")
    return manifest["packages"] if manifest else []


def app_packages(source: Source) -> list[dict]:
    """App 安装包：不经 VPS 发，链接指向 GitHub 发布页（mirror 来源指向镜像），sha256 来自 GitHub 的清单。"""
    manifest = read_manifest_file(_packages_dir() / APP_MANIFEST, "app")
    if manifest is None:
        return []
    return [{**package, "url": source.package_url("app", manifest, package)} for package in manifest["packages"]]


def package_commands(package: dict) -> dict:
    """设备上要跑的命令：check 只核文件；Linux 安装包（client/linux/package.sh 打的，解开是同名目录）再接上解包、安装。
    文件名、sha256 都过了清单的格式核对（只有字母数字和 ._+-），放进命令里不用转义。"""
    name, digest = package["file_name"], package["sha256"]
    if DARWIN_PLATFORM_PATTERN.fullmatch(package["platform"]):
        return {"check": f"echo '{digest}  {name}' | shasum -a 256 -c -"}
    if WINDOWS_PLATFORM_PATTERN.fullmatch(package["platform"]):
        return {"check": f"if ((Get-FileHash -Algorithm SHA256 -LiteralPath '{name}').Hash -eq '{digest}') "
                         f"{{ '{name}: OK' }} else {{ throw '{name}: sha256 mismatch' }}"}
    check = f"echo '{digest}  {name}' | sha256sum -c -"
    commands = {"check": check}
    if LINUX_PLATFORM_PATTERN.fullmatch(package["platform"]) and name.endswith(".tar.gz") and len(name) > len(".tar.gz"):
        directory = name[: -len(".tar.gz")]
        commands["install"] = f"{check} && tar -xzf {name} && sudo sh {directory}/moonsage-install.sh"
    return commands


def _open_package(package: dict):
    """打开 VPS 上的包并核 sha256；不是普通文件（含软链接、FIFO）、读不了、对不上都给 None。"""
    path = _packages_dir() / package["file_name"]
    try:
        handle = open(path, "rb", buffering=0, opener=nofollow_opener)
    except OSError:
        return None, "missing"
    try:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            handle.close()
            return None, "missing"
        digest = hashlib.sha256()
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
        if digest.hexdigest() != package["sha256"]:
            handle.close()
            return None, "mismatch"
        handle.seek(0)
        return handle, "ready"
    except OSError:
        handle.close()
        return None, "missing"


@login_required
@require_GET
@never_cache
def client_downloads(request):
    packages = []
    for package in package_manifest():
        handle, state = _open_package(package)
        if handle is not None:
            handle.close()
        packages.append({**package, "state": state, "commands": package_commands(package)})
    source = read_source(_packages_dir())
    return render(request, "dashboard/client_downloads.html", {
        "active_page": "nodes", "packages": packages, "app_packages": app_packages(source), "source": source,
        "sync_command": SYNC_COMMAND, "client_releases_url": source.releases_url("client"),
        "app_releases_url": source.releases_url("app"),
    })


@login_required
@require_GET
@never_cache
def client_download(request, package_id):
    package = next((item for item in package_manifest() if item["id"] == package_id), None)
    handle, _state = _open_package(package) if package is not None else (None, "missing")
    if handle is None:
        raise Http404("没有这个安装包，或文件和清单的 sha256 对不上。")
    # 核过 sha256 的就是这个打开着的文件，原样发出去。
    return FileResponse(handle, as_attachment=True, filename=package["file_name"],
                        content_type="application/octet-stream")

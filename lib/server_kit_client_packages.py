#!/usr/bin/env python3
"""客户端安装包清单和同步命令 `moonsage-server client-packages sync`（docs/oss-ci-release-方案.md 第六节）。

root 一侧跑：从 GitHub 发布页取 client-packages.json，下包、核 sha256、原子换进包目录；同一条命令也取
App 的 app-packages.json，只存清单、不下安装包。面板（Web 进程不出网）只读包目录里的这几份文件，清单的格式核对
也用这里的函数，两边一份口径。只用标准库：VPS 的系统 Python 直接跑。

来源看环境变量 SERVER_KIT_CLIENT_PACKAGE_SOURCE：
- github（默认）：清单、包都从 GitHub 发布页取；
- mirror：清单仍从 GitHub 取，包从 SERVER_KIT_CLIENT_PACKAGE_MIRROR/<file_name> 取（镜像只换包地址：sha256
  来自 GitHub 的清单，管镜像的人换不了设备上核文件用的那个值）；
- offline：不出网，只核管理员自己放进包目录的清单和包，报告哪些齐了。
地址只由环境变量和清单里过了格式核对的 tag、file_name 拼出来，清单被换也指不到别处。
"""

from __future__ import annotations

import argparse
import dataclasses
import fcntl
import hashlib
import http.client
import json
import os
import re
import stat
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

CLIENT_MANIFEST = "client-packages.json"
APP_MANIFEST = "app-packages.json"
SOURCE_FILE = "package-source.json"
LOCK_FILE = ".sync.lock"
RESERVED_NAMES = frozenset((CLIENT_MANIFEST, APP_MANIFEST, SOURCE_FILE))
DEFAULT_PACKAGES_DIR = "/var/lib/server-kit-client-packages"
DEFAULT_REPOS = {"client": "je00/moonsage", "app": "je00/moonsage-app"}
REPO_ENV = {"client": "SERVER_KIT_CLIENT_PACKAGE_REPO", "app": "SERVER_KIT_APP_PACKAGE_REPO"}
SOURCES = ("github", "mirror", "offline")
SYNC_COMMAND = "sudo moonsage-server client-packages sync"

PRODUCTS = {
    "client": {"manifest": CLIENT_MANIFEST, "tag_prefix": "v", "sums": True},
    "app": {"manifest": APP_MANIFEST, "tag_prefix": "moonsage-v", "sums": False},
}

MANIFEST_MAX_BYTES = 1024 * 1024
PACKAGE_MAX_BYTES = 256 * 1024 * 1024
APP_PACKAGE_MAX_BYTES = 2 * 1024 * 1024 * 1024
MAX_PACKAGES = 32
MANIFEST_TIMEOUT = 30
PACKAGE_TIMEOUT = 30
PACKAGE_DEADLINE = 15 * 60
CHUNK = 1024 * 1024

PACKAGE_ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
PACKAGE_FILE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
# 不收孤立代理字符（JSON 认 "\ud800"）：UTF-8 编不出来，面板渲染整页 500
TEXT_PATTERN = re.compile(r"[^\x00-\x1f\x7f\ud800-\udfff]{1,64}\Z")
VERSION_PATTERN = re.compile(
    r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(?:-rc\.(0|[1-9][0-9]{0,8}))?\Z")
REPO_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9._-]{0,99}\Z")
MIRROR_PATTERN = re.compile(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~%+-]+)*/?\Z")


class PackageError(Exception):
    pass


LABELS = {"client": "客户端", "app": "App"}
# 取数时会碰到的：网络（URLError、超时都是 OSError）、HTTP 读到一半断、JSON 解不开、格式核对
FETCH_ERRORS = (OSError, ValueError, http.client.HTTPException, PackageError)


def version_key(version: str) -> tuple[int, int, int, int, int]:
    """语义版本的比较键：-rc.N 排在同号正式版前面。"""
    match = VERSION_PATTERN.fullmatch(version)
    if match is None:
        raise PackageError(f"版本号格式不对：{version!r}")
    major, minor, patch, rc = match.groups()
    return (int(major), int(minor), int(patch), 0 if rc is not None else 1, int(rc or 0))


def check_repo(value: str) -> str:
    if not isinstance(value, str) or not REPO_PATTERN.fullmatch(value) or value.endswith((".", ".git")):
        raise PackageError(f"仓库要写成 owner/name：{value!r}")
    return value


def check_mirror(value: str) -> str:
    """镜像只许 https 的 主机[:端口][/路径]，不带账号、查询串、#：它会原样拼进下载地址和页面链接。"""
    if not isinstance(value, str) or not MIRROR_PATTERN.fullmatch(value) or "/../" in value + "/" or "/./" in value + "/":
        raise PackageError(f"镜像地址只认 https://主机[/路径]：{value!r}")
    return value.rstrip("/")


def _int(value, upper: int) -> int | None:
    return value if type(value) is int and 0 < value <= upper else None


def _package(item, product: str, version: str) -> dict:
    if not isinstance(item, dict):
        raise PackageError("清单条目不是对象")
    entry = {}
    if not (isinstance(item.get("id"), str) and PACKAGE_ID_PATTERN.fullmatch(item["id"])):
        raise PackageError(f"包的 id 格式不对：{item.get('id')!r}")
    entry["id"] = item["id"]
    for key in ("label", "platform"):
        if not (isinstance(item.get(key), str) and TEXT_PATTERN.fullmatch(item[key])):
            raise PackageError(f"{entry['id']}：{key} 格式不对")
        entry[key] = item[key]
    if item.get("version") != version:
        raise PackageError(f"{entry['id']}：版本 {item.get('version')!r} 和清单的 {version} 不一样")
    entry["version"] = version
    name = item.get("file_name")
    if not (isinstance(name, str) and PACKAGE_FILE_PATTERN.fullmatch(name)) or name in RESERVED_NAMES:
        raise PackageError(f"{entry['id']}：文件名格式不对：{name!r}")
    entry["file_name"] = name
    size = _int(item.get("size"), PACKAGE_MAX_BYTES if product == "client" else APP_PACKAGE_MAX_BYTES)
    if size is None:
        raise PackageError(f"{entry['id']}：size 不对或超过上限")
    entry["size"] = size
    keys = ("sha256", "sums_sha256") if PRODUCTS[product]["sums"] else ("sha256",)
    for key in keys:
        if not (isinstance(item.get(key), str) and SHA256_PATTERN.fullmatch(item[key])):
            raise PackageError(f"{entry['id']}：{key} 不是 64 位小写十六进制")
        entry[key] = item[key]
    codesigned = item.get("codesigned", False)
    if type(codesigned) is not bool:
        raise PackageError(f"{entry['id']}：codesigned 不是 true/false")
    entry["codesigned"] = codesigned
    return entry


def parse_manifest(value, product: str, *, strict: bool) -> dict:
    """核对 schema_version 2 的清单。整份的字段不对一律报错；条目不对时 strict 报错，否则跳过那一条（面板照旧列别的包）。"""
    if not isinstance(value, dict) or type(value.get("schema_version")) is not int or value["schema_version"] != 2:
        raise PackageError("清单不是 schema_version 2")
    if value.get("product") != product:
        raise PackageError(f"清单的 product 不是 {product}")
    version = value.get("version")
    if not isinstance(version, str) or not VERSION_PATTERN.fullmatch(version):
        raise PackageError(f"清单的版本号格式不对：{version!r}")
    tag = PRODUCTS[product]["tag_prefix"] + version
    if value.get("tag") != tag:
        raise PackageError(f"清单的 tag 应为 {tag}：{value.get('tag')!r}")
    items = value.get("packages")
    if not isinstance(items, list) or len(items) > MAX_PACKAGES:
        raise PackageError("清单的 packages 不是列表或条目太多")
    packages, ids, names = [], set(), set()
    for item in items:
        try:
            entry = _package(item, product, version)
            if entry["id"] in ids or entry["file_name"] in names:
                raise PackageError(f"重复的包：{entry['id']} / {entry['file_name']}")
        except PackageError:
            if strict:
                raise
            continue
        ids.add(entry["id"])
        names.add(entry["file_name"])
        packages.append(entry)
    return {"schema_version": 2, "product": product, "tag": tag, "version": version, "packages": packages}


def nofollow_opener(name, flags: int) -> int:
    """包目录里读文件用的 open() opener：不跟软链接；带 O_NONBLOCK，放的是 FIFO 也不卡在 open 上。
    打开以后要再 fstat 认普通文件（对普通文件 O_NONBLOCK 不起作用）。"""
    return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def _read_small(path: Path) -> bytes:
    with open(path, "rb", opener=nofollow_opener) as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise PackageError(f"{path} 不是普通文件")
        data = handle.read(MANIFEST_MAX_BYTES + 1)
    if len(data) > MANIFEST_MAX_BYTES:
        raise PackageError(f"{path} 超过 {MANIFEST_MAX_BYTES} 字节")
    return data


def read_manifest_file(path: Path, product: str, *, strict: bool = False) -> dict | None:
    """包目录里的清单；不在、读不出、整份格式不对都给 None。"""
    try:
        return parse_manifest(json.loads(_read_small(path)), product, strict=strict)
    except (OSError, ValueError, PackageError):
        return None


@dataclass(frozen=True)
class Source:
    source: str = "github"
    client_repo: str = DEFAULT_REPOS["client"]
    app_repo: str = DEFAULT_REPOS["app"]
    mirror: str | None = None

    def repo(self, product: str) -> str:
        return self.client_repo if product == "client" else self.app_repo

    def manifest_url(self, product: str) -> str:
        return f"https://github.com/{self.repo(product)}/releases/latest/download/{PRODUCTS[product]['manifest']}"

    def package_url(self, product: str, manifest: dict, package: dict) -> str:
        if self.source == "mirror" and self.mirror:
            return f"{self.mirror}/{package['file_name']}"
        return f"https://github.com/{self.repo(product)}/releases/download/{manifest['tag']}/{package['file_name']}"

    def releases_url(self, product: str) -> str:
        return f"https://github.com/{self.repo(product)}/releases"

    def as_json(self) -> dict:
        return {"schema_version": 1, "source": self.source, "client_repo": self.client_repo,
                "app_repo": self.app_repo, "mirror": self.mirror}


def source_from_env(environ) -> Source:
    source = environ.get("SERVER_KIT_CLIENT_PACKAGE_SOURCE", "") or "github"
    if source not in SOURCES:
        raise PackageError(f"SERVER_KIT_CLIENT_PACKAGE_SOURCE 只认 {'、'.join(SOURCES)}：{source!r}")
    repos = {product: check_repo(environ.get(REPO_ENV[product], "") or DEFAULT_REPOS[product]) for product in PRODUCTS}
    mirror = None
    if source == "mirror":
        mirror = check_mirror(environ.get("SERVER_KIT_CLIENT_PACKAGE_MIRROR", ""))
    return Source(source, repos["client"], repos["app"], mirror)


def read_source(directory: Path) -> Source:
    """面板用：上次同步记下的来源（拼 App 链接、发布页链接）；没有或不对就当默认的 GitHub。"""
    try:
        value = json.loads(_read_small(Path(directory) / SOURCE_FILE))
        source = value["source"] if value.get("source") in SOURCES else "github"
        mirror = check_mirror(value["mirror"]) if source == "mirror" else None
        return Source(source, check_repo(value["client_repo"]), check_repo(value["app_repo"]), mirror)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, PackageError):
        return Source()


# ------------------------------------------------------------------ 取数
class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise PackageError(f"跳转到了非 https 地址，拒绝：{newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnlyRedirect)


def open_url(url: str, timeout: float):
    if urllib.parse.urlsplit(url).scheme != "https":
        raise PackageError(f"只认 https：{url}")
    return _OPENER.open(urllib.request.Request(url, headers={"User-Agent": "moonsage-server"}), timeout=timeout)


def _socket_of(response):
    """urllib 回的 HTTPResponse 底下的套接字；拿不到（替身、实现换了）给 None，只靠读完核截止时间。"""
    sock = getattr(getattr(getattr(response, "fp", None), "raw", None), "_sock", None)
    return sock if callable(getattr(sock, "settimeout", None)) else None


def _chunks(opener, url: str, limit: int, timeout: float, deadline: float):
    if urllib.parse.urlsplit(url).scheme != "https":
        raise PackageError(f"只认 https：{url}")
    with opener(url, timeout) as response:
        declared = response.headers.get("Content-Length") if getattr(response, "headers", None) else None
        if declared is not None and declared.isdigit() and int(declared) > limit:
            raise PackageError(f"{url} 有 {declared} 字节，超过上限 {limit}")
        sock = _socket_of(response)
        total = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PackageError(f"{url} 超时")
            # 一次读最多一个系统调用、等不过剩下的时间；读完再核一次：慢慢滴的回应也过不了总时限
            # 带 Content-Length 的回应读到尾 http.client 就关了连接，再设超时会 EBADF：关了的不设（下一次 read1 直接给空）
            if sock is not None and sock.fileno() != -1:
                sock.settimeout(min(timeout, remaining))
            chunk = response.read1(CHUNK)
            if time.monotonic() > deadline:
                raise PackageError(f"{url} 超时")
            if not chunk:
                return
            total += len(chunk)
            if total > limit:
                raise PackageError(f"{url} 超过上限 {limit} 字节")
            yield chunk


def fetch_json(opener, url: str):
    data = b"".join(_chunks(opener, url, MANIFEST_MAX_BYTES, MANIFEST_TIMEOUT, time.monotonic() + MANIFEST_TIMEOUT * 2))
    return json.loads(data)


# ------------------------------------------------------------------ 落盘
def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _discard(path) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _stage(directory: Path, name: str, write) -> Path:
    """在同目录写一个临时文件、644、fsync，返回它；写的途中出错就删掉。"""
    fd, temporary = tempfile.mkstemp(dir=directory, prefix=f".{name}.", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as handle:
            write(handle)
            handle.flush()
            os.fchmod(handle.fileno(), 0o644)
            os.fsync(handle.fileno())
    except BaseException:
        _discard(temporary)
        raise
    return Path(temporary)


def _replace_into(directory: Path, name: str, write) -> None:
    """临时文件写好再 rename 过去：读的人只看得到整份旧的或新的。"""
    temporary = _stage(directory, name, write)
    try:
        os.replace(temporary, directory / name)
    except BaseException:
        _discard(temporary)
        raise
    _fsync_dir(directory)


def write_json(directory: Path, name: str, value) -> None:
    text = json.dumps(value, ensure_ascii=False, indent=2) + "\n"
    _replace_into(directory, name, lambda handle: handle.write(text.encode("utf-8")))


def file_matches(path: Path, size: int, sha256: str) -> bool:
    try:
        with open(path, "rb", opener=nofollow_opener) as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size != size:
                return False
            digest = hashlib.sha256()
            for chunk in iter(lambda: handle.read(CHUNK), b""):
                digest.update(chunk)
            return digest.hexdigest() == sha256
    except OSError:
        return False


def download_package(opener, url: str, directory: Path, package: dict) -> Path:
    """下到包目录的临时文件，大小和 sha256 都对上了才返回它（由调用的人 rename 成正式文件名）；对不上临时文件删掉。"""
    def write(handle):
        digest, total = hashlib.sha256(), 0
        deadline = time.monotonic() + PACKAGE_DEADLINE
        for chunk in _chunks(opener, url, package["size"], PACKAGE_TIMEOUT, deadline):
            digest.update(chunk)
            total += len(chunk)
            handle.write(chunk)
        if total != package["size"] or digest.hexdigest() != package["sha256"]:
            raise PackageError(f"{package['file_name']} 的大小或 sha256 和清单对不上，没有落盘")
    return _stage(directory, package["file_name"], write)


# ------------------------------------------------------------------ 同步
def _downgrade(old: dict | None, new: dict, allow: bool, out) -> bool:
    if old is None or allow or version_key(new["version"]) >= version_key(old["version"]):
        return False
    print(f"错误：新取的 {LABELS[new['product']]} 清单 {new['version']} 比包目录里现有的 "
          f"{old['version']} 低，没换；确实要退回旧版加 --allow-downgrade。", file=out)
    return True


def sync_client(source: Source, directory: Path, opener, allow_downgrade: bool, out) -> bool:
    new = parse_manifest(fetch_json(opener, source.manifest_url("client")), "client", strict=True)
    old = read_manifest_file(directory / CLIENT_MANIFEST, "client")
    if _downgrade(old, new, allow_downgrade, out):
        return False
    # 包目录里同名的现有文件（可能正是面板在发的旧包）等整批核过才换；新文件名的核过就换上，重跑不用重下
    failed, staged = 0, []
    try:
        for package in new["packages"]:
            path = directory / package["file_name"]
            if file_matches(path, package["size"], package["sha256"]):
                print(f"  已有  {package['file_name']}", file=out)
                continue
            url = source.package_url("client", new, package)
            try:
                temporary = download_package(opener, url, directory, package)
            except FETCH_ERRORS as error:
                failed += 1
                print(f"  失败  {package['file_name']}：{error}", file=out)
                continue
            if os.path.lexists(path):
                staged.append((temporary, path))
            else:
                try:
                    os.replace(temporary, path)
                except BaseException:
                    _discard(temporary)
                    raise
            print(f"  下好  {package['file_name']}", file=out)
        if failed:
            print(f"错误：{failed} 个包没下好，客户端清单没换（面板照旧列 "
                  f"{old['version'] if old else '原来的'}）；查明后再跑一次。", file=out)
            return False
        for temporary, path in staged:
            os.replace(temporary, path)
        staged = []
    finally:
        for temporary, _path in staged:
            _discard(temporary)
    _fsync_dir(directory)
    write_json(directory, CLIENT_MANIFEST, new)
    keep = {package["file_name"] for package in new["packages"]}
    for package in old["packages"] if old else []:
        stale = directory / package["file_name"]
        if package["file_name"] not in keep and stale.is_file() and not stale.is_symlink():
            stale.unlink()
    print(f"客户端 {new['version']}：{len(new['packages'])} 个包都核过 sha256，清单已换。", file=out)
    return True


def sync_app(source: Source, directory: Path, opener, allow_downgrade: bool, out) -> bool:
    new = parse_manifest(fetch_json(opener, source.manifest_url("app")), "app", strict=True)
    if _downgrade(read_manifest_file(directory / APP_MANIFEST, "app"), new, allow_downgrade, out):
        return False
    write_json(directory, APP_MANIFEST, new)
    where = f"镜像 {source.mirror}" if source.source == "mirror" else "GitHub"
    print(f"App {new['version']}：存了清单（{len(new['packages'])} 个安装包，不缓存，下载链接指向 {where}）。", file=out)
    return True


def check_offline(directory: Path, out) -> bool:
    ok = True
    client = read_manifest_file(directory / CLIENT_MANIFEST, "client")
    if client is None:
        print(f"错误：包目录里没有能用的 {CLIENT_MANIFEST}（schema_version 2）。", file=out)
        ok = False
    else:
        strict = read_manifest_file(directory / CLIENT_MANIFEST, "client", strict=True)
        if strict is None:
            print(f"错误：{CLIENT_MANIFEST} 里有格式不对的条目，面板会跳过它们。", file=out)
            ok = False
        for package in client["packages"]:
            ready = file_matches(directory / package["file_name"], package["size"], package["sha256"])
            ok = ok and ready
            print(f"  {'齐了' if ready else '缺或不对'}  {package['file_name']}", file=out)
    app = read_manifest_file(directory / APP_MANIFEST, "app")
    print(f"App 清单：{app['version'] + '，' + str(len(app['packages'])) + ' 个安装包' if app else '没有'}。", file=out)
    return ok


def _make_dirs(directory: Path) -> None:
    """建包目录和缺的上级目录，新建的都设 755（mkdir 的 mode 要过 umask，root 的 umask 077 时面板进程进不去）；
    已有的目录不动，管理员自己收紧的权限（比如 750 加面板的组）留着。"""
    missing = []
    while not os.path.lexists(directory):
        missing.append(directory)
        directory = directory.parent
    for path in reversed(missing):
        try:
            os.mkdir(path, 0o755)
        except FileExistsError:
            continue
        os.chmod(path, 0o755)


def sync(source: Source, directory: Path, *, allow_downgrade: bool = False, opener=open_url, out=sys.stdout) -> int:
    directory = Path(directory)
    _make_dirs(directory)
    if directory.is_symlink() or not directory.is_dir():
        print(f"错误：{directory} 不是目录。", file=out)
        return 1
    lock = os.open(directory / LOCK_FILE, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("错误：另一个同步正在跑。", file=out)
            return 1
        if source.source == "offline":
            ok = check_offline(directory, out)
            record = source
        else:
            # 来源文件跟着清单换：哪份清单换成了才记它的仓库（App 那份连镜像），面板的链接和摘要出自同一次同步
            # 换清单之后的步骤出错（删旧包、目录 fsync）时清单已经换了：按包目录里现在的清单变没变来定
            ok, record = True, read_source(directory)
            for product, step in (("client", sync_client), ("app", sync_app)):
                manifest = directory / (CLIENT_MANIFEST if product == "client" else APP_MANIFEST)
                before = read_manifest_file(manifest, product)
                try:
                    done = step(source, directory, opener, allow_downgrade, out)
                except FETCH_ERRORS as error:
                    print(f"错误：{LABELS[product]} 清单 "
                          f"{source.manifest_url(product)} 没取成：{error}", file=out)
                    done = False
                after = read_manifest_file(manifest, product)
                swapped = done or (after is not None and after != before)
                if swapped and product == "client":
                    record = dataclasses.replace(record, client_repo=source.client_repo)
                elif swapped:
                    record = dataclasses.replace(record, source=source.source, app_repo=source.app_repo,
                                                 mirror=source.mirror)
                ok = ok and done
        write_json(directory, SOURCE_FILE, record.as_json())
        return 0 if ok else 1
    finally:
        os.close(lock)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="moonsage-server client-packages")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("sync", help="同步客户端安装包和 App 清单到包目录")
    command.add_argument("--allow-downgrade", action="store_true", help="允许换成比现有低的版本")
    args = parser.parse_args(argv)
    directory = Path(os.environ.get("SERVER_KIT_CLIENT_PACKAGES_DIR", "") or DEFAULT_PACKAGES_DIR)
    try:
        source = source_from_env(os.environ)
    except PackageError as error:
        print(f"错误：{error}", file=sys.stderr)
        return 2
    return sync(source, directory, allow_downgrade=args.allow_downgrade)


if __name__ == "__main__":
    raise SystemExit(main())

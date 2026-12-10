"""批准新设备页（docs/client/客户端设计.md 7.4）：登记码只经表单交上来，批准走变更任务。"""

import base64
import contextlib
import os
import re
import json
import signal
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from control_plane.client import AgentError


class Hung(Exception):
    """不是 OSError：被测代码吞不掉，卡住就是红。"""


@contextlib.contextmanager
def no_hang(seconds: float = 2):
    def alarm(signum, frame):
        raise Hung(f"{seconds} 秒没回来")
    previous = signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def key(byte: int) -> str:
    return base64.b64encode(bytes([byte]) * 32).decode("ascii")


def code(**changes) -> str:
    value = {"format": "moonsage-device-v1", "name": "new-laptop", "public_key": key(1),
             "preshared_key": key(2), "profile_token": "c" * 64, **changes}
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")


TASK = {"id": "task-" + "a" * 32, "title": "批准新设备 new-laptop", "summary": "", "state": "awaiting_confirmation",
        "preview": {"title": "批准新设备 new-laptop", "facts": {"公钥指纹": "0123456789abcdef"}},
        "level": "confirmation", "action": "network.node.awg.approve"}


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class DeviceApproveTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.admin = users.create_user("device-admin", password="test-only-password", is_staff=True)
        cls.viewer = users.create_user("device-viewer", password="test-only-password")

    def test_page_needs_login_and_carries_the_code_script(self):
        url = reverse("network-device-approve")
        self.assertEqual(self.client.get(url).status_code, 302)
        self.client.force_login(self.admin)
        response = self.client.get(url)
        self.assertContains(response, 'data-device-code')
        self.assertContains(response, "device_approve.js")
        self.assertNotEqual(response.get("Referrer-Policy"), "no-referrer")  # 会让表单提交过不了 CSRF
        self.assertIn("no-store", response["Cache-Control"])
        # 没登录扫码时先到登录页：登录页也带上收登记码的脚本
        self.client.logout()
        self.assertContains(self.client.get(reverse("login")), "device_approve.js")

    def test_viewers_see_no_form_and_cannot_post(self):
        self.client.force_login(self.viewer)
        self.assertNotContains(self.client.get(reverse("network-device-approve")), "data-device-approve-form")
        with patch("dashboard.device_views.preview_network_device_approve_task") as preview:
            response = self.client.post(reverse("network-device-approve-preview"), {"code": code()})
        self.assertEqual(response.status_code, 403)
        preview.assert_not_called()

    @patch("dashboard.device_views.preview_network_device_approve_task", return_value=TASK)
    def test_good_code_previews_an_approval_task(self, preview):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("network-device-approve-preview"), {"code": code()})
        self.assertContains(response, "批准新设备 new-laptop")
        self.assertContains(response, "5 分钟内连上")
        self.assertContains(response, reverse("network-node-execute"))
        preview.assert_called_once_with("new-laptop", "", key(1), key(2), "c" * 64, "device-admin")
        # 预览页上不回显预共享密钥和一次性令牌
        self.assertNotContains(response, key(2))
        self.assertNotContains(response, "c" * 64)

    @patch("dashboard.device_views.preview_network_device_approve_task", return_value=TASK)
    def test_admin_may_rename(self, preview):
        self.client.force_login(self.admin)
        self.client.post(reverse("network-device-approve-preview"), {"code": code(), "name": "office-mac"})
        self.assertEqual(preview.call_args.args[0], "office-mac")
        response = self.client.post(reverse("network-device-approve-preview"), {"code": code(), "name": "../x"})
        self.assertEqual(response.status_code, 400)

    @patch("dashboard.device_views.preview_network_device_approve_task")
    def test_bad_codes_never_reach_the_agent(self, preview):
        self.client.force_login(self.admin)
        for bad in ("", "x" * 100, code(private_key=key(3)), code(profile_token="short")):
            with self.subTest(code=bad[:20]):
                self.assertEqual(self.client.post(reverse("network-device-approve-preview"), {"code": bad}).status_code, 400)
        preview.assert_not_called()

    @patch("dashboard.device_views.preview_network_device_approve_task",
           side_effect=AgentError("节点名称已经存在。", "invalid_params"))
    def test_agent_refusal_goes_back_to_the_page_with_the_reason(self, _preview):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("network-device-approve-preview"), {"code": code()}, follow=True)
        self.assertContains(response, "节点名称已经存在。")


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class ClientDownloadTests(TestCase):
    """下载客户端（设计 8.3、docs/oss-ci-release-方案.md 第六节）：清单和包都在包目录，sha256 对不上、文件不在都不发。"""

    @classmethod
    def setUpTestData(cls):
        cls.viewer = get_user_model().objects.create_user("download-viewer", password="test-only-password")

    def setUp(self):
        import hashlib
        import tempfile
        from pathlib import Path
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.packages = self.root / "packages"
        self.packages.mkdir()
        self.body = b"#!/bin/sh\necho moonsage\n"
        self.linux = "moonsage-linux-amd64-0.7.0.tar.gz"
        (self.packages / self.linux).write_bytes(self.body)
        (self.packages / "moonsage-linux-arm64-0.7.0.tar.gz").write_bytes(b"tampered")
        (self.packages / "moonsage-macos-arm64-0.7.0.tar.gz").write_bytes(b"mac")
        (self.packages / "moonsage-windows-amd64-0.7.0.zip").write_bytes(b"win")
        self.manifest = self.packages / "client-packages.json"

        def entry(package_id, file_name, body, **changes):
            return {"id": package_id, "label": package_id, "platform": package_id, "version": "0.7.0",
                    "file_name": file_name, "size": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                    "sums_sha256": "c" * 64, "codesigned": False, **changes}
        self.manifest.write_text(json.dumps({"schema_version": 2, "product": "client", "tag": "v0.7.0", "version": "0.7.0", "packages": [
            entry("linux-amd64", self.linux, self.body, label="Linux x86_64（含通用 NAS）"),
            entry("linux-arm64", "moonsage-linux-arm64-0.7.0.tar.gz", b"original"),
            entry("darwin-arm64", "moonsage-macos-arm64-0.7.0.tar.gz", b"mac"),
            entry("windows-amd64", "moonsage-windows-amd64-0.7.0.zip", b"win"),
            entry("darwin-amd64", "moonsage-macos-amd64-0.7.0.tar.gz", b"absent"),
            entry("evil", "../secret", b"x"),
            entry("linux-amd64", "dup.tar.gz", b"x"),
        ]}))
        self.app = {"schema_version": 2, "product": "app", "tag": "moonsage-v1.2.0", "version": "1.2.0", "packages": [
            {"id": "windows-amd64", "label": "Windows x64", "platform": "windows-amd64", "version": "1.2.0",
             "file_name": "MoonSage_1.2.0_x64-setup.exe", "size": 80_000_000, "sha256": "d" * 64}]}
        override = self.settings(SERVER_KIT_CLIENT_PACKAGES_DIR=self.packages)
        override.enable()
        self.addCleanup(override.disable)
        self.client.force_login(self.viewer)

    def test_page_shows_each_package_state(self):
        response = self.client.get(reverse("client-downloads"))
        states = dict(re.findall(r'data-client-package="([^"]+)" data-state="([^"]+)"', response.content.decode()))
        # 路径不干净、重复的条目直接不认
        self.assertEqual(states, {"linux-amd64": "ready", "linux-arm64": "mismatch", "darwin-arm64": "ready",
                                  "windows-amd64": "ready", "darwin-amd64": "missing"})
        self.assertContains(response, reverse("client-download", args=["linux-amd64"]))
        self.assertNotContains(response, reverse("client-download", args=["linux-arm64"]))

    def test_ready_package_gets_a_command_that_checks_the_page_sha256_first(self):
        """防掉包靠这一页的 sha256：命令先核文件，核过了才解包、才以 root 跑安装脚本（设计 8.1）。"""
        import hashlib
        from django.utils.html import escape
        response = self.client.get(reverse("client-downloads"))
        digest = hashlib.sha256(self.body).hexdigest()
        install = (f"echo '{digest}  {self.linux}' | sha256sum -c - && "
                   f"tar -xzf {self.linux} && sudo sh moonsage-linux-amd64-0.7.0/moonsage-install.sh")
        self.assertContains(response, f'data-copy-text="{escape(install)}"')
        # Mac 用 shasum，Windows 用 PowerShell 的 Get-FileHash，都只核不装
        mac = f"echo '{hashlib.sha256(b'mac').hexdigest()}  moonsage-macos-arm64-0.7.0.tar.gz' | shasum -a 256 -c -"
        self.assertContains(response, f'data-copy-text="{escape(mac)}"')
        windows = hashlib.sha256(b"win").hexdigest()
        self.assertContains(response, escape(
            f"if ((Get-FileHash -Algorithm SHA256 -LiteralPath 'moonsage-windows-amd64-0.7.0.zip').Hash -eq '{windows}')"))
        # 文件不在、对不上的不给命令
        self.assertEqual(response.content.decode().count("data-client-package-command"), 3)

    def test_download_sends_the_verified_file_only(self):
        response = self.client.get(reverse("client-download", args=["linux-amd64"]))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(b"".join(response.streaming_content), self.body)
        self.assertIn(f'attachment; filename="{self.linux}"', response["Content-Disposition"])
        for package_id in ("linux-arm64", "darwin-amd64", "evil", "unknown"):
            with self.subTest(package_id=package_id):
                self.assertEqual(self.client.get(reverse("client-download", args=[package_id])).status_code, 404)

    def test_symlinked_package_is_not_followed(self):
        import os
        (self.packages / self.linux).unlink()
        os.symlink(self.manifest, self.packages / self.linux)
        self.assertEqual(self.client.get(reverse("client-download", args=["linux-amd64"])).status_code, 404)

    def test_empty_page_explains_how_to_sync_and_links_the_release_pages(self):
        for text in ('{"schema_version": 1, "packages": []}', "{", None):
            if text is None:
                self.manifest.unlink()
            else:
                self.manifest.write_text(text)
            with self.subTest(text=text):
                response = self.client.get(reverse("client-downloads"))
                self.assertContains(response, "还没有客户端安装包")
                self.assertContains(response, 'data-copy-text="sudo moonsage-server client-packages sync"')
                self.assertContains(response, 'href="https://github.com/je00/moonsage/releases"')
                self.assertContains(response, 'href="https://github.com/je00/moonsage-app/releases"')
                self.assertNotContains(response, "data-client-package=")

    def test_app_packages_link_to_github_or_the_mirror(self):
        (self.packages / "app-packages.json").write_text(json.dumps(self.app))
        response = self.client.get(reverse("client-downloads"))
        self.assertContains(response, 'data-app-package="windows-amd64"')
        self.assertContains(response, "d" * 64)
        self.assertContains(response, 'href="https://github.com/je00/moonsage-app/releases/download/moonsage-v1.2.0/MoonSage_1.2.0_x64-setup.exe"')
        self.assertNotContains(response, "data-app-packages-empty")
        (self.packages / "package-source.json").write_text(json.dumps({
            "schema_version": 1, "source": "mirror", "client_repo": "je00/moonsage", "app_repo": "je00/moonsage-app",
            "mirror": "https://mirror.example/moonsage"}))
        response = self.client.get(reverse("client-downloads"))
        self.assertContains(response, 'href="https://mirror.example/moonsage/MoonSage_1.2.0_x64-setup.exe"')
        # 来源文件里的镜像不是 https 就不认，退回 GitHub
        (self.packages / "package-source.json").write_text(json.dumps({
            "schema_version": 1, "source": "mirror", "client_repo": "je00/moonsage", "app_repo": "je00/moonsage-app",
            "mirror": "http://mirror.example/moonsage"}))
        self.assertNotContains(self.client.get(reverse("client-downloads")), "mirror.example")

    def test_fifo_in_the_packages_dir_is_not_waited_on(self):
        """包或清单被换成 FIFO：页面不卡在 open 上，包当不在，清单当没有。"""
        (self.packages / self.linux).unlink()
        os.mkfifo(self.packages / self.linux)
        with no_hang():
            response = self.client.get(reverse("client-downloads"))
            states = dict(re.findall(r'data-client-package="([^"]+)" data-state="([^"]+)"', response.content.decode()))
            self.assertEqual(states["linux-amd64"], "missing")
            self.assertEqual(self.client.get(reverse("client-download", args=["linux-amd64"])).status_code, 404)
        self.manifest.unlink()
        os.mkfifo(self.manifest)
        with no_hang():
            self.assertContains(self.client.get(reverse("client-downloads")), "还没有客户端安装包")

    def test_lone_surrogate_label_skips_only_that_entry(self):
        """清单里 "\\ud800" 这种 UTF-8 编不出来的字：跳过那一条，整页照常出。"""
        app = json.loads(json.dumps(self.app))
        app["packages"].append({**app["packages"][0], "id": "windows-arm64", "label": chr(0xD800),
                                "file_name": "MoonSage_1.2.0_arm64-setup.exe"})
        (self.packages / "app-packages.json").write_text(json.dumps(app))
        manifest = json.loads(self.manifest.read_text())
        self.assertEqual(manifest["packages"][2]["id"], "darwin-arm64")
        manifest["packages"][2]["label"] = "macOS " + chr(0xDFFF)
        self.manifest.write_text(json.dumps(manifest))
        response = self.client.get(reverse("client-downloads"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'data-app-package="windows-amd64"')
        self.assertNotContains(response, 'data-app-package="windows-arm64"')
        self.assertNotContains(response, 'data-client-package="darwin-arm64"')
        self.assertContains(response, 'data-client-package="linux-amd64"')

    def test_repository_manifest_is_gone(self):
        from django.conf import settings as django_settings
        from pathlib import Path
        self.assertFalse((Path(django_settings.REPO_DIR) / "management" / "client-packages.json").exists())

    def test_needs_login(self):
        self.client.logout()
        self.assertEqual(self.client.get(reverse("client-downloads")).status_code, 302)
        self.assertEqual(self.client.get(reverse("client-download", args=["linux-amd64"])).status_code, 302)

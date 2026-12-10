#!/usr/bin/env python3
"""`moonsage-server client-packages sync`（lib/server_kit_client_packages.py）：不连网，取数函数换成假的。"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import json
import os
import signal
import socket
import stat
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from lib import server_kit_client_packages as packages_module
from lib.server_kit_client_packages import PackageError, Source, parse_manifest, source_from_env, sync, version_key

CLIENT_LATEST = "https://github.com/je00/moonsage/releases/latest/download/client-packages.json"
APP_LATEST = "https://github.com/je00/moonsage-app/releases/latest/download/app-packages.json"


def client_manifest(version: str, bodies: dict[str, bytes], **overrides) -> dict:
    items = [{"id": f"linux-{arch}", "label": f"Linux {arch}", "platform": f"linux-{arch}", "version": version,
              "file_name": f"moonsage-linux-{arch}-{version}.tar.gz", "size": len(body),
              "sha256": hashlib.sha256(body).hexdigest(), "sums_sha256": "a" * 64, "codesigned": False}
             for arch, body in bodies.items()]
    return {"schema_version": 2, "product": "client", "tag": f"v{version}", "version": version, "packages": items,
            **overrides}


def app_manifest(version: str) -> dict:
    return {"schema_version": 2, "product": "app", "tag": f"moonsage-v{version}", "version": version, "packages": [
        {"id": "darwin-arm64", "label": "macOS Apple 芯片", "platform": "darwin-arm64", "version": version,
         "file_name": f"MoonSage_{version}_aarch64.dmg", "size": 50_000_000, "sha256": "b" * 64}]}


class FakeResponse(io.BytesIO):
    def __init__(self, body: bytes, length: bool = True):
        super().__init__(body)
        self.headers = {"Content-Length": str(len(body))} if length else {}


class SlowResponse(FakeResponse):
    """内容一下给完，读到底时再拖 delay 秒才给 EOF。"""

    def __init__(self, body: bytes, delay: float):
        super().__init__(body)
        self.delay = delay

    def read(self, size=-1):
        chunk = super().read(size)
        if not chunk:
            time.sleep(self.delay)
        return chunk

    read1 = read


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


class FakeWeb:
    """按地址回内容；没登记的地址当 404。记下每次取的地址。"""

    def __init__(self, routes: dict[str, bytes]):
        self.routes, self.calls = routes, []

    def __call__(self, url: str, timeout: float):
        self.calls.append(url)
        if url not in self.routes:
            raise OSError(f"404 {url}")
        body = self.routes[url]
        if callable(body):
            return body()
        # 元组：不带 Content-Length 的回应（只能边读边数）
        return FakeResponse(body[0], length=False) if isinstance(body, tuple) else FakeResponse(body)


class SyncTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name) / "packages"
        self.bodies = {"amd64": b"amd64 package", "arm64": b"arm64 package"}

    def routes(self, version="0.7.0", bodies=None, manifest=None, app_version="0.3.0"):
        bodies = self.bodies if bodies is None else bodies
        manifest = manifest or client_manifest(version, bodies)
        routes = {CLIENT_LATEST: json.dumps(manifest).encode(), APP_LATEST: json.dumps(app_manifest(app_version)).encode()}
        for arch, body in bodies.items():
            routes[f"https://github.com/je00/moonsage/releases/download/v{version}/moonsage-linux-{arch}-{version}.tar.gz"] = body
        return routes

    def run_sync(self, web, source=Source(), allow_downgrade=False):
        out = io.StringIO()
        code = sync(source, self.dir, allow_downgrade=allow_downgrade, opener=web, out=out)
        return code, out.getvalue()

    def stored(self, name):
        return json.loads((self.dir / name).read_text())

    def leftovers(self):
        return sorted(path.name for path in self.dir.iterdir() if path.name.startswith(".") and path.name != ".sync.lock")

    def test_sync_downloads_verified_packages_and_stores_both_manifests(self):
        web = FakeWeb(self.routes())
        code, output = self.run_sync(web)
        self.assertEqual(code, 0, output)
        for arch, body in self.bodies.items():
            path = self.dir / f"moonsage-linux-{arch}-0.7.0.tar.gz"
            self.assertEqual(path.read_bytes(), body)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        self.assertEqual(self.stored("client-packages.json")["version"], "0.7.0")
        self.assertEqual(self.stored("app-packages.json")["tag"], "moonsage-v0.3.0")
        self.assertEqual(self.stored("package-source.json")["source"], "github")
        self.assertEqual(web.calls[0], CLIENT_LATEST)
        self.assertIn(APP_LATEST, web.calls)
        # App 安装包不下
        self.assertFalse(any(url.endswith(".dmg") for url in web.calls))
        self.assertEqual(self.leftovers(), [])
        # 再跑一次，包都在，不再下
        web = FakeWeb(self.routes())
        self.assertEqual(self.run_sync(web)[0], 0)
        self.assertEqual(web.calls, [CLIENT_LATEST, APP_LATEST])

    def test_wrong_sha256_never_lands_and_manifest_stays(self):
        routes = self.routes()
        routes["https://github.com/je00/moonsage/releases/download/v0.7.0/moonsage-linux-arm64-0.7.0.tar.gz"] = b"arm64 pack4ge"
        code, output = self.run_sync(FakeWeb(routes))
        self.assertEqual(code, 1)
        self.assertIn("sha256", output)
        self.assertFalse((self.dir / "moonsage-linux-arm64-0.7.0.tar.gz").exists())
        self.assertFalse((self.dir / "client-packages.json").exists())
        self.assertEqual(self.leftovers(), [])
        # App 清单不受客户端失败牵连
        self.assertTrue((self.dir / "app-packages.json").exists())
        # 新文件名的包核过就留下（不碰现有文件），再跑一次只补没下好的
        self.assertTrue((self.dir / "moonsage-linux-amd64-0.7.0.tar.gz").exists())
        web = FakeWeb(self.routes())
        self.assertEqual(self.run_sync(web)[0], 0)
        self.assertEqual(web.calls, [
            CLIENT_LATEST, "https://github.com/je00/moonsage/releases/download/v0.7.0/moonsage-linux-arm64-0.7.0.tar.gz",
            APP_LATEST])

    def test_failed_update_leaves_every_existing_package_untouched(self):
        """两版用同样的文件名、新版有一个包核不过：整批核过之前现有文件一个不动，面板照旧能发旧版。"""
        def routes(version, bodies):
            manifest = client_manifest(version, bodies)
            for item in manifest["packages"]:
                item["file_name"] = f"{item['id']}.tar.gz"
            routes = {CLIENT_LATEST: json.dumps(manifest).encode(),
                      APP_LATEST: json.dumps(app_manifest("0.3.0")).encode()}
            for arch, body in bodies.items():
                routes[f"https://github.com/je00/moonsage/releases/download/v{version}/linux-{arch}.tar.gz"] = body
            return routes
        old = {"amd64": b"amd64 1.0.0", "arm64": b"arm64 1.0.0"}
        new = {"amd64": b"amd64 1.1.0", "arm64": b"arm64 1.1.0"}
        self.assertEqual(self.run_sync(FakeWeb(routes("1.0.0", old)))[0], 0)
        broken = routes("1.1.0", new)
        broken["https://github.com/je00/moonsage/releases/download/v1.1.0/linux-arm64.tar.gz"] = b"arm64 1.1.x"
        code, output = self.run_sync(FakeWeb(broken))
        self.assertEqual(code, 1, output)
        stored = packages_module.read_manifest_file(self.dir / "client-packages.json", "client")
        self.assertEqual(stored["version"], "1.0.0")
        for package in stored["packages"]:
            self.assertTrue(packages_module.file_matches(self.dir / package["file_name"], package["size"], package["sha256"]),
                            package["file_name"])
        self.assertEqual(self.leftovers(), [])
        # 都对上了才整批换新
        self.assertEqual(self.run_sync(FakeWeb(routes("1.1.0", new)))[0], 0)
        self.assertEqual(self.stored("client-packages.json")["version"], "1.1.0")
        for arch, body in new.items():
            self.assertEqual((self.dir / f"linux-{arch}.tar.gz").read_bytes(), body)
        self.assertEqual(self.leftovers(), [])

    def test_source_record_changes_only_with_the_manifest_it_belongs_to(self):
        """面板的 App 链接（仓库、镜像）和摘要要出自同一次成功同步：清单没换，来源也不换。"""
        self.assertEqual(self.run_sync(FakeWeb(self.routes()))[0], 0)
        fork = Source(app_repo="example/moonsage-fork")
        code, output = self.run_sync(FakeWeb(self.routes()), fork)
        self.assertEqual(code, 1, output)
        stored = packages_module.read_source(self.dir)
        self.assertEqual(stored.app_repo, "je00/moonsage-app")
        app = self.stored("app-packages.json")
        self.assertEqual(stored.package_url("app", app, app["packages"][0]),
                         "https://github.com/je00/moonsage-app/releases/download/moonsage-v0.3.0/MoonSage_0.3.0_aarch64.dmg")
        # 客户端那份没换、App 那份换了：只记 App 那一半（镜像跟着 App 链接走）
        mirror = Source("mirror", client_repo="example/client-fork", mirror="https://mirror.example/pkgs")
        self.assertEqual(self.run_sync(FakeWeb(self.routes()), mirror)[0], 1)
        stored = packages_module.read_source(self.dir)
        self.assertEqual((stored.source, stored.client_repo, stored.mirror),
                         ("mirror", "je00/moonsage", "https://mirror.example/pkgs"))
        # fork 的清单取到了，才记 fork
        routes = self.routes()
        routes["https://github.com/example/moonsage-fork/releases/latest/download/app-packages.json"] = routes[APP_LATEST]
        self.assertEqual(self.run_sync(FakeWeb(routes), fork)[0], 0)
        stored = packages_module.read_source(self.dir)
        self.assertEqual((stored.source, stored.app_repo, stored.mirror), ("github", "example/moonsage-fork", None))

    def test_source_record_follows_a_manifest_swapped_before_a_later_error(self):
        """清单已经 rename 过去、之后的目录 fsync 出错：来源照包目录里现在那份清单记，不留旧仓库。"""
        self.assertEqual(self.run_sync(FakeWeb(self.routes()))[0], 0)
        fork = "https://github.com/example/client-fork/releases"
        routes = {f"{fork}/latest/download/client-packages.json": json.dumps(client_manifest("0.8.0", self.bodies)).encode(),
                  APP_LATEST: json.dumps(app_manifest("0.3.0")).encode()}
        for arch, body in self.bodies.items():
            routes[f"{fork}/download/v0.8.0/moonsage-linux-{arch}-0.8.0.tar.gz"] = body
        real_write_json = packages_module.write_json

        def write_json(directory, name, value):
            real_write_json(directory, name, value)
            if name == "client-packages.json":
                raise OSError("fsync 失败")
        with mock.patch.object(packages_module, "write_json", write_json):
            code, output = self.run_sync(FakeWeb(routes), Source(client_repo="example/client-fork"))
        self.assertEqual(code, 1, output)
        self.assertEqual(self.stored("client-packages.json")["version"], "0.8.0")
        self.assertEqual(packages_module.read_source(self.dir).client_repo, "example/client-fork")

    def test_new_package_that_cannot_be_renamed_leaves_no_temporary_file(self):
        real_replace = os.replace

        def replace(source, target):
            if str(target).endswith(".tar.gz"):
                raise OSError("rename 失败")
            return real_replace(source, target)
        with mock.patch.object(packages_module.os, "replace", replace):
            code, output = self.run_sync(FakeWeb(self.routes()))
        self.assertEqual(code, 1, output)
        self.assertEqual(self.leftovers(), [])
        self.assertFalse((self.dir / "client-packages.json").exists())

    def test_response_that_outlasts_the_deadline_fails(self):
        routes = self.routes()
        manifest = json.dumps(client_manifest("0.7.0", self.bodies)).encode()
        routes[CLIENT_LATEST] = lambda: SlowResponse(manifest, 0.2)
        with mock.patch.object(packages_module, "MANIFEST_TIMEOUT", 0.025):
            code, output = self.run_sync(FakeWeb(routes))
        self.assertEqual(code, 1, output)
        self.assertIn("超时", output)
        self.assertFalse((self.dir / "client-packages.json").exists())

    def test_stalled_socket_is_cut_at_the_deadline_not_the_read_timeout(self):
        """真 http.client 回应：卡住的连接到总时限就断，不等单次读的超时。"""
        server, client = socket.socketpair()
        self.addCleanup(server.close)
        self.addCleanup(client.close)
        server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}")

        def opener(url, timeout):
            client.settimeout(timeout)  # urllib 连上时就这样设
            response = http.client.HTTPResponse(client)
            response.begin()
            client.close()  # urllib 拿到回应就关自己那份连接，回应读完关掉时才真关
            return response
        started = time.monotonic()
        with self.assertRaises(packages_module.FETCH_ERRORS):
            list(packages_module._chunks(opener, "https://github.com/x", 1000, 5, started + 0.2))
        self.assertLess(time.monotonic() - started, 2)

    def test_response_read_to_its_content_length_ends_cleanly(self):
        """真 http.client 回应读满 Content-Length 就关了连接：下一轮不能在关掉的连接上设超时（EBADF）。"""
        server, client = socket.socketpair()
        self.addCleanup(server.close)
        server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")

        def opener(url, timeout):
            client.settimeout(timeout)
            response = http.client.HTTPResponse(client)
            response.begin()
            client.close()  # 同 urllib
            return response
        chunks = packages_module._chunks(opener, "https://github.com/x", 1000, 5, time.monotonic() + 5)
        self.assertEqual(b"".join(chunks), b"{}")

    def test_directory_and_files_are_readable_whatever_the_umask(self):
        """root 的 umask 是 077 也照目录 755、文件 644 落盘：面板进程要进得去、读得了；缺的上级目录一样。"""
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        parent = self.dir.parent / "srv"
        self.dir = parent / "packages"
        self.assertEqual(self.run_sync(FakeWeb(self.routes()))[0], 0)
        self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(self.dir.stat().st_mode), 0o755)
        for name in ("client-packages.json", "app-packages.json", "package-source.json",
                     "moonsage-linux-amd64-0.7.0.tar.gz", "moonsage-linux-arm64-0.7.0.tar.gz"):
            self.assertEqual(stat.S_IMODE((self.dir / name).stat().st_mode), 0o644, name)
        # 已有的目录是管理员自己设的权限（比如 750 加面板的组）：不动
        os.chmod(self.dir, 0o750)
        self.assertEqual(self.run_sync(FakeWeb(self.routes()))[0], 0)
        self.assertEqual(stat.S_IMODE(self.dir.stat().st_mode), 0o750)

    def test_fifo_in_the_packages_dir_is_not_waited_on(self):
        """包目录里的清单、来源、包是 FIFO：不卡在 open 上，当没有或对不上。"""
        self.dir.mkdir()
        for name in ("client-packages.json", "package-source.json", "moonsage-linux-amd64-0.7.0.tar.gz"):
            os.mkfifo(self.dir / name)
        with no_hang():
            self.assertIsNone(packages_module.read_manifest_file(self.dir / "client-packages.json", "client"))
            self.assertEqual(packages_module.read_source(self.dir), Source())
            self.assertFalse(packages_module.file_matches(self.dir / "moonsage-linux-amd64-0.7.0.tar.gz", 1, "a" * 64))

    def test_lone_surrogate_in_a_manifest_is_refused(self):
        """JSON 认 "\\ud800"，UTF-8 编不出来：同步拒绝那份清单，不落盘。"""
        routes = self.routes()
        app = app_manifest("0.3.0")
        app["packages"][0]["label"] = chr(0xD800)
        routes[APP_LATEST] = json.dumps(app).encode()
        code, output = self.run_sync(FakeWeb(routes))
        self.assertEqual(code, 1, output)
        self.assertIn("label 格式不对", output)
        self.assertFalse((self.dir / "app-packages.json").exists())

    def test_oversize_download_is_cut_and_not_landed(self):
        routes = self.routes()
        routes["https://github.com/je00/moonsage/releases/download/v0.7.0/moonsage-linux-amd64-0.7.0.tar.gz"] = b"x" * 5000
        code, output = self.run_sync(FakeWeb(routes))
        self.assertEqual(code, 1)
        self.assertIn("上限", output)
        self.assertFalse((self.dir / "moonsage-linux-amd64-0.7.0.tar.gz").exists())
        self.assertEqual(self.leftovers(), [])
        routes["https://github.com/je00/moonsage/releases/download/v0.7.0/moonsage-linux-amd64-0.7.0.tar.gz"] = (b"x" * 5000,)
        code, output = self.run_sync(FakeWeb(routes))
        self.assertIn("上限", output)
        self.assertFalse((self.dir / "moonsage-linux-amd64-0.7.0.tar.gz").exists())
        routes = self.routes()
        routes[CLIENT_LATEST] = b" " * (packages_module.MANIFEST_MAX_BYTES + 1)
        self.assertEqual(self.run_sync(FakeWeb(routes))[0], 1)
        self.assertFalse((self.dir / "client-packages.json").exists())

    def test_downgrade_is_refused_unless_allowed(self):
        self.assertEqual(self.run_sync(FakeWeb(self.routes()))[0], 0)
        older = self.routes(version="0.7.0-rc.1", app_version="0.2.9")
        web = FakeWeb(older)
        code, output = self.run_sync(web)
        self.assertEqual(code, 1)
        self.assertIn("--allow-downgrade", output)
        self.assertEqual(self.stored("client-packages.json")["version"], "0.7.0")
        self.assertEqual(self.stored("app-packages.json")["version"], "0.3.0")
        self.assertFalse(any("download/v0.7.0-rc.1/" in url for url in web.calls))
        self.assertEqual(self.run_sync(FakeWeb(older), allow_downgrade=True)[0], 0)
        self.assertEqual(self.stored("client-packages.json")["version"], "0.7.0-rc.1")
        self.assertEqual(self.stored("app-packages.json")["version"], "0.2.9")
        # 旧清单里的包，新清单不要了就删
        self.assertFalse((self.dir / "moonsage-linux-amd64-0.7.0.tar.gz").exists())

    def test_app_manifest_downgrade_alone_is_refused(self):
        self.assertEqual(self.run_sync(FakeWeb(self.routes()))[0], 0)
        code, output = self.run_sync(FakeWeb(self.routes(app_version="0.2.0")))
        self.assertEqual(code, 1)
        self.assertEqual(self.stored("app-packages.json")["version"], "0.3.0")

    def test_mirror_only_replaces_package_urls(self):
        routes = self.routes()
        for arch, body in self.bodies.items():
            routes[f"https://mirror.example/pkgs/moonsage-linux-{arch}-0.7.0.tar.gz"] = body
        web = FakeWeb(routes)
        source = source_from_env({"SERVER_KIT_CLIENT_PACKAGE_SOURCE": "mirror",
                                  "SERVER_KIT_CLIENT_PACKAGE_MIRROR": "https://mirror.example/pkgs/"})
        self.assertEqual(self.run_sync(web, source)[0], 0)
        self.assertEqual(web.calls, [CLIENT_LATEST, "https://mirror.example/pkgs/moonsage-linux-amd64-0.7.0.tar.gz",
                                     "https://mirror.example/pkgs/moonsage-linux-arm64-0.7.0.tar.gz", APP_LATEST])
        stored = packages_module.read_source(self.dir)
        self.assertEqual(stored.mirror, "https://mirror.example/pkgs")
        app = self.stored("app-packages.json")
        self.assertEqual(stored.package_url("app", app, app["packages"][0]), "https://mirror.example/pkgs/MoonSage_0.3.0_aarch64.dmg")

    def test_offline_never_fetches_and_reports_what_is_ready(self):
        def no_network(url, timeout):
            raise AssertionError(f"offline 不该出网：{url}")
        self.dir.mkdir()
        (self.dir / "client-packages.json").write_text(json.dumps(client_manifest("0.7.0", self.bodies)))
        (self.dir / "moonsage-linux-amd64-0.7.0.tar.gz").write_bytes(self.bodies["amd64"])
        offline = source_from_env({"SERVER_KIT_CLIENT_PACKAGE_SOURCE": "offline"})
        code, output = self.run_sync(no_network, offline)
        self.assertEqual(code, 1)
        self.assertIn("齐了  moonsage-linux-amd64-0.7.0.tar.gz", output)
        self.assertIn("缺或不对  moonsage-linux-arm64-0.7.0.tar.gz", output)
        (self.dir / "moonsage-linux-arm64-0.7.0.tar.gz").write_bytes(self.bodies["arm64"])
        self.assertEqual(self.run_sync(no_network, offline)[0], 0)


class FormatTests(unittest.TestCase):
    def test_tag_and_file_name_must_pass_format_checks(self):
        good = client_manifest("0.7.0", {"amd64": b"x"})
        self.assertEqual(parse_manifest(good, "client", strict=True)["tag"], "v0.7.0")
        bad_items = [
            {"tag": "v0.7.0/../../evil"}, {"tag": "0.7.0"}, {"version": "0.7"}, {"version": "0.7.0-beta"},
            {"product": "app"}, {"schema_version": 1},
        ]
        for change in bad_items:
            with self.subTest(change=change), self.assertRaises(PackageError):
                parse_manifest({**good, **change}, "client", strict=True)
        for change in ({"file_name": "../evil"}, {"file_name": "client-packages.json"}, {"file_name": "a/b.tar.gz"},
                       {"sha256": "A" * 64}, {"size": packages_module.PACKAGE_MAX_BYTES + 1}, {"size": True},
                       {"version": "0.6.0"}, {"sums_sha256": None},
                       {"label": chr(0xD800)}, {"platform": "linux-" + chr(0xDFFF)}):
            item = {**good["packages"][0], **change}
            with self.subTest(change=change), self.assertRaises(PackageError):
                parse_manifest({**good, "packages": [item]}, "client", strict=True)
            # 面板读的时候只跳过这一条
            self.assertEqual(parse_manifest({**good, "packages": [item]}, "client", strict=False)["packages"], [])
        app = app_manifest("1.0.0")
        self.assertEqual(parse_manifest(app, "app", strict=True)["packages"][0]["file_name"], "MoonSage_1.0.0_aarch64.dmg")
        with self.assertRaises(PackageError):
            parse_manifest({**app, "tag": "v1.0.0"}, "app", strict=True)

    def test_version_order_puts_rc_before_release(self):
        ordered = ["0.6.9", "0.7.0-rc.1", "0.7.0-rc.2", "0.7.0-rc.10", "0.7.0", "0.7.1", "0.10.0"]
        self.assertEqual(sorted(reversed(ordered), key=version_key), ordered)

    def test_only_https_sources_and_wellformed_repos(self):
        for environ in ({"SERVER_KIT_CLIENT_PACKAGE_SOURCE": "mirror", "SERVER_KIT_CLIENT_PACKAGE_MIRROR": "http://m.example"},
                        {"SERVER_KIT_CLIENT_PACKAGE_SOURCE": "mirror", "SERVER_KIT_CLIENT_PACKAGE_MIRROR": "https://u:p@m.example"},
                        {"SERVER_KIT_CLIENT_PACKAGE_SOURCE": "mirror", "SERVER_KIT_CLIENT_PACKAGE_MIRROR": "https://m.example/a?x=1"},
                        {"SERVER_KIT_CLIENT_PACKAGE_SOURCE": "mirror"},
                        {"SERVER_KIT_CLIENT_PACKAGE_SOURCE": "ftp"},
                        {"SERVER_KIT_CLIENT_PACKAGE_REPO": "je00/moonsage/../x"},
                        {"SERVER_KIT_APP_PACKAGE_REPO": "evil.example/x/y"}):
            with self.subTest(environ=environ), self.assertRaises(PackageError):
                source_from_env(environ)
        fork = source_from_env({"SERVER_KIT_CLIENT_PACKAGE_REPO": "someone/moonsage-fork"})
        self.assertEqual(fork.manifest_url("client"),
                         "https://github.com/someone/moonsage-fork/releases/latest/download/client-packages.json")
        with self.assertRaises(PackageError):
            list(packages_module._chunks(FakeWeb({}), "http://github.com/x", 10, 1, float("inf")))
        request = urllib.request.Request("https://github.com/je00/moonsage/releases/latest/download/client-packages.json")
        with self.assertRaises(PackageError):
            packages_module._HttpsOnlyRedirect().redirect_request(request, None, 302, "Found", {}, "http://evil.example/x")
        self.assertIsNotNone(packages_module._HttpsOnlyRedirect().redirect_request(
            request, None, 302, "Found", {}, "https://release-assets.githubusercontent.com/x"))


if __name__ == "__main__":
    unittest.main()

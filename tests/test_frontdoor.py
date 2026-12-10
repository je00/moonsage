"""公网前门（lib/server_kit_frontdoor.py）单元测试。"""

import dataclasses
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from lib import server_kit_frontdoor as fd
from lib import server_kit_wstunnel as ws

WSTUNNEL_SECRET = "0123456789abcdef0123456789abcdef"
TOKEN = "ab" * 32


class FakeHost:
    """nginx、systemctl、ss 的假实现；fetch 按前门“现在的配置”回答。"""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.calls: list[list[str]] = []
        self.installed = True
        self.active = False
        self.config_ok = True
        self.listeners = ["127.0.0.1:9443"]
        self.answers = {"/": 200, "unknown": 404}
        self.main_firewall = True
        self.fail_on: str | None = None
        self.stale_sources = False
        # 网站端口（9444）的 nginx 监听跟着 stream 文件走（新配置生效）；stuck 时 reload 没生效，监听保持原样
        self.stuck = False
        self.site_listening = False
        self.squatters: list[str] = []
        self.local = {"10.20.0.1"}
        self.dns: dict[str, list[str]] = {}
        self.up: set[tuple[str, int]] = set()
        # 装上的 stream 模块编没编 realip：Ubuntu 22.04 的 1.18 没有（1.5），模块文件里就没有 set_real_ip_from 这个指令名
        self.stream_realip = True

    def runner(self, argv, **_kwargs):
        self.calls.append(list(argv))
        code, out = 0, ""
        if argv[0].endswith("nginx") and argv[1:] == ["-v"]:
            code = 0 if self.installed else 127
        elif argv[0].endswith("nginx") and argv[1] == "-t":
            code = 0 if self.config_ok else 1
        elif argv[1:3] == ["is-active", "--quiet"]:
            code = 0 if self.active else 3
        elif argv[1:2] in (["start"], ["reload"]):
            self.active = True
            if not self.stuck:
                self.site_listening = self.root.joinpath("nginx/modules-enabled/90-server-kit-frontdoor-stream.conf").exists()
        elif argv[:4] == ["nft", "list", "table", "inet"]:
            code = 0 if self.main_firewall else 1
        elif argv[0] in {"bash", "python3"}:
            code = 1 if self.fail_on and self.fail_on in argv else 0
        elif argv[0].endswith("dpkg-query"):
            out = "1.26.3-3+deb13u10"
        elif argv[0].endswith("apt-get") and argv[1] == "install" and argv[-1].startswith("libnginx-mod-stream") \
                and self.stale_sources and ["/usr/bin/apt-get", "update"] not in self.calls:
            code = 100
        elif argv[0].endswith("apt-get") and argv[1] == "install" and argv[-1].startswith("libnginx-mod-stream"):
            self.root.joinpath("nginx/modules-enabled").mkdir(parents=True, exist_ok=True)
            self.root.joinpath("nginx/modules-enabled/50-mod-stream.conf").write_text("load_module x;\n")
            self.write_stream_library()
        elif argv[0].endswith("ss"):
            nginx = [item for item in self.listeners if not item.endswith(":9444")]
            nginx += ["127.0.0.1:9444"] if self.site_listening else []
            out = "".join(f"LISTEN 0 511 {item} 0.0.0.0:* users:((\"nginx\",pid=1,fd=6))\n" for item in nginx)
            out += "".join(f"LISTEN 0 4096 {item} 0.0.0.0:* users:((\"python3\",pid=2,fd=3))\n"
                           for item in self.squatters)
        return subprocess.CompletedProcess(argv, code, out, "")

    def write_stream_library(self) -> None:
        library = self.root.joinpath("nginx/modules/ngx_stream_module.so")
        library.parent.mkdir(parents=True, exist_ok=True)
        directives = b"preread_timeout\0ssl_preread\0" + (b"set_real_ip_from\0" if self.stream_realip else b"")
        library.write_bytes(b"\x7fELF\0" + directives)

    def fetch(self, port, server_name, path):
        return self.answers["/"] if path == "/" else self.answers["unknown"]

    def host(self) -> fd.Host:
        return fd.Host(nginx="/usr/sbin/nginx", systemctl="/usr/bin/systemctl", ss="/usr/bin/ss",
                       dpkg_query="/usr/bin/dpkg-query",
                       security_manager="/opt/sm.sh", firewall_manager="/opt/fm.sh",
                       runner=self.runner, sleep=lambda _s: None, clock=_Clock(), fetch=self.fetch,
                       local_address=lambda address: address in self.local,
                       resolver=lambda name: self.dns.get(name, []),
                       connector=lambda address, port: (address, port) in self.up)

    def firewall_calls(self):
        return [call for call in self.calls if call[0] in {"bash", "python3"}]


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        self.now += 1.0
        return self.now


class FrontdoorBase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.paths = fd.Paths(
            config=self.root / "frontdoor.json",
            site=self.root / "nginx/conf.d/server-kit-frontdoor.conf",
            stream=self.root / "nginx/modules-enabled/90-server-kit-frontdoor-stream.conf",
            stream_module=self.root / "nginx/modules-enabled/50-mod-stream.conf",
            stream_module_library=self.root / "nginx/modules/ngx_stream_module.so",
            nginx_default_site=self.root / "nginx/sites-enabled/default",
            www=self.root / "www",
            site_manifest=self.root / "state/frontdoor-site.json",
            xray=self.root / "xray.json",
            wstunnel=self.root / "wstunnel.json",
            clash_service=self.root / "clash.json",
            renewal_hook=self.root / "letsencrypt/renewal-hooks/deploy/server-kit-frontdoor",
            nginx_dropin=self.root / "systemd/nginx.service.d/10-server-kit-frontdoor.conf",
        )
        self.cert = self.root / "tls.crt"
        self.key = self.root / "tls.key"
        self.cert.write_text("cert")
        self.key.write_text("key")
        self.fake = FakeHost(self.root)

    def write(self, path: Path, value) -> None:
        path.write_text(json.dumps(value), encoding="utf-8")

    def config(self, **extra):
        return {"fqdn": "door.example.net", "tls_cert": str(self.cert), "tls_key": str(self.key), **extra}

    def change_config(self, **extra):
        return fd.Applier(self.paths, self.fake.host()).change("apply", {"actor": "admin"})

    def configure(self, **extra):
        return fd.Applier(self.paths, self.fake.host()).change("configure", {"actor": "admin", "config": self.config(**extra)})


class ConfigTests(unittest.TestCase):
    def test_defaults_and_validation(self):
        config = fd.normalize_config({"enabled": True, "fqdn": "Door.Example.NET."})
        self.assertEqual(config["fqdn"], "door.example.net")
        self.assertEqual(config["listen_port"], 9443)
        self.assertEqual(config["public_port"], 443)
        self.assertEqual(fd.cert_paths(config), (Path("/etc/letsencrypt/live/door.example.net/fullchain.pem"),
                                                 Path("/etc/letsencrypt/live/door.example.net/privkey.pem")))
        for bad in ({"enabled": True}, {"fqdn": "no_dots"}, {"listen_port": 80}, {"tls_cert": "relative.pem"},
                    {"extra": 1}, {"enabled": "yes"}):
            with self.subTest(bad=bad), self.assertRaises(fd.FrontdoorError):
                fd.normalize_config(bad)

    def test_custom_site_accepts_one_safe_root_or_origin(self):
        base = {"enabled": True, "fqdn": "door.example.net"}
        for key, value, normalized in (
            ("site_root", "/srv/public site", "/srv/public site"),
            ("site_upstream", "HTTPS://Origin.Example.NET:8443/", "https://origin.example.net:8443"),
            ("site_upstream", "http://[2001:db8::1]:8080", "http://[2001:db8::1]:8080"),
        ):
            with self.subTest(value=value):
                config = fd.normalize_config({**base, key: value})
                self.assertEqual(json.loads(fd.config_text(config))[key], normalized)
        for custom in (
            {"site_root": "/"}, {"site_root": "/srv/../"}, {"site_root": '/srv/site"; include other;'},
            {"site_root": "/srv/$uri"}, {"site_root": "/srv/site\n"},
            {"site_root": "/srv/site", "site_upstream": "http://origin.example.net"},
            {"site_upstream": "http://user@origin.example.net"}, {"site_upstream": "http://origin.example.net?"},
            {"site_upstream": "http://origin.example.net:0"}, {"site_upstream": "http://origin.example.net/;"},
            {"site_upstream": "http://origin.example.net/#bogus"}, {"site_upstream": "http://[::::]"},
            {"tls_cert": '/srv/site"; include other;'}, {"tls_key": "/srv/$uri"},
        ):
            with self.subTest(custom=custom), self.assertRaises(fd.FrontdoorError):
                fd.normalize_config({**base, **custom})


class PassthroughConfigTests(unittest.TestCase):
    def test_entries_are_validated_and_stored_only_when_present(self):
        base = {"enabled": True, "fqdn": "door.example.net"}
        config = fd.normalize_config({**base, "passthrough": [
            {"sni": "Hub.Example.NET.", "upstream": "10.20.0.74:8444"},
            {"sni": "app.example.net", "upstream": "192.168.5.2:443"}]})
        self.assertEqual([entry["sni"] for entry in config["passthrough"]], ["app.example.net", "hub.example.net"])
        self.assertEqual(config["site_port"], 9444)
        # 没有直通、网站端口是默认值时，文件里不写这两个字段（和旧版一样，回滚后旧代码照样读得懂）
        plain = json.loads(fd.config_text(fd.normalize_config(base)))
        self.assertNotIn("passthrough", plain)
        self.assertNotIn("site_port", plain)
        self.assertEqual(len(json.loads(fd.config_text(config))["passthrough"]), 2)
        bad_entries = (
            {"sni": "hub.example.net", "upstream": "127.0.0.1:9080"},       # 本机回环：公网能直通到只在本机听的服务
            {"sni": "hub.example.net", "upstream": "203.0.113.5:443"},     # 文档网段（Python 算它 is_private）
            {"sni": "hub.example.net", "upstream": "8.8.8.8:443"},         # 公网地址
            {"sni": "hub.example.net", "upstream": "169.254.1.1:443"},
            {"sni": "hub.example.net", "upstream": "10.20.0.74"},         # 没有端口
            {"sni": "hub.example.net", "upstream": "10.20.0.74:0"},
            {"sni": "hub.example.net", "upstream": "hub.internal:443"},    # 只认 IP
            {"sni": "door.example.net", "upstream": "10.20.0.74:8444"},  # 前门自己的域名
            {"sni": "door.example.net\n.", "upstream": "10.20.0.74:8444"},  # 结尾换行曾绕过上一条（match 的 $）
            {"sni": "no_dots", "upstream": "10.20.0.74:8444"},
            {"sni": "hub.example.net", "upstream": "10.20.0.74:8444", "proxy_protocol": False},
        )
        for entry in bad_entries:
            with self.subTest(entry=entry), self.assertRaises(fd.FrontdoorError):
                fd.normalize_config({**base, "passthrough": [entry]})
        with self.assertRaises(fd.FrontdoorError):
            fd.normalize_config({"enabled": True, "fqdn": "door.example.net\n."})
        for bad in ({"passthrough": {"sni": "x"}}, {"site_port": 9443},
                    {"passthrough": [{"sni": "hub.example.net", "upstream": "10.20.0.74:1"}] * 2}):
            with self.subTest(bad=bad), self.assertRaises(fd.FrontdoorError):
                fd.normalize_config({**base, **bad})


class RenderTests(FrontdoorBase):
    def test_upstream_uses_verified_tls_and_file_routes_always_take_precedence(self):
        config = fd.normalize_config({**self.config(), "site_upstream": "https://origin.example.net"})
        self.write(self.paths.wstunnel, {"enabled": True, "listen_port": 8445})
        for mode in ("domain", "offline"):
            with self.subTest(mode=mode):
                self.write(self.paths.clash_service, {"port": 8444, "publication_mode": mode})
                rendered = fd.render_site(config, self.paths)
                protected = rendered.index(fd.RESERVED_PATH)
                website = rendered[rendered.index("    location / {"):rendered.index("    # wstunnel")]
                self.assertIn("proxy_pass https://origin.example.net/;", website)
                self.assertIn("proxy_ssl_verify on;", website)
                self.assertIn("proxy_ssl_server_name on;", website)
                self.assertIn('proxy_set_header Referer "";', website)
                self.assertIn("proxy_ignore_headers X-Accel-Redirect;", website)
                self.assertLess(rendered.index(fd.WSTUNNEL_PATH), protected)
                self.assertEqual(fd.SUBSCRIPTION_PATH in rendered, mode == "domain")
                self.assertEqual("proxy_pass_header X-MoonSage-Profile-MAC;" in rendered, mode == "domain")
                if mode == "domain":
                    self.assertLess(rendered.index(fd.SUBSCRIPTION_PATH), protected)
        for length in (32, 64):
            with self.subTest(length=length):
                self.assertRegex(f"/{'a' * length}/unexpected/path", fd.RESERVED_PATH)
                self.assertRegex(f"/{'a' * length}", fd.RESERVED_PATH)

    def test_only_enabled_services_are_routed_and_no_secret_is_written(self):
        self.write(self.paths.wstunnel, {"enabled": True, "listen_port": 8444, "listen_host": "127.0.0.1"})
        self.write(self.paths.clash_service, {"port": 52541, "downloads": [{"token": TOKEN}]})
        text = fd.render_site(fd.normalize_config({"enabled": True, **self.config()}), self.paths)
        self.assertIn("listen 127.0.0.1:9443 ssl proxy_protocol default_server;", text)
        self.assertIn("real_ip_header proxy_protocol;", text)
        self.assertIn(f'location ~ "{fd.WSTUNNEL_PATH}"', text)
        self.assertIn("proxy_pass http://127.0.0.1:8444;", text)
        # 订阅：后端说没有这个令牌就直接回统一的 404，不再转问别的下载服务
        self.assertIn("    # 订阅\n", text)
        self.assertIn("proxy_pass https://127.0.0.1:52541;", text)
        subscription = text[text.index(fd.SUBSCRIPTION_PATH):]
        self.assertIn("error_page 404 =404 /404.html;", subscription)
        self.assertNotIn("@server_kit_frontdoor_files", text)
        self.assertNotIn(TOKEN, text)
        self.assertNotIn("0.0.0.0", text)
        # 每个自己写了 error_page 的位置都要把“后端没在答”也换成统一的 404（外层的会被盖掉）
        for block in text.split("location ")[2:]:
            if "error_page" in block:
                self.assertIn("500 502 503 504 =404 /404.html;", block)
        self.assertIn("access_log off;", text)
        # 错误日志会带整条请求（令牌、路径密钥）和来访者地址：也关掉
        self.assertIn("error_log /dev/null crit;", text)

    def test_tunnels_have_their_own_connection_pool(self):
        # 2026-11-14：NAS 的 wstunnel 攒下 16 条空闲隧道，占满了家里出口地址的名额，订阅下载、网页全成了 404
        self.write(self.paths.wstunnel, {"enabled": True, "listen_port": 8444, "listen_host": "127.0.0.1"})
        self.write(self.paths.clash_service, {"port": 52541})
        text = fd.render_site(fd.normalize_config({"enabled": True, **self.config()}), self.paths)
        self.assertIn("limit_conn_zone $binary_remote_addr zone=server_kit_frontdoor_peer:1m;", text)
        self.assertIn("limit_conn_zone $binary_remote_addr zone=server_kit_frontdoor_tunnel_peer:1m;", text)
        head = text[:text.index("location ")]
        self.assertIn(f"limit_conn server_kit_frontdoor_peer {fd.SITE_PEER_CONNECTIONS};", head)
        tunnel = text[text.index(fd.WSTUNNEL_PATH):text.index(fd.SUBSCRIPTION_PATH)]
        # 本层写了 limit_conn，nginx 就不再继承外层那条：隧道只算在自己的池里
        self.assertIn(f"limit_conn server_kit_frontdoor_tunnel_peer {fd.TUNNEL_PEER_CONNECTIONS};", tunnel)
        self.assertNotIn("server_kit_frontdoor_peer ", tunnel)
        downloads = text[text.index(fd.SUBSCRIPTION_PATH):]
        self.assertNotIn("tunnel_peer", downloads)
        self.assertGreater(fd.TUNNEL_PEER_CONNECTIONS, fd.SITE_PEER_CONNECTIONS)

    def test_leftover_msgrelay_config_adds_no_route(self):
        """消息收发器已下线（ADR 0011）：线上没删干净的 msgrelay.json 不能再让前门多出一段；/<令牌>/in 落到订阅那条，回统一的 404。"""
        self.write(self.paths.wstunnel, {"enabled": True, "listen_port": 8444, "listen_host": "127.0.0.1"})
        self.write(self.paths.clash_service, {"port": 52541})
        config = fd.normalize_config({"enabled": True, **self.config()})
        before = fd.render_site(config, self.paths)
        self.write(self.root / "msgrelay.json", {"enabled": True, "listen_port": 8446})
        self.assertEqual(fd.render_site(config, self.paths), before)
        self.assertEqual([route["id"] for route in fd.routes(self.paths)], ["wstunnel", "subscription"])
        self.assertNotIn("8446", before)
        self.assertNotIn("limit_except", before)

    def test_paths_match_the_token_shapes(self):
        import re
        self.assertTrue(re.match(fd.WSTUNNEL_PATH, f"/{WSTUNNEL_SECRET}/events"))
        self.assertTrue(re.match(fd.SUBSCRIPTION_PATH, f"/{TOKEN}/clash-home.yaml"))
        # 收发器下线后，旧推送地址 /<令牌>/in 落到订阅那条，订阅服务没有这个令牌，回统一的 404
        self.assertTrue(re.match(fd.SUBSCRIPTION_PATH, f"/{TOKEN}/in"))
        self.assertFalse(re.match(fd.WSTUNNEL_PATH, f"/{TOKEN}/in"))


class ApplyTests(FrontdoorBase):
    def test_configure_writes_site_pages_and_removes_the_default_site(self):
        self.paths.nginx_default_site.parent.mkdir(parents=True)
        self.paths.nginx_default_site.symlink_to("/etc/nginx/sites-available/default")
        status = self.configure()
        self.assertTrue(status["probe"]["ok"])
        self.assertTrue(self.paths.site.is_file())
        self.assertFalse(self.paths.nginx_default_site.is_symlink())
        self.assertTrue((self.paths.www / "index.html").is_file())
        self.assertTrue((self.paths.www / "404.html").is_file())
        self.assertTrue(json.loads(self.paths.config.read_text())["enabled"])
        self.assertIn(["/usr/bin/systemctl", "start", "nginx.service"], self.fake.calls)

    def test_site_lives_where_nginx_workers_can_read_it_and_nginx_restarts_itself(self):
        # /var/lib/server-kit 是 0700 root，worker（www-data）进不去
        self.assertFalse(str(fd.Paths().www).startswith("/var/lib/server-kit"))
        self.configure()
        self.assertEqual(self.paths.www.parent.stat().st_mode & 0o777, 0o755)
        self.assertIn("Restart=always", self.paths.nginx_dropin.read_text())
        self.assertIn(["/usr/bin/systemctl", "daemon-reload"], self.fake.calls)

    def test_a_failed_first_enable_leaves_no_nginx_listening(self):
        # nginx 是这次才装上、原来没在跑：探测不过时停掉并取消自启，Debian 默认站点也不放回（它占着公网 80，挡住证书续期）
        self.paths.nginx_default_site.parent.mkdir(parents=True)
        self.paths.nginx_default_site.symlink_to("/etc/nginx/sites-available/default")
        self.fake.answers["/"] = 404
        with self.assertRaises(fd.FrontdoorError):
            self.configure()
        self.assertIn(["/usr/bin/systemctl", "disable", "--now", "nginx.service"], self.fake.calls)
        self.assertFalse(self.paths.nginx_default_site.is_symlink())
        self.assertFalse(self.paths.nginx_dropin.exists())
        self.assertFalse(self.paths.config.exists())

    def test_a_failed_change_never_stops_nginx_once_the_frontdoor_is_in_use(self):
        # 前门已经启用：哪怕 nginx 正被自动拉起（is-active 一时说没在跑）、这次变更又失败，也不能把它停掉
        self.configure()
        self.fake.active = False
        self.fake.answers["/"] = 500
        self.fake.calls.clear()
        with self.assertRaises(fd.FrontdoorError):
            self.change_config()
        self.assertNotIn(["/usr/bin/systemctl", "disable", "--now", "nginx.service"], self.fake.calls)
        self.assertTrue(json.loads(self.paths.config.read_text())["enabled"])

    def test_old_workers_letting_go_of_port_80_after_reload_is_not_a_failure(self):
        # apt 刚装好的 nginx 带着默认站点在跑；reload 后旧 worker 退出前还占着 80，过一会儿才放下
        listeners = iter([["127.0.0.1:9443", "0.0.0.0:80"], ["127.0.0.1:9443", "0.0.0.0:80"]])
        real_runner = self.fake.runner

        def runner(argv, **kwargs):
            if argv[0].endswith("ss"):
                self.fake.listeners = next(listeners, ["127.0.0.1:9443"])
            return real_runner(argv, **kwargs)

        self.fake.runner = runner
        status = self.configure()
        self.assertTrue(status["config"]["enabled"])

    def test_bad_nginx_config_restores_everything(self):
        self.paths.nginx_default_site.parent.mkdir(parents=True)
        self.paths.nginx_default_site.symlink_to("/etc/nginx/sites-available/default")
        self.fake.config_ok = False
        with self.assertRaises(fd.FrontdoorError):
            self.configure()
        self.assertFalse(self.paths.config.exists())
        self.assertFalse(self.paths.site.exists())
        # 默认站点不放回；nginx 原来没在跑，停掉
        self.assertFalse(self.paths.nginx_default_site.is_symlink())
        self.assertIn(["/usr/bin/systemctl", "disable", "--now", "nginx.service"], self.fake.calls)

    def test_wrong_answers_or_public_listeners_roll_back(self):
        self.fake.answers["unknown"] = 200
        with self.assertRaises(fd.FrontdoorError) as caught:
            self.configure()
        self.assertEqual(caught.exception.code, "frontdoor_probe_failed")
        self.assertFalse(self.paths.site.exists())
        self.fake.answers["unknown"] = 404
        self.fake.listeners = ["127.0.0.1:9443", "0.0.0.0:80"]
        with self.assertRaises(fd.FrontdoorError) as caught:
            self.configure()
        self.assertEqual(caught.exception.code, "frontdoor_public_listener")
        self.assertFalse(self.paths.config.exists())

    def test_missing_certificate_is_refused_before_anything_changes(self):
        self.key.unlink()
        with self.assertRaises(fd.FrontdoorError) as caught:
            self.configure()
        self.assertEqual(caught.exception.code, "frontdoor_cert_missing")
        self.assertEqual(self.fake.calls, [])

    def test_cannot_disable_or_move_while_reality_points_here(self):
        self.configure()
        self.write(self.paths.xray, {"inbounds": [{"streamSettings": {"realitySettings": {
            "target": "127.0.0.1:9443", "xver": 1}}}]})
        applier = fd.Applier(self.paths, self.fake.host())
        for operation, request in (("disable", {}), ("configure", {"config": self.config(listen_port=9445)})):
            with self.subTest(operation=operation), self.assertRaises(fd.FrontdoorError) as caught:
                applier.change(operation, {"actor": "admin", **request})
            self.assertEqual(caught.exception.code, "frontdoor_in_use")
        self.write(self.paths.xray, {"inbounds": [{"streamSettings": {"realitySettings": {
            "target": "www.example.com:443"}}}]})
        status = applier.change("disable", {"actor": "admin"})
        self.assertFalse(status["config"]["enabled"])
        self.assertFalse(self.paths.site.exists())

    def test_the_name_can_change_while_reality_points_here_and_the_certificate_follows(self):
        # 换名（root → www）：端口不变，Reality 不断；证书默认跟着去新名字的 Let's Encrypt 目录
        self.configure()
        self.write(self.paths.xray, {"inbounds": [{"streamSettings": {"realitySettings": {
            "target": "127.0.0.1:9443", "xver": 1}}}]})
        new_cert, new_key = self.root / "www.crt", self.root / "www.key"
        new_cert.write_text("cert")
        new_key.write_text("key")
        status = self.configure(fqdn="www.example.net", tls_cert=str(new_cert), tls_key=str(new_key))
        self.assertEqual(status["config"]["fqdn"], "www.example.net")
        self.assertIn("server_name www.example.net;", self.paths.site.read_text())
        self.assertIn(f'ssl_certificate "{new_cert}";', self.paths.site.read_text())
        self.assertEqual(fd.public_base("root.example.net", 52541, self.paths.config), "https://www.example.net")
        self.assertEqual(fd.cert_paths(fd.normalize_config({"enabled": True, "fqdn": "www.example.net"}))[0],
                         Path("/etc/letsencrypt/live/www.example.net/fullchain.pem"))

    def test_cannot_disable_while_wstunnel_only_listens_locally(self):
        self.configure()
        self.write(self.paths.wstunnel, {"enabled": True, "listen_port": 8444, "listen_host": "127.0.0.1"})
        with self.assertRaises(fd.FrontdoorError) as caught:
            fd.Applier(self.paths, self.fake.host()).change("disable", {"actor": "admin"})
        self.assertEqual(caught.exception.code, "frontdoor_in_use")
        self.assertTrue(self.paths.site.exists())

    def test_certbot_certificates_get_a_renewal_hook_that_reloads_nginx(self):
        # 自签证书（不在 /etc/letsencrypt 下）不装钩子
        self.paths.renewal_hook.parent.mkdir(parents=True)
        self.configure()
        self.assertFalse(self.paths.renewal_hook.exists())
        with mock.patch.object(fd, "cert_paths", return_value=(Path("/etc/letsencrypt/live/door/fullchain.pem"),
                                                                Path("/etc/letsencrypt/live/door/privkey.pem"))):
            # 证书文件得存在才放行，这里只看钩子：把检查也指向测试里的文件
            with mock.patch.object(Path, "is_file", return_value=True):
                fd.Applier(self.paths, self.fake.host()).change("configure", {"actor": "admin", "config": self.config()})
        self.assertIn("systemctl reload nginx.service", self.paths.renewal_hook.read_text())
        self.assertEqual(self.paths.renewal_hook.stat().st_mode & 0o777, 0o755)
        fd.Applier(self.paths, self.fake.host()).change("disable", {"actor": "admin"})
        self.assertFalse(self.paths.renewal_hook.exists())

    def test_public_endpoint_for_other_components(self):
        self.assertIsNone(fd.public_endpoint(self.paths.config))
        self.configure(public_port=443)
        self.assertEqual(fd.public_endpoint(self.paths.config), ("door.example.net", 443))
        self.assertEqual(ws.frontdoor_endpoint(self.paths.config), ("door.example.net", 443))


class ExclusiveTests(FrontdoorBase):
    def ready(self):
        self.configure()
        self.write(self.paths.xray, {"inbounds": [{"streamSettings": {"realitySettings": {"target": "127.0.0.1:9443"}}}]})
        self.write(self.paths.wstunnel, {"enabled": True, "listen_port": 8444, "listen_host": "127.0.0.1"})
        self.fake.calls.clear()

    def change(self, operation, **config):
        request = {"actor": "admin", **({"config": self.config(**config)} if operation == "configure" else {})}
        return fd.Applier(self.paths, self.fake.host()).change(operation, request)

    def test_refused_until_reality_and_wstunnel_come_through_the_frontdoor(self):
        self.configure()
        self.write(self.paths.wstunnel, {"enabled": True, "listen_port": 8444})
        with self.assertRaises(fd.FrontdoorError) as caught:
            self.change("configure", exclusive=True)
        self.assertIn("Reality", str(caught.exception))
        self.write(self.paths.xray, {"inbounds": [{"streamSettings": {"realitySettings": {"target": "127.0.0.1:9443"}}}]})
        with self.assertRaises(fd.FrontdoorError) as caught:
            self.change("configure", exclusive=True)
        self.assertIn("wstunnel", str(caught.exception))
        self.assertFalse(json.loads(self.paths.config.read_text())["exclusive"])

    def test_switching_regenerates_the_main_firewall(self):
        self.ready()
        status = self.change("configure", exclusive=True)
        self.assertTrue(status["config"]["exclusive"])
        self.assertEqual(self.fake.firewall_calls(), [
            ["bash", "/opt/sm.sh", "refresh-ports", "--quiet"],
            ["bash", "/opt/fm.sh", "apply", "--yes"],
            ["bash", "/opt/fm.sh", "confirm", "--yes"],
        ])
        # 不变就不动防火墙
        self.fake.calls.clear()
        self.change("apply")
        self.assertEqual(self.fake.firewall_calls(), [])

    def test_a_failed_confirm_rolls_back_the_firewall_and_the_facts(self):
        self.ready()
        self.fake.fail_on = "confirm"
        with self.assertRaises(fd.FrontdoorError):
            self.change("configure", exclusive=True)
        self.assertFalse(json.loads(self.paths.config.read_text())["exclusive"])
        self.assertIn(["bash", "/opt/fm.sh", "rollback"], self.fake.calls)

    def test_no_main_firewall_means_nothing_to_regenerate(self):
        self.ready()
        self.fake.main_firewall = False
        self.change("configure", exclusive=True)
        self.assertEqual(self.fake.firewall_calls(), [])

    def test_cannot_disable_while_exclusive(self):
        self.ready()
        self.change("configure", exclusive=True)
        with self.assertRaises(fd.FrontdoorError) as caught:
            self.change("disable")
        self.assertEqual(caught.exception.code, "frontdoor_in_use")
        self.assertTrue(json.loads(self.paths.config.read_text())["enabled"])

    def test_exclusive_needs_the_frontdoor(self):
        with self.assertRaises(fd.FrontdoorError):
            fd.normalize_config({"enabled": False, "exclusive": True})


# 网站上不能有的字眼：后面挂着什么、这台机器是谁的，一个字都不能露。
GIVEAWAYS = re.compile(
    r"proxy|vpn|翻墙|梯子|科学上网|代理|加速器|机场|moonsage|server[-_ ]?kit|awg|amnezia|wireguard|reality|xray|v2ray|vless|"
    r"vmess|trojan|shadowsocks|wstunnel|tunnel|隧道|clash|订阅|frontdoor|前门|nginx|msgrelay|收发器",
    re.IGNORECASE,
)


class SiteTests(FrontdoorBase):
    def use_source(self, files):
        source = self.root / f"source-{len(list(self.root.glob('source-*')))}"
        for name, text in files.items():
            (source / name).parent.mkdir(parents=True, exist_ok=True)
            (source / name).write_text(text, encoding="utf-8")
        self.paths = dataclasses.replace(self.paths, site_source=source)

    def apply(self):
        return fd.Applier(self.paths, self.fake.host()).change("apply", {"actor": "admin"})

    def test_bundle_is_plain_static_and_says_nothing_about_what_is_behind_it(self):
        bundle = fd.site_bundle(fd.SITE_SOURCE)
        self.assertEqual(set(bundle), {"index.html", "robots.txt"})
        for name, content in bundle.items():
            text = content.decode("utf-8")
            with self.subTest(name=name):
                self.assertIsNone(GIVEAWAYS.search(text), GIVEAWAYS.search(text) and GIVEAWAYS.search(text).group(0))
                self.assertNotIn("<script", text.lower())
                self.assertNotIn("@import", text)
                # 样式里不引用任何文件
                self.assertNotRegex(text, r"url\(")
                # 不引用任何外部资源、不链到别的站：链接和资源都是站内的绝对路径，且都在网站里
                for link in re.findall(r"""(?:href|src)\s*=\s*["']([^"']*)["']""", text):
                    self.assertTrue(link.startswith("/") and not link.startswith("//"), link)
                    target = link.split("#")[0].lstrip("/")
                    target = target + "index.html" if target == "" or target.endswith("/") else target
                    self.assertIn(target, bundle, link)
                if name.endswith(".html"):
                    self.assertIn('<html lang="zh-CN">', text)
                    self.assertRegex(text, r"<title>[^<]+</title>")
                    self.assertIn('<meta name="viewport"', text)

    def test_configure_publishes_the_site_and_keeps_the_manifest_out_of_reach(self):
        status = self.configure()
        bundle = fd.site_bundle(fd.SITE_SOURCE)
        for name, content in bundle.items():
            self.assertEqual((self.paths.www / name).read_bytes(), content, name)
            self.assertEqual((self.paths.www / name).stat().st_mode & 0o777, 0o644)
        self.assertEqual((self.paths.www / "404.html").read_text(), fd.NOT_FOUND_PAGE)
        self.assertEqual(status["site"], {"files": len(bundle), "current": len(bundle), "outdated": [], "local": []})
        # 发布清单不在网站目录里（会被访问到），只有 root 读得到
        self.assertFalse(self.paths.site_manifest.is_relative_to(self.paths.www))
        self.assertEqual(self.paths.site_manifest.stat().st_mode & 0o777, 0o600)
        self.assertEqual(set(json.loads(self.paths.site_manifest.read_text())["files"]), set(bundle))

    def test_the_old_placeholder_index_gives_way_to_the_site(self):
        self.paths.www.mkdir(parents=True)
        (self.paths.www / "index.html").write_text(fd.INDEX_PAGE.format(title="root.example.net"))
        self.configure()
        self.assertEqual((self.paths.www / "index.html").read_bytes(), fd.site_bundle(fd.SITE_SOURCE)["index.html"])

    def test_a_hand_written_site_is_left_alone(self):
        self.paths.www.mkdir(parents=True)
        (self.paths.www / "index.html").write_text("<h1>my own site</h1>")
        self.use_source({"index.html": "bundled", "about/index.html": "about"})
        status = self.configure()
        self.assertEqual((self.paths.www / "index.html").read_text(), "<h1>my own site</h1>")
        self.assertEqual((self.paths.www / "about/index.html").read_text(), "about")
        self.assertEqual(status["site"]["local"], ["index.html"])

    def test_custom_site_changes_use_the_existing_probe_and_rollback(self):
        custom = self.root / "custom site"
        custom.mkdir()
        index = custom / "index.html"
        index.write_text("custom")
        self.configure(site_root=str(custom))
        self.assertIn(f'root "{custom}";', self.paths.site.read_text())
        self.assertFalse((self.paths.www / "index.html").exists())
        self.fake.answers["/"] = 404
        with self.assertRaises(fd.FrontdoorError):
            self.configure(site_root="", site_upstream="https://origin.example.net")
        self.assertEqual(fd.load_config(self.paths)["site_root"], str(custom))
        self.assertEqual(index.read_text(), "custom")
        self.fake.answers["/"] = 301
        status = self.configure(site_root="", site_upstream="https://origin.example.net")
        self.assertTrue(status["probe"]["ok"])
        with mock.patch.object(fd.Paths, "from_env", return_value=self.paths), \
             mock.patch.object(fd, "fetch_status", side_effect=[301, 404]) as fetch, \
             mock.patch("builtins.print"):
            self.assertEqual(fd.main(["probe", "--reality-port", "443"]), 0)
        fetch.assert_any_call(443, status["config"]["fqdn"], "/", proxy_header=False)

    def test_a_new_release_updates_untouched_pages_and_keeps_local_edits(self):
        self.use_source({"index.html": "v1", "about/index.html": "about v1", "old/page.html": "old",
                         "gone.html": "gone"})
        self.configure()
        (self.paths.www / "about/index.html").write_text("about, edited here")
        (self.paths.www / "gone.html").write_text("gone, edited here")
        (self.paths.www / "mine.html").write_text("added here")
        self.use_source({"index.html": "v2", "about/index.html": "about v2", "notes/new/index.html": "new"})
        self.assertEqual(fd.site_state(self.paths)["outdated"], ["index.html", "notes/new/index.html"])
        status = self.apply()
        www = self.paths.www
        self.assertEqual((www / "index.html").read_text(), "v2")
        self.assertEqual((www / "notes/new/index.html").read_text(), "new")
        self.assertEqual((www / "about/index.html").read_text(), "about, edited here")
        # 新版去掉的：没改过的删掉（连同空了的目录），改过的、本机自己加的留着
        self.assertFalse((www / "old").exists())
        self.assertEqual((www / "gone.html").read_text(), "gone, edited here")
        self.assertEqual((www / "mine.html").read_text(), "added here")
        self.assertEqual(status["site"], {"files": 3, "current": 2, "outdated": [], "local": ["about/index.html"]})
        # 改过的从此归本机管：再发布一次也不动，删掉以后才按新版补上
        self.apply()
        self.assertEqual((www / "about/index.html").read_text(), "about, edited here")
        (www / "about/index.html").unlink()
        self.apply()
        self.assertEqual((www / "about/index.html").read_text(), "about v2")

    def test_symlinks_and_odd_manifests_are_never_followed(self):
        outside = self.root / "outside.html"
        outside.write_text("outside")
        self.paths.www.mkdir(parents=True)
        (self.paths.www / "about").symlink_to(self.root)
        self.use_source({"index.html": "v1", "about/index.html": "about"})
        self.paths.site_manifest.parent.mkdir(parents=True)
        digest = fd._digest(b"outside")
        self.paths.site_manifest.write_text(json.dumps({"files": {
            "../outside.html": digest, "about/outside.html": digest,
        }}))
        status = self.configure()
        self.assertEqual(status["site"]["local"], ["about/index.html"])
        self.assertFalse((self.root / "index.html").exists())
        self.assertEqual(outside.read_text(), "outside")

    def test_redirects_do_not_show_the_local_port(self):
        # /about → /about/ 的跳转：带上 https://域名:9443 就把背后的端口露出来了
        text = fd.render_site(fd.normalize_config({"enabled": True, **self.config()}), self.paths)
        self.assertIn("absolute_redirect off;", text)


class PublicBaseTests(FrontdoorBase):
    def test_links_go_through_the_frontdoor_once_it_is_enabled(self):
        self.assertEqual(fd.public_base("root.example.net", 52541, self.paths.config), "https://root.example.net:52541")
        self.configure()
        self.assertEqual(fd.public_base("root.example.net", 52541, self.paths.config), "https://door.example.net")


class WstunnelBehindFrontdoorTests(unittest.TestCase):
    def test_client_goes_through_the_frontdoor_with_tls(self):
        config = ws.normalize_config({"enabled": True, "listen_port": 8444, "listen_host": "127.0.0.1",
                                      "channels": [{"id": "awg", "name": "AWG", "protocol": "udp",
                                                    "target_host": "127.0.0.1", "target_port": 443,
                                                    "enabled": True, "local_port": 51820}]})
        text = ws.client_instructions(config, "/" + WSTUNNEL_SECRET, "203.0.113.10",
                                      frontdoor=("door.example.net", 443))["client_command"]
        self.assertTrue(text.endswith(f"--http-upgrade-path-prefix {WSTUNNEL_SECRET} wss://door.example.net:443"))
        self.assertNotIn("203.0.113.10", text)

    def test_listen_host_is_only_written_when_not_public(self):
        public = ws.normalize_config({"enabled": True, "listen_port": 8444, "channels": []})
        self.assertNotIn("listen_host", public)
        local = ws.normalize_config({"enabled": True, "listen_port": 8444, "listen_host": "127.0.0.1", "channels": []})
        self.assertEqual(local["listen_host"], "127.0.0.1")
        with self.assertRaises(ws.WstunnelError):
            ws.normalize_config({"listen_host": "10.20.0.1"})


if __name__ == "__main__":
    unittest.main()


class RunnerContractTests(FrontdoorBase):
    """root 的前门状态和变更输出必须能原样通过 control_plane.runner 的严格校验（键集精确相等）。"""

    def runner(self, stdout: str, returncode: int = 0, stderr: str = ""):
        from control_plane.runner import ScriptRunner

        self.executor = mock.Mock(return_value=subprocess.CompletedProcess([], returncode, stdout=stdout, stderr=stderr))
        return ScriptRunner(str(self.root / "server-kit-manager.sh"), audit_path=str(self.root / "audit.jsonl"),
                            executor=self.executor)

    def test_status_and_change_pass_runner_validation(self):
        status = self.configure(passthrough=[{"sni": "hub.example.net", "upstream": "10.20.0.74:8444"}])
        self.assertEqual(self.runner(json.dumps(status)).frontdoor_status()["config"]["passthrough"][0]["sni"],
                         "hub.example.net")
        result = self.runner(json.dumps(status)).change_frontdoor("d" * 64, "owner", [])
        self.assertEqual((result["operation"], result["probe_ok"]), ("passthrough", True))
        argv = self.executor.call_args.args[0]
        self.assertEqual(argv[1:], ["network", "frontdoor", "configure", "--json"])
        self.assertEqual(json.loads(self.executor.call_args.kwargs["input"]),
                         {"revision": "d" * 64, "actor": "owner", "config": {"passthrough": []}})
        with self.assertRaises(RuntimeError):
            self.runner(json.dumps({**status, "unexpected": 1})).frontdoor_status()

    def test_errors_keep_their_code_and_stale_means_facts_changed(self):
        from control_plane.errors import TaskExecutionError

        for line, code in (("FRONTDOOR_ERROR:frontdoor_port_taken:网站要挪去的端口已经有别的程序在听", "frontdoor_port_taken"),
                           ("FRONTDOOR_ERROR:frontdoor_stale:配置已被其他会话修改", "facts_changed")):
            with self.subTest(code=code), self.assertRaises(TaskExecutionError) as caught:
                self.runner("", 1, line + "\n").change_frontdoor("d" * 64, "owner", [])
            self.assertEqual(caught.exception.code, code)

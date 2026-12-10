"""公网前门的按域名直通测试。"""

import json
from pathlib import Path
from unittest import mock

from lib import server_kit_frontdoor as fd
from test_frontdoor import FrontdoorBase


class PassthroughTests(FrontdoorBase):
    HUB = [{"sni": "hub.example.net", "upstream": "10.20.0.74:8444"}]

    def test_stream_takes_the_frontdoor_port_and_the_site_moves(self):
        config = fd.normalize_config({"enabled": True, **self.config(passthrough=self.HUB)})
        stream = fd.render_stream(config)
        self.assertIn("listen 127.0.0.1:9443 proxy_protocol;", stream)
        self.assertIn("set_real_ip_from 127.0.0.1;", stream)
        self.assertIn("ssl_preread on;", stream)
        self.assertIn("hub.example.net 10.20.0.74:8444;", stream)
        # 认不出的域名、没有 SNI 的都交给网站；转出去都带 PROXY 头，网站和后端都拿得到真实地址
        self.assertIn("default 127.0.0.1:9444;", stream)
        self.assertIn("proxy_protocol on;", stream)
        self.assertIn("access_log off;", stream)
        self.assertIn("error_log /dev/null crit;", stream)
        site = fd.render_site(config, self.paths)
        self.assertIn("listen 127.0.0.1:9444 ssl proxy_protocol default_server;", site)
        self.assertNotIn("9443", site)
        self.assertIn("listen 127.0.0.1:9443 ssl proxy_protocol default_server;",
                      fd.render_site(fd.normalize_config({"enabled": True, **self.config()}), self.paths))

    def test_configure_installs_the_stream_module_and_removing_entries_goes_back(self):
        status = self.configure(passthrough=self.HUB)
        # 钉在和在跑的 nginx 同一版本（不然 apt 会顺手升级、重启 nginx），也不先更新软件源
        self.assertIn(["/usr/bin/apt-get", "install", "-y", "--no-install-recommends",
                       "libnginx-mod-stream=1.26.3-3+deb13u10"], self.fake.calls)
        self.assertNotIn(["/usr/bin/apt-get", "update"], self.fake.calls)
        self.assertTrue(self.paths.stream.is_file())
        self.assertTrue(status["stream_module"] and status["site_listening"])
        self.assertEqual(status["config"]["passthrough"], self.HUB)
        self.assertIn("listen 127.0.0.1:9444 ", self.paths.site.read_text())
        # 直通变了：刷新端口清单（只是清单，防火墙不动）
        self.assertIn(["bash", "/opt/sm.sh", "refresh-ports", "--quiet"], self.fake.calls)
        self.assertFalse(any(call[:2] == ["bash", "/opt/fm.sh"] for call in self.fake.calls))
        # 模块已经装着：不再装
        installs = sum(1 for call in self.fake.calls if call[:2] == ["/usr/bin/apt-get", "install"])
        self.configure(passthrough=self.HUB)
        self.assertEqual(sum(1 for call in self.fake.calls if call[:2] == ["/usr/bin/apt-get", "install"]), installs)
        # 去掉全部直通：stream 文件删掉，网站回到前门端口，配置文件和旧版一样
        status = self.configure(passthrough=[])
        self.assertFalse(status["site_listening"] and status["stream_module"] and self.fake.site_listening)
        self.assertFalse(self.paths.stream.exists())
        self.assertIn("listen 127.0.0.1:9443 ", self.paths.site.read_text())
        self.assertNotIn("passthrough", json.loads(self.paths.config.read_text()))

    def refused_without_realip(self, preinstalled: bool) -> None:
        # 1.5：没有 realip，按来源限连接数会把所有人算成 127.0.0.1，转给后端的 PROXY 头也是 127.0.0.1。
        # 拒了不写配置、不写 stream 文件、不碰 nginx（只读的 nginx -v、is-active 不算）。
        self.configure()
        before = self.paths.config.read_text()
        self.fake.stream_realip = False
        if preinstalled:
            self.paths.stream_module.parent.mkdir(parents=True, exist_ok=True)
            self.paths.stream_module.write_text("load_module x;\n")
            self.fake.write_stream_library()
        calls = len(self.fake.calls)
        with self.assertRaises(fd.FrontdoorError) as caught:
            self.configure(passthrough=self.HUB)
        self.assertIn("不带 realip", str(caught.exception))
        self.assertIn("不支持按域名直通", str(caught.exception))
        self.assertEqual(self.paths.config.read_text(), before)
        self.assertFalse(self.paths.stream.exists())
        touched = [call for call in self.fake.calls[calls:]
                   if (call[0].endswith("nginx") and call[1:2] != ["-v"])
                   or call[1:2] in (["reload"], ["restart"], ["start"], ["stop"])
                   or call[0] in {"bash", "python3"}]
        self.assertEqual(touched, [])

    def test_a_freshly_installed_module_without_realip_refuses_passthrough(self):
        self.refused_without_realip(preinstalled=False)

    def test_an_installed_module_without_realip_refuses_passthrough(self):
        self.refused_without_realip(preinstalled=True)

    def test_the_realip_probe_reads_the_installed_module_file(self):
        self.assertEqual(fd.Paths().stream_module_library, Path("/usr/lib/nginx/modules/ngx_stream_module.so"))
        self.assertEqual(fd.Paths.from_env({"FRONTDOOR_NGINX_STREAM_MODULE_LIBRARY": "/x/m.so"}).stream_module_library,
                         Path("/x/m.so"))
        self.fake.write_stream_library()
        self.assertTrue(fd.stream_module_has_realip(self.paths))
        self.fake.stream_realip = False
        self.fake.write_stream_library()
        self.assertFalse(fd.stream_module_has_realip(self.paths))
        self.paths.stream_module_library.unlink()
        self.assertFalse(fd.stream_module_has_realip(self.paths))

    def test_stale_package_lists_are_refreshed_once_and_the_same_version_retried(self):
        self.fake.stale_sources = True
        self.configure(passthrough=self.HUB)
        apt = [call for call in self.fake.calls if call[0] == "/usr/bin/apt-get"]
        pinned = ["/usr/bin/apt-get", "install", "-y", "--no-install-recommends", "libnginx-mod-stream=1.26.3-3+deb13u10"]
        self.assertEqual(apt, [pinned, ["/usr/bin/apt-get", "update"], pinned])
        self.assertTrue(self.paths.stream.is_file())

    def test_a_reload_that_did_not_take_effect_is_a_failure(self):
        # nginx 新配置绑不上端口时 reload 静悄悄地失败，旧 worker 照样答 200：要等网站端口的监听跟上才算数
        self.configure()
        self.fake.stuck = True
        with self.assertRaises(fd.FrontdoorError) as caught:
            self.configure(passthrough=self.HUB)
        self.assertIn("新配置还没生效", str(caught.exception))
        self.assertFalse(self.paths.stream.exists())
        self.assertNotIn("passthrough", json.loads(self.paths.config.read_text()))

    def test_the_site_is_also_asked_directly_on_its_own_port(self):
        asked = []
        self.fake.fetch = lambda port, name, path: (asked.append(port), 200 if path == "/" else 404)[1]
        self.configure(passthrough=self.HUB)
        self.assertEqual(sorted(set(asked)), [9443, 9444])
        self.fake.fetch = lambda port, name, path: 502 if port == 9444 else (200 if path == "/" else 404)
        with self.assertRaises(fd.FrontdoorError) as caught:
            self.configure(passthrough=[{"sni": "other.example.net", "upstream": "10.20.0.105:443"}])
        self.assertIn("网站端口直接问不对", str(caught.exception))

    def test_refused_before_anything_changes(self):
        self.configure()
        before = self.paths.config.read_text()
        self.write(self.paths.xray, {"inbounds": [{"streamSettings": {"realitySettings": {
            "target": "127.0.0.1:9443", "serverNames": ["www.example.net", "root.example.net"]}}}]})
        cases = (
            ([{"sni": "root.example.net", "upstream": "10.20.0.74:8444"}], "Reality 认的域名"),
            ([{"sni": "hub.example.net", "upstream": "10.20.0.1:9080"}], "本机地址"),   # AWG 服务端：后面是管理网页
        )
        for entries, message in cases:
            with self.subTest(message=message), self.assertRaises(fd.FrontdoorError) as caught:
                self.configure(passthrough=entries)
            self.assertIn(message, str(caught.exception))
        self.fake.squatters = ["127.0.0.1:9444"]
        with self.assertRaises(fd.FrontdoorError) as caught:
            self.configure(passthrough=self.HUB)
        self.assertEqual(caught.exception.code, "frontdoor_port_taken")
        self.assertEqual(self.paths.config.read_text(), before)
        self.assertFalse(self.paths.stream.exists())
        self.assertFalse(any(call[0] == "/usr/bin/apt-get" for call in self.fake.calls))

    def test_status_checks_dns_and_whether_the_backend_answers(self):
        entries = [{"sni": "hub.example.net", "upstream": "10.20.0.74:8444"},
                   {"sni": "app.example.net", "upstream": "10.20.0.105:443"},
                   {"sni": "old.example.net", "upstream": "10.20.0.106:443"}]
        self.fake.dns = {"door.example.net": ["203.0.113.45"], "hub.example.net": ["203.0.113.45"],
                         "old.example.net": ["198.51.100.7"]}
        self.fake.up = {("10.20.0.74", 8444)}
        status = self.configure(passthrough=entries)
        checks = {item["sni"]: item for item in status["passthrough_checks"]}
        self.assertEqual({name: (item["dns"], item["reachable"]) for name, item in checks.items()},
                         {"hub.example.net": ("ok", True), "app.example.net": ("missing", False),
                          "old.example.net": ("other", False)})
        self.assertEqual(checks["old.example.net"]["frontdoor_addresses"], ["203.0.113.45"])
        # 前门域名自己查不到时没法比
        self.fake.dns.pop("door.example.net")
        self.assertEqual(fd.build_status(self.paths, self.fake.host())["passthrough_checks"][1]["dns"], "unknown")
        self.assertEqual(fd.build_status(self.paths, self.fake.host())["passthrough_checks"][0]["sni"], "app.example.net")

    def test_dns_verdicts_for_every_combination(self):
        # None = 这次没查出来（超时、临时失败、抛错），[] = 确实没有记录
        boom = object()
        cases = (
            (None, ["203.0.113.45"], "unknown"), (boom, ["203.0.113.45"], "unknown"),
            (None, [], "missing"), ([], ["203.0.113.45"], "unknown"),
            (["203.0.113.45"], None, "unknown"), (["203.0.113.45"], boom, "unknown"),
            (["203.0.113.45"], [], "missing"), (["203.0.113.45"], ["198.51.100.7"], "other"),
            (["203.0.113.45"], ["203.0.113.45"], "ok"),
        )
        self.configure(passthrough=[{"sni": "hub.example.net", "upstream": "10.20.0.74:8444"}])
        config = fd.load_config(self.paths)
        for frontdoor, hub, verdict in cases:
            def resolve(name, frontdoor=frontdoor, hub=hub):
                value = frontdoor if name == "door.example.net" else hub
                if value is boom:
                    raise RuntimeError("resolver crashed")
                return value
            host = self.fake.host()
            host.resolver = resolve
            with self.subTest(frontdoor=frontdoor, hub=hub):
                self.assertEqual(fd.passthrough_checks(config, host)[0]["dns"], verdict)

    def test_only_no_such_name_counts_as_no_record(self):
        import socket
        for errno, expected in ((socket.EAI_NONAME, []), (getattr(socket, "EAI_NODATA", socket.EAI_NONAME), []),
                                (socket.EAI_AGAIN, None), (socket.EAI_FAIL, None)):
            with self.subTest(errno=errno), mock.patch.object(fd.socket, "getaddrinfo",
                                                              side_effect=socket.gaierror(errno, "x")):
                self.assertEqual(fd.resolve_ipv4("hub.example.net"), expected)
        with mock.patch.object(fd.socket, "getaddrinfo", side_effect=TimeoutError()):
            self.assertIsNone(fd.resolve_ipv4("hub.example.net"))

    def test_slow_dns_or_backends_do_not_hold_the_status_past_the_deadline(self):
        import threading
        import time
        stuck = threading.Event()
        self.addCleanup(stuck.set)
        self.fake.dns = {"door.example.net": ["203.0.113.45"]}
        self.configure(passthrough=[{"sni": "hub.example.net", "upstream": "10.20.0.74:8444"}])
        host = self.fake.host()
        host.resolver = lambda name: (stuck.wait(30), [])[1] if name == "hub.example.net" else ["203.0.113.45"]
        host.connector = lambda address, port: (stuck.wait(30), True)[1]
        started = time.monotonic()
        with mock.patch.object(fd, "PASSTHROUGH_CHECKS_DEADLINE", 0.3):
            checks = fd.passthrough_checks(fd.load_config(self.paths), host)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual((checks[0]["dns"], checks[0]["reachable"]), ("unknown", None))

    def test_the_probe_connection_says_proxy_unknown(self):
        import socket
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        self.addCleanup(server.close)
        self.assertTrue(fd.tcp_reachable("127.0.0.1", server.getsockname()[1]))
        connection, _ = server.accept()
        with connection:
            self.assertEqual(connection.recv(64), b"PROXY UNKNOWN\r\n")

    def test_a_failed_change_puts_the_stream_file_back(self):
        self.configure(passthrough=self.HUB)
        before = self.paths.stream.read_text()
        self.fake.config_ok = False
        with self.assertRaises(fd.FrontdoorError):
            self.configure(passthrough=[{"sni": "other.example.net", "upstream": "10.20.0.105:443"}])
        self.assertEqual(self.paths.stream.read_text(), before)
        self.assertEqual(json.loads(self.paths.config.read_text())["passthrough"], self.HUB)

    def test_disabling_removes_the_stream_file(self):
        self.configure(passthrough=self.HUB)
        status = fd.Applier(self.paths, self.fake.host()).change("disable", {"actor": "admin"})
        self.assertFalse(status["config"]["enabled"])
        self.assertFalse(self.paths.stream.exists())
        self.assertFalse(self.paths.site.exists())

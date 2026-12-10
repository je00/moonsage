"""验证公网 IPv4 解析和调用方共用的解析路径。

`lib/server_kit_public_endpoint.py` 的 `resolve_public_ipv4()` 和命令行 `public-ipv4`，顺序：
1. /etc/server-kit/management.conf 的 PUBLIC_IPV4（初始化 `--public-ip` 写的）：有就用，不探测；
2. 默认路由源地址是公网（is_global）：直接用，不出网；
3. 否则是 NAT：依次问 ipify、checkip.amazonaws、ipv4.icanhazip，每家 3 秒，两家一致且是公网才认；
   结果写 /var/lib/server-kit/public-ipv4.json（600），5 分钟内直接读它；
4. 都拿不到：退回上次的缓存并警告；连缓存都没有就报错，提示用 `moonsage-server init --public-ip <IPv4>`。

回显服务是外部输入：一家答错不能直接进 DDNS 和订阅。测试里回显服务、路由源地址全是假的，不出网。

命令行给 shell 用（约定 C1）：成功时标准输出一行 IPv4、退出 0；用的是过期缓存时照样输出、退出 0、警告写标准错误；
拿不到时退出 1。测试模式（SERVER_KIT_TESTING=1）下：
- SERVER_KIT_MANAGEMENT_CONF、SERVER_KIT_PUBLIC_IPV4_CACHE 换 management.conf 和缓存文件的路径；
- SERVER_KIT_PUBLIC_IPV4 是假的默认路由源地址（沿用 current_ipv4 的测试钩子）；
- 回显服务一律当问不到（测试不出网）。
"""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
HELPER = REPO / "lib/server_kit_public_endpoint.py"
sys.path.insert(0, str(REPO))

from lib import server_kit_public_endpoint as pe  # noqa: E402

IPIFY, AMAZON, ICANHAZIP = "https://api.ipify.org", "https://checkip.amazonaws.com", "https://ipv4.icanhazip.com"
PUBLIC = "34.117.59.81"
OTHER = "35.190.27.4"
NAT_SOURCE = "10.138.0.2"
NOW = 1_800_000_000.0


class FakeEcho:
    """回显服务：url → 答的字符串，或者要抛的异常。记下问了谁、给了几秒。"""

    def __init__(self, answers: dict[str, object]) -> None:
        self.answers = answers
        self.calls: list[tuple[str, float]] = []

    def __call__(self, url: str, seconds: float) -> str:
        self.calls.append((url, seconds))
        answer = self.answers.get(url, OSError("连不上"))
        if isinstance(answer, BaseException):
            raise answer
        return str(answer)


class ResolveBase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = self.root / "etc/management.conf"
        self.cache = self.root / "var/public-ipv4.json"
        self.config.parent.mkdir(parents=True)
        self.cache.parent.mkdir(parents=True)
        self.routes: list[str] = []

    def route(self, address: str):
        def source() -> str:
            self.routes.append(address)
            return address
        return source

    def resolve(self, *, route: str = NAT_SOURCE, echo: FakeEcho | None = None, now: float = NOW):
        return pe.resolve_public_ipv4(
            config_path=self.config, cache_path=self.cache, route_source=self.route(route),
            fetch=echo or FakeEcho({}), now=lambda: now,
        )

    def write_cache(self, address: str, checked_at: float) -> None:
        self.cache.write_text(json.dumps({"schema_version": 1, "ipv4": address, "checked_at": checked_at,
                                          "sources": [IPIFY, AMAZON]}), encoding="utf-8")


class ResolveTests(ResolveBase):
    def test_explicit_config_wins_and_nothing_is_probed(self):
        self.config.write_text(f"WEB_PORT=9080\nPUBLIC_IPV4={PUBLIC}\nSSH_ADMIN_USER=ops\n", encoding="utf-8")
        echo = FakeEcho({IPIFY: OTHER, AMAZON: OTHER})
        result = self.resolve(route="8.8.4.4", echo=echo)
        self.assertEqual((result.address, result.source, result.warning), (PUBLIC, "config", ""))
        self.assertEqual((self.routes, echo.calls), ([], []))
        self.assertFalse(self.cache.exists())

    def test_invalid_explicit_config_is_an_error_not_a_probe(self):
        for value in ("not-an-ip", "2001:db8::1", "34.117.59.81/32", "'$(reboot)'"):
            with self.subTest(value=value):
                self.config.write_text(f"PUBLIC_IPV4={value}\n", encoding="utf-8")
                echo = FakeEcho({IPIFY: PUBLIC, AMAZON: PUBLIC})
                with self.assertRaises(pe.PublicIPv4Error) as caught:
                    self.resolve(echo=echo)
                self.assertIn("PUBLIC_IPV4", str(caught.exception))
                self.assertEqual(echo.calls, [])

    def test_empty_explicit_value_counts_as_not_configured(self):
        self.config.write_text("PUBLIC_IPV4=''\n", encoding="utf-8")
        self.assertEqual(self.resolve(route=OTHER).address, OTHER)

    def test_public_route_source_is_used_without_going_out(self):
        echo = FakeEcho({IPIFY: PUBLIC, AMAZON: PUBLIC})
        result = self.resolve(route=OTHER, echo=echo)
        self.assertEqual((result.address, result.source), (OTHER, "route"))
        self.assertEqual(echo.calls, [])
        self.assertFalse(self.cache.exists())

    def test_nat_takes_the_first_two_agreeing_answers_and_caches_them(self):
        echo = FakeEcho({IPIFY: f"{PUBLIC}\n", AMAZON: PUBLIC, ICANHAZIP: OTHER})
        result = self.resolve(echo=echo)
        self.assertEqual((result.address, result.source, result.warning), (PUBLIC, "echo", ""))
        # 两家一致就够了，不再问第三家；每家 3 秒
        self.assertEqual(echo.calls, [(IPIFY, 3.0), (AMAZON, 3.0)])
        cached = json.loads(self.cache.read_text(encoding="utf-8"))
        self.assertEqual((cached["schema_version"], cached["ipv4"], cached["checked_at"]), (1, PUBLIC, NOW))
        self.assertEqual(stat.S_IMODE(self.cache.stat().st_mode), 0o600)
        self.assertEqual([p.name for p in self.cache.parent.iterdir()], [self.cache.name])

    def test_one_wrong_answer_is_outvoted(self):
        echo = FakeEcho({IPIFY: OTHER, AMAZON: PUBLIC, ICANHAZIP: PUBLIC})
        self.assertEqual(self.resolve(echo=echo).address, PUBLIC)
        self.assertEqual([url for url, _ in echo.calls], [IPIFY, AMAZON, ICANHAZIP])

    def test_one_wrong_answer_without_a_second_vote_is_not_accepted(self):
        echo = FakeEcho({IPIFY: OTHER, AMAZON: PUBLIC, ICANHAZIP: TimeoutError("超时")})
        with self.assertRaises(pe.PublicIPv4Error) as caught:
            self.resolve(echo=echo)
        self.assertIn("--public-ip", str(caught.exception))
        self.assertFalse(self.cache.exists())

    def test_private_or_garbage_answers_never_count(self):
        for answers in ({IPIFY: "10.0.0.1", AMAZON: "10.0.0.1", ICANHAZIP: "10.0.0.1"},
                        {IPIFY: "<html>blocked</html>", AMAZON: "<html>blocked</html>"},
                        {IPIFY: "100.64.0.1", AMAZON: "100.64.0.1"},
                        {IPIFY: f"{PUBLIC} {PUBLIC}", AMAZON: f"{PUBLIC} {PUBLIC}"}):
            with self.subTest(answers=answers), self.assertRaises(pe.PublicIPv4Error):
                self.resolve(echo=FakeEcho(answers))

    def test_a_fresh_cache_is_read_without_asking(self):
        self.write_cache(PUBLIC, NOW - 299)
        echo = FakeEcho({IPIFY: OTHER, AMAZON: OTHER})
        result = self.resolve(echo=echo)
        self.assertEqual((result.address, result.source, result.warning), (PUBLIC, "cache", ""))
        self.assertEqual(echo.calls, [])

    def test_a_stale_cache_is_refreshed_when_the_services_answer(self):
        self.write_cache(OTHER, NOW - 301)
        result = self.resolve(echo=FakeEcho({IPIFY: PUBLIC, AMAZON: PUBLIC}))
        self.assertEqual((result.address, result.source), (PUBLIC, "echo"))
        self.assertEqual(json.loads(self.cache.read_text(encoding="utf-8"))["ipv4"], PUBLIC)

    def test_all_services_failing_falls_back_to_the_old_cache_with_a_warning(self):
        self.write_cache(PUBLIC, NOW - 3600)
        result = self.resolve(echo=FakeEcho({}))
        self.assertEqual((result.address, result.source), (PUBLIC, "stale-cache"))
        self.assertTrue(result.warning)

    def test_no_cache_and_no_answer_is_an_error_naming_the_public_ip_option(self):
        with self.assertRaises(pe.PublicIPv4Error) as caught:
            self.resolve(echo=FakeEcho({}))
        self.assertIn("moonsage-server init --public-ip", str(caught.exception))

    def test_a_broken_or_private_cache_is_ignored(self):
        for text in ("{not json", json.dumps({"schema_version": 1, "ipv4": "10.1.2.3", "checked_at": NOW}),
                     json.dumps({"schema_version": 2, "ipv4": PUBLIC, "checked_at": NOW}),
                     json.dumps({"schema_version": 1, "ipv4": PUBLIC, "checked_at": "soon"})):
            with self.subTest(text=text):
                self.cache.write_text(text, encoding="utf-8")
                with self.assertRaises(pe.PublicIPv4Error):
                    self.resolve(echo=FakeEcho({}))

    def test_a_cache_from_the_future_is_not_fresh(self):
        # 时钟往回拨过：不能让一份「未来」的缓存永远新鲜
        self.write_cache(OTHER, NOW + 3600)
        self.assertEqual(self.resolve(echo=FakeEcho({IPIFY: PUBLIC, AMAZON: PUBLIC})).address, PUBLIC)

    def test_an_unwritable_cache_does_not_lose_the_answer(self):
        self.cache.parent.chmod(0o500)
        self.addCleanup(self.cache.parent.chmod, 0o700)
        if os.access(self.cache.parent, os.W_OK):
            self.skipTest("以 root 跑，目录总是写得进")
        self.assertEqual(self.resolve(echo=FakeEcho({IPIFY: PUBLIC, AMAZON: PUBLIC})).address, PUBLIC)


class StatusTests(ResolveBase):
    """稳定公网入口状态里的「当前 IP」（SSH 事务默认的公网地址、DNS 是否一致都看它）也换成这个来源。"""

    def test_status_reports_the_resolved_public_address(self):
        resolved = pe.PublicIPv4(PUBLIC, "echo", "")
        with mock.patch.object(pe, "resolve_public_ipv4", return_value=resolved):
            status = pe.status(self.root / "missing.json")
        self.assertEqual(status["current_ipv4"], PUBLIC)
        self.assertEqual(status["diagnostics"], [])

    def test_status_carries_the_warning_or_the_error(self):
        with mock.patch.object(pe, "resolve_public_ipv4", return_value=pe.PublicIPv4(PUBLIC, "stale-cache", "旧缓存")):
            status = pe.status(self.root / "missing.json")
        self.assertEqual((status["current_ipv4"], status["diagnostics"]), (PUBLIC, ["旧缓存"]))
        with mock.patch.object(pe, "resolve_public_ipv4", side_effect=pe.PublicIPv4Error("拿不到；用 --public-ip")):
            status = pe.status(self.root / "missing.json")
        self.assertEqual(status["current_ipv4"], "")
        self.assertIn("拿不到；用 --public-ip", status["diagnostics"])


class CommandLineTests(ResolveBase):
    def run_cli(self, **env: str) -> subprocess.CompletedProcess:
        environment = {
            **os.environ, "SERVER_KIT_TESTING": "1", "SERVER_KIT_MANAGEMENT_CONF": str(self.config),
            "SERVER_KIT_PUBLIC_IPV4_CACHE": str(self.cache), "SERVER_KIT_PUBLIC_IPV4": NAT_SOURCE, **env,
        }
        return subprocess.run([sys.executable, str(HELPER), "public-ipv4"], capture_output=True, text=True,
                              env=environment, check=False)

    def test_prints_one_address_and_exits_zero(self):
        self.config.write_text(f"PUBLIC_IPV4={PUBLIC}\n", encoding="utf-8")
        completed = self.run_cli()
        self.assertEqual((completed.returncode, completed.stdout, completed.stderr), (0, f"{PUBLIC}\n", ""))

    def test_public_route_source_needs_no_config(self):
        completed = self.run_cli(SERVER_KIT_PUBLIC_IPV4=OTHER)
        self.assertEqual((completed.returncode, completed.stdout), (0, f"{OTHER}\n"), completed.stderr)

    def test_stale_cache_prints_the_address_and_warns_on_stderr(self):
        self.write_cache(PUBLIC, 1_000_000_000.0)
        completed = self.run_cli()
        self.assertEqual((completed.returncode, completed.stdout), (0, f"{PUBLIC}\n"), completed.stderr)
        self.assertTrue(completed.stderr.strip())

    def test_nothing_known_exits_one_with_the_init_hint(self):
        # 测试模式下回显服务一律问不到：这题在联网的机器上也得是 1，证明测试不出网
        completed = self.run_cli()
        self.assertEqual((completed.returncode, completed.stdout), (1, ""))
        self.assertIn("moonsage-server init --public-ip", completed.stderr)

    def test_testing_overrides_are_ignored_outside_testing_mode(self):
        self.assertEqual(pe.management_conf_path({"SERVER_KIT_MANAGEMENT_CONF": "/tmp/x"}),
                         Path("/etc/server-kit/management.conf"))
        self.assertEqual(pe.public_ipv4_cache_path({"SERVER_KIT_PUBLIC_IPV4_CACHE": "/tmp/x"}),
                         Path("/var/lib/server-kit/public-ipv4.json"))
        testing = {"SERVER_KIT_TESTING": "1", "SERVER_KIT_MANAGEMENT_CONF": "/tmp/m",
                   "SERVER_KIT_PUBLIC_IPV4_CACHE": "/tmp/c"}
        self.assertEqual((pe.management_conf_path(testing), pe.public_ipv4_cache_path(testing)),
                         (Path("/tmp/m"), Path("/tmp/c")))

    def test_main_in_process_uses_the_same_contract(self):
        self.config.write_text(f"PUBLIC_IPV4={PUBLIC}\n", encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"SERVER_KIT_TESTING": "1", "SERVER_KIT_MANAGEMENT_CONF": str(self.config),
                                          "SERVER_KIT_PUBLIC_IPV4_CACHE": str(self.cache)}), \
                redirect_stdout(out), redirect_stderr(err):
            code = pe.main(["public-ipv4"])
        self.assertEqual((code, out.getvalue(), err.getvalue()), (0, f"{PUBLIC}\n", ""))


class PythonCallerTests(unittest.TestCase):
    """调用方都换成 resolve_public_ipv4()，各自不再按路由源地址或 ipify 判断（2.1 的表）。"""

    def test_duckdns_follows_the_resolved_address(self):
        from lib import server_kit_duckdns as duckdns
        with mock.patch.object(duckdns, "resolve_public_ipv4", return_value=pe.PublicIPv4(PUBLIC, "echo", "")):
            self.assertEqual(duckdns.route_public_ipv4(), PUBLIC)
        with mock.patch.object(duckdns, "resolve_public_ipv4", side_effect=pe.PublicIPv4Error("拿不到")):
            with self.assertRaises(duckdns.DuckDnsError) as caught:
                duckdns.route_public_ipv4()
        self.assertIn("拿不到", str(caught.exception))

    def test_subscription_bundle_follows_the_resolved_address(self):
        from lib import clash_bundle
        with mock.patch.object(clash_bundle, "resolve_public_ipv4", return_value=pe.PublicIPv4(PUBLIC, "cache", "")):
            self.assertEqual(clash_bundle.vps_public_ipv4(), PUBLIC)
        with mock.patch.object(clash_bundle, "resolve_public_ipv4", side_effect=pe.PublicIPv4Error("拿不到")):
            self.assertEqual(clash_bundle.vps_public_ipv4(), "")

    def test_wstunnel_client_command_follows_the_resolved_address(self):
        from lib import server_kit_wstunnel as ws
        host = ws.Host(runner=mock.Mock(side_effect=AssertionError("不该自己问路由")))
        with mock.patch.dict(os.environ, {"WSTUNNEL_PUBLIC_HOST": ""}), \
                mock.patch.object(ws, "resolve_public_ipv4", return_value=pe.PublicIPv4(PUBLIC, "echo", "")):
            self.assertEqual(ws.detect_public_host(host), PUBLIC)
        with mock.patch.dict(os.environ, {"WSTUNNEL_PUBLIC_HOST": ""}), \
                mock.patch.object(ws, "resolve_public_ipv4", side_effect=pe.PublicIPv4Error("拿不到")):
            self.assertEqual(ws.detect_public_host(host), "YOUR_VPS_PUBLIC_IP")


class ShellCallerTests(unittest.TestCase):
    """amneziawg-setup.sh、debian_file_manager.sh、debian_vless_manager.sh 改调命令行 public-ipv4，不再自己问 ipify。

    curl、ip、hostname 换成只记账的替身：旧代码会去调它们，新代码只经 public-ipv4 拿地址。
    """

    CASES = (
        ("amneziawg-setup.sh", "detect_public_ip"),
        ("debian_file_manager.sh", "get_public_ip"),
        ("debian_vless_manager.sh", "get_public_ip"),
    )
    # 拿不到地址时各自原来的样子：AWG 打空行（后面校验报「公网 IPv4 无效」）、文件服务报错退出、VLESS 打占位符
    FAILED = {"amneziawg-setup.sh": (0, ""), "debian_file_manager.sh": (1, ""),
              "debian_vless_manager.sh": (0, "<服务器IP>")}

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = self.root / "management.conf"
        self.log = self.root / "calls.log"
        self.log.touch()

    def call(self, script: str, function: str) -> subprocess.CompletedProcess:
        body = (
            'set -euo pipefail\nsource "$1"\n'
            'curl() { echo "curl $*" >> "${FAKE_LOG}"; return 7; }\n'
            'ip() { echo "ip $*" >> "${FAKE_LOG}"; return 1; }\n'
            'hostname() { echo "hostname $*" >> "${FAKE_LOG}"; return 1; }\n'
            f'{function}\n'
        )
        environment = {
            "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}",
            "HOME": str(self.root), "LANG": "C.UTF-8", "FAKE_LOG": str(self.log), "SERVER_KIT_TESTING": "1",
            "SERVER_KIT_MANAGEMENT_CONF": str(self.config),
            "SERVER_KIT_PUBLIC_IPV4_CACHE": str(self.root / "public-ipv4.json"),
            "SERVER_KIT_PUBLIC_IPV4": NAT_SOURCE, "SERVER_KIT_DIR": str(self.root / "server-kit"),
            "AWG_DIR": str(self.root / "awg"),
        }
        return subprocess.run(["bash", "-c", body, "caller", str(REPO / script)], capture_output=True, text=True,
                              env=environment, check=False)

    def test_each_script_takes_the_address_from_public_ipv4(self):
        self.config.write_text(f"PUBLIC_IPV4={PUBLIC}\n", encoding="utf-8")
        for script, function in self.CASES:
            with self.subTest(script=script):
                self.log.write_text("", encoding="utf-8")
                completed = self.call(script, function)
                self.assertEqual((completed.returncode, completed.stdout), (0, f"{PUBLIC}\n"), completed.stderr)
                self.assertEqual(self.log.read_text(encoding="utf-8"), "")

    def test_no_address_keeps_each_scripts_failure_behaviour(self):
        for script, function in self.CASES:
            with self.subTest(script=script):
                self.log.write_text("", encoding="utf-8")
                completed = self.call(script, function)
                expected_code, expected_out = self.FAILED[script]
                self.assertEqual((completed.returncode, completed.stdout.strip()), (expected_code, expected_out),
                                 completed.stderr)
                self.assertEqual(self.log.read_text(encoding="utf-8"), "")
                if script == "debian_file_manager.sh":
                    self.assertIn("--public-ip", completed.stderr)


if __name__ == "__main__":
    unittest.main()

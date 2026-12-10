"""wstunnel（lib/server_kit_wstunnel.py）单元测试。"""

import hashlib
import io
import json
import os
import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from lib import server_kit_wstunnel as ws

AWG_STATE = "AWG_IFACE=awg0\nAWG_SERVER_IP=10.20.0.1\nAWG_SUBNET_CIDR=10.20.0.0/24\nAWG_PRIMARY_PORT=443\n"
SESSION_A = "a" * 64
SESSION_B = "b" * 64
MANIFEST = {
    "schema_version": 1,
    "name": "wstunnel",
    "version": "11.0.0",
    "archive_url": "https://example.invalid/wstunnel.tgz",
    "archive_sha256": "0" * 64,
    "binary_name": "wstunnel",
    "binary_sha256": "f" * 64,
}
FM = "/opt/fm.sh"
SM = "/opt/sm.sh"


def channel(channel_id, protocol, host, port, **extra):
    return {"id": channel_id, "name": channel_id, "protocol": protocol, "target_host": host,
            "target_port": port, "enabled": True, **extra}


LIVE_CHANNELS = [
    channel("awg", "udp", "127.0.0.1", 443),
    channel("storage-ssh", "tcp", "10.20.0.73", 22),
    channel("storage-https", "tcp", "10.20.0.73", 443),
]


class FakeSystem:
    """systemd、ss、nft、journalctl、主防火墙脚本的假实现；记下每次调用。"""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.calls: list[list[str]] = []
        self.enabled: set[str] = set()
        self.active: set[str] = set()
        self.listening: set[int] = set()
        self.sets: dict[str, set[int]] = {ws.PERMANENT_SET: set(), ws.TEMP_SET: set()}
        self.firewall_table = True
        self.timers: list[list[str]] = []
        self.restarts = 0
        self.pid = 100
        # 主防火墙（inet server_kit_filter）
        self.filter_table = False
        self.filter_sets: dict[str, set[int]] = {"public_tcp_ports": set(), "temporary_public_tcp_ports": set()}
        self.fm_fail: set[str] = set()
        # journal：限制文件内容变了就记一条重新加载（或失败）的日志
        self.restrict_path: Path | None = None
        self.seen_restrict = 0
        self.journal: list[tuple[float, str]] = []
        self.now = 1_000_000.0
        self.reload_reply = ws.RELOAD_OK
        # 给定环境文件原文，返回 False 时进程起不来（Type=simple：restart 照样返回 0，只是不在端口上听）
        self.start_check = None
        self.started_envs: list[str] = []

    def clock(self) -> float:
        self.now += 1.0
        return self.now

    def _ok(self, argv, stdout=""):
        return subprocess.CompletedProcess(argv, 0, stdout, "")

    def __call__(self, argv, **_kwargs):
        argv = list(argv)
        self.calls.append(argv)
        name = Path(argv[0]).name
        if name == "systemctl":
            action = argv[1]
            if action == "is-active":
                return subprocess.CompletedProcess(argv, 0 if argv[-1] in self.active else 3, "", "")
            if action == "is-enabled":
                return subprocess.CompletedProcess(argv, 0 if argv[-1] in self.enabled else 1, "", "")
            if action == "show" and "MainPID" in argv:
                return self._ok(argv, f"{self.pid}\n")
            units = [item for item in argv[2:] if not item.startswith("-")]
            for unit in units:
                if action == "enable":
                    self.enabled.add(unit)
                elif action == "disable":
                    self.enabled.discard(unit)
                    if "--now" in argv:
                        self.active.discard(unit)
                        if unit == ws.UNIT:
                            self.listening = set()
                elif action == "stop":
                    self.active.discard(unit)
                    if unit == ws.UNIT:
                        self.listening = set()
                elif action == "restart":
                    self.active.add(unit)
                    if unit == ws.UNIT:
                        self.restarts += 1
                        self.pid += 1
                        env_path = self.root / "env" / "service.env"
                        env = env_path.read_text(encoding="utf-8") if env_path.is_file() else ""
                        self.started_envs.append(env)
                        if not env or (self.start_check is not None and not self.start_check(env)):
                            self.active.discard(unit)
                            self.listening = set()
                        else:
                            self.listening = {int(re.search(r"WSTUNNEL_LISTEN_PORT=(\d+)", env).group(1))}
            return self._ok(argv)
        if name == "journalctl":
            if self.restrict_path is not None and self.restrict_path.is_file():
                # 原子替换每次都是新文件：按 inode 判断“文件换过了”，和 inotify 看到的一样。
                stat = self.restrict_path.stat(); inode = (stat.st_ino, stat.st_mtime_ns, stat.st_size)
                if inode != self.seen_restrict:
                    self.seen_restrict = inode
                    if self.reload_reply:
                        self.journal.append((self.now, self.reload_reply))
            if "--show-cursor" in argv:
                return self._ok(argv, f"-- cursor: c{len(self.journal)}\n")
            if "--after-cursor" in argv:
                start = int(argv[argv.index("--after-cursor") + 1].lstrip("c"))
                return self._ok(argv, "\n".join(msg for _ts, msg in self.journal[start:]))
            since = float(argv[argv.index("--since") + 1].lstrip("@"))
            return self._ok(argv, "\n".join(msg for ts, msg in self.journal if ts >= since))
        if name == "ss":
            if "-Hltn" in argv:
                lines = [f"LISTEN 0 128 0.0.0.0:{port} 0.0.0.0:*" for port in self.listening]
                return self._ok(argv, "\n".join(lines) + "\n")
            if "-Hlun" in argv:
                return self._ok(argv, "UNCONN 0 0 0.0.0.0:443 0.0.0.0:*\n")
            return self._ok(argv, "")
        if name == "ip":
            return self._ok(argv, "1.1.1.1 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0\n")
        if name == "bash":
            script, command = argv[1], argv[2]
            if command in self.fm_fail:
                return subprocess.CompletedProcess(argv, 1, "", f"{command} 失败")
            if script == FM and command == "open-transaction-temporary":
                self.filter_sets["temporary_public_tcp_ports"].add(int(argv[3]))
            elif script == FM and command == "close-transaction-temporary":
                self.filter_sets["temporary_public_tcp_ports"].discard(int(argv[3]))
            elif script == FM and command == "apply":
                # 按端口清单重建：wstunnel.json 里 firewall_open 为真才进 public_tcp_ports
                config = json.loads((self.root / "wstunnel.json").read_text(encoding="utf-8"))
                public = {config["listen_port"]} if config.get("enabled") and config.get("firewall_open") else set()
                self.filter_sets = {"public_tcp_ports": public, "temporary_public_tcp_ports": set()}
            return self._ok(argv)
        if name == "nft":
            if argv[1:] == ["list", "table", ws.TABLE_FAMILY, ws.TABLE]:
                return subprocess.CompletedProcess(argv, 0 if self.firewall_table else 1, "", "")
            if argv[1:] == ["list", "table", "inet", ws.FILTER_TABLE]:
                return subprocess.CompletedProcess(argv, 0 if self.filter_table else 1, "", "")
            if argv[1:3] == ["list", "set"]:
                table, set_name = argv[4], argv[5]
                values = self.filter_sets if table == ws.FILTER_TABLE else self.sets
                ports = ", ".join(str(p) for p in sorted(values.get(set_name, set())))
                return self._ok(argv, f"elements = {{ {ports} }}")
            if argv[1] in {"add", "delete"} and argv[2] == "element":
                port = int(re.search(r"\d+", argv[6]).group())
                target = self.filter_sets[argv[5]]
                (target.add if argv[1] == "add" else target.discard)(port)
                return self._ok(argv)
            if argv[1:3] == ["--check", "-f"]:
                return self._ok(argv)
            if argv[1] in {"--file", "--check", "-f"}:
                text = Path(argv[2]).read_text(encoding="utf-8")
                if f"delete table inet {ws.TABLE}" in text and not self.firewall_table:
                    return subprocess.CompletedProcess(argv, 1, "", "Error: No such file or directory")
                if f"delete table inet {ws.TABLE}" in text:
                    self.sets = {ws.PERMANENT_SET: set(), ws.TEMP_SET: set()}
                    self.firewall_table = False
                for set_name in (ws.PERMANENT_SET, ws.TEMP_SET):
                    match = re.search(rf"set {set_name} \{{.*?elements = \{{([^}}]*)\}}", text, re.DOTALL)
                    if match:
                        self.firewall_table = True
                        self.sets[set_name] = {
                            int(item) for item in re.findall(r"\d{1,5}", match.group(1)) if 1 <= int(item) <= 65535
                        }
                return self._ok(argv)
            if argv[1:4] == ["delete", "table", ws.TABLE_FAMILY] and argv[4] == ws.TABLE:
                self.firewall_table = False
                self.sets = {ws.PERMANENT_SET: set(), ws.TEMP_SET: set()}
                return self._ok(argv)
        if name == "systemd-run":
            self.timers.append(argv)
            return self._ok(argv)
        raise AssertionError(argv)


def runner_error(error):
    """lib 的错误照 CLI 打到 stderr，再经 runner 解析：原因太长或带换行会被 runner 丢掉，面板上只剩笼统的失败。"""
    from control_plane.runner import ScriptRunner

    parsed = ScriptRunner._wstunnel_error(f"WSTUNNEL_ERROR:{error.code}:{error}")
    assert parsed is not None, str(error)
    return parsed


def tree_bytes(root: Path) -> dict[str, tuple[bytes, int, int]]:
    """目录树里每个文件的内容、权限和 inode：原子替换会换 inode，写了又改回原样也看得出来。"""
    return {
        str(path.relative_to(root)): (path.read_bytes(), path.stat().st_mode, path.stat().st_ino)
        for path in sorted(root.rglob("*")) if path.is_file()
    } | {str(path.relative_to(root)) + "/": (b"", path.stat().st_mode, 0) for path in root.rglob("*") if path.is_dir()}


class WstunnelBase(unittest.TestCase):
    def setUp(self):
        from lib.server_kit_public_endpoint import PublicIPv4
        resolver = mock.patch.object(ws, "resolve_public_ipv4", return_value=PublicIPv4("8.8.4.4", "route"))
        resolver.start()
        self.addCleanup(resolver.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "manager.conf").write_text(AWG_STATE, encoding="utf-8")
        (self.root / "ports.json").write_text(json.dumps({"listeners": []}), encoding="utf-8")
        bin_path = self.root / "bin" / "wstunnel"
        bin_path.parent.mkdir(parents=True)
        bin_path.write_bytes(b"f" * 8)
        manifest = dict(MANIFEST, binary_sha256=hashlib.sha256(bin_path.read_bytes()).hexdigest())
        (self.root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        self.paths = ws.Paths(
            config=self.root / "wstunnel.json",
            path_secret=self.root / "wstunnel.path",
            env_dir=self.root / "env",
            awg_state=self.root / "manager.conf",
            ports=self.root / "ports.json",
            binary=bin_path,
            binary_manifest=self.root / "manifest.json",
            firewall_transaction_dir=self.root / "fw-tx",
            firewall_outcome=self.root / "fw-outcome.json",
            restrict_dir=self.root / "env" / "restrict",
            unit_dir=self.root / "units",
            peer_db=self.root / "peers.tsv",
        )
        self.paths.peer_db.write_text("home-nas\t10.20.0.73/32\tkey\nbot-grok\t10.20.0.150/32\tkey\nbad name\t1.2.3.4\n", encoding="utf-8")
        self.system = FakeSystem(self.root)
        self.system.restrict_path = ws.restrict_file(self.paths)
        self.host = ws.Host(
            runner=self.system, server_kit_manager="/bin/server-kit-manager.sh",
            firewall_manager=FM, security_manager=SM, sleep=lambda _s: None, clock=self.system.clock,
            connect=lambda host, port: {"reachable": True, "latency_ms": 3, "error": "", "note": ""},
        )
        self.applier = ws.Applier(self.paths, self.host)
        patch = mock.patch.dict(os.environ, {
            "SERVER_KIT_NETWORK_WRITES": "1", "SERVER_KIT_HIGH_RISK_WRITES": "1", "PUBLIC_INTERFACE": "eth0",
        })
        patch.start()
        self.addCleanup(patch.stop)
        os.environ.pop("WSTUNNEL_PUBLIC_HOST", None)

    def enable(self, channels=None):
        self.applier.change("enable", {"revision": "", "actor": "owner"})
        if channels is not None:
            self.applier.change("channels", {"revision": "", "actor": "owner", "channels": channels})

    def set_channels(self, channels):
        return self.applier.change("channels", {"revision": "", "actor": "owner", "channels": channels})


class WstunnelTest(WstunnelBase):
    def test_enable_and_firewall_transaction(self):
        result = self.applier.change("enable", {"revision": "", "actor": "owner"})
        self.assertTrue(result["config"]["enabled"])
        self.assertTrue(self.paths.path_secret.is_file())
        tx = ws.FirewallTransaction(self.paths, self.host, rollback_seconds=300)
        tx.apply(SESSION_A)
        self.assertIn(8443, self.system.sets[ws.TEMP_SET])
        tx.confirm(SESSION_B)
        config = ws.load_config(self.paths)
        self.assertTrue(config["firewall_open"])
        self.assertIn(8443, self.system.sets[ws.PERMANENT_SET])

    def test_firewall_will_not_open_behind_the_frontdoor(self):
        self.enable()
        frontdoor = self.root / "frontdoor.json"
        paths = ws.Paths(**{**self.paths.__dict__, "frontdoor": frontdoor})
        frontdoor.write_text(json.dumps({"enabled": True, "fqdn": "door.example.net", "exclusive": True}), encoding="utf-8")
        view = ws.FirewallTransaction(paths, self.host, rollback_seconds=300).render()
        self.assertIn("公网前门设成了“只走前门”，不能另外放行 wstunnel 的公网端口。", view["blockers"])
        ws.Applier(paths, self.host).change("configure", {"revision": "", "actor": "o", "config": {"listen_host": "127.0.0.1"}})
        view = ws.FirewallTransaction(paths, self.host, rollback_seconds=300).render()
        self.assertIn("wstunnel 只听本机（客户端经公网前门接入），放行公网端口没有用。", view["blockers"])
        with self.assertRaises(ws.WstunnelError):
            ws.FirewallTransaction(paths, self.host, rollback_seconds=300).apply(SESSION_A)

    def test_reserved_port_rejected(self):
        with self.assertRaises(ws.WstunnelError):
            self.applier.change("configure", {"revision": "", "actor": "o", "config": {"listen_port": 443}})

    def test_reserved_ports_are_fixed(self):
        """保留端口只有固定的 RESERVED_PORTS；2222/4443 这类旧中转端口不再算占用。"""
        self.enable()
        with self.assertRaisesRegex(ws.WstunnelError, "系统保留"):
            self.applier.change("configure", {"revision": "", "actor": "o", "config": {"listen_port": 9080}})
        self.applier.change("configure", {"revision": "", "actor": "o", "config": {"listen_port": 2222}})
        self.assertEqual(ws.load_config(self.paths)["listen_port"], 2222)
        self.assertEqual(ws.build_status(self.paths, self.host)["reserved_ports"], sorted(ws.RESERVED_PORTS))

    def test_missing_own_table_does_not_break_changes(self):
        self.enable()
        tx = ws.FirewallTransaction(self.paths, self.host)
        tx.apply(SESSION_A)
        tx.confirm(SESSION_B)
        self.system.firewall_table = False  # 有人清过 nft 规则集
        self.system.sets = {ws.PERMANENT_SET: set(), ws.TEMP_SET: set()}
        self.set_channels(LIVE_CHANNELS)
        self.assertIn(8443, self.system.sets[ws.PERMANENT_SET])

    def test_timer_automatic_rollback_needs_no_actor(self):
        """回滚计时器跑的是 `firewall automatic-rollback`，没有标准输入、没有账号：必须能回滚。"""
        self.applier.change("enable", {"revision": "", "actor": "owner"})
        tx = ws.FirewallTransaction(self.paths, self.host)
        tx.apply(SESSION_A)
        with mock.patch.object(ws.Paths, "from_env", return_value=self.paths), \
                mock.patch.object(ws.Host, "from_env", return_value=self.host), \
                mock.patch("sys.stdin", io.StringIO("")), mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(ws.main(["firewall", "automatic-rollback"]), 0)
        self.assertFalse(tx._metadata())
        self.assertNotIn(8443, self.system.sets[ws.TEMP_SET])
        outcome = json.loads(self.paths.firewall_outcome.read_text(encoding="utf-8"))
        self.assertEqual(outcome["last_outcome"], "automatic_rollback")

    def test_rollback_restores_firewall(self):
        self.applier.change("enable", {"revision": "", "actor": "owner"})
        tx = ws.FirewallTransaction(self.paths, self.host)
        tx.apply(SESSION_A)
        tx.rollback(SESSION_B)
        self.assertNotIn(8443, self.system.sets[ws.TEMP_SET])
        self.assertFalse(ws.load_config(self.paths)["firewall_open"])


class HotReloadTests(WstunnelBase):
    def test_secret_lives_in_restrict_file_not_in_args(self):
        self.enable()
        env = (self.paths.env_dir / "service.env").read_text(encoding="utf-8")
        secret = self.paths.path_secret.read_text(encoding="utf-8").strip().lstrip("/")
        args = next(line for line in env.splitlines() if line.startswith("WSTUNNEL_SERVER_ARGS="))
        self.assertNotIn(secret, args)
        self.assertIn(f"--restrict-config {ws.RESTRICT_MOUNT}/{ws.RESTRICT_FILE}", args)
        restrict = ws.restrict_file(self.paths).read_text(encoding="utf-8")
        self.assertIn(f"!PathPrefix '^{secret}$'", restrict)
        dropin = ws.restrict_dropin_path(self.paths).read_text(encoding="utf-8")
        self.assertIn(f"BindReadOnlyPaths=-{self.paths.restrict_dir}:{ws.RESTRICT_MOUNT}", dropin)
        self.assertEqual(self.applier.last_mode, "restarted")

    def test_channel_change_reloads_without_restart(self):
        self.enable(LIVE_CHANNELS)
        restarts, pid = self.system.restarts, self.system.pid
        self.set_channels([*LIVE_CHANNELS, channel("desk-rdp", "tcp", "10.20.0.101", 3389)])
        self.assertEqual(self.applier.last_mode, "reloaded")
        self.assertEqual(self.system.restarts, restarts)
        self.assertEqual(self.system.pid, pid)
        self.assertIn("cidr: ['10.20.0.101/32']", ws.restrict_file(self.paths).read_text(encoding="utf-8"))
        self.assertTrue(ws.build_status(self.paths, self.host)["hot_reload"])

    def test_rejected_reload_restores_previous_channels(self):
        self.enable(LIVE_CHANNELS)
        before = ws.restrict_file(self.paths).read_text(encoding="utf-8")
        self.system.reload_reply = ws.RELOAD_FAILED + ", keeping the old one"
        with self.assertRaisesRegex(ws.WstunnelError, "拒绝了新的通道配置"):
            self.set_channels([*LIVE_CHANNELS, channel("x", "tcp", "10.20.0.9", 80)])
        self.system.reload_reply = ws.RELOAD_OK
        self.assertEqual([c["id"] for c in ws.load_config(self.paths)["channels"]], ["awg", "storage-ssh", "storage-https"])
        self.assertEqual(ws.restrict_file(self.paths).read_text(encoding="utf-8"), before)

    def test_silent_journal_reports_unconfirmed_without_restart(self):
        """等不到“已重新加载”的日志（journald 限速）：不悄悄重启，照实报“未确认已生效”，新配置留着。"""
        self.enable(LIVE_CHANNELS)
        restarts, pid = self.system.restarts, self.system.pid
        self.system.reload_reply = ""
        with self.assertRaises(ws.WstunnelError) as caught:
            self.set_channels(LIVE_CHANNELS[:2])
        self.assertEqual(caught.exception.code, ws.RELOAD_UNCONFIRMED)
        self.assertEqual((self.system.restarts, self.system.pid), (restarts, pid))
        self.assertEqual([c["id"] for c in ws.load_config(self.paths)["channels"]], ["awg", "storage-ssh"])
        self.assertNotIn("port: [443]\n        host: '^$'\n        cidr: ['10.20.0.73/32']",
                         ws.restrict_file(self.paths).read_text(encoding="utf-8"))
        self.assertFalse(ws.backup_dir(self.paths).exists())
        self.assertEqual(runner_error(caught.exception).code, ws.RELOAD_UNCONFIRMED)

    def test_port_change_still_restarts(self):
        self.enable(LIVE_CHANNELS)
        restarts = self.system.restarts
        self.applier.change("configure", {"revision": "", "actor": "o", "config": {"listen_port": 8444}})
        self.assertEqual(self.applier.last_mode, "restarted")
        self.assertEqual(self.system.restarts, restarts + 1)

    def test_behind_the_frontdoor_it_listens_locally_and_drops_its_public_release(self):
        self.enable(LIVE_CHANNELS)
        frontdoor = self.root / "frontdoor.json"
        applier = ws.Applier(ws.Paths(**{**self.paths.__dict__, "frontdoor": frontdoor}), self.host)
        with self.assertRaises(ws.WstunnelError) as caught:
            applier.change("configure", {"revision": "", "actor": "o", "config": {"listen_host": "127.0.0.1"}})
        self.assertEqual(caught.exception.code, "wstunnel_no_frontdoor")
        frontdoor.write_text(json.dumps({"enabled": True, "fqdn": "door.example.net"}), encoding="utf-8")
        current = ws.load_config(self.paths)
        ws._atomic_write(self.paths.config, ws.config_text({**current, "firewall_open": True}))
        applier.change("configure", {"revision": "", "actor": "o", "config": {"listen_host": "127.0.0.1"}})
        config = ws.load_config(self.paths)
        self.assertEqual((config["listen_host"], config["firewall_open"]), ("127.0.0.1", False))
        self.assertIn("ws://127.0.0.1:", (self.paths.env_dir / "service.env").read_text(encoding="utf-8"))
        self.assertEqual(ws.build_status(ws.Paths(**{**self.paths.__dict__, "frontdoor": frontdoor}), self.host)["frontdoor"],
                         {"fqdn": "door.example.net", "port": 443, "exclusive": False, "passthrough": []})
        # 按域名直通也带上（内网访问的架构图要画）
        frontdoor.write_text(json.dumps({"enabled": True, "fqdn": "door.example.net", "passthrough": [
            {"sni": "hub.example.net", "upstream": "10.20.0.74:8444"}, "junk"]}), encoding="utf-8")
        self.assertEqual(ws.frontdoor_passthrough(frontdoor), [{"sni": "hub.example.net", "upstream": "10.20.0.74:8444"}])
        frontdoor.write_text(json.dumps({"enabled": True, "fqdn": "door.example.net"}), encoding="utf-8")
        # 只走前门时不让它回到公网
        frontdoor.write_text(json.dumps({"enabled": True, "fqdn": "door.example.net", "exclusive": True}), encoding="utf-8")
        with self.assertRaises(ws.WstunnelError) as caught:
            applier.change("configure", {"revision": "", "actor": "o", "config": {"listen_host": "0.0.0.0"}})
        self.assertEqual(caught.exception.code, "wstunnel_frontdoor_only")

    def test_first_change_after_upgrade_restarts_once(self):
        """线上旧版用 --restrict-to 启动：升级后的第一次变更要重启一次，换成限制文件。"""
        self.enable(LIVE_CHANNELS)
        env_path = self.paths.env_dir / "service.env"
        env_path.write_text("WSTUNNEL_SERVER_ARGS= --restrict-to 127.0.0.1:443 ws://0.0.0.0:8443/\n", encoding="utf-8")
        self.assertFalse(ws.build_status(self.paths, self.host)["hot_reload"])
        restarts = self.system.restarts
        self.set_channels(LIVE_CHANNELS[:2])
        self.assertEqual(self.system.restarts, restarts + 1)
        self.set_channels(LIVE_CHANNELS)
        self.assertEqual(self.system.restarts, restarts + 1)
        self.assertEqual(self.applier.last_mode, "reloaded")

    def test_previous_failure_line_does_not_fail_the_rollback(self):
        """被拒后紧接着恢复：只看写文件之后的日志，上一次的失败行不能让恢复也报失败，也不能因此重启。"""
        self.enable(LIVE_CHANNELS)
        before = ws.restrict_file(self.paths).read_bytes()
        restarts = self.system.restarts
        self.system.reload_reply = ws.RELOAD_FAILED
        original = ws.ServiceSnapshot.put_back

        def put_back(snapshot, paths, names=None):
            self.system.reload_reply = ws.RELOAD_OK
            return original(snapshot, paths, names)

        with mock.patch.object(ws.ServiceSnapshot, "put_back", put_back), \
                self.assertRaisesRegex(ws.WstunnelError, "拒绝了新的通道配置"):
            self.set_channels(LIVE_CHANNELS[:2])
        self.assertEqual(self.system.restarts, restarts)
        self.assertEqual(ws.restrict_file(self.paths).read_bytes(), before)
        self.assertEqual(self.system.journal[-1][1], ws.RELOAD_OK)
        # 按写文件之前的日志游标往后读，而不是按时间留余量（余量会把上一次的失败行算进来）
        reads = [c for c in self.system.calls if c[0].endswith("journalctl") and "-o" in c]
        self.assertTrue(reads and all("--after-cursor" in c for c in reads))

    def test_env_already_new_but_process_on_old_port_restarts(self):
        """上次改端口半途失败：环境文件已是新端口、进程还在旧端口上。再提交同样的变更必须重启，不能当成只改通道。"""
        self.enable(LIVE_CHANNELS)
        config = ws.load_config(self.paths)
        env = self.paths.env_dir / "service.env"
        target = {**config, "listen_port": 9443}
        env.write_text(ws.render_service_env(self.paths, target, ws.read_path_secret(self.paths)), encoding="utf-8")
        restarts = self.system.restarts
        self.applier.reconcile_service(target, config)
        self.assertEqual(self.applier.last_mode, "restarted")
        self.assertEqual(self.system.restarts, restarts + 1)

    def test_rollback_does_not_trip_over_the_old_process_port(self):
        """改端口时 daemon-reload 失败：回滚到旧端口不能因为“旧端口上有程序在听”（就是旧进程）而半途中止。"""
        self.enable(LIVE_CHANNELS)
        real = self.system.__call__
        state = {"fail": True}

        def flaky(argv, **kwargs):
            if list(argv)[1:2] == ["daemon-reload"] and state["fail"]:
                state["fail"] = False
                return subprocess.CompletedProcess(argv, 1, "", "boom")
            return real(argv, **kwargs)

        self.host.runner = flaky
        with self.assertRaisesRegex(ws.WstunnelError, "systemd 重新加载失败"):
            self.applier.change("configure", {"revision": "", "actor": "o", "config": {"listen_port": 9443}})
        self.assertEqual(ws.load_config(self.paths)["listen_port"], 8443)
        env = (self.paths.env_dir / "service.env").read_text(encoding="utf-8")
        self.assertIn("WSTUNNEL_LISTEN_PORT=8443", env)

    def test_disable_removes_restrict_file(self):
        self.enable(LIVE_CHANNELS)
        self.applier.change("disable", {"revision": "", "actor": "o"})
        self.assertFalse(ws.restrict_file(self.paths).exists())
        self.assertEqual(self.applier.last_mode, "stopped")


class SnapshotRestoreTests(WstunnelBase):
    """变更失败时照变更前的快照逐字节恢复，不再按新代码重渲染旧配置。"""

    def old_style_live(self) -> bytes:
        """做成线上 5c451fa 的样子：环境文件用 --restrict-to，没有 drop-in、没有限制文件，配置里没有 local_port。"""
        self.enable(LIVE_CHANNELS)
        secret = ws.read_path_secret(self.paths)
        targets = ["127.0.0.1:443", "10.20.0.73:22", "10.20.0.73:443"]
        old = (
            f"WSTUNNEL_BIN={self.paths.binary}\nWSTUNNEL_LISTEN_PORT=8443\nWSTUNNEL_RESTRICT={targets[0]}\n"
            f"WSTUNNEL_PATH_PREFIX={secret}\nWSTUNNEL_SERVER_ARGS="
            + "".join(f" --restrict-to {t}" for t in targets)
            + f" --restrict-http-upgrade-path-prefix {secret[1:]} ws://0.0.0.0:8443/\n"
        ).encode()
        env = self.paths.env_dir / "service.env"
        env.write_bytes(old)
        os.chmod(env, 0o600)
        dropin = ws.restrict_dropin_path(self.paths)
        dropin.unlink()
        dropin.parent.rmdir()
        ws.restrict_file(self.paths).unlink()
        self.paths.restrict_dir.rmdir()
        config = json.loads(self.paths.config.read_text(encoding="utf-8"))
        for item in config["channels"]:
            item.pop("local_port", None)
        self.paths.config.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        self.system.started_envs.clear()
        self.assertFalse(ws.build_status(self.paths, self.host)["hot_reload"])
        return old

    def assert_old_style_back(self, old: bytes, config_before: bytes) -> None:
        env = self.paths.env_dir / "service.env"
        self.assertEqual(env.read_bytes(), old)
        self.assertEqual(env.stat().st_mode & 0o777, 0o600)
        self.assertFalse(ws.restrict_dropin_path(self.paths).exists())
        self.assertFalse(ws.restrict_dropin_path(self.paths).parent.exists())
        self.assertFalse(ws.restrict_file(self.paths).exists())
        self.assertFalse(self.paths.restrict_dir.exists())
        self.assertEqual(self.paths.config.read_bytes(), config_before)

    def test_first_switch_failure_restores_old_env_byte_for_byte(self):
        """升级后第一次改通道那次重启失败（新方式起不来）：放回原来的 --restrict-to 环境文件，删掉新写的 drop-in，按原样起来。"""
        old = self.old_style_live()
        config_before = self.paths.config.read_bytes()
        self.system.start_check = lambda env: "--restrict-config" not in env
        restarts = self.system.restarts
        with self.assertRaises(ws.WstunnelError) as caught:
            self.set_channels(LIVE_CHANNELS)
        self.assertEqual(caught.exception.code, "wstunnel_not_listening")
        self.assert_old_style_back(old, config_before)
        # 第一次按新方式起（失败），第二次按放回去的原文件起
        self.assertEqual(self.system.restarts, restarts + 2)
        self.assertEqual(self.system.started_envs[-1], old.decode())
        reloads = [i for i, c in enumerate(self.system.calls) if c[1:2] == ["daemon-reload"]]
        last_restart = max(i for i, c in enumerate(self.system.calls) if c[1:2] == ["restart"])
        self.assertGreater(len(reloads), 1)
        self.assertLess(reloads[-1], last_restart)
        self.assertIn(ws.UNIT, self.system.active)
        self.assertEqual(self.system.listening, {8443})
        self.assertFalse(ws.backup_dir(self.paths).exists())
        self.assertFalse(ws.build_status(self.paths, self.host)["hot_reload"])
        # 原因修好以后再切一次就成功
        self.system.start_check = None
        self.set_channels(LIVE_CHANNELS)
        self.assertEqual(self.applier.last_mode, "restarted")
        self.assertTrue(ws.build_status(self.paths, self.host)["hot_reload"])
        self.assertEqual([c["local_port"] for c in ws.load_config(self.paths)["channels"]], [51820, 10022, 10443])
        self.set_channels(LIVE_CHANNELS[:2])
        self.assertEqual(self.applier.last_mode, "reloaded")

    def test_restore_failure_reports_code_state_and_command(self):
        """恢复也失败：报 wstunnel_restore_failed，说清现在的状态和人工恢复命令，备份留着、之后的变更先拦住。"""
        old = self.old_style_live()
        config_before = self.paths.config.read_bytes()
        secret = ws.read_path_secret(self.paths).lstrip("/")
        self.system.start_check = lambda env: False
        with self.assertRaises(ws.WstunnelError) as caught:
            self.set_channels(LIVE_CHANNELS)
        error = caught.exception
        self.assertEqual(error.code, "wstunnel_restore_failed")
        message = str(error)
        self.assertIn("没有运行", message)
        self.assertIn(ws.RESTORE_COMMAND, message)
        self.assertIn(str(ws.backup_dir(self.paths)), message)
        self.assertNotIn(secret, message)
        self.assertEqual(runner_error(error).code, "wstunnel_restore_failed")
        # 文件已经放回去了，备份也留着（含原文，600、目录 700）
        self.assert_old_style_back(old, config_before)
        backup = ws.backup_dir(self.paths)
        self.assertEqual((backup / "env").read_bytes(), old)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o700)
        self.assertEqual((backup / "env").stat().st_mode & 0o777, 0o600)
        # 备份还在时别的变更一个字节都不写
        before = tree_bytes(self.root)
        calls = len(self.system.calls)
        with self.assertRaises(ws.WstunnelError) as pending:
            self.set_channels(LIVE_CHANNELS[:2])
        self.assertEqual(pending.exception.code, "wstunnel_restore_pending")
        self.assertEqual(runner_error(pending.exception).code, "wstunnel_restore_pending")
        self.assertEqual(tree_bytes(self.root), before)
        self.assertFalse([c for c in self.system.calls[calls:] if c[1:2] in (["restart"], ["daemon-reload"])])
        # 人在主机上修好原因后跑恢复命令：照备份起来、删掉备份
        self.system.start_check = None
        out = io.StringIO()
        with mock.patch.object(ws.Paths, "from_env", return_value=self.paths), \
                mock.patch.object(ws.Host, "from_env", return_value=self.host), mock.patch("sys.stdout", out):
            self.assertEqual(ws.main(["restore-backup"]), 0)
        self.assert_old_style_back(old, config_before)
        self.assertEqual(self.system.started_envs[-1], old.decode())
        self.assertEqual(self.system.listening, {8443})
        self.assertFalse(backup.exists())
        self.assertNotIn(secret, out.getvalue().replace(json.loads(out.getvalue())["path_prefix"], ""))

    def test_failure_before_touching_the_unit_does_not_restart(self):
        """旧式配置下变更在动单元之前就失败（这里是二进制没装好）：放回配置就完，不重启 wstunnel。"""
        old = self.old_style_live()
        config_before = self.paths.config.read_bytes()
        restarts = self.system.restarts
        self.paths.binary.write_bytes(b"x")
        with mock.patch.dict(os.environ, {"SERVER_KIT_NETWORK_WRITES": "0"}), \
                self.assertRaisesRegex(ws.WstunnelError, "二进制未安装"):
            self.set_channels(LIVE_CHANNELS)
        self.assertEqual(self.system.restarts, restarts)
        self.assert_old_style_back(old, config_before)
        self.assertFalse(ws.backup_dir(self.paths).exists())

    def test_restore_backup_without_backup_is_an_error(self):
        err = io.StringIO()
        with mock.patch.object(ws.Paths, "from_env", return_value=self.paths), \
                mock.patch.object(ws.Host, "from_env", return_value=self.host), mock.patch("sys.stderr", err):
            self.assertEqual(ws.main(["restore-backup"]), 1)
        self.assertIn("WSTUNNEL_ERROR:wstunnel_no_backup:", err.getvalue())

    def test_process_that_dies_after_listening_is_not_success(self):
        """端口上听到了但随即崩掉、被 systemd 拉起换了进程：不算起来了，照快照恢复。"""
        old = self.old_style_live()
        config_before = self.paths.config.read_bytes()
        real = self.system.__call__
        state = {"new": False}

        def crashy(argv, **kwargs):
            argv = list(argv)
            if argv[1:2] == ["restart"]:
                env = (self.root / "env" / "service.env").read_text(encoding="utf-8")
                state["new"] = "--restrict-config" in env
            if argv[1:3] == ["show", "-p"] and state["new"]:
                self.system.pid += 1  # 每看一次都是新进程：Restart=on-failure 在反复拉起
            return real(argv, **kwargs)

        self.host.runner = crashy
        with self.assertRaisesRegex(ws.WstunnelError, "未在预期端口开始监听"):
            self.set_channels(LIVE_CHANNELS)
        self.assert_old_style_back(old, config_before)

    def test_failed_reload_restore_falls_back_to_snapshot_restart(self):
        """热加载成功后防火墙同步失败：放回原限制文件等重新加载；等不到时按同一份快照重启，文件逐字节还原。"""
        self.enable(LIVE_CHANNELS)
        files = {name: path.read_bytes() for name, path in ws.ServiceSnapshot.targets(self.paths).items()}
        restarts = self.system.restarts

        def fail_once(host, config):
            if len(config["channels"]) == 2:
                self.system.reload_reply = ""  # 放回原文件后等不到重新加载的日志
                raise ws.WstunnelError("wstunnel 防火墙规则加载失败", "wstunnel_host_failed")

        with mock.patch.object(ws, "sync_firewall", side_effect=fail_once), \
                self.assertRaisesRegex(ws.WstunnelError, "防火墙规则加载失败"):
            self.set_channels(LIVE_CHANNELS[:2])
        self.assertEqual(self.system.restarts, restarts + 1)
        for name, path in ws.ServiceSnapshot.targets(self.paths).items():
            self.assertEqual(path.read_bytes(), files[name], name)
        self.assertFalse(ws.backup_dir(self.paths).exists())

    def test_failed_reload_restore_without_restart_when_reload_confirms(self):
        self.enable(LIVE_CHANNELS)
        before = ws.restrict_file(self.paths).read_bytes()
        restarts = self.system.restarts

        def fail_once(host, config):
            if len(config["channels"]) == 2:
                raise ws.WstunnelError("wstunnel 防火墙规则加载失败", "wstunnel_host_failed")

        with mock.patch.object(ws, "sync_firewall", side_effect=fail_once), \
                self.assertRaisesRegex(ws.WstunnelError, "防火墙规则加载失败"):
            self.set_channels(LIVE_CHANNELS[:2])
        self.assertEqual(self.system.restarts, restarts)
        self.assertEqual(ws.restrict_file(self.paths).read_bytes(), before)
        self.assertEqual(len(ws.load_config(self.paths)["channels"]), 3)

    def test_first_enable_failure_leaves_nothing_running(self):
        self.system.start_check = lambda env: False
        with self.assertRaisesRegex(ws.WstunnelError, "未在预期端口开始监听"):
            self.applier.change("enable", {"revision": "", "actor": "owner"})
        self.assertFalse((self.paths.env_dir / "service.env").exists())
        self.assertFalse(ws.restrict_dropin_path(self.paths).exists())
        self.assertFalse(ws.restrict_file(self.paths).exists())
        self.assertNotIn(ws.UNIT, self.system.enabled)
        self.assertNotIn(ws.UNIT, self.system.active)
        self.assertFalse(ws.load_config(self.paths)["enabled"])
        self.assertFalse(ws.backup_dir(self.paths).exists())

    def test_failed_disable_brings_the_service_back(self):
        self.enable(LIVE_CHANNELS)
        files = {name: path.read_bytes() for name, path in ws.ServiceSnapshot.targets(self.paths).items()}

        def fail_disable(host, config):
            if not config["enabled"]:
                raise ws.WstunnelError("wstunnel 防火墙规则加载失败", "wstunnel_host_failed")

        with mock.patch.object(ws, "sync_firewall", side_effect=fail_disable), \
                self.assertRaisesRegex(ws.WstunnelError, "防火墙规则加载失败"):
            self.applier.change("disable", {"revision": "", "actor": "o"})
        for name, path in ws.ServiceSnapshot.targets(self.paths).items():
            self.assertEqual(path.read_bytes(), files[name], name)
        self.assertIn(ws.UNIT, self.system.enabled)
        self.assertEqual(self.system.listening, {8443})


class PathSecretTests(WstunnelBase):
    """服务在用路径密钥时 wstunnel.path 必须和它一致；缺失或不一致时拒绝，一个字节都不写。"""

    def assert_refused_without_writes(self, action):
        before = tree_bytes(self.root)
        calls = len(self.system.calls)
        with self.assertRaises(ws.WstunnelError) as caught:
            action()
        self.assertEqual(caught.exception.code, "wstunnel_path_secret_mismatch")
        self.assertEqual(tree_bytes(self.root), before)
        writes = [c for c in self.system.calls[calls:] if Path(c[0]).name in {"systemctl", "nft", "bash"}
                  and c[1] not in {"is-active", "is-enabled", "show", "list"}]
        self.assertEqual(writes, [])
        self.assertEqual(runner_error(caught.exception).code, "wstunnel_path_secret_mismatch")
        return caught.exception

    def test_missing_secret_file_refused(self):
        self.enable(LIVE_CHANNELS)
        secret = ws.read_path_secret(self.paths)
        self.paths.path_secret.unlink()
        error = self.assert_refused_without_writes(lambda: self.set_channels(LIVE_CHANNELS[:2]))
        self.assertIn("缺失或格式不对", str(error))
        self.assertNotIn(secret[1:], str(error))
        self.assertFalse(self.paths.path_secret.exists())

    def test_malformed_or_different_secret_refused(self):
        self.enable(LIVE_CHANNELS)
        secret = ws.read_path_secret(self.paths)
        for content, reason in (("garbage\n", "缺失或格式不对"), ("/" + "0" * 32 + "\n", "不一致")):
            self.paths.path_secret.write_text(content, encoding="utf-8")
            for action in (
                lambda: self.set_channels(LIVE_CHANNELS[:2]),
                lambda: self.applier.change("configure", {"revision": "", "actor": "o", "config": {"listen_port": 9443}}),
                lambda: self.applier.change("enable", {"revision": "", "actor": "o"}),
            ):
                error = self.assert_refused_without_writes(action)
                self.assertIn(reason, str(error))
                self.assertNotIn(secret[1:], str(error))

    def test_old_style_env_secret_is_checked_too(self):
        """线上旧版只在环境文件里写着密钥（--restrict-http-upgrade-path-prefix）：同样要核对。"""
        self.enable(LIVE_CHANNELS)
        secret = ws.read_path_secret(self.paths)
        env = self.paths.env_dir / "service.env"
        env.write_text(
            f"WSTUNNEL_LISTEN_PORT=8443\nWSTUNNEL_SERVER_ARGS= --restrict-to 127.0.0.1:443 "
            f"--restrict-http-upgrade-path-prefix {secret[1:]} ws://0.0.0.0:8443/\n", encoding="utf-8")
        self.paths.path_secret.write_text("/" + "1" * 32 + "\n", encoding="utf-8")
        self.assert_refused_without_writes(lambda: self.set_channels(LIVE_CHANNELS))
        self.paths.path_secret.write_text(secret + "\n", encoding="utf-8")
        self.set_channels(LIVE_CHANNELS)
        self.assertEqual(ws.read_path_secret(self.paths), secret)

    def test_restrict_file_secret_must_match_too(self):
        self.enable(LIVE_CHANNELS)
        secret = ws.read_path_secret(self.paths)
        path = ws.restrict_file(self.paths)
        path.write_text(path.read_text(encoding="utf-8").replace(secret[1:], "2" * 32), encoding="utf-8")
        error = self.assert_refused_without_writes(lambda: self.set_channels(LIVE_CHANNELS[:2]))
        self.assertIn("不同的路径密钥", str(error))

    def test_ensure_path_secret_never_replaces_a_secret_in_use(self):
        self.enable(LIVE_CHANNELS)
        self.paths.path_secret.unlink()
        with self.assertRaises(ws.WstunnelError) as caught:
            ws.ensure_path_secret(self.paths)
        self.assertEqual(caught.exception.code, "wstunnel_path_secret_mismatch")
        self.assertFalse(self.paths.path_secret.exists())

    def test_secret_generated_only_on_first_enable_and_disable_still_allowed(self):
        self.enable(LIVE_CHANNELS)
        self.paths.path_secret.unlink()
        self.applier.change("disable", {"revision": "", "actor": "o"})  # 停用不用密钥，照常能停
        self.applier.change("enable", {"revision": "", "actor": "o"})  # 环境文件已经没了：重新生成
        self.assertTrue(ws.read_path_secret(self.paths))


class ProtectedConfirmTests(unittest.TestCase):
    """会断开经隧道接入的 VPN 的变更，root 预览时给出要手打的文字。"""

    CONFIG = {"enabled": True, "listen_port": 8444, "tls_enabled": False, "channels": LIVE_CHANNELS}

    def text(self, operation, **params):
        return ws.protected_confirm_text(self.CONFIG, 443, operation, params)

    def test_awg_channel_disable_delete_or_retarget(self):
        others = LIVE_CHANNELS[1:]
        self.assertEqual(self.text("channels", channels=others), "awg")
        self.assertEqual(self.text("channels", channels=[{**LIVE_CHANNELS[0], "enabled": False}, *others]), "awg")
        self.assertEqual(self.text("channels", channels=[{**LIVE_CHANNELS[0], "target_port": 51820}, *others]), "awg")

    def test_harmless_changes_need_nothing(self):
        self.assertEqual(self.text("channels", channels=[*LIVE_CHANNELS, channel("x", "tcp", "10.0.0.9", 80)]), "")
        self.assertEqual(self.text("channels", channels=[{**LIVE_CHANNELS[0], "name": "改个名"}, *LIVE_CHANNELS[1:]]), "")
        self.assertEqual(self.text("channels", channels=LIVE_CHANNELS[:2]), "")
        self.assertEqual(self.text("configure", listen_port=8444, tls_enabled=False), "")
        self.assertEqual(ws.protected_confirm_text({**self.CONFIG, "enabled": False}, 443, "disable", {}), "")

    def test_service_level_changes(self):
        self.assertEqual(self.text("disable"), "停用")
        self.assertEqual(self.text("configure", listen_port=8445, tls_enabled=False), "8445")
        self.assertEqual(self.text("configure", listen_port=8444, tls_enabled=True), "切换加密")

    def test_awg_found_by_target_not_only_by_id(self):
        renamed = [{**LIVE_CHANNELS[0], "id": "vpn", "name": "VPN"}, *LIVE_CHANNELS[1:]]
        config = {**self.CONFIG, "channels": renamed}
        self.assertEqual(ws.protected_confirm_text(config, 443, "channels", {"channels": renamed[1:]}), "VPN")


class RestrictConfigTests(unittest.TestCase):
    def test_render_matches_old_flags_and_narrows_protocol(self):
        config = ws.normalize_config({"enabled": True, "listen_port": 8444, "channels": [
            *LIVE_CHANNELS, channel("named", "tcp", "nas.lan", 8080), {**channel("off", "tcp", "10.0.0.9", 1), "enabled": False},
        ]})
        text = ws.render_restrict_config(config, "/" + "a" * 32)
        self.assertIn("!PathPrefix '^" + "a" * 32 + "$'", text)
        blocks = text.split("- !Tunnel")[1:]
        self.assertEqual(len(blocks), 4)  # 停用的通道不放行
        self.assertIn("protocol: [Udp]", blocks[0])
        self.assertIn("cidr: ['127.0.0.1/32']", blocks[0])
        self.assertIn("host: '^$'", blocks[1])
        self.assertIn("port: [22]", blocks[1])
        self.assertIn(r"host: '^nas\.lan$'", blocks[3])
        self.assertIn("cidr: []", blocks[3])

    def test_render_refuses_bad_secret_or_no_channels(self):
        config = ws.normalize_config({"enabled": True, "channels": LIVE_CHANNELS})
        with self.assertRaises(ws.WstunnelError):
            ws.render_restrict_config(config, "/not-hex")
        empty = ws.normalize_config({"enabled": True, "channels": [{**LIVE_CHANNELS[0], "enabled": False}]})
        with self.assertRaises(ws.WstunnelError):
            ws.render_restrict_config(empty, "/" + "a" * 32)


class LocalPortTests(unittest.TestCase):
    def test_live_channels_keep_their_ports(self):
        assigned = ws.assign_local_ports(LIVE_CHANNELS, 8444)
        self.assertEqual([item["local_port"] for item in assigned], [51820, 10022, 10443])

    def test_same_target_port_on_two_hosts_gets_two_local_ports(self):
        assigned = ws.assign_local_ports([
            channel("nas-ssh", "tcp", "10.20.0.73", 22), channel("desk-ssh", "tcp", "10.20.0.101", 22),
            channel("big", "tcp", "10.20.0.101", 50000), channel("awg2", "udp", "127.0.0.1", 51821),
            channel("awg", "udp", "127.0.0.1", 443),
        ], 8444)
        ports = {item["id"]: item["local_port"] for item in assigned}
        self.assertEqual(ports["nas-ssh"], 10022)
        self.assertNotEqual(ports["desk-ssh"], 10022)
        self.assertTrue(all(1024 <= port <= 65535 for port in ports.values()))
        self.assertFalse(32768 <= ports["big"] <= 60999)
        self.assertNotEqual(ports["awg"], ports["awg2"])

    def test_existing_local_port_is_kept_when_others_change(self):
        first = ws.assign_local_ports([channel("a", "tcp", "10.0.0.1", 22), channel("b", "tcp", "10.0.0.2", 22)], 8444)
        later = ws.assign_local_ports([first[1]], 8444)
        self.assertEqual(later[0]["local_port"], first[1]["local_port"])

    def test_local_port_below_1024_is_recorded_but_never_auto_assigned(self):
        # 客户端设备上 storage-https 实际是 127.0.0.1:443：照实登记；0 和 65536 不收；自动分配仍在 1024 以上
        self.assertEqual(ws.normalize_channel(channel("https", "tcp", "10.20.0.73", 443, local_port=443))["local_port"], 443)
        for bad in (0, 65536, True, "443"):
            with self.subTest(bad=bad), self.assertRaisesRegex(ws.WstunnelError, "1–65535"):
                ws.normalize_channel(channel("https", "tcp", "10.20.0.73", 443, local_port=bad))
        config = ws.normalize_config({"enabled": True, "listen_port": 8444, "channels": [
            channel("ssh", "tcp", "10.20.0.73", 22, local_port=12222),
            channel("https", "tcp", "10.20.0.73", 443, local_port=443), channel("web", "tcp", "10.20.0.73", 80)]})
        forwards = {item["id"]: item for item in ws.client_instructions(config, "/s", "example.com")["channel_forwards"]}
        self.assertEqual(forwards["https"]["flag"], "-L tcp://127.0.0.1:443:10.20.0.73:443")
        self.assertEqual(forwards["ssh"]["local_port"], 12222)
        self.assertGreaterEqual(forwards["web"]["local_port"], 1024)

    def test_duplicate_local_ports_rejected(self):
        with self.assertRaisesRegex(ws.WstunnelError, "本地端口重复"):
            ws.normalize_channels([channel("a", "tcp", "10.0.0.1", 1, local_port=20001),
                                   channel("b", "tcp", "10.0.0.2", 1, local_port=20001)], awg_udp_port=None)

    def test_client_command_has_no_duplicate_ports(self):
        config = ws.normalize_config({"enabled": True, "listen_port": 8444, "channels": [
            *LIVE_CHANNELS, channel("desk-ssh", "tcp", "10.20.0.101", 22), channel("big", "tcp", "10.20.0.101", 50000)]})
        forwards = ws.client_instructions(config, "/s", "example.com")["channel_forwards"]
        ports = [item["local_port"] for item in forwards if item["protocol"] == "tcp"]
        self.assertEqual(len(ports), len(set(ports)))
        self.assertTrue(all(port <= 65535 for port in ports))


class MainFirewallTests(WstunnelBase):
    def setUp(self):
        super().setUp()
        self.system.filter_table = True

    def calls_to(self, script):
        return [call[2] for call in self.system.calls if call[0] == "bash" and call[1] == script]

    def test_open_uses_main_firewall_temporary_then_persists(self):
        self.enable()
        tx = ws.FirewallTransaction(self.paths, self.host)
        tx.apply(SESSION_A)
        self.assertIn(8443, self.system.filter_sets["temporary_public_tcp_ports"])
        status = ws.build_status(self.paths, self.host)
        self.assertFalse(status["firewall_open_runtime"])
        tx.confirm(SESSION_B)
        self.assertEqual(self.calls_to(SM), ["refresh-ports"])
        self.assertEqual(self.calls_to(FM), ["open-transaction-temporary", "apply", "confirm", "close-transaction-temporary"])
        self.assertIn(8443, self.system.filter_sets["public_tcp_ports"])
        self.assertNotIn(8443, self.system.filter_sets["temporary_public_tcp_ports"])
        status = ws.build_status(self.paths, self.host)
        self.assertTrue(status["firewall_open_runtime"])
        self.assertTrue(status["firewall_in_sync"])
        self.assertTrue(status["firewall_base"]["public"])

    def test_persist_failure_rolls_back_everything(self):
        self.enable()
        tx = ws.FirewallTransaction(self.paths, self.host)
        tx.apply(SESSION_A)
        self.system.fm_fail.add("apply")
        with self.assertRaisesRegex(ws.WstunnelError, "已回滚公网放行"):
            tx.confirm(SESSION_B)
        self.assertFalse(ws.load_config(self.paths)["firewall_open"])
        self.assertNotIn(8443, self.system.filter_sets["temporary_public_tcp_ports"])
        self.assertNotIn(8443, self.system.sets[ws.TEMP_SET] | self.system.sets[ws.PERMANENT_SET])
        self.assertFalse(tx._metadata())

    def test_confirm_failure_rolls_main_firewall_back(self):
        self.enable()
        tx = ws.FirewallTransaction(self.paths, self.host)
        tx.apply(SESSION_A)
        self.system.fm_fail.add("confirm")
        with self.assertRaises(ws.WstunnelError):
            tx.confirm(SESSION_B)
        self.assertIn("rollback", self.calls_to(FM))

    def test_close_trial_removes_and_rollback_restores_public_port(self):
        self.enable()
        tx = ws.FirewallTransaction(self.paths, self.host)
        tx.apply(SESSION_A)
        tx.confirm(SESSION_B)
        tx.apply(SESSION_A)  # 这次是关闭放行
        self.assertNotIn(8443, self.system.filter_sets["public_tcp_ports"])
        tx.rollback(SESSION_B)
        self.assertIn(8443, self.system.filter_sets["public_tcp_ports"])
        self.assertTrue(ws.load_config(self.paths)["firewall_open"])

    def test_close_confirm_persists_without_port(self):
        self.enable()
        tx = ws.FirewallTransaction(self.paths, self.host)
        tx.apply(SESSION_A)
        tx.confirm(SESSION_B)
        tx.apply(SESSION_A)
        tx.confirm(SESSION_B)
        self.assertFalse(ws.load_config(self.paths)["firewall_open"])
        self.assertNotIn(8443, self.system.filter_sets["public_tcp_ports"])

    def test_disable_withdraws_public_port(self):
        self.enable()
        tx = ws.FirewallTransaction(self.paths, self.host)
        tx.apply(SESSION_A)
        tx.confirm(SESSION_B)
        self.applier.change("disable", {"revision": "", "actor": "o"})
        self.assertNotIn(8443, self.system.filter_sets["public_tcp_ports"])

    def test_status_flags_port_missing_from_main_firewall(self):
        """线上那种情况：wstunnel 自己的表放行了，主防火墙里却没有 → 不算已放行，提示不一致。"""
        self.enable()
        tx = ws.FirewallTransaction(self.paths, self.host)
        tx.apply(SESSION_A)
        tx.confirm(SESSION_B)
        self.system.filter_sets["public_tcp_ports"].clear()
        status = ws.build_status(self.paths, self.host)
        self.assertFalse(status["firewall_open_runtime"])
        self.assertFalse(status["firewall_in_sync"])

    def test_no_main_firewall_means_no_firewall_script_calls(self):
        self.system.filter_table = False
        self.enable()
        tx = ws.FirewallTransaction(self.paths, self.host)
        tx.apply(SESSION_A)
        tx.confirm(SESSION_B)
        self.assertEqual(self.calls_to(FM) + self.calls_to(SM), [])
        self.assertTrue(ws.build_status(self.paths, self.host)["firewall_open_runtime"])


class StatusTests(WstunnelBase):
    def test_public_host_falls_back_to_route_source(self):
        self.enable()
        status = ws.build_status(self.paths, self.host)
        self.assertEqual(status["public_host"], "8.8.4.4")
        with mock.patch.dict(os.environ, {"WSTUNNEL_PUBLIC_HOST": "vps.example.com"}):
            self.assertEqual(ws.build_status(self.paths, self.host)["public_host"], "vps.example.com")

    def test_peers_listed_for_target_picker(self):
        peers = ws.build_status(self.paths, self.host)["peers"]
        self.assertEqual(peers, [{"name": "bot-grok", "address": "10.20.0.150"}, {"name": "home-nas", "address": "10.20.0.73"}])

    def test_awg_address_from_awg_state(self):
        """status 带上这台 VPS 的 AWG 地址；读不到或不合法时给空串，不影响别的状态。"""
        self.assertEqual(ws.build_status(self.paths, self.host)["awg_address"], "10.20.0.1")
        for text in ("AWG_PRIMARY_PORT=443\n", "AWG_SERVER_IP=10.20.0.300\nAWG_PRIMARY_PORT=443\n",
                     "AWG_SERVER_IP=fd00::1\nAWG_PRIMARY_PORT=443\n", "AWG_SERVER_IP=10.20.0.1/24\nAWG_PRIMARY_PORT=443\n"):
            with self.subTest(text=text):
                self.paths.awg_state.write_text(text, encoding="utf-8")
                status = ws.build_status(self.paths, self.host)
                self.assertEqual(status["awg_address"], "")
                self.assertTrue(status["available"])
        self.paths.awg_state.unlink()
        self.assertEqual(ws.build_status(self.paths, self.host)["awg_address"], "")

    def test_channel_checks(self):
        self.enable(LIVE_CHANNELS)
        checks = ws.build_status(self.paths, self.host)["channel_checks"]
        self.assertEqual(checks["awg"]["note"], "本机 AWG 正在监听")
        self.assertTrue(checks["storage-ssh"]["reachable"])


class RunnerContractTests(WstunnelBase):
    """root 的状态和变更输出必须能原样通过 control_plane.runner 的严格校验（键集精确相等）。"""

    def runner(self, stdout: str):
        from control_plane.runner import ScriptRunner

        executor = mock.Mock(return_value=subprocess.CompletedProcess([], 0, stdout=stdout, stderr=""))
        return ScriptRunner(str(self.root / "server-kit-manager.sh"), audit_path=str(self.root / "audit.jsonl"),
                            executor=executor)

    def test_status_and_change_pass_runner_validation(self):
        self.enable(LIVE_CHANNELS)
        status = ws.build_status(self.paths, self.host)
        self.assertEqual(self.runner(json.dumps(status)).wstunnel_status()["hot_reload"], True)
        result = self.runner(json.dumps({**status, "apply_mode": "reloaded"})).change_wstunnel(
            "channels", None, None, "e" * 64, "owner", LIVE_CHANNELS,
        )
        self.assertEqual(result["apply_mode"], "reloaded")
        with self.assertRaises(RuntimeError):
            self.runner(json.dumps({**status, "unexpected": 1})).wstunnel_status()

    def test_runner_checks_awg_address(self):
        status = ws.build_status(self.paths, self.host)
        self.assertEqual(self.runner(json.dumps(status)).wstunnel_status()["awg_address"], "10.20.0.1")
        self.assertEqual(self.runner(json.dumps({**status, "awg_address": ""})).wstunnel_status()["awg_address"], "")
        for bad in ("10.20.0.300", "fd00::1", "10.20.0.1 ", 1):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                self.runner(json.dumps({**status, "awg_address": bad})).wstunnel_status()
        status.pop("awg_address")
        with self.assertRaises(RuntimeError):
            self.runner(json.dumps(status)).wstunnel_status()


class WstunnelChannelTests(unittest.TestCase):
    def test_migrate_extra_restrict_to(self):
        migrated = ws.migrate_config_value({
            "enabled": True,
            "listen_port": 8443,
            "extra_restrict_to": ["10.20.0.73:22", "10.20.0.73:443"],
        }, 443)
        names = [ch["name"] for ch in migrated["channels"]]
        self.assertEqual(names[0], "AWG 隧道")
        self.assertEqual(names[1:], ["通道 10.20.0.73:22", "通道 10.20.0.73:443"])
        self.assertEqual([ch["id"] for ch in migrated["channels"]], ["awg", "legacy-1", "legacy-2"])
        self.assertEqual(ws.migrate_config_value(migrated, 443), migrated)

    def test_validation_rejects_bad_targets(self):
        base = {"id": "x", "name": "x", "protocol": "tcp", "target_port": 22, "enabled": True}
        with self.assertRaises(ws.WstunnelError):
            ws.normalize_channel({**base, "target_host": "0.0.0.0"})
        with self.assertRaises(ws.WstunnelError):
            ws.normalize_channels([
                {"id": "a", "name": "a", "protocol": "tcp", "target_host": "10.0.0.1", "target_port": 1, "enabled": True},
                {"id": "b", "name": "b", "protocol": "tcp", "target_host": "10.0.0.1", "target_port": 1, "enabled": True},
            ], awg_udp_port=None)

    def test_client_command_multiple_channels(self):
        config = ws.normalize_config({
            "enabled": True, "listen_port": 8443, "channels": [
                {"id": "awg", "name": "AWG", "protocol": "udp", "target_host": "127.0.0.1", "target_port": 443, "enabled": True},
                {"id": "storage-https", "name": "HTTPS", "protocol": "tcp", "target_host": "10.20.0.73", "target_port": 443, "enabled": True},
            ],
        })
        cmd = ws.client_instructions(config, "/secret", "example.com")["client_command"]
        # UDP 转发不超时（wstunnel 默认 30 秒没包就关），带 ? 的要加引号，zsh 才不会当通配符
        self.assertIn("-L 'udp://127.0.0.1:51820:127.0.0.1:443?timeout_sec=0'", cmd)
        self.assertIn("-L tcp://127.0.0.1:10443:10.20.0.73:443 ", cmd)
        self.assertNotIn("10.20.0.73:443?", cmd)
        argv = shlex.split(cmd)
        self.assertEqual(argv[argv.index("-L") + 1], "udp://127.0.0.1:51820:127.0.0.1:443?timeout_sec=0")
        # v11 客户端忽略 URL 路径：密钥必须用 --http-upgrade-path-prefix 传，URL 里不能带
        self.assertTrue(cmd.endswith("--http-upgrade-path-prefix secret ws://example.com:8443"), cmd)
        # 和客户端设备、NAS 上跑的一样带 WebSocket ping，空闲时连接不被掐掉
        self.assertEqual(argv[:4], ["wstunnel", "client", "--websocket-ping-frequency", "10s"])
        # 有公网前门时连前门
        cmd = ws.client_instructions(config, "/secret", "example.com", frontdoor=("door.example.net", 443))["client_command"]
        self.assertTrue(cmd.endswith("--http-upgrade-path-prefix secret wss://door.example.net:443"), cmd)


if __name__ == "__main__":
    unittest.main()

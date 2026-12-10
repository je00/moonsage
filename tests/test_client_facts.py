#!/usr/bin/env python3
"""上报口降权（X7）：上报口只读 root 那头投影好的取数文件，碰不到管理代理和 /etc 下的配置。

- 取数文件的格式、原子写（0640）、带过期的读：lib/server_kit_client_facts.py，两头共用。
- root 读上报口写的状态文件（reports.json、home-gateways.json）：不跟符号链接、不等 FIFO。
- 边界钉住：上报口的进程不 import 管理代理和面板的代码；单元以专用用户跑、够不着代理的套接字和状态目录；
  投影服务零能力、没有网络。
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from lib.server_kit_client_facts import (
    DEFAULT_PATH, SCHEMA, STALE_SECONDS, VIEWS_STALE_SECONDS, FactsReader, parse_registry, read_report_state, write_facts,
)
from lib.server_kit_client_peers import OVERVIEW_TIMEOUT, TELEMETRY_TIMEOUT
from lib.server_kit_telemetry import _registry

ROOT = Path(__file__).resolve().parents[1]
NOW = 1_800_000_000
UNITS = ROOT / "management/systemd"


def document(**changes: object) -> dict:
    base = {"schema": SCHEMA, "registry_at": NOW, "registry": {"10.20.0.2": "desk"},
            "home_lan": {"network": None}, "views_at": NOW, "views": {"desk": {"schema": 1, "node": "desk"}}}
    return {**base, **changes}


REGISTRIES = (
    "# 注释\n\ndesk\t10.20.0.2\nphone\t10.20.0.3\ntwin-a\t10.20.0.4\ntwin-b\t10.20.0.4\nagain\t10.20.0.5\nagain\t10.20.0.6\n",
    "desk\t10.20.0.2\textra\nphone\t10.20.0.3\n",       # 列数不对：只废那一个
    "desk\tnot-an-ip\nphone\t10.20.0.3\n",              # 地址看不懂：只废那一个
    "desk\t10.20.0.2\nphone\n",
    "desk\t2001:db8::2\n",
    "",
)


class RegistryTests(unittest.TestCase):
    def test_address_to_name_only_when_unambiguous(self) -> None:
        self.assertEqual(parse_registry(REGISTRIES[0]), {"10.20.0.2": "desk", "10.20.0.3": "phone"})
        self.assertEqual(parse_registry(REGISTRIES[1]), {"10.20.0.3": "phone"})
        self.assertEqual(parse_registry(REGISTRIES[2]), {"10.20.0.3": "phone"})
        self.assertEqual(parse_registry(REGISTRIES[4]), {"2001:db8::2": "desk"})

    def test_an_illegal_node_name_rejects_the_whole_registry(self) -> None:
        for text in ("-bad\t10.20.0.2\n", "desk 10.20.0.2\n", "desk\t10.20.0.2\n名字\t10.20.0.3\n"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_registry(text)

    def test_same_reading_as_the_telemetry_sampler(self) -> None:
        """面板上看得到实时状态的节点，上报也要收得下：同一份 peers.tsv 两边认出的节点要一样。"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "peers.tsv"
            for text in (*REGISTRIES, "-bad\t10.20.0.2\n"):
                with self.subTest(text=text):
                    path.write_text(text, encoding="utf-8")
                    telemetry = _registry(path)
                    try:
                        report = parse_registry(text)
                    except ValueError:
                        self.assertIsNone(telemetry)
                        continue
                    by_address: dict[str, list[str]] = {}
                    for name, address in (telemetry or {}).items():
                        if address is not None:
                            by_address.setdefault(address, []).append(name)
                    self.assertEqual(report, {address: names[0] for address, names in by_address.items() if len(names) == 1})


class FactsFileTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "facts.json"
        self.clock = [float(NOW)]
        self.reader = FactsReader(self.path, lambda: self.clock[0])
        quiet = contextlib.redirect_stderr(io.StringIO())
        self.log = quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def test_group_and_0640_survive_a_strict_umask_and_every_rewrite(self) -> None:
        """上报口靠属组读它：每次改写（新 inode）属组都跟目录、权限都是 0640，umask 和改名都弄不丢；不留临时文件。"""
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        directory = self.path.parent
        # 目录换成写的人的另一个组（运行目录 root:server-kit-client-report 而写的人主组不是它的情形）；只有一个组时就核跟目录一致
        others = [gid for gid in os.getgroups() if gid != os.getegid()]
        if others:
            os.chown(directory, -1, others[0])
        inodes = set()
        for round_ in range(3):
            write_facts(self.path, document(registry_at=NOW + round_))
            info = self.path.stat()
            inodes.add(info.st_ino)
            with self.subTest(round=round_):
                self.assertEqual((info.st_mode & 0o777, info.st_gid), (0o640, directory.stat().st_gid))
                self.assertEqual(json.loads(self.path.read_text(encoding="utf-8"))["registry_at"], NOW + round_)
        self.assertGreater(len(inodes), 1)   # 真是整份换的，不是原地改
        self.assertEqual(sorted(p.name for p in directory.iterdir()), ["facts.json"])

    def test_fresh_file_gives_registry_home_network_and_views(self) -> None:
        network = {"name": "家里", "gateway": "192.168.0.1", "gateway_mac": ""}
        write_facts(self.path, document(home_lan={"network": network}))
        facts = self.reader.current()
        self.assertEqual(dict(facts.registry), {"10.20.0.2": "desk"})
        self.assertEqual(facts.home_lan, {"network": network})
        self.assertEqual(facts.views["desk"]["node"], "desk")

    def test_missing_stale_or_broken_registry_means_no_facts(self) -> None:
        """投影服务停了、登记读不了：旧文件不能当真，上报口整口拒（503 registry）。"""
        self.assertIsNone(self.reader.current())
        for bad in (document(registry_at=NOW - int(STALE_SECONDS) - 1), document(registry=None),
                    document(schema=2), document(registry_at=NOW + 3600), document(registry=["desk"]),
                    document(registry={"10.20.0.2": 5})):
            with self.subTest(bad={k: bad[k] for k in ("schema", "registry_at", "registry")}):
                write_facts(self.path, bad)
                self.assertIsNone(self.reader.current())
        self.path.write_text("{", encoding="utf-8")
        self.assertIsNone(self.reader.current())
        write_facts(self.path, document(registry_at=NOW - int(STALE_SECONDS) + 1))
        self.assertIsNotNone(self.reader.current())

    def test_stale_views_or_unreadable_home_network_only_drop_that_part(self) -> None:
        write_facts(self.path, document(views_at=NOW - int(VIEWS_STALE_SECONDS) - 1, home_lan=None))
        facts = self.reader.current()
        self.assertEqual((dict(facts.registry), facts.views, facts.home_lan), ({"10.20.0.2": "desk"}, None, None))
        write_facts(self.path, document(views=None))
        self.assertIsNone(self.reader.current().views)

    def test_views_survive_an_agent_that_hangs_until_both_timeouts(self) -> None:
        """管理代理卡住（长任务排着）时投影服务一轮要等满两次超时才重算视图：这期间视图照给，概览沿用多久由投影服务管。"""
        hung = int(OVERVIEW_TIMEOUT + TELEMETRY_TIMEOUT) + 3
        self.assertGreater(VIEWS_STALE_SECONDS, 2 * hung)   # 连着卡两轮也不提前回 503 agent
        write_facts(self.path, document(views_at=NOW - hung))
        self.assertEqual(self.reader.current().views["desk"]["node"], "desk")

    def test_going_bad_and_coming_back_are_logged_once_each(self) -> None:
        write_facts(self.path, document())
        self.reader.current()
        self.clock[0] += STALE_SECONDS + 1
        for _ in range(3):
            self.assertIsNone(self.reader.current())
        write_facts(self.path, document(registry_at=int(self.clock[0])))
        self.assertIsNotNone(self.reader.current())
        lines = self.log.getvalue().splitlines()
        self.assertEqual(len(lines), 2, lines)
        self.assertIn("暂停", lines[0])
        self.assertIn("恢复", lines[1])

    def test_profile_digests_section(self) -> None:
        """91（设计 7.7「边界」）：投影服务写的 {节点: 档案 sha256}。形状不对这一节当没有，登记照用；没有这一节的旧格式也是 None。"""
        good = {"desk": "a1" * 32, "nas.home": "b2" * 32}
        write_facts(self.path, document(profiles=good))
        self.assertEqual(self.reader.current().profiles, good)
        write_facts(self.path, document(profiles={}))
        self.assertEqual(self.reader.current().profiles, {})
        for bad in (None, [], "x", {"desk": "A1" * 32}, {"desk": "a1" * 31}, {"desk": 5}, {"-bad": "a1" * 32},
                    {"desk": "a1" * 32, "nas": None}):
            with self.subTest(bad=bad):
                write_facts(self.path, document(profiles=bad))
                facts = self.reader.current()
                self.assertEqual((dict(facts.registry), facts.profiles), ({"10.20.0.2": "desk"}, None))
        write_facts(self.path, document())   # 91 以前的投影服务写的：没有这一节
        self.assertIsNone(self.reader.current().profiles)

    def test_rewritten_file_is_read_again(self) -> None:
        write_facts(self.path, document())
        self.assertEqual(dict(self.reader.current().registry), {"10.20.0.2": "desk"})
        write_facts(self.path, document(registry={"10.20.0.9": "lab"}))
        self.assertEqual(dict(self.reader.current().registry), {"10.20.0.9": "lab"})


class ReportStateReadTests(unittest.TestCase):
    """降权后上报口的状态目录归专用用户：root（管理代理）读里面的文件时不跟符号链接、不等 FIFO。"""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_regular_file_is_read_up_to_the_limit(self) -> None:
        path = self.root / "reports.json"
        path.write_bytes(b"x" * 100)
        self.assertEqual(read_report_state(path, 10), b"x" * 11)   # 多读一个字节，调用方据此判太大
        self.assertEqual(read_report_state(path, 1000), b"x" * 100)

    def test_symlink_fifo_and_directory_are_refused_without_blocking(self) -> None:
        secret = self.root / "task-payload.key"
        secret.write_bytes(b'{"schema": 1, "nodes": {}}')
        (self.root / "link.json").symlink_to(secret)
        os.mkfifo(self.root / "fifo.json")
        (self.root / "dir.json").mkdir()
        for name in ("link.json", "fifo.json", "dir.json", "missing.json"):
            with self.subTest(name=name):
                result: list[object] = []
                worker = threading.Thread(target=lambda: result.append(self._read(self.root / name)), daemon=True)
                worker.start()
                worker.join(5)   # wait: 不卡的话立刻回；卡住就是 FIFO 等写端，5 秒后判失败
                self.assertFalse(worker.is_alive(), f"{name} 卡住了")
                self.assertEqual(result, ["refused"])

    def test_hard_link_or_another_owner_is_refused(self) -> None:
        """上报口能把别处的文件硬链接进自己的状态目录；属主也得是它的专用用户（审查 11-17 的纵深防御）。"""
        real = self.root / "real.json"
        real.write_bytes(b"{}")
        os.link(real, self.root / "linked.json")
        with self.assertRaises(OSError):
            read_report_state(self.root / "linked.json", 1000)
        alone = self.root / "alone.json"
        alone.write_bytes(b"{}")
        self.assertEqual(read_report_state(alone, 1000, owner=os.geteuid()), b"{}")
        with self.assertRaises(OSError):
            read_report_state(alone, 1000, owner=os.geteuid() + 1)

    @staticmethod
    def _read(path: Path) -> str:
        try:
            read_report_state(path, 1000)
        except OSError:
            return "refused"
        return "read"


def unit(name: str) -> str:
    return (UNITS / name).read_text(encoding="utf-8")


def directive(text: str, key: str) -> list[str]:
    return re.findall(rf"^{re.escape(key)}=(.*)$", text, re.MULTILINE)


class BoundaryTests(unittest.TestCase):
    def test_report_process_does_not_load_agent_or_dashboard_code(self) -> None:
        """单元从 lib/ 当脚本跑上报口；测试也从包里导入一次。两种都不许拉进管理代理、面板、投影服务的代码，
        也不许拉进直连名单的算法（它读 /etc 下 root 的文件，Z13a）。"""
        probe = ("import sys\n"
                 "sys.path.insert(0, sys.argv[1])\n"
                 "import importlib; importlib.import_module(sys.argv[2])\n"
                 "bad = sorted(m for m in sys.modules if m.split('.')[0] in {'control_plane', 'dashboard', 'django'}"
                 " or m.endswith(('server_kit_client_peers', 'server_kit_client_direct', 'awg_access', 'awg_rules', 'awg_policy')))\n"
                 "print(bad)\n")
        for path, module in ((ROOT / "lib", "server_kit_client_report"), (ROOT, "lib.server_kit_client_report")):
            with self.subTest(module=module):
                command = [sys.executable, "-I", "-c", probe, str(path), module]
                # wait: 起一个干净的解释器导入一次，平时不到一秒；60 秒只防导入卡住时测试挂住
                result = subprocess.run(command, capture_output=True, text=True, timeout=60, check=True)
                self.assertEqual(result.stdout.strip(), "[]")

    def test_report_side_code_never_names_the_agent(self) -> None:
        for name in ("server_kit_client_report.py", "server_kit_client_facts.py", "server_kit_client_signal.py"):
            text = (ROOT / "lib" / name).read_text(encoding="utf-8")
            with self.subTest(name=name):
                for word in ("manager.sock", "control_plane", "dashboard", "agent_request", "/etc/amneziawg"):
                    self.assertNotIn(word, text)

    def test_report_unit_runs_as_its_own_user_and_cannot_reach_the_agent(self) -> None:
        report = unit("server-kit-client-report.service.in")
        self.assertEqual(directive(report, "User"), ["server-kit-client-report"])
        self.assertEqual(directive(report, "Group"), ["server-kit-client-report"])
        hidden = " ".join(directive(report, "InaccessiblePaths")).split()
        for path in ("/run/server-kit", "/var/lib/server-kit-agent", "/etc/amneziawg", "/etc/amnezia", "/etc/server-kit",
                     "/etc/server-kit-web"):
            with self.subTest(path=path):
                # 「-」：启动时路径不在也照起（例：代理的套接字单元还没起）；不在时也没有东西可读
                self.assertIn(f"-{path}", hidden)
        start = directive(report, "ExecStart")[0]
        self.assertIn(f"--facts {DEFAULT_PATH}", start)
        for gone in ("--peers", "--home-lan", "--agent-socket", "/etc/"):
            self.assertNotIn(gone, start)
        after = " ".join(directive(report, "After")).split()
        self.assertIn("server-kit-agent.socket", after)
        self.assertIn("server-kit-client-facts.service", after)
        # 退回到没有取数文件的旧代码时不起，不每 3 秒重启刷日志
        self.assertEqual(directive(report, "ConditionPathExists"), ["@APP_DIR@/lib/server_kit_client_facts.py"])
        self.assertEqual(directive(report, "CapabilityBoundingSet"), [""])
        # 只听 TCP：不给 AF_UNIX，管理代理的套接字、D-Bus、抽象命名空间的套接字都建不了连接（审查 11-17）
        self.assertEqual(directive(report, "RestrictAddressFamilies"), ["AF_INET AF_INET6"])
        self.assertEqual((directive(report, "ProtectProc"), directive(report, "ProcSubset")), (["invisible"], ["pid"]))
        self.assertEqual(directive(report, "StateDirectory"), ["server-kit-client-report"])
        self.assertNotIn("ReadWritePaths", report)
        # 名单变了的信号（Z13b）由它从 AWG 内网地址往设备的 9082/udp 发：单元里没有 IP 的限制。要加的话只放开
        # 往 AWG 网段的 9082/udp，并改 tests/test_client_signal.py 和设计 7.7
        for key in ("IPAddressDeny", "IPAddressAllow", "PrivateNetwork", "SocketBindDeny", "RestrictNetworkInterfaces"):
            with self.subTest(key=key):
                self.assertEqual(directive(report, key), [])

    def test_facts_unit_is_root_without_capabilities_or_network(self) -> None:
        facts = unit("server-kit-client-facts.service.in")
        self.assertEqual(directive(facts, "User"), ["root"])
        self.assertEqual(directive(facts, "Group"), ["server-kit-client-report"])
        self.assertEqual(directive(facts, "CapabilityBoundingSet"), [""])
        self.assertEqual(directive(facts, "AmbientCapabilities"), [""])
        self.assertEqual(directive(facts, "PrivateNetwork"), ["yes"])
        self.assertEqual(directive(facts, "RestrictAddressFamilies"), ["AF_UNIX"])
        self.assertEqual(directive(facts, "IPAddressDeny"), ["any"])
        self.assertEqual(directive(facts, "ProtectSystem"), ["strict"])
        self.assertEqual(directive(facts, "NoNewPrivileges"), ["yes"])
        self.assertEqual(directive(facts, "RuntimeDirectory"), [DEFAULT_PATH.parent.name])
        self.assertEqual(directive(facts, "RuntimeDirectoryMode"), ["0750"])
        self.assertEqual(directive(facts, "RuntimeDirectoryPreserve"), ["yes"])
        self.assertEqual(directive(facts, "UMask"), ["0027"])
        self.assertNotIn("ReadWritePaths", facts)
        self.assertEqual(directive(facts, "InaccessiblePaths"), ["-/var/lib/server-kit-client-report"])
        start = directive(facts, "ExecStart")[0]
        self.assertIn("@APP_DIR@/lib/server_kit_client_peers.py publish", start)
        self.assertIn(f"--out {DEFAULT_PATH}", start)
        self.assertIn("server-kit-agent.socket", " ".join(directive(facts, "After") + directive(facts, "Wants")))

    def test_server_kit_creates_the_user_and_installs_both_units(self) -> None:
        script = (ROOT / "server-kit").read_text(encoding="utf-8")
        self.assertIn('REPORT_USER="server-kit-client-report"', script)
        self.assertIn('"${USERADD_BIN}" --system --gid "${REPORT_USER}"', script)
        # 初始化、更新两条路都建用户、渲染同一套 unit
        self.assertEqual(script.count("\n  ensure_report_user\n"), 2)
        self.assertEqual(script.count('\n  render_management_units "${awg_ip}" "${web_port}" "${ssh_dir}"\n'), 2)
        self.assertIn('for name in "${MANAGEMENT_UNITS[@]}"', script.split("\nrender_management_units() {\n", 1)[1].split("\n}\n", 1)[0])
        units = re.search(r"^MANAGEMENT_UNITS=\(([^)]*)\)", script, re.MULTILINE).group(1).split()
        for name in ("server-kit-client-report.service", "server-kit-client-facts.service"):
            with self.subTest(name=name):
                self.assertIn(name, units)
                self.assertTrue((UNITS / f"{name}.in").is_file())
        self.assertIn("lib/server_kit_client_facts.py", script)   # 预检：发布里要有它
        self.assertIn("lib/server_kit_client_direct.py", script)   # 投影服务导入它（Z13a），少了就起不来
        self.assertIn("lib/server_kit_client_signal.py", script)   # 上报口导入它（Z13b），少了就起不来


if __name__ == "__main__":
    unittest.main()

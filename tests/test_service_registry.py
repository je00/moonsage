"""服务登记表：总览列的服务只在 lib/server_kit_services.py 登记一次，新组件漏登记时这里失败。"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from lib import server_kit_services as registry  # noqa: E402
from lib import server_kit_snapshot as snapshot  # noqa: E402

UNIT_NAME = re.compile(r"\b((?:server-kit|secure)-[a-z0-9-]+@?\.(?:service|timer|socket|path))\b")
MANAGER = (ROOT / "server-kit-manager.sh").read_text(encoding="utf-8")


def runtime_sources() -> list[Path]:
    """会装到主机上跑的代码：脚本、lib、管理代理（测试和文档不算）。"""
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
    keep = []
    for name in tracked:
        path = Path(name)
        if path.parts[0] in {"tests", "docs", "web"} or path.suffix in {".md", ".html", ".css", ".js", ".svg"}:
            continue
        if path.suffix in {".sh", ".py"} or path.name in {"server-kit"}:
            keep.append(ROOT / path)
    return keep


def manager_case(function: str) -> dict[str, str]:
    """server-kit-manager.sh 里 `function() { case "$1" in id) echo "…" ;; … }` 的 id → 文字。"""
    body = MANAGER.split(f"\n{function}() {{\n", 1)[1].split("\n}\n", 1)[0]
    return dict(re.findall(r'^\s+([a-z-]+)\) echo "([^"]*)" ;;$', body, re.MULTILINE))


class RegistryShapeTests(unittest.TestCase):
    def test_ids_and_units_are_unique(self):
        ids = [service.id for service in registry.SERVICES]
        self.assertEqual(len(ids), len(set(ids)))
        units = [unit for service in registry.SERVICES for unit in service.units()]
        self.assertEqual(len(units), len(set(units)), units)
        for service in registry.SERVICES:
            with self.subTest(service=service.id):
                self.assertIn(service.collector, {"manager", "systemd"})
                # 能启停的都由管理脚本采集；通用采集的服务都要有一句说明或计数
                self.assertEqual(service.managed, service.collector == "manager")
                if service.collector == "systemd":
                    self.assertTrue(service.detail)
                self.assertNotIn(service.unit, registry.RETIRED_UNITS)

    def test_manager_lists_match_the_registry(self):
        """管理脚本自己的 SERVICE_IDS、名称、unit 都要和登记表一致（它按这些启停和出快照）。"""
        declared = re.search(r"^SERVICE_IDS=\(([^)]*)\)$", MANAGER, re.MULTILINE).group(1).split()
        self.assertEqual(tuple(declared), registry.managed_ids())
        labels = manager_case("service_label")
        self.assertEqual(labels, {service.id: service.label for service in registry.SERVICES if service.managed})
        units = manager_case("service_unit")
        for service in registry.SERVICES:
            if service.managed and service.id in units:
                self.assertEqual(units[service.id], service.unit, service.id)

    def test_control_plane_reads_the_registry(self):
        from control_plane import core, runner
        self.assertEqual(core.SERVICE_IDS, frozenset(registry.managed_ids()))
        self.assertEqual(runner.SERVICE_IDS, frozenset(registry.managed_ids()))


class EveryUnitIsRegisteredTests(unittest.TestCase):
    def test_every_unit_the_code_installs_is_registered(self):
        """新组件装了 server-kit-*/secure-* 的 unit 却没登记，总览就看不到它：在这里拦下。"""
        found: dict[str, str] = {}
        for path in runtime_sources():
            for name in UNIT_NAME.findall(path.read_text(encoding="utf-8", errors="replace")):
                found.setdefault(name, str(path.relative_to(ROOT)))
        # 仓库里带的 unit 模板文件本身（management/systemd/*.in）
        for path in (ROOT / "management" / "systemd").glob("*.in"):
            found.setdefault(path.name.removesuffix(".in"), str(path.relative_to(ROOT)))
        self.assertIn("server-kit-duckdns.timer", found)
        self.assertIn("server-kit-wstunnel.service", found)  # 扫描本身管用
        missing = {name: where for name, where in found.items()
                   if registry.owner(name) is None and name not in registry.RETIRED_UNITS}
        self.assertEqual(missing, {}, "这些 unit 没在 lib/server_kit_services.py 登记")

    def test_template_instances_belong_to_their_template(self):
        self.assertEqual(registry.owner("server-kit-exit-dns@0c025f3011f9.service").id, "exit-dns")
        self.assertEqual(registry.owner("awg-quick@awg1.service").id, "amneziawg")
        self.assertEqual(registry.owner("server-kit-duckdns.service").id, "duckdns")
        self.assertIsNone(registry.owner("server-kit-something-new.service"))

    def test_unregistered_host_units_are_reported_and_leftovers_named(self):
        found = registry.unregistered([
            "server-kit-web.service", "server-kit-exit-dns@.service", "server-kit-tcp-split@.service",
            "server-kit-something-new.service", "nginx.service", "ssh.service", "server-kit-msgrelay.service",
        ])
        self.assertEqual(found, [
            {"unit": "server-kit-msgrelay.service", "retired": "消息收发器 已下线（ADR 0011）"},
            {"unit": "server-kit-something-new.service", "retired": ""},
            {"unit": "server-kit-tcp-split@.service", "retired": "TCP 中转 已下线"},
        ])


class SystemdOutputTests(unittest.TestCase):
    def systemd(self, output):
        systemd = registry.Systemd("systemctl")
        systemd._run = lambda *args: output
        return systemd

    def test_transient_and_generated_units_are_not_installed_services(self):
        """变更期间 systemd-run 建的回滚定时器（transient）不能被当成“没登记的服务”。"""
        listing = ("server-kit-wstunnel.service          enabled  enabled\n"
                   "server-kit-firewall-rollback.timer   transient -\n"
                   "server-kit-something.service         generated -\n"
                   "server-kit-tcp-split@.service        disabled enabled\n")
        self.assertEqual(self.systemd(listing).unit_files(), ["server-kit-wstunnel.service", "server-kit-tcp-split@.service"])
        self.assertEqual(self.systemd(None).unit_files(), [])
        self.assertIsNone(self.systemd(None).show(["nginx.service"]))
        self.assertEqual(self.systemd(None).instances("server-kit-exit-dns@.service"), [])

    def test_undecodable_output_does_not_break_the_snapshot(self):
        script = Path(tempfile.mkdtemp()) / "systemctl"
        script.write_bytes(b"#!/bin/sh\nprintf 'Id=nginx.service\\nLoadState=loaded\\nActiveState=active\\xff\\n\\n'\n")
        script.chmod(0o755)
        states = registry.Systemd(str(script)).show(["nginx.service"])
        self.assertEqual(states["nginx.service"]["LoadState"], "loaded")


class FakeSystemd(registry.Systemd):
    def __init__(self, states, files, instances):
        super().__init__("systemctl")
        self.states, self.files, self.instance_rows = states, files, instances
        self.calls = []

    def show(self, units):
        self.calls.append(("show", tuple(units)))
        self.assertNoTemplate(units)
        if self.states is None:
            return None
        return {unit: self.states[unit] for unit in units if unit in self.states}

    @staticmethod
    def assertNoTemplate(units):
        # systemctl show 碰到模板会整条失败
        assert not any(unit.endswith("@.service") for unit in units), units

    def unit_files(self):
        return list(self.files)

    def instances(self, template):
        self.calls.append(("instances", template))
        return self.instance_rows.get(template, [])


def unit_state(active="active", enabled="enabled", load="loaded"):
    return {"LoadState": load, "ActiveState": active, "UnitFileState": enabled}


class CollectTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.config = root / "frontdoor.json"
        self.services = (
            registry.Service("agent", "管理代理", "server-kit-agent.socket", detail="说明"),
            registry.Service("frontdoor", "公网前门", "nginx.service", config=str(self.config), detail="说明"),
            registry.Service("exit-dns", "出口 DNS", "server-kit-exit-dns@.service", detail="说明"),
            registry.Service("duckdns", "动态 DNS", "server-kit-duckdns.timer", related=("server-kit-duckdns.service",),
                             detail="说明"),
            registry.Service("gone", "没装", "server-kit-gone.service", detail="说明"),
        )

    def rows(self, systemd, ports=None):
        return {row["id"]: row for row in registry.collect(self.services, systemd, systemd.unit_files(), ports or {})}

    def test_states_follow_systemd_and_config(self):
        systemd = FakeSystemd(
            {"server-kit-agent.socket": unit_state(), "nginx.service": unit_state(),
             "server-kit-duckdns.timer": unit_state(active="failed", enabled="enabled"),
             "server-kit-gone.service": unit_state(active="inactive", load="not-found")},
            ["server-kit-exit-dns@.service"],
            {"server-kit-exit-dns@.service": [("server-kit-exit-dns@a.service", "active"),
                                              ("server-kit-exit-dns@b.service", "active")]},
        )
        rows = self.rows(systemd, {"nginx.service": "TCP 9443 · 仅本机 · 监听中"})
        self.assertEqual((rows["agent"]["state"], rows["agent"]["autostart"]), ("运行中", "自启"))
        # 前门的配置文件不在：nginx 再怎么跑也算没装前门
        self.assertEqual((rows["frontdoor"]["state"], rows["frontdoor"]["autostart"]), ("未安装", "-"))
        self.assertEqual((rows["exit-dns"]["state"], rows["exit-dns"]["detail"]), ("运行中", "2 个实例运行中 · 说明"))
        self.assertEqual(rows["duckdns"]["state"], "失败")
        self.assertEqual(rows["gone"]["state"], "未安装")
        self.config.write_text("{}", encoding="utf-8")
        rows = self.rows(systemd, {"nginx.service": "TCP 9443 · 仅本机 · 监听中"})
        self.assertEqual(rows["frontdoor"]["state"], "运行中")
        self.assertEqual(rows["frontdoor"]["port_summary"], "TCP 9443 · 仅本机 · 监听中")
        # 普通 unit 一次读完，模板单独数实例
        self.assertEqual([call[0] for call in systemd.calls].count("show"), 2)

    def test_failing_service_behind_a_timer_restarting_units_and_unreadable_systemd(self):
        systemd = FakeSystemd(
            {"server-kit-duckdns.timer": unit_state(), "server-kit-duckdns.service": unit_state(active="failed"),
             "server-kit-agent.socket": unit_state(active="activating")}, [], {})
        rows = self.rows(systemd)
        # 定时器在走，但它每次拉起的 service 都失败：卡片显示失败
        self.assertEqual((rows["duckdns"]["state"], rows["duckdns"]["detail"]), ("失败", "server-kit-duckdns.service 上次失败 · 说明"))
        # 在自动重启循环里的不算运行中（和管理脚本一样只认 active）
        self.assertEqual(rows["agent"]["state"], "已停止")
        # 整批读不到：写“状态未知”，不冒充“未安装”
        rows = self.rows(FakeSystemd(None, [], {}))
        self.assertEqual((rows["agent"]["state"], rows["agent"]["detail"]), ("状态未知", "读不到 systemd 状态"))

    def test_template_without_unit_file_is_not_installed_and_failed_instance_wins(self):
        systemd = FakeSystemd({}, [], {})
        self.assertEqual(self.rows(systemd)["exit-dns"]["state"], "未安装")
        systemd = FakeSystemd({}, ["server-kit-exit-dns@.service"],
                              {"server-kit-exit-dns@.service": [("x@a.service", "active"), ("x@b.service", "failed")]})
        self.assertEqual(self.rows(systemd)["exit-dns"]["state"], "失败")


class SnapshotTests(unittest.TestCase):
    def test_snapshot_lists_every_registered_service_in_registry_order(self):
        manager_rows = [
            {"id": service.id, "label": service.label, "state": "运行中", "autostart": "自启", "detail": "",
             "unit": service.unit, "ports": []}
            for service in registry.SERVICES if service.collector == "manager"
        ]
        systemd = FakeSystemd({}, ["server-kit-tcp-split@.service"], {})
        services, unregistered = snapshot.with_registered_services(manager_rows, systemd)
        self.assertEqual([service["id"] for service in services], [service.id for service in registry.SERVICES])
        self.assertEqual(unregistered, [{"unit": "server-kit-tcp-split@.service", "retired": "TCP 中转 已下线"}])
        for service in services:
            self.assertEqual(set(service), {"id", "label", "state", "autostart", "detail", "unit", "ports"})


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""80：AWG 访问策略那几份拆开以后的形状，钉住。

- lib/awg_access.py 是命令行入口，当脚本跑时叫 __main__。别的模块一律不导入它，不然同一个进程里会多出一份类，
  main() 的 except PolicyError 接不住，报错变成 traceback。依赖只朝一个方向：awg_access → awg_rules → awg_policy。
- forward 链的判法只有一份：生成规则、直连名单、面板显示、收权限清连接照的那几个函数只在 lib/awg_rules.py 定义。
- amneziawg-setup.sh source 的 lib/*.sh、它跑的 lib/*.py，连同这些一导入就要的全部 lib 模块（X16：不只 lib/awg_*，
  awg_access 还要 server_kit_permission_batch、server_kit_port_ranges、server_kit_client_profile 这些）都在 server-kit
  的 preflight 清单里：漏了的话 prepare 那步不报错，上线后 amneziawg-setup.sh 起不来（连只读的 enrollment-context 也是）。
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIB = ROOT / "lib"
JUDGEMENT = ("forward_rules", "guard_rules", "pickup_rules", "new_flow_allowed", "revoked_flows", "full_forward",
             "direct_pairs")


def lib_imports(path: Path, top_only: bool) -> set[str]:
    """path 导入的 lib 模块名（from lib.x、from .x、from x、import x 都算）；top_only 只看模块顶层（含 try 里的）。"""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    if top_only:
        nodes = []
        for node in tree.body:
            nodes += [node] if not isinstance(node, ast.Try) else node.body + [n for h in node.handlers for n in h.body]
    else:
        nodes = list(ast.walk(tree))
    found = set()
    for node in nodes:
        if isinstance(node, ast.ImportFrom):
            if node.module in (None, "lib"):
                found.update(alias.name for alias in node.names)
            else:
                found.add(node.module.split(".")[-1])
        elif isinstance(node, ast.Import):
            found.update(alias.name.split(".")[-1] for alias in node.names)
    return {name for name in found if (LIB / f"{name}.py").exists()}


def python_files() -> list[Path]:
    return [path for folder in ("lib", "web", "control_plane", "tools", "management")
            for path in (ROOT / folder).rglob("*.py")]


class AwgAccessLayoutTests(unittest.TestCase):
    def test_nothing_imports_the_command_line_entry(self) -> None:
        for path in python_files():
            if path == LIB / "awg_access.py":
                continue
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertNotIn("awg_access", lib_imports(path, top_only=False))
        for path in ROOT.glob("*.sh"):   # 脚本里内嵌的 Python
            with self.subTest(path=path.name):
                self.assertNotRegex(path.read_text(encoding="utf-8"), r"(?m)^\s*(import|from) awg_access\b")

    def test_policy_does_not_reach_up(self) -> None:
        self.assertFalse(lib_imports(LIB / "awg_policy.py", top_only=False) & {"awg_rules", "awg_access"})

    def test_forward_judgement_lives_only_in_awg_rules(self) -> None:
        for path in python_files():
            defined = {node.name for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
                       if isinstance(node, ast.FunctionDef)}
            with self.subTest(path=str(path.relative_to(ROOT))):
                if path == LIB / "awg_rules.py":
                    self.assertTrue(set(JUDGEMENT) <= defined)
                else:
                    self.assertFalse(set(JUDGEMENT) & defined)

    def test_preflight_lists_what_the_awg_manager_loads(self) -> None:
        text = (ROOT / "server-kit").read_text(encoding="utf-8")
        body = text[text.index("preflight() {"):]
        listed = set(re.findall(r"\$\{REPO_DIR\}/lib/([A-Za-z0-9_]+\.(?:py|sh))", body[:body.index("\n}\n")]))
        manager = (ROOT / "amneziawg-setup.sh").read_text(encoding="utf-8")
        needed = {Path(path).name for path in re.findall(r'source "\$\{SCRIPT_DIR\}/(lib/[^"]+)"', manager)}
        self.assertIn("awg_access.sh", needed)
        runs = set(re.findall(r'\$\{SCRIPT_DIR\}/lib/([A-Za-z0-9_]+)\.py', manager))
        self.assertTrue({"awg_access", "awg_enrollment", "server_kit_node_cleanup"} <= runs)
        seen: set[str] = set()
        todo = sorted(runs)
        while todo:
            name = todo.pop()
            if name not in seen:
                seen.add(name)
                todo += lib_imports(LIB / f"{name}.py", top_only=True)
        needed |= {f"{name}.py" for name in seen}
        self.assertTrue({"awg_policy.py", "awg_rules.py", "awg_registry.py", "server_kit_permission_batch.py",
                         "server_kit_port_ranges.py", "server_kit_client_profile.py", "server_kit_client_tun.py"}
                        <= needed)
        self.assertEqual(needed - listed, set())


class ManagerLayoutTests(unittest.TestCase):
    def test_preflight_lists_what_the_server_kit_manager_sources(self) -> None:
        """X16：server-kit-manager.sh source 的 lib/*.sh（删设备收拾那一块挪出去了）都在 preflight 清单里：漏了的话
        prepare 不报错，上线后 manager 一 source 不到就整个起不来（面板、对账、备份都走它）。"""
        text = (ROOT / "server-kit").read_text(encoding="utf-8")
        body = text[text.index("preflight() {"):]
        listed = set(re.findall(r"\$\{REPO_DIR\}/lib/([A-Za-z0-9_]+\.(?:py|sh))", body[:body.index("\n}\n")]))
        manager = (ROOT / "server-kit-manager.sh").read_text(encoding="utf-8")
        sourced = {Path(path).name for path in re.findall(r'source "\$\{SCRIPT_DIR\}/(lib/[^"]+)"', manager)}
        self.assertIn("server_kit_node_cleanup.sh", sourced)
        self.assertEqual(sourced - listed, set())
        for name in sourced:
            self.assertTrue((LIB / name).is_file(), name)

    def test_preflight_lists_what_the_file_manager_sources(self) -> None:
        """98：debian_file_manager.sh、server-kit-manager.sh 换订阅配置都 source lib/atomic_file_replace.sh；
        它不在 preflight 清单里的话 prepare 不报错，上线后两个脚本一 source 不到就起不来。"""
        text = (ROOT / "server-kit").read_text(encoding="utf-8")
        body = text[text.index("preflight() {"):]
        listed = set(re.findall(r"\$\{REPO_DIR\}/lib/([A-Za-z0-9_]+\.(?:py|sh))", body[:body.index("\n}\n")]))
        manager = (ROOT / "debian_file_manager.sh").read_text(encoding="utf-8")
        sourced = {Path(path).name for path in re.findall(r'source "\$\{SCRIPT_DIR\}/(lib/[^"]+)"', manager)}
        self.assertEqual(sourced, {"atomic_file_replace.sh"})
        self.assertEqual(sourced - listed, set())

    def test_preflight_lists_what_the_vless_manager_sources(self) -> None:
        """X19：debian_vless_manager.sh 按职责拆出的服务端转发（source 进来）在 preflight 清单里；监听迁移 101 删了。
        转发那几个函数只许定义在拆出的文件里：主脚本里再长出一份，就又是两处实现（结构题，钉住拆完的形状）。"""
        text = (ROOT / "server-kit").read_text(encoding="utf-8")
        body = text[text.index("preflight() {"):]
        listed = set(re.findall(r"\$\{REPO_DIR\}/lib/([A-Za-z0-9_]+\.(?:py|sh))", body[:body.index("\n}\n")]))
        manager = (ROOT / "debian_vless_manager.sh").read_text(encoding="utf-8")
        sourced = {Path(path).name for path in re.findall(r'source "\$\{SCRIPT_DIR\}/(lib/[^"]+)"', manager)}
        self.assertEqual(sourced, {"vless_server_relay.sh"})
        self.assertEqual(sourced - listed, set())
        owners = {
            "vless_server_relay.sh": ("ensure_server_relay_helper", "render_server_relay_candidate", "exit_dns_lifecycle",
                                      "refresh_server_relay", "configure_server_relay_dns", "enable_vless_server_relay",
                                      "disable_shadowsocks_server_relay", "enable_server_relay", "retire_mid_legacy"),
        }
        for name, functions in owners.items():
            module = (LIB / name).read_text(encoding="utf-8")
            for function in functions:
                definition = re.compile(rf"^{function}\(\)", re.MULTILINE)
                self.assertRegex(module, definition, f"{function} 不在 {name}")
                self.assertNotRegex(manager, definition, f"{function} 又定义在 debian_vless_manager.sh 里")


class RelayLayoutTests(unittest.TestCase):
    """94：server_kit_relay 拆出读配置（server_kit_relay_config）和出口一致 DNS（server_kit_relay_dns）。
    依赖只朝一个方向：relay → relay_dns → relay_config。后两个不导入 server_kit_relay：它当脚本跑时叫 __main__，
    导回来同一个进程里多一份 RelayError，main() 的 except 接不住，报错变成 traceback。"""

    OWNERS = {
        "server_kit_relay_config.py": ("load_config", "_exit_proxies", "_valid_port"),
        "server_kit_relay_dns.py": ("configure_dns", "effective_dns_exit_ids", "_consistent_dns_endpoints",
                                    "render_exit_dns_workers"),
    }

    def test_split_modules_do_not_import_the_relay_entry(self) -> None:
        for name in self.OWNERS:
            with self.subTest(name=name):
                self.assertNotIn("server_kit_relay", lib_imports(LIB / name, top_only=False))
        self.assertNotIn("server_kit_relay_dns", lib_imports(LIB / "server_kit_relay_config.py", top_only=False))

    def test_config_and_dns_functions_live_only_in_their_modules(self) -> None:
        """出口一致 DNS、读中转配置只有一份；load_config 别的模块也有同名的（读各自的配置），只核中转这三家。"""
        relay_family = {LIB / "server_kit_relay.py", *(LIB / name for name in self.OWNERS)}
        for path in python_files():
            defined = {node.name for node in ast.parse(path.read_text(encoding="utf-8")).body
                       if isinstance(node, ast.FunctionDef)}
            for name, functions in self.OWNERS.items():
                with self.subTest(path=str(path.relative_to(ROOT)), owner=name):
                    if path == LIB / name:
                        self.assertTrue(set(functions) <= defined)
                    elif path in relay_family:
                        self.assertFalse(set(functions) & defined)
                    else:
                        self.assertFalse(set(functions) - {"load_config"} & defined)

    def test_preflight_lists_what_the_relay_loads(self) -> None:
        """拆出的文件都在 preflight 清单里：漏了 prepare 不报错，上线后 relay-refresh、订阅生成一 import 就退出。"""
        text = (ROOT / "server-kit").read_text(encoding="utf-8")
        body = text[text.index("preflight() {"):]
        listed = set(re.findall(r"\$\{REPO_DIR\}/lib/([A-Za-z0-9_]+\.(?:py|sh))", body[:body.index("\n}\n")]))
        seen: set[str] = set()
        todo = ["server_kit_relay"]
        while todo:
            name = todo.pop()
            if name not in seen:
                seen.add(name)
                todo += lib_imports(LIB / f"{name}.py", top_only=True)
        needed = {f"{name}.py" for name in seen}
        self.assertTrue({"server_kit_relay_config.py", "server_kit_relay_dns.py"} <= needed)
        self.assertEqual(needed - listed, set())

    def test_preflight_lists_what_the_subscription_bundle_loads(self) -> None:
        """101：订阅、档案由 clash_bundle 生成（debian_file_manager.sh 当脚本跑它，relay-refresh 以后的刷新也走它），
        它一导入就要的 lib 模块都在 preflight 清单里；漏了的话 prepare 不报错，上线后一刷订阅就 import 失败。"""
        text = (ROOT / "server-kit").read_text(encoding="utf-8")
        body = text[text.index("preflight() {"):]
        listed = set(re.findall(r"\$\{REPO_DIR\}/lib/([A-Za-z0-9_]+\.(?:py|sh))", body[:body.index("\n}\n")]))
        manager = (ROOT / "debian_file_manager.sh").read_text(encoding="utf-8")
        self.assertIn("${SCRIPT_DIR}/lib/clash_bundle.py", manager)
        seen: set[str] = set()
        todo = ["clash_bundle"]
        while todo:
            name = todo.pop()
            if name not in seen:
                seen.add(name)
                todo += lib_imports(LIB / f"{name}.py", top_only=True)
        needed = {f"{name}.py" for name in seen}
        self.assertTrue({"clash_bundle.py", "clash_airport_projection.py", "server_kit_frontdoor.py",
                         "server_kit_wstunnel.py", "stash_bootstrap.py", "server_kit_relay.py"} <= needed)
        self.assertEqual(needed - listed, set())


if __name__ == "__main__":
    unittest.main()

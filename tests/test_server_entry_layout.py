"""服务端入口和安装的结构题（oss-server-cloud-support，方案 1.2、1.4、3.1、3.2、3.4、2.2）。

行为在 Linux 检查机上的 tests/test_server_*.sh、test_moonsage_server_entry.sh、test_install_sh_template.sh 里核；
这里在本机就能核的是几处「两份要一样」和「清单要全」：漏了的话行为题未必红，上线后才出事。
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVER_KIT = ROOT / "server-kit"
PREFLIGHT_LIB = ROOT / "lib" / "server_kit_preflight.sh"
INSTALL_TEMPLATE = ROOT / "management" / "install.sh.in"
OLD_COMMANDS = [
    "server-kit",
    "amneziawg-setup.sh",
    "debian_file_manager.sh",
    "debian_vless_manager.sh",
    "debian_mosh_manager.sh",
    "debian_security_manager.sh",
    "debian_firewall_manager.sh",
    "server-kit-manager.sh",
    "install-server-kit.sh",
]


def preflight_body() -> str:
    text = SERVER_KIT.read_text(encoding="utf-8")
    body = text[text.index("preflight() {"):]
    return body[: body.index("\n}\n")]


def bash_array(path: Path, name: str) -> list[str]:
    text = path.read_text(encoding="utf-8")
    match = re.search(rf"^{name}=\(\n(.*?)^\)", text, re.S | re.M)
    if match is None:
        raise AssertionError(f"{path.name} 里找不到 {name}=( … )")
    return match.group(1).split()


class ServerKitSourcesTests(unittest.TestCase):
    def test_sourced_lib_files_are_in_the_preflight_list(self) -> None:
        """server-kit 拆出去的 shell 文件（预检、初始化参数、配置读写、私有依赖）要进预检清单：
        漏了的话 prepare 不报错，发布后 server-kit 一 source 不到就整个起不来，连恢复入口都没有。"""
        text = SERVER_KIT.read_text(encoding="utf-8")
        sourced = set(re.findall(r'source "\$\{REPO_DIR\}/lib/([A-Za-z0-9_]+\.sh)"', text))
        self.assertIn("server_kit_preflight.sh", sourced)
        listed = set(re.findall(r"\$\{REPO_DIR\}/lib/([A-Za-z0-9_]+\.(?:py|sh|lock))", preflight_body()))
        self.assertEqual(sourced - listed, set())
        for name in sourced:
            self.assertTrue((ROOT / "lib" / name).is_file(), name)

    def test_preflight_lists_private_dependency_files(self) -> None:
        """私有依赖目录（1.4）装的时候读 management/pydeps.lock，系统 Python 跑的模块先导入 lib/server_kit_pydeps.py。"""
        body = preflight_body()
        self.assertIn("${REPO_DIR}/management/pydeps.lock", body)
        self.assertIn("${REPO_DIR}/lib/server_kit_pydeps.py", body)

    def test_preflight_no_longer_skips_platform_checks_in_testing(self) -> None:
        """SERVER_KIT_TESTING=1 曾经整段跳过系统检查，测试走不到判定；现在系统检查经 server_kit_platform_check 走假件。"""
        body = preflight_body()
        self.assertIn("server_kit_platform_check", body)
        self.assertNotIn("首版只支持", body)


class InstallTemplateTests(unittest.TestCase):
    def test_install_template_carries_the_same_preflight(self) -> None:
        """一条命令安装还没下载代码就要预检，只能把共用预检原样嵌进模板；两份一字不差，判定才是同一套。"""
        template = INSTALL_TEMPLATE.read_text(encoding="utf-8")
        start = re.search(r"^# >>> lib/server_kit_preflight\.sh.*\n", template, re.M)
        end = re.search(r"^# <<< lib/server_kit_preflight\.sh.*$", template, re.M)
        self.assertIsNotNone(start, "模板里没有 # >>> lib/server_kit_preflight.sh 开始标记")
        self.assertIsNotNone(end, "模板里没有 # <<< lib/server_kit_preflight.sh 结束标记")
        self.assertEqual(template[start.end():end.start()], PREFLIGHT_LIB.read_text(encoding="utf-8"))

    def test_install_template_placeholders(self) -> None:
        """发布流水线只填这三个占位符（版本、tar 包 sha256、tar 包地址）。"""
        template = INSTALL_TEMPLATE.read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r"@[A-Z0-9_]+@", template)), {"@VERSION@", "@TARBALL_SHA256@", "@TARBALL_URL@"})


class ManagedCommandsTests(unittest.TestCase):
    def test_moonsage_server_is_the_tenth_managed_command(self) -> None:
        """server-kit 发布、回滚、核对软链认 MANAGED_COMMANDS，install-server-kit.sh 建软链认 SCRIPTS：两份要一样，
        九个旧命令一个不少，再加 moonsage-server。"""
        managed = bash_array(SERVER_KIT, "MANAGED_COMMANDS")
        scripts = bash_array(ROOT / "install-server-kit.sh", "SCRIPTS")
        self.assertEqual(managed, scripts)
        self.assertEqual(sorted(managed), sorted(OLD_COMMANDS + ["moonsage-server"]))

    def test_moonsage_server_is_executable(self) -> None:
        entry = ROOT / "moonsage-server"
        self.assertTrue(entry.is_file())
        self.assertTrue(os.access(entry, os.X_OK))


class AgentUnitTemplateTests(unittest.TestCase):
    def test_agent_unit_reads_high_risk_writes_and_ssh_admin_from_config(self) -> None:
        """3.4：高风险写入按 management.conf 的 HIGH_RISK_WRITES 渲染；2.2：可写的 .ssh 跟着 SSH 管理用户走。"""
        agent = (ROOT / "management/systemd/server-kit-agent.service.in").read_text(encoding="utf-8")
        self.assertIn("\nEnvironment=SERVER_KIT_HIGH_RISK_WRITES=@HIGH_RISK_WRITES@\n", agent)
        self.assertIn("\nReadWritePaths=@SSH_ADMIN_SSH_DIR@ /var/lib/server-kit-agent\n", agent)
        self.assertNotIn("/root/.ssh", agent)
        self.assertNotIn("SERVER_KIT_HIGH_RISK_WRITES=0", agent)


if __name__ == "__main__":
    unittest.main()

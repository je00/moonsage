"""验证服务端能从配置取得路径和网卡名。

- 证书续期单元的 ExecStart 和别的单元一样直接指 /opt/server-kit/current/debian_file_manager.sh，不靠 /usr/local/bin 的软链。
- 服务表里 AmneziaWG 的 unit 跟着 /etc/amneziawg/manager.conf 的 AWG_IFACE 走（`printf %q` 写的，只认网卡名
  允许的字符）；文件读不到（网站进程读不了 root 600 的文件）、没这个键、值不合法时退回 awg-quick@awg0.service。
"""

from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from lib import server_kit_services as services  # noqa: E402


class CertRenewUnitTests(unittest.TestCase):
    def test_exec_start_points_at_the_installed_release(self):
        source = (REPO / "debian_file_manager.sh").read_text(encoding="utf-8")
        exec_lines = re.findall(r"^ExecStart=\S*debian_file_manager\.sh\b.*$", source, re.MULTILINE)
        self.assertEqual(exec_lines, ["ExecStart=/opt/server-kit/current/debian_file_manager.sh reconcile-public-ip --yes"])


class AwgUnitTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.conf = Path(temporary.name) / "manager.conf"

    def unit(self, text: str | None) -> str:
        if text is not None:
            self.conf.write_text(text, encoding="utf-8")
        return services.awg_unit(self.conf)

    def test_default_state_file(self):
        self.assertEqual(services.AWG_STATE_FILE, Path("/etc/amneziawg/manager.conf"))

    def test_follows_the_configured_interface(self):
        self.assertEqual(self.unit("AWG_PORT=443\nAWG_IFACE=awg-lab\nAWG_SUBNET_CIDR=10.66.0.0/22\n"),
                         "awg-quick@awg-lab.service")

    def test_falls_back_to_awg0(self):
        for name, text in (("文件不在", None), ("没有这个键", "AWG_PORT=443\n"), ("空值", "AWG_IFACE=\n"),
                           ("带空格", "AWG_IFACE=awg\\ 0\n"), ("带路径", "AWG_IFACE=../x\n"),
                           ("替换", "AWG_IFACE=$(id)\n"), ("超长", "AWG_IFACE=" + "a" * 16 + "\n")):
            with self.subTest(name):
                self.assertEqual(self.unit(text), "awg-quick@awg0.service")

    def test_service_table_uses_it(self):
        self.assertEqual(services.BY_ID["amneziawg"].unit, services.awg_unit(services.AWG_STATE_FILE))


if __name__ == "__main__":
    unittest.main()

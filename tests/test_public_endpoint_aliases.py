"""稳定公网入口换名过渡期的别名（lib/server_kit_public_endpoint.py）单元测试。"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from lib import server_kit_public_endpoint as pe

REPO = Path(__file__).resolve().parent.parent
HELPER = REPO / "lib" / "server_kit_public_endpoint.py"


def dns(table):
    return lambda name: (table.get(name, []), "" if name in table else "解析不到")


class AliasTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.config = Path(temporary.name) / "public-endpoint.json"

    def write(self, value):
        self.config.write_text(json.dumps(value), encoding="utf-8")

    def test_without_aliases_the_file_is_exactly_what_it_used_to_be(self):
        pe.atomic_write(self.config, "root.example.net")
        self.assertEqual(self.config.read_text(), '{"schema_version":1,"fqdn":"root.example.net"}\n')
        self.assertEqual(pe.load_aliases(self.config), [])

    def test_old_readers_still_see_the_fqdn(self):
        pe.atomic_write(self.config, "www.example.net", ["root.example.net"])
        self.assertEqual(pe.load(self.config, strict=True), "www.example.net")
        self.assertEqual(pe.load_aliases(self.config, strict=True), ["root.example.net"])

    def test_aliases_are_normalized_and_never_repeat_the_fqdn(self):
        self.assertEqual(pe.normalize_aliases(["Root.Example.NET.", "root.example.net", "www.example.net"],
                                              "www.example.net"), ["root.example.net"])
        for bad in ("root.example.net", [1], ["not a name"], ["203.0.113.1"],
                    [f"a{index}.example.net" for index in range(pe.MAX_ALIASES + 1)]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                pe.normalize_aliases(bad, "www.example.net")
        self.write({"schema_version": 1, "fqdn": "www.example.net", "aliases": "root.example.net"})
        with self.assertRaises(ValueError):
            pe.load_aliases(self.config, strict=True)
        self.assertEqual(pe.load_aliases(self.config), [])

    def test_renaming_keeps_the_old_name_while_it_still_points_here(self):
        pe.atomic_write(self.config, "root.example.net")
        table = {"www.example.net": ["203.0.113.10"], "root.example.net": ["203.0.113.10"]}
        with mock.patch.object(pe, "resolve_ipv4s", dns(table)):
            self.assertEqual(pe.carried_aliases(self.config, "www.example.net"), ["root.example.net"])

    def test_names_that_no_longer_point_here_are_dropped(self):
        # 原来的域名丢了、指到别处：留着它，签证书和每次续期都会失败
        pe.atomic_write(self.config, "old.example.org", ["older.example.org"])
        table = {"www.example.net": ["203.0.113.10"], "old.example.org": ["198.51.100.7"]}
        with mock.patch.object(pe, "resolve_ipv4s", dns(table)):
            self.assertEqual(pe.carried_aliases(self.config, "www.example.net"), [])

    def test_reapplying_the_same_name_drops_aliases_whose_dns_is_gone(self):
        # 客户端都换完、旧名字的 DNS 撤掉以后，同一个名字再走一次事务，别名就去掉了
        pe.atomic_write(self.config, "www.example.net", ["root.example.net"])
        table = {"www.example.net": ["203.0.113.10"]}
        with mock.patch.object(pe, "resolve_ipv4s", dns(table)):
            self.assertEqual(pe.carried_aliases(self.config, "www.example.net"), [])
        table["root.example.net"] = ["203.0.113.10"]
        with mock.patch.object(pe, "resolve_ipv4s", dns(table)):
            self.assertEqual(pe.carried_aliases(self.config, "www.example.net"), ["root.example.net"])

    def test_nothing_to_carry_from_a_missing_or_broken_file(self):
        self.assertEqual(pe.carried_aliases(self.config, "www.example.net"), [])
        self.config.write_text("{", encoding="utf-8")
        self.assertEqual(pe.carried_aliases(self.config, "www.example.net"), [])

    def run_helper(self, *args, env=None):
        return subprocess.run([sys.executable, str(HELPER), *args, "--config", str(self.config)],
                              capture_output=True, text=True, check=True, env=env)

    def test_cli_set_keep_previous_and_aliases(self):
        self.run_helper("set", "--fqdn", "root.example.net")
        # 测试模式下所有名字都解析到同一个地址
        env = {"SERVER_KIT_TESTING": "1", "SERVER_KIT_DNS_IPV4S": "203.0.113.10", "PATH": "/usr/bin:/bin"}
        result = json.loads(self.run_helper("set", "--fqdn", "www.example.net", "--keep-previous", env=env).stdout)
        self.assertEqual(result["aliases"], ["root.example.net"])
        self.assertEqual(self.run_helper("get").stdout, "www.example.net\n")
        self.assertEqual(self.run_helper("aliases").stdout, "root.example.net\n")
        # 不带 --keep-previous（以前的用法）不留别名
        self.run_helper("set", "--fqdn", "www.example.net")
        self.assertEqual(self.run_helper("aliases").stdout, "")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""虚拟网卡模式的参数只有一份：部署向导和客户端档案都从它出。"""

from __future__ import annotations

import unittest
from unittest import mock

from lib import server_kit_client_tun as tun

AWG = "10.20.0.0/24"


class ClientTunTests(unittest.TestCase):
    def test_profile_carries_the_wizard_settings_and_the_vps_address(self) -> None:
        profile = tun.profile_tun("203.0.113.45", AWG)
        self.assertEqual(profile, {
            "enable": True, "stack": "mixed", "auto-route": True, "strict-route": True,
            "auto-detect-interface": True, "dns-hijack": ["any:53"], "mtu": 1500,
            "route-exclude-address": ["192.168.0.0/16", "172.16.0.0/12", "10.20.0.0/24", "203.0.113.45/32"],
        })
        # 拿不到 VPS 公网地址（NAT 后面、取不到）时只排除局域网和 AWG 网段，不写占位
        self.assertEqual(tun.profile_tun("", AWG)["route-exclude-address"],
                         ["192.168.0.0/16", "172.16.0.0/12", "10.20.0.0/24"])
        with self.assertRaises(ValueError):
            tun.profile_tun("vps.example.com", AWG)

    def test_profile_excludes_this_vps_awg_network(self) -> None:
        """AWG 网段照这台 VPS 的 AWG_SUBNET_CIDR 排除，不是写死的 10.20.0.0/24；写成主机地址也规范成网段。"""
        self.assertEqual(tun.profile_tun("", "10.88.0.1/24")["route-exclude-address"],
                         ["192.168.0.0/16", "172.16.0.0/12", "10.88.0.0/24"])
        with self.assertRaises(ValueError):
            tun.profile_tun("", "not-a-network")

    def test_wizard_shows_the_same_settings_in_interface_words(self) -> None:
        self.assertEqual(tun.wizard_tun(), {
            "stack": "Mixed", "switches": ["全局路由", "严格路由", "自动选择出口"],
            "dns_hijack": ["any:53"], "mtu": 1500,
            "excludes": ["192.168.0.0/16", "172.16.0.0/12", "10.20.0.0/24", "VPS 公网 IP/32"],
        })
        # 向导和档案排除的是同一串，只是 VPS 地址换成占位
        self.assertEqual(tun.wizard_tun("10.88.0.0/24")["excludes"][:-1],
                         tun.profile_tun("", "10.88.0.0/24")["route-exclude-address"])

    def test_one_change_reaches_both(self) -> None:
        with mock.patch.dict(tun.TUN_SETTINGS, {"mtu": 1400, "stack": "gvisor", "strict-route": False}):
            self.assertEqual(tun.profile_tun("", AWG)["mtu"], 1400)
            self.assertEqual(tun.wizard_tun()["mtu"], 1400)
            self.assertEqual((tun.profile_tun("", AWG)["stack"], tun.wizard_tun()["stack"]), ("gvisor", "gVisor"))
            self.assertFalse(tun.profile_tun("", AWG)["strict-route"])
            self.assertEqual(tun.wizard_tun()["switches"], ["全局路由", "自动选择出口"])

    def test_profile_is_a_copy(self) -> None:
        tun.profile_tun("", AWG)["dns-hijack"].append("tcp://any:53")
        self.assertEqual(tun.TUN_SETTINGS["dns-hijack"], ["any:53"])


if __name__ == "__main__":
    unittest.main()

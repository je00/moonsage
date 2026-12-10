#!/usr/bin/env python3
"""验证云机上的端口事实和双栈防火墙规则。

新加的主机观察方法 sshd_listen_addresses()、ephemeral_port_range() 都是可选的：老的观察 adapter（只有
sockets、unit_states）照旧能用，取不到就当没有。
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from lib.server_kit_port_facts import (
    CommandObservationAdapter,
    PortFacts,
    PortFactsError,
    PortFactSources,
    main,
)

LIB = Path(__file__).resolve().parent / "lib"
GOLDEN = LIB / "render_nft_golden.nft"
PORTS_SAMPLE = LIB / "render_nft_ports.json"
ON = {"enabled": True, "active": True}
OFF = {"enabled": False, "active": False}
DHCPV6 = 'iifname "{}" ip6 saddr fe80::/10 udp sport 547 udp dport 546 counter accept'
MLD = ("ip6 saddr fe80::/10 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, "
       "mld2-listener-report } counter accept")


def render(facts: PortFacts, interface: str = "eth0", public_ipv4: str = "203.0.113.10") -> str:
    return facts.render_nft(interface, public_ipv4, "awg0", "10.20.0.1", "10.20.0.0/24")


def sock(protocol: str, address: str, port: int, process: str) -> dict[str, object]:
    return {"protocol": protocol, "address": address, "port": port, "process": process}


class Observer:
    """测试用的主机观察。sshd_listen、port_range 不给时不提供对应方法（等于老 adapter）。"""

    def __init__(self, sockets, units=None, sshd_listen=None, port_range=None) -> None:
        self._sockets = list(sockets)
        self._units = dict(units or {})
        self.unit_calls: list[list[str]] = []
        if sshd_listen is not None:
            self.sshd_listen_addresses = lambda: list(sshd_listen)
        if port_range is not None:
            self.ephemeral_port_range = lambda: port_range

    def sockets(self):
        return list(self._sockets)

    def unit_states(self, units):
        units = sorted(set(units))
        self.unit_calls.append(units)
        # 经典机器：ssh.socket 不在跑；别的单元默认在跑、开机启动
        return {unit: dict(self._units.get(unit, OFF if unit == "ssh.socket" else ON)) for unit in units}


AWG_SOCKETS = [sock("udp", "0.0.0.0", 443, "awg")]
CLASSIC_SSH = [
    sock("tcp", "10.20.0.1", 22, "sshd"),
    sock("tcp", "0.0.0.0", 62222, "sshd"),
    sock("tcp", "::", 62222, "sshd"),
]
SOCKET_SSH = [{**item, "process": "systemd"} for item in CLASSIC_SSH]
SSHD_LISTEN = [("10.20.0.1", 22), ("0.0.0.0", 62222), ("::", 62222)]
SOCKET_UNITS = {"ssh.service": OFF, "ssh.socket": ON}


class CloudFactsBase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        root = self.root
        self.sources = PortFactSources(
            security=root / "security.json", awg=root / "awg.conf", mosh=root / "mosh.conf",
            management=root / "management.conf", xray=root / "xray.json", clash_service=root / "clash.json",
            wstunnel=root / "wstunnel.json", frontdoor=root / "frontdoor.json",
        )
        self.sources.awg.write_text(
            "AWG_IFACE=awg0\nAWG_SERVER_IP=10.20.0.1\nAWG_SUBNET_CIDR=10.20.0.0/24\n"
            "AWG_PRIMARY_PORT=443\nAWG_BACKUP_PORT1=1848\n", encoding="utf-8",
        )
        self.write_security(public_bind_addresses=["0.0.0.0", "::"])

    def write_security(self, **bind: object) -> None:
        self.sources.security.write_text(json.dumps({"ssh": {
            "status": "active", "public_address": "203.0.113.10", "public_port": 62222,
            "amneziawg_address": "10.20.0.1", "amneziawg_port": 22, **bind,
        }}), encoding="utf-8")

    def collect(self, sockets, **observer: object) -> PortFacts:
        self.observer = Observer([*AWG_SOCKETS, *sockets], **observer)
        return PortFacts.collect(self.sources, self.observer)

    @staticmethod
    def by_id(facts: PortFacts) -> dict[str, dict[str, object]]:
        return {str(item["id"]): item for item in facts.listeners}


class RenderNftCloudTests(unittest.TestCase):
    """第 10 题：公网规则 IPv4、IPv6 共用一组端口，加 DHCPv6 回包和 MLD 两条。"""

    def test_render_matches_golden(self) -> None:
        self.assertEqual(render(PortFacts.load(PORTS_SAMPLE)), GOLDEN.read_text(encoding="utf-8"))

    def test_public_rules_cover_ipv6_and_dhcpv6_follows_interface(self) -> None:
        rules = render(PortFacts.load(PORTS_SAMPLE), interface="ens5")
        self.assertNotIn("meta nfproto", rules)
        for chain in ("tcp dport @public_tcp_ports", "tcp dport @temporary_public_tcp_ports",
                      "udp dport @public_udp_ports", "udp dport @temporary_public_udp_ports"):
            self.assertIn(f'        iifname "ens5" {chain} counter accept\n', rules)
        self.assertIn(f"        {DHCPV6.format('ens5')}\n", rules)
        self.assertIn(f"        {MLD}\n", rules)
        self.assertNotIn('"eth0"', rules)

    def test_private_route_source_on_nat_is_not_pinned(self) -> None:
        """NAT 云机上路由源地址是私网地址：只校验格式，不进规则。"""
        rules = render(PortFacts.load(PORTS_SAMPLE), public_ipv4="10.138.0.2")
        self.assertNotIn("10.138.0.2", rules)


class SshPublicBindTests(CloudFactsBase):
    """第 6 题：security.json 的新键 public_bind_addresses 和旧键 public_bind_address 都登记得出 ssh-public。"""

    def test_new_key_registers_both_families(self) -> None:
        facts = self.collect(CLASSIC_SSH)
        ssh_public = self.by_id(facts)["ssh-public"]
        self.assertEqual(ssh_public["bind_addresses"], ["0.0.0.0", "::"])
        self.assertTrue(ssh_public["listening"])
        self.assertNotIn(62222, {item["port"] for item in facts.unmanaged})
        self.assertFalse(facts.audit_lines()[1], facts.audit_lines()[0])
        self.assertIn(62222, facts.firewall_sets()[("public", "TCP")])

    def test_legacy_key_still_registers(self) -> None:
        self.write_security(public_bind_address="0.0.0.0")
        facts = self.collect(CLASSIC_SSH[:2])
        ssh_public = self.by_id(facts)["ssh-public"]
        self.assertEqual(ssh_public["bind_addresses"], ["0.0.0.0"])
        self.assertTrue(ssh_public["listening"])
        render(facts)


class SshSocketActivationTests(CloudFactsBase):
    """第 11 题：Ubuntu 24.04 的 ssh.socket。"""

    def test_without_security_systemd_listener_in_sshd_config_is_ssh(self) -> None:
        self.sources.security.unlink()
        facts = self.collect(
            [sock("tcp", "0.0.0.0", 22, "systemd"), sock("tcp", "::", 22, "systemd"),
             sock("tcp", "0.0.0.0", 9999, "systemd")],
            units=SOCKET_UNITS, sshd_listen=[("0.0.0.0", 22), ("::", 22)],
        )
        ssh_ports = {item["port"] for item in facts.listeners if str(item["id"]).startswith("ssh-")}
        self.assertEqual(ssh_ports, {22})
        unmanaged = {item["port"] for item in facts.unmanaged}
        self.assertNotIn(22, unmanaged)
        # systemd 名下、不在 sshd -T 里的口不是 SSH
        self.assertIn(9999, unmanaged)

    def test_without_security_sshd_process_still_counts_with_old_adapter(self) -> None:
        self.sources.security.unlink()
        facts = self.collect([sock("tcp", "0.0.0.0", 22, "sshd")])
        self.assertNotIn(22, {item["port"] for item in facts.unmanaged})

    def test_ssh_session_listener_is_not_admitted_to_the_public_set(self) -> None:
        self.sources.security.unlink()
        facts = self.collect([sock("tcp", "0.0.0.0", 22, "sshd"),
                              sock("tcp", "0.0.0.0", 8242, "sshd-session")],
                             sshd_listen=[("0.0.0.0", 22)])
        self.assertEqual(facts.firewall_sets()[("public", "TCP")], {22})
        self.assertEqual({item["port"] for item in facts.unmanaged}, {8242})

    def test_socket_active_service_inactive_counts_as_running(self) -> None:
        facts = self.collect(SOCKET_SSH, units=SOCKET_UNITS, sshd_listen=SSHD_LISTEN)
        listeners = self.by_id(facts)
        for identifier in ("ssh-public", "ssh-amneziawg"):
            item = listeners[identifier]
            self.assertEqual(item["service"], "ssh.socket", identifier)
            self.assertTrue(item["service_active"] and item["enabled"] and item["listening"], item)
        self.assertNotIn(62222, {item["port"] for item in facts.unmanaged})
        self.assertIn(62222, facts.firewall_sets()[("public", "TCP")])
        render(facts)

    def test_service_running_but_disabled_with_socket_enabled(self) -> None:
        units = {"ssh.service": {"enabled": False, "active": True}, "ssh.socket": ON}
        facts = self.collect(CLASSIC_SSH, units=units, sshd_listen=SSHD_LISTEN)
        render(facts)

    def test_ssh_socket_is_queried_in_the_same_batch(self) -> None:
        self.collect(CLASSIC_SSH, sshd_listen=SSHD_LISTEN)
        self.assertEqual(len(self.observer.unit_calls), 1)
        self.assertTrue({"ssh.service", "ssh.socket"} <= set(self.observer.unit_calls[0]))

    def test_classic_ssh_down_still_reports_missing(self) -> None:
        facts = self.collect(CLASSIC_SSH, units={"ssh.service": OFF}, sshd_listen=SSHD_LISTEN)
        self.assertEqual(self.by_id(facts)["ssh-public"]["service"], "ssh.service")
        with self.assertRaisesRegex(PortFactsError, "ssh-public"):
            render(facts)


SYSTEM_SOCKETS = [
    sock("udp", "127.0.0.53%lo", 53, "systemd-resolve"),
    sock("tcp", "127.0.0.53%lo", 53, "systemd-resolve"),
    sock("udp", "127.0.0.54", 53, "systemd-resolve"),
    sock("tcp", "127.0.0.54", 53, "systemd-resolve"),
    sock("udp", "0.0.0.0", 5353, "systemd-resolve"),
    sock("udp", "::", 5353, "systemd-resolve"),
    sock("tcp", "0.0.0.0", 5355, "systemd-resolve"),
    sock("udp", "0.0.0.0", 5355, "systemd-resolve"),
    sock("udp", "10.138.0.2%eth0", 68, "systemd-network"),
    sock("udp", "fe80::4001:aff:fe8a:2%eth0", 546, "systemd-network"),
    sock("udp", "0.0.0.0", 68, "dhclient"),
    sock("udp", "0.0.0.0", 68, "dhcpcd"),
    sock("udp", "::", 546, "NetworkManager"),
    sock("udp", "0.0.0.0", 44030, "systemd-timesyn"),
    sock("udp", "10.20.0.1", 51000, "python3"),
]
SYSTEM_PORTS = {53, 5353, 5355, 68, 546, 44030, 51000}


class SystemListenerAuditTests(CloudFactsBase):
    """第 17 题：系统自带监听和临时 UDP 口只列提示、不判失败、不放行。"""

    def collect_with(self, *extra: dict[str, object], port_range=(32768, 60999)) -> PortFacts:
        return self.collect([*CLASSIC_SSH, *extra], port_range=port_range)

    def test_system_listeners_pass_audit_and_stay_closed(self) -> None:
        facts = self.collect_with(*SYSTEM_SOCKETS)
        lines, failed = facts.audit_lines()
        self.assertFalse(failed, lines)
        for item in SYSTEM_SOCKETS:
            endpoint = f'{item["protocol"]}/{item["address"]}:{item["port"]} 进程={item["process"]}'
            matching = [line for line in lines if line.endswith(endpoint)]
            self.assertEqual(len(matching), 1, (item, lines))
            self.assertTrue(matching[0].startswith("提示："), matching[0])
            if item["port"] in {5353, 5355, 68, 546}:
                self.assertIn("系统自带监听", matching[0])
        for key, ports in facts.firewall_sets().items():
            self.assertFalse(ports & SYSTEM_PORTS, (key, ports))
        exposure = {(item["protocol"], item["address"]): item["exposure"] for item in facts.unmanaged}
        self.assertEqual(exposure[("udp", "127.0.0.53%lo")], "loopback")
        self.assertEqual(exposure[("tcp", "127.0.0.54")], "loopback")

    def test_unknown_process_still_fails(self) -> None:
        facts = self.collect_with(*SYSTEM_SOCKETS, sock("tcp", "0.0.0.0", 8080, "nginx"))
        lines, failed = facts.audit_lines()
        self.assertTrue(failed)
        self.assertIn("警告：未托管监听 tcp/0.0.0.0:8080 进程=nginx", lines)

    def test_table_matches_process_protocol_and_port(self) -> None:
        for item in (
            sock("udp", "0.0.0.0", 5353, "evil"),
            sock("tcp", "0.0.0.0", 5353, "systemd-resolve"),
            sock("udp", "0.0.0.0", 68, "python3"),
            sock("tcp", "0.0.0.0", 44030, "python3"),
            sock("udp", "0.0.0.0", 20000, "systemd-timesyn"),
        ):
            with self.subTest(item=item):
                self.assertTrue(self.collect_with(item).audit_lines()[1])

    def test_ephemeral_udp_needs_known_range(self) -> None:
        facts = self.collect([*CLASSIC_SSH, sock("udp", "0.0.0.0", 44030, "systemd-timesyn")])
        self.assertTrue(facts.audit_lines()[1])

    def test_whole_loopback_range_and_scope_suffix(self) -> None:
        facts = self.collect_with(sock("tcp", "127.1.2.3", 8000, "dev"), sock("tcp", "::1", 8001, "dev"))
        self.assertFalse(facts.audit_lines()[1], facts.audit_lines()[0])
        self.assertEqual({item["exposure"] for item in facts.unmanaged}, {"loopback"})


@unittest.skipIf(os.name == "nt", "替身是 sh 脚本")
class CommandAdapterCloudTests(unittest.TestCase):
    """CommandObservationAdapter 的 sshd_bin、port_range_path 和 collect 的 --sshd、--ip-local-port-range。"""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def script(self, name: str, body: str) -> Path:
        path = self.root / name
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        path.chmod(0o755)
        return path

    def test_sshd_listen_addresses_and_port_range(self) -> None:
        sshd = self.script("sshd", "printf 'port 22\\nlistenaddress [::]:22\\nlistenaddress 0.0.0.0:2222\\n"
                                   "listenaddress 10.20.0.1:22\\npasswordauthentication no\\n'\n")
        port_range = self.root / "ip_local_port_range"
        port_range.write_text("32768\t60999\n", encoding="utf-8")
        adapter = CommandObservationAdapter(
            str(self.root / "ss"), str(self.root / "systemctl"), sshd_bin=str(sshd), port_range_path=str(port_range),
        )
        self.assertEqual(adapter.sshd_listen_addresses(), [("::", 22), ("0.0.0.0", 2222), ("10.20.0.1", 22)])
        self.assertEqual(adapter.ephemeral_port_range(), (32768, 60999))
        missing = CommandObservationAdapter(
            str(self.root / "ss"), str(self.root / "systemctl"),
            sshd_bin=str(self.root / "no-sshd"), port_range_path=str(self.root / "no-range"),
        )
        self.assertEqual(missing.sshd_listen_addresses(), [])
        self.assertIsNone(missing.ephemeral_port_range())

    def test_collect_command_line_uses_sshd_and_port_range(self) -> None:
        ss = self.script("ss", "printf '%s\\n' "
                               "'tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"systemd\",pid=1,fd=50))' "
                               "'udp UNCONN 0 0 0.0.0.0:44030 0.0.0.0:* users:((\"systemd-timesyn\",pid=500,fd=12))'\n")
        systemctl = self.script("systemctl", 'for unit in "$@"; do case "$unit" in show|--*) ;; *) '
                                             "printf 'Id=%s\\nLoadState=loaded\\nActiveState=active\\n"
                                             "UnitFileState=enabled\\n\\n' \"$unit\" ;; esac; done\n")
        sshd = self.script("sshd", "printf 'listenaddress 0.0.0.0:22\\n'\n")
        port_range = self.root / "ip_local_port_range"
        port_range.write_text("32768\t60999\n", encoding="utf-8")
        output = self.root / "ports.json"
        missing = str(self.root / "missing")
        code = main([
            "collect", "--output", str(output), "--security", missing, "--awg", missing, "--mosh", missing,
            "--management", missing, "--ss", str(ss), "--systemctl", str(systemctl), "--sshd", str(sshd),
            "--ip-local-port-range", str(port_range), "--wstunnel", missing, "--frontdoor", missing,
        ])
        self.assertEqual(code, 0)
        facts = PortFacts.load(output)
        self.assertNotIn(22, {item["port"] for item in facts.unmanaged})
        self.assertFalse(facts.audit_lines()[1], facts.audit_lines()[0])


if __name__ == "__main__":
    unittest.main()

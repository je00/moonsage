"""三层部署合同，使用临时配置与模拟的主机和 DNS API。"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lib import server_kit_client_direct as direct
from lib import server_kit_duckdns as ddns
from lib import server_kit_frontdoor as frontdoor
from lib import server_kit_managed_ports as managed_ports
from lib import server_kit_port_facts as ports


class ObservedHost:
    def __init__(self, sockets, ssh_address="0.0.0.0"):
        self._sockets = sockets
        self._ssh_address = ssh_address

    def sockets(self):
        return [{"protocol": protocol, "address": address[0] if address else self._ssh_address if process == "sshd" else "0.0.0.0",
                 "port": port, "process": process}
                for protocol, port, process, *address in self._sockets]

    def unit_states(self, units):
        return {unit: {"enabled": True, "active": True} for unit in units}


class TieredFirewallTests(unittest.TestCase):
    def test_only_enabled_modules_are_required(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sources = ports.PortFactSources(**{name: root / name for name in ports.PortFactSources.__annotations__})
            sources.awg.write_text("AWG_IFACE=awg0\nAWG_SERVER_IP=100.77.0.1\nAWG_SUBNET_CIDR=100.77.0.0/24\n"
                                   "AWG_PRIMARY_PORT=51820\nAWG_BACKUP_PORT1=1848\n")
            current = [("tcp", 22, "sshd"), ("udp", 51820, "awg"), ("tcp", 80, "other")]
            def render(extra=(), ssh_address="0.0.0.0"):
                facts = ports.PortFacts.collect(sources, ObservedHost([*current, *extra], ssh_address))
                return facts.firewall_sets(), facts.render_nft("eth0", "203.0.113.8", "awg0", "100.77.0.1", "100.77.0.0/24")

            sets, rule = render()
            self.assertIn("100.77.0.0/24", rule)
            self.assertEqual(sets["public", "TCP"], {22})
            self.assertEqual(sets["public", "UDP"], {1848, 51820})
            with self.assertRaisesRegex(ports.PortFactsError, "ssh-public"):
                render(ssh_address="2001:db8::8")
            sets, rule = render([("tcp", 2222, "sshd", "2001:db8::8"), ("tcp", 2222, "other")])
            self.assertEqual(sets["public", "TCP"], {22})
            self.assertNotIn("2222", rule)
            sources.clash_service.write_text('{"port":8444,"publication_mode":"offline"}')
            self.assertEqual(render()[0]["public", "TCP"], {22})
            sources.clash_service.write_text('{"port":8444,"publication_mode":"domain"}')
            with self.assertRaises(ports.PortFactsError):
                render()
            current.append(("tcp", 8444, "python3"))
            self.assertEqual(render()[0]["public", "TCP"], {22, 8444})
            sources.xray.write_text(json.dumps({"inbounds": [{
                "listen": "0.0.0.0", "port": 443, "protocol": "vless",
                "streamSettings": {"network": "tcp", "realitySettings": {"target": "origin.example.com:443"}},
            }]}))
            with self.assertRaises(ports.PortFactsError):
                render()
            self.assertEqual(render([("tcp", 443, "xray")])[0]["public", "TCP"], {22, 443, 8444})

    def test_file_port_rejects_platform_reservations(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            service = root / "file.json"
            service.write_text('{"port":8444,"publication_mode":"domain"}')
            overview = managed_ports.build_overview(root / "awg", service, root / "ports")
            for port in (80, 443, 32117):
                with self.subTest(port=port), self.assertRaises(managed_ports.ManagedPortError):
                    managed_ports.build_plan(overview, "clash", port)


class ConfigurableServiceTests(unittest.TestCase):
    def test_stun_domains_and_addresses_are_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "direct.json"
            source = ["stun.example.net:3478", "8.8.4.4:5349"]
            path.write_text(json.dumps({"stun": source}))
            self.assertEqual(direct.load_stun(path), source)

    def test_frontdoor_custom_site_cannot_consume_protected_routes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            site = root / "custom"
            site.mkdir()
            config = {"enabled": True, "fqdn": "door.example.net"}
            paths = frontdoor.Paths(clash_service=root / "file.json", wstunnel=root / "wstunnel.json")
            paths.clash_service.write_text('{"port":8444}')
            for settings, directive in (({"site_root": str(site)}, f'root "{site}";'),
                                        ({"site_upstream": "https://origin.example.net"}, "proxy_pass https://origin.example.net/;")):
                with self.subTest(settings=settings):
                    nginx = frontdoor.render_site(frontdoor.normalize_config({**config, **settings}), paths)
                    self.assertIn(directive, nginx)
                    self.assertIn("proxy_pass https://127.0.0.1:8444;", nginx)
            with self.assertRaises(frontdoor.FrontdoorError):
                frontdoor.normalize_config({**config, "site_upstream": "https://origin.example.net; include /etc/nginx/x"})

    def test_cloudflare_updates_only_the_exact_unproxied_a_record(self):
        zone_id, record_id = "a" * 32, "b" * 32
        config = {"fqdn": "gateway.example.net", "zone_id": zone_id, "token": "generated" * 4}
        record = {"id": record_id, "type": "A", "name": config["fqdn"], "content": "8.8.8.8", "proxied": False}
        with patch.object(ddns, "cloudflare_request", create=True, side_effect=[[record], {**record, "content": "8.8.4.4"}]) as api:
            ddns.cloudflare_api_update(config, "8.8.4.4")
            self.assertEqual(api.call_args.args[:2], ("PATCH", f"/zones/{zone_id}/dns_records/{record_id}"))
            self.assertEqual(api.call_args.args[-1], {"content": "8.8.4.4"})
        with patch.object(ddns, "cloudflare_request", create=True, return_value=[{**record, "proxied": True}]) as api:
            with self.assertRaises(ddns.DuckDnsError):
                ddns.cloudflare_api_update(config, "8.8.4.4")
            self.assertEqual(api.call_count, 1)

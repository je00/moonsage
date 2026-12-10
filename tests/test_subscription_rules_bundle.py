#!/usr/bin/env python3
"""Private exceptions must preserve infrastructure and DNS egress invariants."""

import base64
import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ruamel.yaml import YAML
except ImportError:
    YAML = None

if YAML is not None:
    from lib.clash_bundle import (
        apply_legacy_stash_compat, apply_subscription_rules,
        configure_vps_resource_downloads, prepend_rules,
    )
from lib.server_kit_subscription_rules import SubscriptionRulesError, normalize_config


@unittest.skipUnless(YAML is not None, "ruamel.yaml unavailable")
class SubscriptionRulesBundleTests(unittest.TestCase):
    def profile(self):
        return {
            "proxies": [{
                "name": "ENDPOINT.MID.443", "type": "vless", "port": 443,
                "server": "entry.example.net", "uuid": "test-mid-identity",
            }],
            "proxy-groups": [
                {"name": "PROXY", "type": "select", "proxies": ["MID"]},
                {"name": "MID", "type": "select", "proxies": ["ENDPOINT.MID.443"]},
            ],
            "rule-providers": {"rules": {"type": "http", "url": "https://cdn.example.net/rules"}},
            "dns": {
                "respect-rules": True, "follow-rule": True,
                "nameserver": ["https://8.8.8.8/dns-query#PROXY", "https://1.0.0.1/dns-query#PROXY"],
                "direct-nameserver": ["https://223.5.5.5/dns-query"],
                "nameserver-policy": {"geosite:cn": ["https://223.5.5.5/dns-query"]},
            },
            "rules": ["DOMAIN,entry.example.net,DIRECT", "DOMAIN,existing.example.cn,DIRECT", "MATCH,PROXY"],
        }

    def state(self, route="DIRECT", server="https://223.5.5.5/dns-query"):
        return {"version": 1, "direct_rules": [{"match": "suffix", "value": "business.example"}], "dns_rules": [{
            "match": "suffix", "value": "business.example", "servers": [server], "route": route,
        }]}

    def apply(self, config, state, **kwargs):
        apply_subscription_rules(config, state, protected_networks=["10.20.0.0/24"], **kwargs)

    def test_custom_rules_preserve_normal_dns_and_protected_priority(self):
        config = self.profile()
        before = copy.deepcopy(config)
        self.apply(config, self.state())
        configure_vps_resource_downloads(config)
        prepend_rules(config, ["IP-CIDR,10.20.0.0/24,PRIVATE-phone,no-resolve"])
        self.assertEqual(config["dns"]["nameserver"], before["dns"]["nameserver"])
        self.assertEqual(config["dns"]["nameserver-policy"]["geosite:cn"], before["dns"]["nameserver-policy"]["geosite:cn"])
        self.assertEqual(config["dns"]["nameserver-policy"]["+.business.example"], ["https://223.5.5.5/dns-query#DIRECT"])
        self.assertTrue(config["dns"]["direct-nameserver-follow-policy"])
        self.assertIn("DOMAIN,existing.example.cn,DIRECT", config["rules"])
        custom_index = config["rules"].index("DOMAIN-SUFFIX,business.example,DIRECT")
        for rule in ("IP-CIDR,10.20.0.0/24,PRIVATE-phone,no-resolve", "DOMAIN,entry.example.net,DIRECT", "DOMAIN,cdn.example.net,MID", "IP-CIDR,1.1.1.1/32,MID,no-resolve"):
            self.assertLess(config["rules"].index(rule), custom_index)

    def test_proxy_dns_remains_selected_exit_in_legacy_stash(self):
        config = self.profile()
        self.apply(config, self.state("PROXY", "https://9.9.9.9/dns-query"))
        configure_vps_resource_downloads(config)
        apply_legacy_stash_compat(config, "entry.example.net")
        self.assertEqual(config["dns"]["nameserver-policy"]["+.business.example"], "https://9.9.9.9/dns-query")
        self.assertIn("IP-CIDR,9.9.9.9/32,PROXY,no-resolve", config["rules"])
        self.assertNotIn("direct-nameserver-follow-policy", config["dns"])
        self.assertEqual(config["dns"]["nameserver"], ["https://8.8.8.8/dns-query", "https://1.0.0.1/dns-query"])
        self.assertTrue(config["dns"]["follow-rule"])

    def test_explicit_mid_dns_shares_resource_resolver_without_changing_general_egress(self):
        for legacy in (False, True):
            for server in ("https://1.1.1.1/dns-query", "https://9.9.9.9/dns-query", "https://[2620:fe::fe]/dns-query"):
                with self.subTest(legacy=legacy, server=server):
                    config = self.profile()
                    state = self.state("MID", server)
                    before_dns = copy.deepcopy(config["dns"]["nameserver"])
                    before_proxies = copy.deepcopy(config["proxies"])
                    self.apply(config, state)
                    configure_vps_resource_downloads(config, subscription_rules=state)
                    once = copy.deepcopy(config)
                    self.apply(config, state)
                    configure_vps_resource_downloads(config, subscription_rules=state)
                    self.assertEqual(config, once)
                    self.assertEqual(config["dns"]["nameserver"], before_dns)
                    self.assertEqual(config["proxies"], before_proxies)
                    self.assertEqual(config["dns"]["nameserver-policy"]["cdn.example.net"], ["https://1.1.1.1/dns-query#MID"])
                    if legacy:
                        apply_legacy_stash_compat(config, "entry.example.net")
                    expected = server if legacy else [server + "#MID"]
                    self.assertEqual(config["dns"]["nameserver-policy"]["+.business.example"], expected)
                    self.assertIn("IP-CIDR,1.1.1.1/32,MID,no-resolve", config["rules"])
                    address = "2620:fe::fe" if "[" in server else server.split("/")[2]
                    family, mask = ("IP-CIDR6", 128) if ":" in address else ("IP-CIDR", 32)
                    self.assertIn(f"{family},{address}/{mask},MID,no-resolve", config["rules"])
                    self.assertIn("DOMAIN,entry.example.net,DIRECT", config["rules"])

    def test_mid_requires_independent_entry_even_without_resource_providers(self):
        for invalid in ("missing-group", "missing-node", "chain", "use", "shared-id", "entry-dns", "bootstrap-dns", "entry-ip"):
            with self.subTest(invalid=invalid):
                config = self.profile()
                del config["rule-providers"]
                if invalid == "missing-group":
                    config["proxy-groups"] = config["proxy-groups"][:1]
                elif invalid == "missing-node":
                    config["proxies"] = [node for node in config["proxies"] if node["name"] != "ENDPOINT.MID.443"]
                elif invalid == "chain":
                    config["proxies"][0]["dialer-proxy"] = "PROXY"
                elif invalid == "use":
                    config["proxy-groups"][1]["use"] = ["airport"]
                elif invalid == "shared-id":
                    config["proxies"].append({"name": "EXIT.Primary", "uuid": "test-mid-identity"})
                elif invalid == "entry-dns":
                    config["dns"]["nameserver-policy"]["entry.example.net"] = ["https://9.9.9.9/dns-query#MID"]
                elif invalid == "bootstrap-dns":
                    config["dns"]["proxy-server-nameserver"] = ["https://9.9.9.9/dns-query#MID"]
                else:
                    for node in config["proxies"]:
                        node["server"] = "9.9.9.9"
                before = copy.deepcopy(config)
                with self.assertRaises(SubscriptionRulesError):
                    self.apply(config, self.state("MID", "https://9.9.9.9/dns-query"))
                self.assertEqual(config, before)
        config = self.profile()
        del config["rule-providers"]
        state = self.state("MID", "https://9.9.9.9/dns-query")
        self.apply(config, state)
        configure_vps_resource_downloads(config, subscription_rules=state)
        self.assertEqual(config["dns"]["nameserver-policy"]["entry.example.net"], [
            "https://223.5.5.5/dns-query#DIRECT", "https://1.12.12.12/dns-query#DIRECT",
        ])
        self.assertIn("IP-CIDR,9.9.9.9/32,MID,no-resolve", config["rules"])

    def test_explicit_mid_does_not_authorize_other_resource_resolver_uses(self):
        state = self.state("MID", "https://1.1.1.1/dns-query")
        for invalid in ("missing-approval", "other-domain", "other-path", "other-route", "global", "fallback", "default", "entry"):
            with self.subTest(invalid=invalid):
                config = self.profile()
                self.apply(config, state)
                if invalid == "other-domain":
                    config["dns"]["nameserver-policy"]["other.example"] = ["https://1.1.1.1/dns-query#MID"]
                elif invalid == "other-path":
                    config["dns"]["nameserver-policy"]["+.business.example"] = ["https://1.1.1.1/other#MID"]
                elif invalid == "other-route":
                    config["dns"]["nameserver-policy"]["+.business.example"] = ["https://1.1.1.1/dns-query#PROXY"]
                elif invalid in ("global", "fallback", "default"):
                    field = {"global": "nameserver", "fallback": "fallback", "default": "default-nameserver"}[invalid]
                    config["dns"][field] = ["https://1.1.1.1/dns-query#MID"]
                elif invalid == "entry":
                    config["dns"]["proxy-server-nameserver"] = ["https://1.1.1.1/dns-query#MID"]
                before = copy.deepcopy(config)
                with self.assertRaises(SystemExit):
                    configure_vps_resource_downloads(config, subscription_rules=None if invalid == "missing-approval" else state)
                self.assertEqual(config, before)

    def test_mid_still_rejects_protected_domains_and_cross_path_ip_conflicts(self):
        for invalid in ("entry-domain", "resource-domain", "existing-proxy", "existing-direct", "direct-cidr"):
            with self.subTest(invalid=invalid):
                config = self.profile()
                state = self.state("MID", "https://9.9.9.9/dns-query")
                if invalid.endswith("domain"):
                    state["dns_rules"][0].update(match="exact", value="entry.example.net" if invalid == "entry-domain" else "cdn.example.net")
                elif invalid == "existing-proxy":
                    config["dns"]["nameserver-policy"]["other.example"] = ["https://9.9.9.9/dns-query#PROXY"]
                elif invalid == "existing-direct":
                    config["rules"].insert(0, "IP-CIDR,9.9.9.0/24,DIRECT,no-resolve")
                else:
                    state["direct_rules"].append({"match": "cidr", "value": "9.9.9.0/24"})
                before = copy.deepcopy(config)
                with self.assertRaises(SubscriptionRulesError):
                    self.apply(config, state)
                self.assertEqual(config, before)

    def test_direct_rules_follow_leading_rejects_without_reordering_template(self):
        config = self.profile()
        original = [
            "DOMAIN,entry.example.net,DIRECT",
            "RULE-SET,reject,REJECT",
            "IP-CIDR,203.0.113.64/26,REJECT,no-resolve",
            "DOMAIN,blocked.example,REJECT-DROP",
            "RULE-SET,private,DIRECT",
            "RULE-SET,lancidr,DIRECT",
            "GEOIP,LAN,DIRECT",
            "NETWORK,udp,PROXY",
            "NETWORK,udp,REJECT",
            "DOMAIN,existing.example.cn,DIRECT",
            "MATCH,PROXY",
        ]
        config["rules"] = original.copy()
        state = self.state()
        state["direct_rules"].append({"match": "cidr", "value": "192.168.50.0/24"})
        self.apply(config, state)
        required_dns = "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve"
        direct = "DOMAIN-SUFFIX,business.example,DIRECT"
        direct_cidr = "IP-CIDR,192.168.50.0/24,DIRECT,no-resolve"
        generated_rules = {required_dns, direct, direct_cidr}
        self.assertEqual([rule for rule in config["rules"] if rule not in generated_rules], original)
        self.assertLess(config["rules"].index(required_dns), config["rules"].index("RULE-SET,reject,REJECT"))
        self.assertLess(config["rules"].index("DOMAIN,blocked.example,REJECT-DROP"), config["rules"].index(direct))
        self.assertLess(config["rules"].index(direct_cidr), config["rules"].index("RULE-SET,private,DIRECT"))
        self.assertLess(config["rules"].index(direct_cidr), config["rules"].index("NETWORK,udp,PROXY"))
        once = copy.deepcopy(config)
        self.apply(config, state)
        self.assertEqual(config, once)

    def test_reject_rules_follow_leading_rejects_and_precede_direct_rules(self):
        original = [
            "DOMAIN,entry.example.net,DIRECT",
            "RULE-SET,reject,REJECT",
            "DOMAIN,blocked.example,REJECT-DROP",
            "RULE-SET,private,DIRECT",
            "GEOIP,LAN,DIRECT",
            "NETWORK,udp,PROXY",
            "NETWORK,udp,REJECT",
            "MATCH,PROXY",
        ]
        reject_domain = "DOMAIN-SUFFIX,telemetry.example,REJECT"
        reject_exact = "DOMAIN,events.example.org,REJECT"
        reject_cidr = "IP-CIDR,203.0.113.99/32,REJECT,no-resolve"
        direct = "DOMAIN-SUFFIX,business.example,DIRECT"
        reject_rules = [
            {"match": "suffix", "value": "telemetry.example"},
            {"match": "exact", "value": "events.example.org"},
            {"match": "cidr", "value": "203.0.113.99"},
        ]
        for with_direct in (True, False):
            with self.subTest(with_direct=with_direct):
                config = self.profile()
                config["rules"] = original.copy()
                state = self.state() if with_direct else normalize_config({})
                state["reject_rules"] = copy.deepcopy(reject_rules)
                self.apply(config, state)
                rules = config["rules"]
                generated = {reject_domain, reject_exact, reject_cidr, direct, "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve"}
                self.assertEqual([rule for rule in rules if rule not in generated], original)
                self.assertEqual(rules.index(reject_domain) + 1, rules.index(reject_exact))
                self.assertEqual(rules.index(reject_exact) + 1, rules.index(reject_cidr))
                self.assertLess(rules.index("DOMAIN,blocked.example,REJECT-DROP"), rules.index(reject_domain))
                self.assertLess(rules.index(reject_cidr), rules.index("RULE-SET,private,DIRECT"))
                if with_direct:
                    self.assertLess(rules.index(reject_cidr), rules.index(direct))
                else:
                    self.assertNotIn(direct, rules)
                once = copy.deepcopy(config)
                self.apply(config, state)
                self.assertEqual(config, once)

    def test_reject_rules_cannot_cut_off_protected_paths(self):
        for match, value in (
            ("exact", "entry.example.net"), ("suffix", "example.net"), ("exact", "cdn.example.net"),
            ("exact", "nas.internal.example"), ("exact", "airport.example.org"),
            ("cidr", "10.20.0.0/16"), ("cidr", "10.20.0.2"), ("cidr", "8.8.8.0/24"),
            ("cidr", "1.1.1.1"), ("cidr", "223.5.5.5"),
        ):
            with self.subTest(match=match, value=value):
                config = self.profile()
                before = copy.deepcopy(config)
                state = normalize_config({"reject_rules": [{"match": match, "value": value}]})
                with self.assertRaises(SubscriptionRulesError):
                    self.apply(config, state, protected_hosts={"*.internal.example": "10.20.0.2"},
                               catalog={"airports": [{"enabled": True, "bootstrap_dns": {"domains": ["airport.example.org"]}}]})
                self.assertEqual(config, before)

    def test_matching_legacy_direct_duplicates_are_deduplicated_after_reject(self):
        config = self.profile()
        direct = "DOMAIN-SUFFIX,business.example,DIRECT"
        original_noncustom = [
            "DOMAIN,entry.example.net,DIRECT", "RULE-SET,reject,REJECT",
            "GEOIP,LAN,DIRECT", "NETWORK,udp,PROXY", "NETWORK,udp,REJECT", "MATCH,PROXY",
        ]
        config["rules"] = original_noncustom[:2] + [direct] + original_noncustom[2:-1] + [direct, "MATCH,PROXY"]
        state = self.state()
        state["dns_rules"] = []
        self.apply(config, state)
        self.assertEqual(config["rules"].count(direct), 1)
        self.assertEqual([rule for rule in config["rules"] if rule != direct], original_noncustom)
        self.assertLess(config["rules"].index("RULE-SET,reject,REJECT"), config["rules"].index(direct))
        self.assertLess(config["rules"].index(direct), config["rules"].index("GEOIP,LAN,DIRECT"))

    def test_private_numeric_and_ipv6_resolvers_get_explicit_routes(self):
        for server, route, expected in (
            ("192.168.50.1", "DIRECT", "IP-CIDR,192.168.50.1/32,DIRECT,no-resolve"),
            ("fd42:50::1", "DIRECT", "IP-CIDR6,fd42:50::1/128,DIRECT,no-resolve"),
            ("https://[2620:fe::fe]/dns-query", "PROXY", "IP-CIDR6,2620:fe::fe/128,PROXY,no-resolve"),
        ):
            with self.subTest(server=server):
                config = self.profile()
                self.apply(config, self.state(route, server))
                self.assertIn(expected, config["rules"])
                if server == "fd42:50::1":
                    self.assertEqual(config["dns"]["nameserver-policy"]["+.business.example"], ["udp://[fd42:50::1]:53#DIRECT"])
                    apply_legacy_stash_compat(config, "entry.example.net")
                    self.assertEqual(config["dns"]["nameserver-policy"]["+.business.example"], "udp://[fd42:50::1]:53")

    def test_protected_scopes_fail_before_any_mutation(self):
        for kind, match, value in (
            ("dns_rules", "exact", "entry.example.net"),
            ("dns_rules", "suffix", "example.net"),
            ("direct_rules", "exact", "cdn.example.net"),
            ("direct_rules", "suffix", "example.net"),
            ("direct_rules", "cidr", "10.0.0.0/8"),
            ("direct_rules", "cidr", "8.8.8.0/24"),
            ("direct_rules", "cidr", "1.1.1.0/24"),
            ("direct_rules", "cidr", "10.20.0.2"),
            ("direct_rules", "cidr", "8.8.8.8"),
            ("direct_rules", "cidr", "1.1.1.1"),
        ):
            with self.subTest(kind=kind, value=value):
                config = self.profile()
                before = copy.deepcopy(config)
                state = self.state()
                state[kind][0].update(match=match, value=value)
                with self.assertRaises(SubscriptionRulesError):
                    self.apply(config, state)
                self.assertEqual(config, before)

    def test_single_ip_direct_rules_keep_entry_protection_and_host_only_routes(self):
        for address in ("203.0.113.12", "2001:db8:50::12"):
            with self.subTest(address=address):
                config = self.profile()
                state = {"version": 1, "direct_rules": [{"match": "cidr", "value": address}], "dns_rules": []}
                before = copy.deepcopy(config)
                with self.assertRaises(SubscriptionRulesError):
                    self.apply(config, state, protected_endpoints=[address])
                self.assertEqual(config, before)
                self.apply(config, state)
                family, prefix = ("IP-CIDR6", 128) if ":" in address else ("IP-CIDR", 32)
                self.assertIn(f"{family},{address}/{prefix},DIRECT,no-resolve", config["rules"])
                self.assertEqual(config["dns"], before["dns"])

    def test_hosts_wildcards_and_airport_bootstrap_are_protected(self):
        for domain in ("nas.internal.example", "airport.example.org"):
            for kind in ("direct_rules", "dns_rules"):
                with self.subTest(domain=domain, kind=kind):
                    config = self.profile()
                    before = copy.deepcopy(config)
                    state = self.state()
                    state[kind][0].update(match="exact", value=domain)
                    with self.assertRaises(SubscriptionRulesError):
                        self.apply(config, state, protected_hosts={"*.internal.example": "10.20.0.2"}, catalog={"airports": [{"enabled": True, "bootstrap_dns": {"domains": ["airport.example.org"]}}]})
                    self.assertEqual(config, before)

    def test_custom_dns_cannot_change_existing_resolver_role(self):
        for change in ("other-policy", "other-route", "entry-ip", "inner-ip", "direct-overlap"):
            with self.subTest(change=change):
                config = self.profile()
                state = self.state("DIRECT", "https://9.9.9.9/dns-query")
                if change == "other-policy":
                    config["dns"]["nameserver-policy"]["old.example"] = ["https://9.9.9.9/dns-query#PROXY"]
                elif change == "other-route":
                    config["rules"].insert(0, "IP-CIDR,9.9.9.0/24,PROXY,no-resolve")
                elif change == "entry-ip":
                    config["proxies"][0]["server"] = "9.9.9.9"
                elif change == "inner-ip":
                    state["dns_rules"][0]["servers"] = ["10.20.0.1"]
                else:
                    state = self.state("PROXY", "https://9.9.9.9/dns-query")
                    state["direct_rules"] = [{"match": "cidr", "value": "9.9.9.0/24"}]
                before = copy.deepcopy(config)
                with self.assertRaises(SubscriptionRulesError):
                    self.apply(config, state)
                self.assertEqual(config, before)

    def test_named_legacy_resolvers_cannot_be_captured_by_a_direct_exception(self):
        config = self.profile()
        config["dns"]["nameserver"].append("https://resolver.dns.example/dns-query#PROXY")
        before = copy.deepcopy(config)
        state = self.state()
        state["direct_rules"][0]["value"] = "dns.example"
        with self.assertRaises(SubscriptionRulesError):
            self.apply(config, state)
        self.assertEqual(config, before)

    def test_existing_and_overlapping_dns_policy_conflicts_fail_closed(self):
        for key in ("+.business.example", "api.business.example"):
            config = self.profile()
            config["dns"]["nameserver-policy"][key] = ["https://8.8.8.8/dns-query#PROXY"]
            before = copy.deepcopy(config)
            with self.assertRaises(SubscriptionRulesError):
                self.apply(config, self.state())
            self.assertEqual(config, before)
        state = self.state()
        state["dns_rules"].append({"match": "exact", "value": "api.business.example", "servers": ["https://9.9.9.9/dns-query"], "route": "PROXY"})
        with self.assertRaises(SubscriptionRulesError):
            self.apply(self.profile(), state)

    def test_round_trip_layout_and_repeated_projection(self):
        yaml = YAML()
        source = "dns:\n  nameserver: ['https://8.8.8.8/dns-query#PROXY']\n  nameserver-policy:\n    # Keep this user's annotation\n    'geosite:cn': ['https://223.5.5.5/dns-query']\nrules:\n  # Business routes below\n  - MATCH,PROXY\n"
        config = yaml.load(source)
        self.apply(config, self.state())
        once = copy.deepcopy(config)
        self.apply(config, self.state())
        self.assertEqual(config, once)
        stream = io.StringIO()
        yaml.dump(config, stream)
        rendered = stream.getvalue()
        self.assertIn("Keep this user's annotation", rendered)
        self.assertIn("Business routes below", rendered)
        self.assertEqual(yaml.load(rendered), config)

    def test_explicit_empty_without_public_default_is_exact_no_op(self):
        config = self.profile()
        before = copy.deepcopy(config)
        self.apply(config, normalize_config({}))
        self.assertEqual(config, before)

    def test_site_routes_keep_protection_and_reject_ahead_of_node_overrides(self):
        original = self.profile()
        original["rules"].insert(0, "DOMAIN,blocked.example.com,REJECT")
        state = {
            "direct_rules": [{"match": "suffix", "value": "example.com"}],
            "reject_rules": [{"match": "exact", "value": "blocked.example.com"}],
            "route_rules": [
                {"match": "suffix", "value": "example.com", "route": "DIRECT", "nodes": []},
                {"match": "exact", "value": "app.example.com", "route": "MID", "nodes": ["workstation"]},
                {"match": "exact", "value": "api.example.com", "route": "PROXY", "nodes": ["workstation"]},
            ],
        }
        config = copy.deepcopy(original)
        self.apply(config, state, node_name="workstation")
        configure_vps_resource_downloads(config, subscription_rules=state, node_name="workstation")
        expected_order = ["DOMAIN,entry.example.net,DIRECT", "DOMAIN,blocked.example.com,REJECT",
                          "DOMAIN,app.example.com,MID", "DOMAIN,api.example.com,PROXY",
                          "DOMAIN-SUFFIX,example.com,DIRECT", "MATCH,PROXY"]
        self.assertEqual([rule for rule in config["rules"] if rule in expected_order], expected_order)
        policies = config["dns"]["nameserver-policy"]
        self.assertEqual(policies["app.example.com"], ["https://1.1.1.1/dns-query#MID"])
        self.assertEqual(policies["api.example.com"], ["https://8.8.8.8/dns-query#PROXY",
                                                       "https://1.0.0.1/dns-query#PROXY"])
        self.assertEqual(policies["+.example.com"], ["https://223.5.5.5/dns-query#DIRECT",
                                                    "https://1.12.12.12/dns-query#DIRECT"])
        self.assertEqual(config["proxy-groups"], original["proxy-groups"])
        self.assertEqual(config["dns"]["nameserver"], original["dns"]["nameserver"])
        once = copy.deepcopy(config)
        self.apply(config, state, node_name="workstation")
        self.assertEqual(config, once)
        other = copy.deepcopy(original)
        self.apply(other, state, node_name="other")
        self.assertNotIn("DOMAIN,app.example.com,MID", other["rules"])
        self.assertNotIn("app.example.com", other["dns"]["nameserver-policy"])
        apply_legacy_stash_compat(config, "entry.example.net")
        self.assertEqual(policies["app.example.com"], "https://1.1.1.1/dns-query")
        self.assertIn("IP-CIDR,1.1.1.1/32,MID,no-resolve", config["rules"])
        self.assertIn("DOMAIN,app.example.com,MID", config["rules"])
        self.assertTrue(config["dns"]["follow-rule"])

    def test_site_routes_reject_protected_scopes_and_conflicting_dns_before_mutation(self):
        for domain in ("entry.example.net", "example.net", "host.example.org", "airport.example.org"):
            for route in ("PROXY", "MID", "DIRECT"):
                config = self.profile()
                before = copy.deepcopy(config)
                state = {"route_rules": [
                    {"match": "suffix", "value": domain, "route": route, "nodes": ["workstation"]},
                ]}
                with self.subTest(domain=domain, route=route), self.assertRaisesRegex(SubscriptionRulesError, "站点分流规则"):
                    self.apply(config, state, node_name="workstation", protected_hosts={"host.example.org": "10.20.0.2"},
                               catalog={"airports": [{"enabled": True, "bootstrap_dns": {"domains": ["airport.example.org"]}}]})
                self.assertEqual(config, before)
        state = self.state("PROXY", "https://9.9.9.9/dns-query")
        state["route_rules"] = [{"match": "exact", "value": "api.business.example", "route": "MID", "nodes": ["workstation"]}]
        with self.assertRaisesRegex(SubscriptionRulesError, "DNS 规则范围重叠"):
            self.apply(self.profile(), state, node_name="workstation")

    def test_real_template_no_exit_cli_publishes_all_three_dns_paths_then_removes_them(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = YAML(typ="safe").load((Path(__file__).resolve().parents[1] / "clash_skeleton.yaml").read_text())
            # Use the production DNS/resource template, including its legacy
            # 1.1.1.1#PROXY entries; only deployment identities are synthetic.
            config["proxies"] = self.profile()["proxies"]
            config["proxy-groups"] = self.profile()["proxy-groups"]
            config["proxy-providers"] = {}
            for field in ("nameserver", "direct-nameserver"):
                config["dns"][field].append("https://1.1.1.1/dns-query#PROXY")
            with (root / "base.yaml").open("w") as target:
                YAML().dump(config, target)
            (root / "awg.tsv").write_text("desktop\t10.20.0.2\n")
            (root / "awg.conf").write_text("AWG_SUBNET_CIDR=10.20.0.0/24\nAWG_PUBLIC_IP=203.0.113.10\n")
            (root / "policy.json").write_text(json.dumps({"version": 1, "clients": {
                "phone": {"uuid": "phone-test", "enabled": True},
                "legacy": {"uuid": "legacy-test", "enabled": True, "legacy_stash": True},
            }}))
            (root / "summary.json").write_text(json.dumps({"vless_template": {
                "name": "MID", "type": "vless", "server": "entry.example.net", "port": 443,
            }}))
            (root / "inputs.json").write_text(json.dumps({"version": 4, "airports": [], "exits": [], "default_exit_id": "", "awg_exit_selections": {}}))
            (root / "rules.json").write_text(json.dumps(self.state()))
            # 有 AWG 节点就一起发客户端档案，要新节点向导那份登记上下文（这里只要格式对）
            (root / "awg-context.json").write_text(json.dumps({
                "schema_version": 1, "network": "10.20.0.0/24", "server_ip": "10.20.0.1", "mtu": 1280,
                "server_public_key": base64.b64encode(os.urandom(32)).decode(),
                "endpoints": [{"profile": "main", "host": "203.0.113.10", "port": 443}],
                "obfuscation": {key: 0 for key in ("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4")}
                | {key: "1" for key in ("H1", "H2", "H3", "H4", "I1")},
            }))
            arguments = {
                "base": "base.yaml", "awg-peer-db": "awg.tsv", "awg-state": "awg.conf", "awg-context": "awg-context.json",
                "vless-policy": "policy.json", "vless-summary": "summary.json",
                "staging-dir": "staging", "final-dir": "published", "existing-config": "service.json",
                "public-endpoint": "missing-endpoint.json", "publication-state": "missing-publication.json",
                "proxy-inputs": "inputs.json", "node-domains": "missing-domains.json",
                "server-relay": "missing-relay.json", "subscription-rules": "rules.json",
                "output-config": "service.json",
            }
            command = [sys.executable, "-m", "lib.clash_bundle"]
            for key, filename in arguments.items():
                command += ["--" + key, str(root / filename)]
            command += ["--port", "8444", "--server-address", "entry.example.net", "--cert", "/tmp/test-cert", "--key", "/tmp/test-key"]
            for route, server in (("DIRECT", "https://223.5.5.5/dns-query"), ("PROXY", "https://9.9.9.9/dns-query"), ("MID", "https://1.1.1.1/dns-query")):
                state = self.state(route, server)
                state["reject_rules"] = [{"match": "suffix", "value": "telemetry.example"}]
                (root / "rules.json").write_text(json.dumps(state))
                result = subprocess.run(command, capture_output=True, text=True, env={
                    **os.environ, "WSTUNNEL_CONFIG": str(root / "missing-wstunnel.json"),
                    "FRONTDOOR_CONFIG": str(root / "missing-frontdoor.json")})
                self.assertEqual(result.returncode, 0, route + ": " + result.stderr)
                for node in ("desktop", "phone", "legacy"):
                    with self.subTest(route=route, node=node):
                        generated = YAML(typ="safe").load((root / "staging" / f"clash-{node}.yaml").read_text())
                        self.assertIn("DOMAIN-SUFFIX,business.example,DIRECT", generated["rules"])
                        self.assertLess(generated["rules"].index("DOMAIN-SUFFIX,telemetry.example,REJECT"),
                                        generated["rules"].index("DOMAIN-SUFFIX,business.example,DIRECT"))
                        self.assertIn("+.business.example", generated["dns"]["nameserver-policy"])
                        expected = server if node == "legacy" else [server + "#" + route]
                        self.assertEqual(generated["dns"]["nameserver-policy"]["+.business.example"], expected)
                        self.assertIn(f"IP-CIDR,{server.split('/')[2]}/32,{route},no-resolve", generated["rules"])
            selected = {"match": "exact", "value": "api.example.com", "route": "MID", "nodes": ["desktop"]}
            (root / "rules.json").write_text(json.dumps({"version": 1, "direct_rules": [], "dns_rules": [], "route_rules": [selected]}))
            subprocess.run(command + ["--validate-route-nodes"], capture_output=True, text=True, check=True)
            for node in ("desktop", "phone", "legacy"):
                generated = YAML(typ="safe").load((root / "staging" / f"clash-{node}.yaml").read_text())
                self.assertEqual("DOMAIN,api.example.com,MID" in generated["rules"], node == "desktop")
            selected["nodes"] = ["missing"]
            (root / "rules.json").write_text(json.dumps({"version": 1, "direct_rules": [], "dns_rules": [], "route_rules": [selected]}))
            rejected = subprocess.run(command + ["--validate-route-nodes"], capture_output=True, text=True)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("适用节点不存在", rejected.stderr)
            (root / "rules.json").write_text(json.dumps(normalize_config({})))
            subprocess.run(command, capture_output=True, text=True, check=True)
            for node in ("desktop", "phone", "legacy"):
                generated = YAML(typ="safe").load((root / "staging" / f"clash-{node}.yaml").read_text())
                self.assertNotIn("DOMAIN-SUFFIX,business.example,DIRECT", generated["rules"])
                self.assertNotIn("DOMAIN-SUFFIX,telemetry.example,REJECT", generated["rules"])
                self.assertNotIn("+.business.example", generated["dns"]["nameserver-policy"])


if __name__ == "__main__":
    unittest.main()

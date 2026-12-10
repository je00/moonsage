#!/usr/bin/env python3
"""验证动态 DNS 凭据不会回显，且错误候选不会覆盖有效配置。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


REPO = Path(__file__).resolve().parent.parent
HELPER = REPO / "lib/server_kit_duckdns.py"
sys.path.insert(0, str(REPO))

from lib import server_kit_duckdns as duckdns  # noqa: E402


class DuckDnsHelperTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.config = root / "etc/server-kit/duckdns.json"
        self.state = root / "var/lib/server-kit/duckdns-state.json"
        self.node_domains = root / "etc/server-kit/node-domains.json"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_helper(
        self, operation: str, *, provider: str = "duckdns", token: str = "",
        secret_id: str = "", secret_key: str = "", zone: str = "",
        fqdn: str = "gateway-demo.duckdns.org", response: str = "OK",
        dnspod_responses: dict[str, object] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        arguments = [
            sys.executable, str(HELPER), operation,
            "--config", str(self.config), "--state", str(self.state),
        ]
        if operation == "configure":
            arguments += [
                "--fqdn", fqdn, "--node-domains-config", str(self.node_domains),
            ]
        environment = {
            **os.environ,
            "PYTHONPATH": str(REPO),
            "SERVER_KIT_TESTING": "1",
            # This mocked fixture must pass the production is_global check.
            # API/DNS results below are injected; no request goes to this IP.
            "SERVER_KIT_PUBLIC_IPV4": "1.1.1.1",
            "SERVER_KIT_DUCKDNS_API_RESPONSE": response,
            "SERVER_KIT_DNS_IPV4S": "1.1.1.1",
        }
        if dnspod_responses is not None:
            environment["SERVER_KIT_DNSPOD_API_RESPONSES"] = json.dumps(dnspod_responses)
        return subprocess.run(
            arguments, input=json.dumps({
                "provider": provider, "token": token, "secret_id": secret_id,
                "secret_key": secret_key, "zone": zone,
                "fqdn": fqdn if provider == "dnspod" else "",
            }) if operation == "configure" else None,
            text=True, capture_output=True, check=False, env=environment,
        )

    def test_configure_status_and_delete_never_return_token(self) -> None:
        token = "12345678-1234-1234-1234-123456789abc"
        configured = self.run_helper("configure", token=token)
        self.assertEqual(configured.returncode, 0, configured.stderr)
        self.assertNotIn(token, configured.stdout)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(self.config.read_text())["token"], token)

        status = self.run_helper("status")
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertNotIn(token, status.stdout)
        payload = json.loads(status.stdout)
        self.assertEqual(payload["provider"], "duckdns")
        self.assertTrue(payload["token_present"])
        self.assertTrue(payload["credentials_present"])
        self.assertTrue(payload["dns_matches_last_ipv4"])

        deleted = self.run_helper("delete")
        self.assertEqual(deleted.returncode, 0, deleted.stderr)
        self.assertFalse(self.config.exists())
        self.assertFalse(self.state.exists())

    def test_rejected_candidate_does_not_replace_existing_token(self) -> None:
        original = "12345678-1234-1234-1234-123456789abc"
        self.assertEqual(self.run_helper("configure", token=original).returncode, 0)
        rejected = self.run_helper(
            "configure", token="abcdefab-cdef-abcd-efab-cdefabcdefab", response="KO"
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertNotIn("abcdefab-cdef-abcd-efab-cdefabcdefab", rejected.stderr)
        self.assertEqual(json.loads(self.config.read_text())["token"], original)

    def test_requires_duckdns_stable_endpoint(self) -> None:
        result = subprocess.run(
            [sys.executable, str(HELPER), "configure", "--config", str(self.config),
             "--state", str(self.state), "--fqdn", "vpn.example.com"],
            input=json.dumps({
                "provider": "duckdns", "token": "12345678-1234-1234-1234-123456789abc",
                "secret_id": "", "secret_key": "", "zone": "", "fqdn": "",
            }),
            text=True, capture_output=True, check=False,
            env={**os.environ, "PYTHONPATH": str(REPO), "SERVER_KIT_TESTING": "1",
                 "SERVER_KIT_PUBLIC_IPV4": "1.1.1.1",
                 "SERVER_KIT_DUCKDNS_API_RESPONSE": "OK"},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("不是 duckdns.org", result.stderr)

    def test_rejects_provider_domain_covered_by_subscription_wildcard(self) -> None:
        self.node_domains.parent.mkdir(parents=True, exist_ok=True)
        self.node_domains.write_text(json.dumps({
            "version": 1, "nodes": {"home-nas": ["*.duckdns.org"]},
        }), encoding="utf-8")
        result = self.run_helper(
            "configure", provider="duckdns",
            token="12345678-1234-1234-1234-123456789abc",
            fqdn="gateway-demo.duckdns.org",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("覆盖 VPS 域名", result.stderr)
        self.assertFalse(self.config.exists())

    def test_dnspod_configure_updates_matching_a_record_without_returning_secrets(self) -> None:
        secret_id = "AKIDEXAMPLE1234567890123456789012"
        secret_key = "example-secret-key-value-1234567890"
        responses = {
            "DescribeRecordList": {"Response": {"RecordList": [{
                "RecordId": 42, "Name": "gateway-demo", "Type": "A", "Line": "默认",
            }], "RequestId": "describe"}},
            "ModifyDynamicDNS": {"Response": {"RecordId": 42, "RequestId": "modify"}},
        }
        configured = self.run_helper(
            "configure", provider="dnspod", secret_id=secret_id, secret_key=secret_key,
            zone="managed.example.com", fqdn="gateway-demo.managed.example.com", dnspod_responses=responses,
        )
        self.assertEqual(configured.returncode, 0, configured.stderr)
        self.assertNotIn(secret_id, configured.stdout)
        self.assertNotIn(secret_key, configured.stdout)
        saved = json.loads(self.config.read_text())
        self.assertEqual(saved["provider"], "dnspod")
        self.assertEqual(saved["record_id"], 42)
        self.assertEqual(saved["record_line"], "默认")
        self.assertFalse(json.loads(configured.stdout)["record_created"])

        status = self.run_helper("status")
        payload = json.loads(status.stdout)
        self.assertEqual(payload["provider_label"], "腾讯云 DNSPod")
        self.assertTrue(payload["credentials_present"])
        self.assertFalse(payload["token_present"])

    def test_rejected_dnspod_candidate_does_not_replace_existing_config(self) -> None:
        original = "12345678-1234-1234-1234-123456789abc"
        self.assertEqual(self.run_helper("configure", token=original).returncode, 0)
        before = self.config.read_bytes()
        responses = {
            "DescribeRecordList": {"Response": {"Error": {
                "Code": "AuthFailure.SignatureFailure", "Message": "secret details",
            }, "RequestId": "failed"}},
        }
        rejected = self.run_helper(
            "configure", provider="dnspod", secret_id="AKIDEXAMPLE1234567890123456789012",
            secret_key="candidate-secret-key-value-123456", zone="managed.example.com",
            fqdn="gateway-demo.managed.example.com", dnspod_responses=responses,
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertNotIn("candidate-secret", rejected.stderr)
        self.assertEqual(self.config.read_bytes(), before)

    def test_dnspod_configure_creates_missing_default_a_record(self) -> None:
        responses = {
            "DescribeRecordList": {"Response": {"RecordList": [], "RequestId": "describe"}},
            "CreateRecord": {"Response": {"RecordId": 43, "RequestId": "create"}},
            "ModifyDynamicDNS": {"Response": {"RecordId": 43, "RequestId": "modify"}},
        }
        configured = self.run_helper(
            "configure", provider="dnspod",
            secret_id="AKIDEXAMPLE1234567890123456789012",
            secret_key="example-secret-key-value-1234567890",
            zone="managed.example.com", fqdn="gateway-demo.managed.example.com",
            dnspod_responses=responses,
        )
        self.assertEqual(configured.returncode, 0, configured.stderr)
        self.assertTrue(json.loads(configured.stdout)["record_created"])
        saved = json.loads(self.config.read_text())
        self.assertEqual(saved["record"], "gateway-demo")
        self.assertEqual(saved["record_id"], 43)
        self.assertEqual(saved["record_line"], "默认")

    def test_dnspod_configure_rejects_ambiguous_same_name_records(self) -> None:
        responses = {
            "DescribeRecordList": {"Response": {"RecordList": [
                {"RecordId": 42, "Name": "gateway-demo", "Type": "A", "Line": "默认"},
                {"RecordId": 43, "Name": "gateway-demo", "Type": "A", "Line": "境外"},
            ], "RequestId": "describe"}},
        }
        configured = self.run_helper(
            "configure", provider="dnspod",
            secret_id="AKIDEXAMPLE1234567890123456789012",
            secret_key="example-secret-key-value-1234567890",
            zone="managed.example.com", fqdn="gateway-demo.managed.example.com",
            dnspod_responses=responses,
        )
        self.assertNotEqual(configured.returncode, 0)
        self.assertIn("多条同名记录", configured.stderr)
        self.assertFalse(self.config.exists())

    def test_reads_legacy_v1_duckdns_config(self) -> None:
        self.config.parent.mkdir(parents=True)
        self.config.write_text(json.dumps({
            "schema_version": 1, "enabled": True, "fqdn": "gateway-demo.duckdns.org",
            "token": "12345678-1234-1234-1234-123456789abc",
        }))
        status = self.run_helper("status")
        self.assertEqual(status.returncode, 0, status.stderr)
        payload = json.loads(status.stdout)
        self.assertEqual(payload["schema_version"], 2)
        self.assertEqual(payload["provider"], "duckdns")

    def test_cloudflare_configure_verifies_write_and_preserves_good_credentials(self) -> None:
        ipv4, name, token = "8.8.8.8", "gateway.example.net", "test-" * 8
        zone_id = "a" * 32
        record = {"id": "b" * 32, "type": "A", "name": name, "content": ipv4, "proxied": False}
        request = {"provider": "cloudflare", "fqdn": name, "zone": zone_id, "token": token,
                   "secret_id": "", "secret_key": ""}

        def response(result, **metadata):
            # Cloudflare v4 成功响应。列表带 offset 分页信息。
            return Mock(status=200, **{"read.return_value": json.dumps(
                {"success": True, "result": result, **metadata}).encode()})

        with (patch.object(duckdns.http.client, "HTTPSConnection") as connect,
              patch.object(duckdns, "route_public_ipv4", return_value=ipv4),
              patch.object(duckdns, "resolve_ipv4s", return_value=([ipv4], ""))):
            api = connect.return_value
            api.getresponse.side_effect = [response([record], result_info={"page": 1, "total_count": 1}),
                                           response(record)]
            result = duckdns.configure(self.config, self.state, "", request)
            self.assertEqual(result["provider"], "cloudflare")
            self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
            self.assertEqual(duckdns.load_config(self.config)["token"], token)
            status = duckdns.public_status(self.config, self.state)
            self.assertNotIn(token, json.dumps([result, status]))
            # wait: HTTPSConnection 已换成 Mock，这里核对传入的超时参数。
            connect.assert_called_with("api.cloudflare.com", timeout=8)
            get, patch_dns = api.request.call_args_list
            self.assertIn("name.exact=" + name, get.args[1])
            self.assertEqual(patch_dns.args[0], "PATCH")
            self.assertEqual(json.loads(patch_dns.kwargs["body"]), {"content": ipv4})
            self.assertEqual(get.kwargs["headers"]["Authorization"], f"Bearer {token}")

            api.request.reset_mock()
            api.getresponse.side_effect = [response([record], result_info={"page": 1, "total_count": 101})]
            with self.assertRaisesRegex(duckdns.DuckDnsError, "列表不完整"):
                duckdns.configure(self.config, self.state, "", {**request, "token": "bad-" * 10})
            self.assertEqual(duckdns.load_config(self.config)["token"], token)
            api.request.assert_called_once()



class SubscriptionRefreshTests(unittest.TestCase):
    """订阅跟着公网 IP 走：待刷新的记录、失败退避、线上订阅缺当前 IP 时补记、状态里给出说明。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.pending = self.root / "pending.json"

    def test_failures_back_off_and_success_clears(self):
        duckdns.refresh_mark(self.pending, 1000)
        self.assertTrue(duckdns.refresh_due(self.pending, 1000))
        # 已经记着的不重置
        duckdns.refresh_mark(self.pending, 5000)
        self.assertEqual(duckdns._read_pending(self.pending)["since"], 1000)
        waits = []
        for _ in range(8):
            state = duckdns.refresh_failed(self.pending, 2000)
            waits.append(state["next_at"] - 2000)
        self.assertEqual(waits, [60, 120, 240, 480, 960, 1920, 3600, 3600])
        self.assertFalse(duckdns.refresh_due(self.pending, 2000 + 3599))
        self.assertTrue(duckdns.refresh_due(self.pending, 2000 + 3600))
        duckdns.refresh_clear(self.pending)
        self.assertFalse(duckdns.refresh_due(self.pending, 9999))
        duckdns.refresh_clear(self.pending)  # 没有也不报错

    def test_an_old_empty_marker_still_counts_as_pending(self):
        self.pending.write_text("", encoding="utf-8")
        self.assertTrue(duckdns.refresh_due(self.pending, 1))

    def test_live_subscriptions_without_the_current_ip_are_marked(self):
        subs = self.root / "subs"
        subs.mkdir()
        (subs / "a.yaml").write_text("rules:\n  - IP-CIDR,208.67.222.222/32,DIRECT,no-resolve\n", encoding="utf-8")
        (subs / "b.yaml").write_text("rules:\n  - IP-CIDR,208.67.222.222/32,DIRECT,no-resolve\n", encoding="utf-8")
        self.assertFalse(duckdns.subscriptions_missing_ipv4(subs, "208.67.222.222"))
        # 回滚放回了旧订阅：有一份还是旧 IP
        (subs / "b.yaml").write_text("rules:\n  - IP-CIDR,173.242.116.7/32,DIRECT,no-resolve\n", encoding="utf-8")
        self.assertTrue(duckdns.subscriptions_missing_ipv4(subs, "208.67.222.222"))
        # 生成器不写私网地址，也就不算缺；没有订阅也不算
        self.assertFalse(duckdns.subscriptions_missing_ipv4(subs, "10.128.0.5"))
        self.assertFalse(duckdns.subscriptions_missing_ipv4(self.root / "none", "208.67.222.222"))

    def test_a_refresh_that_still_lacks_the_ip_counts_as_a_failure(self):
        subs = self.root / "subs"
        subs.mkdir()
        (subs / "a.yaml").write_text("rules:\n  - IP-CIDR,8.8.4.4/32,DIRECT,no-resolve\n", encoding="utf-8")
        duckdns.refresh_mark(self.pending, 1000)
        run = lambda: subprocess.run([sys.executable, str(HELPER), "refresh-verify", "--pending", str(self.pending),
                                      "--subscriptions", str(subs), "--ipv4", "8.8.8.8"]).returncode
        self.assertEqual(run(), 1)
        self.assertEqual(duckdns._read_pending(self.pending)["attempts"], 1)
        (subs / "a.yaml").write_text("rules:\n  - IP-CIDR,8.8.8.8/32,DIRECT,no-resolve\n", encoding="utf-8")
        self.assertEqual(run(), 0)
        self.assertFalse(self.pending.exists())

    def test_status_says_a_refresh_is_waiting(self):
        duckdns.refresh_mark(self.pending, 1_793_000_000)
        duckdns.refresh_failed(self.pending, 1_793_000_100)
        text = duckdns.refresh_diagnostic(self.pending)
        self.assertIn("订阅还没按当前公网 IP 重新生成", text)
        self.assertIn("已失败 1 次", text)
        self.assertEqual(duckdns.refresh_diagnostic(self.root / "missing.json"), "")

if __name__ == "__main__":
    unittest.main()

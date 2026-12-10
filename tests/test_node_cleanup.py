#!/usr/bin/env python3
"""X16：删掉的设备按名字存的东西排空；同名新设备不接手；半路失败能重跑；排不空时按次数拉长间隔。"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from lib import server_kit_client_facts as client_facts
from lib import server_kit_node_cleanup as cleanup
from lib import server_kit_profile_tokens as tokens
from lib.awg_enrollment import EnrollmentStore
from lib.server_kit_relay import enable_vless, initialize, new_identity

REPO = Path(__file__).resolve().parents[1]
NOW = 1_800_000_000
MAC = "00:00:5e:00:53:01"


class NodeCleanupTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "node-cleanup.json"
        self.peers = self.root / "peers.tsv"
        self.disabled = self.root / "peers.disabled.tsv"
        self.domains = self.root / "node-domains.json"
        self.home = self.root / "home-lan.json"
        self.tokens = self.root / "client-profile-tokens.json"
        self.markers = self.root / "once"
        self.markers.mkdir()
        self.enrollments = self.root / "enrollments.json"
        self.publications = self.root / "clash-publications.json"
        self.gateways = self.root / "home-gateways.json"
        self.vless = self.root / "vless-access.json"
        self.publications.write_text(json.dumps({"version": 1, "disabled": ["gone", "desk"],
                                                 "clean_mode": ["gone", "phone"]}), encoding="utf-8")
        report = {"address": "10.20.0.9", "received_at": NOW, "network": "家里", "gateway": "192.168.0.1",
                  "gateway_mac": MAC}
        self.gateways.write_text(json.dumps({"schema": 1, "nodes": {"gone": report, "desk": report}}), encoding="utf-8")
        self.gateways.chmod(0o640)
        self.vless.write_text(json.dumps({"clients": {"phone": {"enabled": True}}}), encoding="utf-8")
        self.reports = self.root / "reports.json"
        self.reports.write_text(json.dumps({"schema": 1, "nodes": {
            "gone": {"address": "10.20.0.9", "received_at": NOW, "report": {}},
            "desk": {"address": "10.20.0.2", "received_at": NOW, "report": {}}}}), encoding="utf-8")
        self.inputs = self.root / "clash-inputs.json"
        self.inputs.write_text(json.dumps({"version": 4, "airports": [], "exits": [], "default_exit_id": "",
                                           "awg_exit_selections": {"gone": ["111111111111"], "phone": [],
                                                                   "desk": ["111111111111"]}}), encoding="utf-8")
        self.relay = self.root / "server-relay.json"
        initialize(self.relay, 2083)
        enable_vless(self.relay)
        new_identity(self.relay, "gone")
        new_identity(self.relay, "desk")
        self.peers.write_text("desk\t10.20.0.2\n", encoding="utf-8")
        self.disabled.write_text("", encoding="utf-8")
        self.domains.write_text(json.dumps({"version": 1, "addresses": {}, "nodes": {
            "gone": ["gone.example.net"], "desk": ["desk.example.net"]}}), encoding="utf-8")
        self.home.write_text(json.dumps({
            "version": 1,
            "network": {"name": "家里", "cidr": "192.168.0.0/24", "gateway": "192.168.0.1", "gateway_mac": MAC,
                        "anchor": {"name": "desk.example.net", "port": 443}},
            "addresses": {"gone": "192.168.0.50", "desk": "192.168.0.51"},
            "names": {"printer.example.net": "gone"}, "dismissed": {"gone": NOW},
        }), encoding="utf-8")
        tokens.add(self.tokens, "gone", "a" * 64, NOW, self.markers)
        tokens.add(self.tokens, "desk", "b" * 64, NOW, self.markers)
        store = EnrollmentStore(self.enrollments, now=lambda: NOW)
        store.start("gone", "A" * 43 + "=")
        store.complete("gone")
        store.start("desk", "B" * 43 + "=")
        self.places = cleanup.Places(self.domains, self.home, self.gateways, self.reports, self.publications,
                                     self.inputs, self.relay, self.tokens, self.markers, self.enrollments, self.vless)

    def run_cleanup(self) -> dict[str, dict[str, str]]:
        return cleanup.run(self.state, [self.peers, self.disabled], self.places, NOW + 1)

    def salts(self) -> dict[str, str]:
        return json.loads(self.relay.read_text(encoding="utf-8")).get("identity_salts", {})

    def assert_gone_is_cleaned(self) -> None:
        nodes = json.loads(self.domains.read_text(encoding="utf-8"))["nodes"]
        self.assertEqual(nodes, {"desk": ["desk.example.net"]})
        home = json.loads(self.home.read_text(encoding="utf-8"))
        self.assertEqual((home["addresses"], home["names"], home["dismissed"]), ({"desk": "192.168.0.51"}, {}, {}))
        self.assertEqual(set(tokens.load(self.tokens)), {"desk"})
        state = json.loads(self.enrollments.read_text(encoding="utf-8"))
        self.assertEqual(set(state["items"]), {"desk"})   # 别的设备等握手的不动
        self.assertEqual([(item["name"], item["state"]) for item in state["history"]], [("gone", "removed")])
        publications = json.loads(self.publications.read_text(encoding="utf-8"))
        self.assertEqual((publications["disabled"], publications["clean_mode"]), (["desk"], ["phone"]))
        self.assertEqual(set(json.loads(self.gateways.read_text(encoding="utf-8"))["nodes"]), {"desk"})
        self.assertEqual(self.gateways.stat().st_mode & 0o777, 0o640)   # 照原权限写回（上报口的文件）
        self.assertEqual(set(json.loads(self.reports.read_text(encoding="utf-8"))["nodes"]), {"desk"})
        selections = json.loads(self.inputs.read_text(encoding="utf-8"))["awg_exit_selections"]
        self.assertEqual(selections, {"phone": [], "desk": ["111111111111"]})
        self.assertEqual(set(self.salts()), {"desk"})

    def test_removed_device_leaves_nothing_behind_once_finished(self) -> None:
        cleanup.mark(self.state, "gone")
        self.assertEqual(self.run_cleanup(), {"gone": {}})
        self.assert_gone_is_cleaned()
        # 订阅刷新成了才销；没销之前重跑照样成、结果一样
        self.assertEqual(set(cleanup.load(self.state)), {"gone"})
        self.assertEqual(self.run_cleanup(), {"gone": {}})
        self.assert_gone_is_cleaned()
        cleanup.finish(self.state, ["gone"])
        self.assertEqual(cleanup.load(self.state), {})
        self.assertEqual(self.run_cleanup(), {})

    def test_one_unreadable_file_does_not_stop_the_others_and_can_be_rerun(self) -> None:
        """审查第 2 条：令牌清单、在家直连读不懂：只记这两份没清成，别的照清（manager 照样整份刷新订阅）；
        修好以后重跑把剩下的清完。"""
        cleanup.mark(self.state, "gone")
        good_tokens = self.tokens.read_text(encoding="utf-8")
        good_home = self.home.read_text(encoding="utf-8")
        self.tokens.write_text("not json", encoding="utf-8")
        self.home.write_text('{"version": 99}', encoding="utf-8")
        # 在家直连读不懂：和导入、clash_bundle 一个口径，跳过这一份、不算没清成（主线 11-19）
        self.assertEqual(set(self.run_cleanup()["gone"]), {"profile_token"})
        self.assertEqual(set(cleanup.load(self.state)), {"gone"})
        self.assertNotIn("gone", json.loads(self.domains.read_text(encoding="utf-8"))["nodes"])
        self.assertEqual(set(self.salts()), {"desk"})
        self.tokens.write_text(good_tokens, encoding="utf-8")
        self.home.write_text(good_home, encoding="utf-8")
        self.assertEqual(self.run_cleanup(), {"gone": {}})
        self.assert_gone_is_cleaned()

    def test_a_name_that_is_a_device_again_is_dropped_untouched(self) -> None:
        """名字又成了现有节点（导入前会先排空，只有绕过锁才会这样）：不清它的东西，直接从清单里销。"""
        cleanup.mark(self.state, "desk")
        files = (self.domains, self.home, self.tokens, self.enrollments, self.reports, self.inputs, self.relay)
        before = {path: path.read_text(encoding="utf-8") for path in files}
        self.assertEqual(self.run_cleanup(), {})
        self.assertEqual(cleanup.load(self.state), {})
        self.assertEqual({path: path.read_text(encoding="utf-8") for path in before}, before)

    def test_a_vless_client_of_that_name_keeps_its_settings_but_awg_leftovers_go(self) -> None:
        """清单里的名字现在是 VLESS 客户端的（清单坏过、被手工改过）：按名字存的设置、转发身份的盐可能已经是它的，不动；
        AWG 独有的取档案令牌、首次握手记录是旧设备的，照清，再销掉。"""
        tokens.add(self.tokens, "phone", "c" * 64, NOW, self.markers)
        store = EnrollmentStore(self.enrollments, now=lambda: NOW)
        store.start("phone", "C" * 43 + "=")
        store.complete("phone")
        new_identity(self.relay, "phone")
        salt = self.salts()["phone"]
        cleanup.mark(self.state, "phone")
        # AWG 遗留清不掉（令牌清单坏了）：出一行没清成、留在清单里（manager 照样记失败、往后拉）
        good = self.tokens.read_text(encoding="utf-8")
        self.tokens.write_text("not json", encoding="utf-8")
        self.assertEqual(set(self.run_cleanup()["phone"]), {"profile_token"})
        self.assertIn("phone", cleanup.load(self.state))
        self.tokens.write_text(good, encoding="utf-8")
        self.assertEqual(self.run_cleanup(), {})
        self.assertEqual(cleanup.load(self.state), {})
        self.assertEqual(json.loads(self.publications.read_text(encoding="utf-8"))["clean_mode"], ["gone", "phone"])
        self.assertIn("phone", json.loads(self.inputs.read_text(encoding="utf-8"))["awg_exit_selections"])
        self.assertEqual(self.salts()["phone"], salt)
        self.assertNotIn("phone", tokens.load(self.tokens))
        history = {item["name"]: item["state"] for item in json.loads(self.enrollments.read_text())["history"]}
        self.assertEqual(history["phone"], "removed")

    def test_large_reports_file_is_still_cleaned(self) -> None:
        """reports.json 用上报口自己的上限（1 MiB），不是在家直连的 256 KiB：超过 256 KiB 的照清。"""
        value = json.loads(self.reports.read_text(encoding="utf-8"))
        value["nodes"].update({f"pad{index}": {"address": "10.20.0.9", "received_at": NOW, "report": {"x": "y" * 4000}}
                               for index in range(80)})
        self.reports.write_text(json.dumps(value), encoding="utf-8")
        self.assertGreater(self.reports.stat().st_size, 256 * 1024)
        cleanup.mark(self.state, "gone")
        self.run_cleanup()
        self.assertNotIn("gone", json.loads(self.reports.read_text(encoding="utf-8"))["nodes"])

    def test_empty_publish_only_when_everything_published_is_being_cleaned(self) -> None:
        """审查二低 6：发空订阅的护栏。现在发着的全在待收拾清单里才许；有一台不在（peers.tsv 坏成空的）就不许。"""
        config = self.root / "clash-config.json"
        config.write_text(json.dumps({"downloads": [{"peer_name": "gone"}, {"peer_name": "desk"}]}), encoding="utf-8")
        cleanup.mark(self.state, "gone")
        self.assertFalse(cleanup.empty_allowed(self.state, config))
        self.assertEqual(cleanup.empty_blockers(self.state, config), ["desk"])   # 说得出是哪几台挡着
        completed = subprocess.run(
            [sys.executable, str(REPO / "lib/server_kit_node_cleanup.py"), "empty-allowed", "--state", str(self.state),
             "--clash-config", str(config)], capture_output=True, text=True)
        self.assertEqual((completed.returncode, completed.stdout), (1, "desk\n"))
        cleanup.mark(self.state, "desk")
        self.assertTrue(cleanup.empty_allowed(self.state, config))
        # 停用的设备（停用不刷新订阅，条目还在）也算：删掉最后一台启用的照样能发空的；启用的不算
        config.write_text(json.dumps({"downloads": [{"peer_name": "desk"}, {"peer_name": "old"},
                                                    {"peer_name": "phone"}]}), encoding="utf-8")
        self.disabled.write_text("old\t10.20.0.7\n", encoding="utf-8")
        self.assertFalse(cleanup.empty_allowed(self.state, config, self.disabled, self.vless))   # phone 启用着
        self.vless.write_text(json.dumps({"clients": {"phone": {"enabled": False}}}), encoding="utf-8")
        self.assertTrue(cleanup.empty_allowed(self.state, config, self.disabled, self.vless))
        self.assertFalse(cleanup.empty_allowed(self.state, config))   # 不给停用登记就不认
        config.write_text("not json", encoding="utf-8")
        self.assertFalse(cleanup.empty_allowed(self.state, config))
        self.assertFalse(cleanup.empty_allowed(self.state, self.root / "absent.json"))

    def test_empty_guard_counts_the_removed_device_the_list_could_not_take(self) -> None:
        """审查三小 1：清单满了、刚删的那台没记上：它自己不算挡着发空（manager 强制刷新时用 --name 给）。清单读不懂还是不许。"""
        config = self.root / "clash-config.json"
        config.write_text(json.dumps({"downloads": [{"peer_name": "gone"}, {"peer_name": "last"}]}), encoding="utf-8")
        cleanup.mark(self.state, "gone")
        self.assertEqual(cleanup.empty_blockers(self.state, config), ["last"])
        self.assertEqual(cleanup.empty_blockers(self.state, config, removed=["last"]), [])
        completed = subprocess.run(
            [sys.executable, str(REPO / "lib/server_kit_node_cleanup.py"), "empty-allowed", "--state", str(self.state),
             "--clash-config", str(config), "--name", "last"], capture_output=True, text=True)
        self.assertEqual((completed.returncode, completed.stdout), (0, ""))
        self.state.write_text("not json", encoding="utf-8")
        self.assertEqual(cleanup.empty_blockers(self.state, config, removed=["gone", "last"]), ["?"])

    def test_report_files_wait_for_the_report_service_lock_and_retry_later(self) -> None:
        """X17：收拾改 reports.json、home-gateways.json 前拿上报口状态目录的锁；上报口拿着时等一会儿，等不到算这台没清成，
        留在清单里下次再清（文件一字不动）。"""
        cleanup.mark(self.state, "gone")
        before = (self.reports.read_bytes(), self.gateways.read_bytes())
        original = cleanup.REPORT_LOCK_SECONDS
        cleanup.REPORT_LOCK_SECONDS = 0.05
        try:
            with client_facts.state_dir_lock(self.root):
                failures = self.run_cleanup()
        finally:
            cleanup.REPORT_LOCK_SECONDS = original
        self.assertIn("reports", failures.get("gone", {}))
        self.assertIn("home_gateways", failures.get("gone", {}))
        self.assertEqual((self.reports.read_bytes(), self.gateways.read_bytes()), before)
        self.assertTrue(cleanup.listed(self.state, "gone"))
        self.run_cleanup()
        self.assert_gone_is_cleaned()

    def test_report_files_behind_a_symlinked_directory_are_not_touched(self) -> None:
        """root 改上报口专用用户的目录：目录本身换成符号链接时不跟进去（O_DIRECTORY|O_NOFOLLOW 打开），算没清成。"""
        real = self.root / "elsewhere"
        real.mkdir()
        (real / "reports.json").write_bytes(self.reports.read_bytes())
        link = self.root / "report-state"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(OSError):
            cleanup.forget_home_gateway(link / "reports.json", "gone")
        self.assertEqual(set(json.loads((real / "reports.json").read_text(encoding="utf-8"))["nodes"]), {"gone", "desk"})

    def test_report_state_the_reader_would_ignore_is_left_as_it_is(self) -> None:
        """读的那边当没有的（看不懂、不是普通文件）这里也不动、不报错。"""
        self.gateways.write_text("not json", encoding="utf-8")
        cleanup.forget_home_gateway(self.gateways, "gone")
        self.assertEqual(self.gateways.read_text(encoding="utf-8"), "not json")
        cleanup.forget_home_gateway(self.root / "absent.json", "gone")
        self.assertFalse((self.root / "absent.json").exists())

    def test_import_forgets_old_settings_but_not_for_a_live_device(self) -> None:
        self.assertEqual(cleanup.forget_settings("gone", self.places), {})
        self.assertEqual(json.loads(self.publications.read_text(encoding="utf-8"))["disabled"], ["desk"])
        self.assertNotIn("gone", json.loads(self.gateways.read_text(encoding="utf-8"))["nodes"])
        self.assertNotIn("gone", json.loads(self.reports.read_text(encoding="utf-8"))["nodes"])
        self.assertNotIn("gone", json.loads(self.inputs.read_text(encoding="utf-8"))["awg_exit_selections"])
        self.assertEqual(json.loads(self.domains.read_text(encoding="utf-8"))["nodes"], {"desk": ["desk.example.net"]})
        self.assertNotIn("gone", json.loads(self.home.read_text(encoding="utf-8"))["addresses"])
        self.assertEqual(set(tokens.load(self.tokens)), {"gone", "desk"})   # 令牌不归导入时清（批准先登记令牌）
        self.assertEqual(set(self.salts()), {"gone", "desk"})   # 盐由导入时的 new-identity 换新的
        missing = self.root / "absent"
        cleanup.forget_settings("gone", cleanup.Places(missing / "domains.json", missing / "home.json"))   # 没文件不建
        self.assertFalse(missing.exists())
        completed = subprocess.run(
            [sys.executable, str(REPO / "lib/server_kit_node_cleanup.py"), "forget-settings", "--name", "desk",
             "--peers", str(self.peers), "--peers", str(self.disabled),
             "--node-domains", str(self.domains), "--home-lan", str(self.home)], capture_output=True, text=True)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("desk", json.loads(self.domains.read_text(encoding="utf-8"))["nodes"])

    def test_unreadable_home_lan_only_warns_on_import(self) -> None:
        """主线 11-19：导入时 home-lan.json 读不懂只警告、照常导入（clash_bundle 也当它没有）；别的读不懂照旧拒绝。"""
        self.home.write_text('{"version": 99}', encoding="utf-8")

        def forget(*extra: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                [sys.executable, str(REPO / "lib/server_kit_node_cleanup.py"), "forget-settings", "--name", "gone",
                 "--peers", str(self.peers), "--node-domains", str(self.domains), "--home-lan", str(self.home),
                 *extra], capture_output=True, text=True)
        completed = forget("--lenient", "home_lan")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("home_lan 没清", completed.stderr)
        self.assertNotIn("gone", json.loads(self.domains.read_text(encoding="utf-8"))["nodes"])
        self.assertNotEqual(forget().returncode, 0)

    def test_failures_back_off_and_a_new_removal_is_due_at_once(self) -> None:
        cleanup.mark(self.state, "gone")
        self.assertTrue(cleanup.due(self.state, NOW))
        cleanup.failed(self.state, NOW, {"*": "refresh_failed"})
        self.assertFalse(cleanup.due(self.state, NOW + 14))
        self.assertTrue(cleanup.due(self.state, NOW + 15))
        for _ in range(20):
            cleanup.failed(self.state, NOW, {"*": "refresh_failed", "gone": "settings_failed"})
        self.assertEqual(cleanup.load(self.state)["gone"], {"attempts": 21, "next_epoch": NOW + 3600,
                                                          "reason": "settings_failed"})
        # 审查二低 1：整体要人工处理时压过这台自己的原因
        cleanup.failed(self.state, NOW, {"*": "manual", "gone": "settings_failed"})
        self.assertEqual(cleanup.load(self.state)["gone"]["reason"], "manual")
        cleanup.mark(self.state, "gone")   # 又删一次：马上到点，失败次数和原因留着
        self.assertEqual(cleanup.load(self.state)["gone"]["attempts"], 22)
        cleanup.mark(self.state, "other")
        self.assertTrue(cleanup.due(self.state, NOW))
        self.assertFalse(cleanup.due(self.root / "missing.json", NOW))

    def test_cli_round_trip(self) -> None:
        def call(*arguments: str) -> subprocess.CompletedProcess:
            return subprocess.run([sys.executable, str(REPO / "lib/server_kit_node_cleanup.py"), *arguments,
                                   "--state", str(self.state)], capture_output=True, text=True)
        self.assertEqual(call("due").returncode, 1)
        self.assertEqual(call("mark", "--name", "gone").returncode, 0)
        self.assertEqual(call("due").returncode, 0)
        self.assertEqual(call("has", "--name", "gone").returncode, 0)
        self.assertEqual(call("has", "--name", "desk").returncode, 1)
        self.assertEqual(call("list").stdout, "gone\t0\t-\n")
        arguments = ["--peers", str(self.peers), "--peers", str(self.disabled), "--active-peers", str(self.peers),
                     "--vless-policy", str(self.vless), "--node-domains", str(self.domains),
                     "--home-lan", str(self.home), "--profile-tokens", str(self.tokens), "--markers", str(self.markers),
                     "--enrollments", str(self.enrollments), "--server-relay", str(self.relay)]
        self.tokens.write_text("not json", encoding="utf-8")
        completed = call("run", *arguments)
        self.assertEqual((completed.returncode, completed.stdout), (0, "live\t2\ngone\tfailed\tprofile_token\n"))
        self.assertIn("profile_token 没清", completed.stderr)
        self.assertEqual(call("failed", "--reason", "refresh_failed", "--name", "gone=settings_failed").returncode, 0)
        self.assertEqual(call("list").stdout, "gone\t1\tsettings_failed\n")
        self.tokens.unlink()
        completed = call("run", *arguments)
        self.assertEqual((completed.returncode, completed.stdout), (0, "live\t2\ngone\tok\n"), completed.stderr)
        self.assertEqual(call("finish", "--name", "gone").returncode, 0)
        self.assertEqual(cleanup.load(self.state), {})
        self.assertNotEqual(call("mark", "--name", "-bad").returncode, 0)
        self.assertNotEqual(call("failed", "--reason", "Bad Reason").returncode, 0)
        self.state.write_text("nope", encoding="utf-8")
        self.assertEqual(call("has", "--name", "gone").returncode, 2)   # 读不出来不当成「不在」
        self.assertEqual(call("run", *arguments).returncode, 2)

    def test_publishable_count_matches_what_the_bundle_would_publish(self) -> None:
        """删到一台不剩要靠它：启用的 AWG 加启用的 VLESS 客户端，停用的不算。"""
        self.assertEqual(cleanup.publishable_count(self.peers, self.vless), 2)
        self.peers.write_text("", encoding="utf-8")
        self.disabled.write_text("old\t10.20.0.7\n", encoding="utf-8")
        self.vless.write_text(json.dumps({"clients": {"phone": {"enabled": False}}}), encoding="utf-8")
        self.assertEqual(cleanup.publishable_count(self.peers, self.vless), 0)
        # peers.tsv 不在、VLESS 客户端读不懂：不知道，不能当成一台不剩（发空的会盖掉现有订阅）
        self.peers.unlink()
        self.assertEqual(cleanup.publishable_count(self.peers, self.vless), -1)
        self.peers.write_text("", encoding="utf-8")
        self.vless.write_text("not json", encoding="utf-8")
        self.assertEqual(cleanup.publishable_count(self.peers, self.vless), -1)

    def test_bad_state_is_refused(self) -> None:
        for text in ("nope", '{"schema_version":1,"names":{"-x":{"attempts":0,"next_epoch":0}}}',
                     '{"schema_version":1,"names":{"x":{"attempts":-1,"next_epoch":0}}}',
                     '{"schema_version":1,"names":{"x":{"attempts":0,"next_epoch":0,"reason":"Bad"}}}',
                     '{"schema_version":1,"names":{"x":{"attempts":0,"next_epoch":0,"other":1}}}'):
            self.state.write_text(text, encoding="utf-8")
            with self.subTest(text=text), self.assertRaises(cleanup.CleanupError):
                cleanup.load(self.state)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""换订阅令牌走一次完整的订阅刷新：客户端档案里写着带令牌的订阅地址，要跟着重写（设计 7.1）。

跑真的 debian_file_manager.sh 刷新流程，只把渲染、生成、systemd 换成假件；假的生成照 clash_bundle 的规矩分令牌：
沿用的令牌里有就沿用，没有就新给一个。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
STUBS = r'''source "$1"
use_clash_service
resolve_source_file() { printf '%s\n' "$1"; }
sync_server_relay_if_configured() { return 0; }
chown() { return 0; }
install() {
  local operands=()
  while (($#)); do case "$1" in -m|-o|-g) shift 2 ;; *) operands+=("$1"); shift ;; esac; done
  cp "${operands[@]}"
}
render_clash_skeleton() { cp "$1" "$2"; printf '{}' > "$3"; }
verify_clash_vless_relay_bundle() { return 0; }
verify_mid_identity_bundle() { return 0; }
generate_clash_bundle() {
  printf '%s\n' "$4" >> "${GENERATE_LOG}"
  python3 - "$2" "$4" "$5" "${CONFIG_PATH}" <<'PY'
import json, pathlib, secrets, sys
staging, token_source, candidate, current = map(pathlib.Path, sys.argv[1:])
kept = {item["peer_name"]: item["token"] for item in json.loads(token_source.read_text()).get("downloads", [])}
config = json.loads(current.read_text())
for item in config["downloads"]:
    item["token"] = kept.get(item["peer_name"]) or secrets.token_hex(32)
    (staging / item["download_name"]).write_text("subscription for " + item["token"])
candidate.write_text(json.dumps(config))
PY
}
'''


class TokenRotationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)
        self.config_dir = self.path / "config"
        self.config_dir.mkdir()
        self.data = self.path / "data"
        self.payload = self.data / "clash-subscriptions"
        self.payload.mkdir(parents=True)
        self.config = self.config_dir / "clash-config.json"
        self.original = {"mode": "clash", "port": 8444, "server_address": "vpn.example.com",
                         "cert_path": "/etc/example/cert", "key_path": "/etc/example/key",
                         "downloads": [{"peer_name": name, "token": token, "download_name": f"clash-{name}.yaml",
                                        "payload_path": str(self.payload / f"clash-{name}.yaml")}
                                       for name, token in (("desk", "a" * 64), ("nas", "b" * 64))]}
        self.config.write_text(json.dumps(self.original))
        (self.path / "clash-inputs.json").write_text("{}")
        self.fakebin = self.path / "bin"
        self.fakebin.mkdir()
        self.systemctl_log = self.path / "systemctl.log"
        (self.fakebin / "systemctl").write_text(f"#!/bin/sh\necho \"$*\" >> '{self.systemctl_log}'\nexit 0\n")
        (self.fakebin / "systemctl").chmod(0o700)
        (self.fakebin / "sleep").write_text("#!/bin/sh\nexit 0\n")
        (self.fakebin / "sleep").chmod(0o700)
        self.generate_log = self.path / "generate.log"
        self.environment = {
            **os.environ,
            "PATH": os.pathsep.join([str(self.fakebin), str(Path(sys.executable).parent), os.environ["PATH"]]),
            "CONFIG_DIR": str(self.config_dir), "DATA_DIR": str(self.data), "SERVER_KIT_CONFIG_DIR": str(self.path),
            "CLASH_CONFIG_PATH": str(self.config), "GENERATE_LOG": str(self.generate_log),
        }

    def run_script(self, command: str) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", "-c", STUBS + command, "test", str(ROOT / "debian_file_manager.sh")],
                              capture_output=True, text=True, env=self.environment)

    def tokens(self) -> dict[str, str]:
        return {item["peer_name"]: item["token"] for item in json.loads(self.config.read_text())["downloads"]}

    def test_one_node_gets_a_new_token_and_its_files_are_regenerated(self) -> None:
        result = self.run_script('rotate_clash_item_token desk')
        self.assertEqual(result.returncode, 0, result.stderr)
        tokens = self.tokens()
        self.assertNotEqual(tokens["desk"], "a" * 64)
        self.assertEqual(tokens["nas"], "b" * 64)
        # 不是只改配置：文件是这次重新生成的，里面写的就是新令牌（档案里的订阅地址同理）
        self.assertEqual((self.payload / "clash-desk.yaml").read_text(), "subscription for " + tokens["desk"])
        self.assertEqual(len(self.generate_log.read_text().splitlines()), 1)
        self.assertEqual(list(self.config_dir.glob(".clash-tokens.*")), [])

    def test_rotating_everything(self) -> None:
        result = self.run_script('rotate_link >/dev/null; show_link() { :; }')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(all(token not in {"a" * 64, "b" * 64} for token in self.tokens().values()))

    def test_failed_check_leaves_old_links_working(self) -> None:
        """审查第 2 条：换令牌是在 `refresh_clash_subscriptions … || …` 里调的，set -e 不起作用；
        中转校验或生成失败时，新令牌不能生效、发布目录和配置不能换、订阅服务不能重启。"""
        old_file = self.payload / "clash-desk.yaml"
        old_file.write_text("subscription for " + "a" * 64)
        for label, breaks in (("中转校验失败", "verify_clash_vless_relay_bundle() { return 1; }"),
                              ("MID 身份核对失败（X17）", "verify_mid_identity_bundle() { return 1; }"),
                              ("生成失败", "generate_clash_bundle() { return 1; }")):
            with self.subTest(label=label):
                result = self.run_script(breaks + "\nrotate_clash_item_token desk")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.tokens(), {"desk": "a" * 64, "nas": "b" * 64})
                self.assertEqual(old_file.read_text(), "subscription for " + "a" * 64)
                self.assertEqual(sorted(path.name for path in self.payload.iterdir()), ["clash-desk.yaml"])
                restarts = self.systemctl_log.read_text() if self.systemctl_log.exists() else ""
                self.assertNotIn("restart", restarts)
                self.assertEqual(list(self.config_dir.glob(".clash-*")), [])

    def test_install_clash_publishes_only_when_the_mid_check_passes(self) -> None:
        """X17 第二段（审查一低 10、二低 2）：install-clash 那条路上订阅生成以后也过 verify_mid_identity_bundle；没过就
        不挪发布目录、不装配置、不起服务；过了就真发（正面对照：替身掉的 prepare_directories 本来会建归档目录，这里补建，
        不然核对过了也会卡在挪目录上，「没发」就不说明是核对拦的）。"""
        old_file = self.payload / "clash-desk.yaml"
        (self.path / "vless-access.json").write_text("{}")
        (self.data / "clash-subscription-backups").mkdir()
        stubs = """VLESS_ACCESS_PATH="$SERVER_KIT_CONFIG_DIR/vless-access.json"
for step in install_dependencies create_service_user prepare_directories install_certbot configure_clash_inputs \\
    obtain_public_certificate deploy_public_certificate write_server_program write_systemd_service \\
    write_certificate_automation enable_certificate_timer show_clash_links; do eval "$step() { :; }"; done
enable_service() { echo enabled >> "${GENERATE_LOG}"; }
render_clash_skeleton() { printf '{"vless_server":"vpn.example.com","vless_port":443,"vless_security":"reality"}' > "$3"; }
get_publication_address() { echo vpn.example.com; }
generate_clash_bundle() { echo 'proxies: [new]' > "$2/clash-desk.yaml"; echo '{"downloads":[]}' > "$5"; }
verify_mid_identity_bundle() { echo "mid-check $1" >> "${GENERATE_LOG}"; return "${MID_CHECK_STATUS}"; }
CLASH_INSTALL_NONINTERACTIVE=1
install_clash_and_run
"""
        for status, published in (("1", False), ("0", True)):
            with self.subTest(mid_check=status):
                old_file.write_text("old", encoding="utf-8")
                self.generate_log.write_text("")
                before = self.config.read_text()
                self.environment["MID_CHECK_STATUS"] = status
                result = self.run_script(stubs)
                log = self.generate_log.read_text().splitlines()
                self.assertTrue(log and log[0].startswith("mid-check ") and "/.clash-subscriptions." in log[0], log)
                if published:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("enabled", log)
                    self.assertEqual(old_file.read_text(encoding="utf-8"), "proxies: [new]\n")
                    self.assertEqual(json.loads(self.config.read_text()), {"downloads": []})
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("enabled", log)
                    self.assertEqual(old_file.read_text(encoding="utf-8"), "old")
                    self.assertEqual(self.config.read_text(), before)

    def test_refresh_drops_the_files_of_a_removed_device(self) -> None:
        """X16：删设备后刷新是整份重生成、整个目录换掉：生成里没有的那台，订阅、档案、enroll 文件都没了。"""
        for name in ("clash-gone.yaml", "moonsage-gone.json", "moonsage-enroll+gone.json"):
            (self.payload / name).write_text("old", encoding="utf-8")
        result = self.run_script('refresh_clash_subscriptions >/dev/null')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(path.name for path in self.payload.iterdir()), ["clash-desk.yaml", "clash-nas.yaml"])

    def test_new_device_under_an_old_name_does_not_keep_the_old_token(self) -> None:
        """X16：manager 发布新节点时设 ROTATE_TOKEN_NODE=<名字>（环境变量，经 refresh-clash 传进来）：同名旧设备的
        令牌还挂在配置里也不沿用；不设时照旧沿用。"""
        result = self.run_script('refresh_clash_subscriptions >/dev/null')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.tokens(), {"desk": "a" * 64, "nas": "b" * 64})
        result = self.run_script('export ROTATE_TOKEN_NODE=desk; refresh_clash_subscriptions >/dev/null')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(self.tokens()["desk"], "a" * 64)
        self.assertEqual(self.tokens()["nas"], "b" * 64)

    def test_empty_bundle_passes_the_check_only_when_allowed(self) -> None:
        """X16：删到一台不剩时发空的（refresh-clash --allow-empty，manager 核过才给，不从环境读）；平时空的照旧拒绝。"""
        empty = self.path / "empty-bundle"
        empty.mkdir()
        for allowed, expected in (("0", False), ("1", True)):
            command = (f'source "$1"; verify_clash_vless_relay_bundle "{empty}" "{self.path}/no-relay.json" '
                       f'"{self.path}/clash-inputs.json" "{self.path}/no-rules.json" {allowed}')
            with self.subTest(allowed=allowed):
                result = subprocess.run(["bash", "-c", command, "test", str(ROOT / "debian_file_manager.sh")],
                                        capture_output=True, text=True,
                                        env={**self.environment, "CLASH_ALLOW_EMPTY": "1"})   # 环境里的开关不认
                self.assertEqual(result.returncode == 0, expected, result.stderr)
                if not expected:
                    self.assertIn("没有生成可校验的订阅", result.stderr)

    def test_allow_empty_reaches_the_generator_only_from_the_command_line(self) -> None:
        """refresh-clash --allow-empty 才把许空交给生成那步；环境变量 CLASH_ALLOW_EMPTY 不认。"""
        stub = 'generate_clash_bundle() { printf "%s\\n" "${9:-0}" >> "${GENERATE_LOG}"; return 1; }\n'
        for command, expected in (("refresh_clash_subscriptions", "0"),
                                  ('refresh_clash_subscriptions "" "" 0 1', "1")):
            with self.subTest(command=command):
                self.generate_log.unlink(missing_ok=True)
                environment = {**self.environment, "CLASH_ALLOW_EMPTY": "1"}
                subprocess.run(["bash", "-c", STUBS + stub + command, "test", str(ROOT / "debian_file_manager.sh")],
                               capture_output=True, text=True, env=environment)
                self.assertEqual(self.generate_log.read_text().strip(), expected)

    def test_generator_gets_allow_empty_from_its_argument_not_the_environment(self) -> None:
        """真的 generate_clash_bundle：第 9 个参数是 1 才给 clash_bundle --allow-empty；环境里的 CLASH_ALLOW_EMPTY 不认
        （项目规矩：安全开关别从环境读）。"""
        summary = self.path / "summary.json"
        summary.write_text("{}", encoding="utf-8")
        capture = self.path / "bundle-args"
        script = ('source "$1"; python3() { printf "%s\\n" "$*" > "' + str(capture) + '"; }; '
                  'AMNEZIAWG_PEER_DB=/nonexistent; set +u; '   # 本机 bash 3.2：空数组在 set -u 下算没定义（生产是 bash 5）
                  'generate_clash_bundle base staging final existing out 8444 '
                  'vpn.example.com "' + str(summary) + '" "$2"')
        for flag, environment_flag, expected in (("1", "0", True), ("0", "1", False), ("", "1", False)):
            with self.subTest(flag=flag, environment_flag=environment_flag):
                capture.unlink(missing_ok=True)
                subprocess.run(["bash", "-c", script, "test", str(ROOT / "debian_file_manager.sh"), flag],
                               capture_output=True, text=True,
                               env={**self.environment, "CLASH_ALLOW_EMPTY": environment_flag})
                self.assertEqual("--allow-empty" in capture.read_text(), expected)

    def test_unknown_node_is_refused_before_anything_is_generated(self) -> None:
        result = self.run_script('rotate_clash_item_token ghost')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.generate_log.exists())
        self.assertEqual(self.tokens(), {"desk": "a" * 64, "nas": "b" * 64})


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""X17 第二步 `debian_vless_manager.sh mid-legacy-retire`：把共用 MID 身份（通用客户端）的 UUID 换成哪都不发的值。

不上线跑，主线在老板最后一起测完、看过 server-kit-mid-legacy 的统计以后跑。真跑 shell 函数和 server_kit_relay；
systemctl、xray、订阅刷新换成假件。
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from lib.server_kit_relay import enable_vless, initialize, mid_client_uuid, render_xray
from lib.server_kit_relay_config import load_config

REPOSITORY = Path(__file__).resolve().parent.parent
LEGACY_ID = "11111111-1111-4111-8111-111111111111"
MOCKS = r'''
source "$REPOSITORY/debian_vless_manager.sh"
CONFIG_DIR="$CASE_DIR/config"
CONFIG_PATH="$CONFIG_DIR/config.json"
SERVER_RELAY_CONFIG="$CASE_DIR/server-relay.json"
PUBLIC_STATE_FILE="$CASE_DIR/vless-manager-public"
SERVER_KIT_DIR="$CASE_DIR/server-kit"
CLASH_SERVICE_CONFIG="$CASE_DIR/clash-config.json"
CLASH_PAYLOAD_DIR="$CASE_DIR/payload"
FILE_MANAGER="$CASE_DIR/file-manager.sh"
XRAY_BIN=/usr/bin/true
activate_xray_candidate() {
  printf 'activate\n' >> "$CASE_DIR/events"
  [[ "${ACTIVATE_FAIL:-0}" != 1 ]] || return 1
  cp "$CONFIG_PATH" "$2"
  cp "$1" "$CONFIG_PATH"
}
clash_public_config() { printf 'public-config %s\n' "$(read_public_inbound | sed -n 3p)"; }
'''


class MidLegacyRetireShellTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = root = Path(self.temporary.name)
        (root / "config").mkdir()
        (root / "server-kit").mkdir()
        (root / "payload").mkdir()
        relay = root / "server-relay.json"
        initialize(relay, 2083)
        enable_vless(relay)
        (root / "peers.tsv").write_text("office-pc\t10.20.0.101\n", encoding="utf-8")
        (root / "policy.json").write_text('{"version":1,"clients":{}}', encoding="utf-8")
        (root / "inputs.json").write_text(json.dumps({
            "version": 4, "airports": [], "default_exit_id": "111111111111", "awg_exit_selections": {},
            "exits": [{"id": "111111111111", "name": "Primary",
                       "proxy": {"type": "socks5", "server": "exit.example.com", "port": 1080}}]}), encoding="utf-8")
        (root / "xray-old.json").write_text(json.dumps({
            "inbounds": [{"tag": "vless-public", "listen": "0.0.0.0", "port": 443, "protocol": "vless",
                          "settings": {"clients": [{"id": LEGACY_ID, "level": 0, "flow": "xtls-rprx-vision"}],
                                       "decryption": "none"},
                          "streamSettings": {"security": "reality", "realitySettings": {
                              "serverNames": ["www.example.com"], "shortIds": ["0123456789abcdef"]}}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}], "routing": {"rules": []}}), encoding="utf-8")
        # 第一步上线以后的样子：relay-refresh 写过、订阅换成了每台自己的
        rendered = render_xray(relay, root / "inputs.json", root / "xray-old.json", root / "peers.tsv",
                               root / "policy.json")
        self.installed = json.dumps(rendered)
        (root / "config" / "config.json").write_text(self.installed, encoding="utf-8")
        self.own = mid_client_uuid(load_config(relay), "office-pc")
        self.publish("office-pc", self.own)
        (root / "clash-config.json").write_text("{}", encoding="utf-8")
        (root / "vless-manager-public").write_text(
            f'VLESS_PUBLIC_PORT="443"\nVLESS_PUBLIC_UUID="{LEGACY_ID}"\nVLESS_PUBLIC_SERVER_NAME="www.example.com"\n'
            'VLESS_PUBLIC_REALITY_KEY="key"\nVLESS_PUBLIC_SHORT_ID="0123456789abcdef"\n'
            'VLESS_PUBLIC_LISTEN_ADDRESS="0.0.0.0"\nVLESS_PUBLIC_CLIENT_ADDRESS="203.0.113.7"\n', encoding="utf-8")
        (root / "server-kit" / "public-vless-clash.yaml").write_text(f"uuid: {LEGACY_ID}\n", encoding="utf-8")
        (root / "file-manager.sh").write_text(
            '[[ "$1" == refresh-clash ]] || exit 9\nprintf "refresh-clash\\n" >> "$CASE_DIR/events"\n'
            'exit "${PUBLISH_FAIL:-0}"\n', encoding="utf-8")

    def publish(self, name: str, identifier: str) -> None:
        (self.root / "payload" / f"clash-{name}.yaml").write_text(
            "proxies:\n  - name: ENDPOINT.MID.443\n    type: vless\n    server: vpn.example.com\n    port: 443\n"
            f"    uuid: {identifier}\n", encoding="utf-8")

    def run_shell(self, **environment: str) -> subprocess.CompletedProcess:
        # shell 里调的 python3 要是跑题的这个（装着 ruamel.yaml）：照 test_token_rotation 把它的目录放到 PATH 最前，
        # 不然 macOS 上取到系统的 /usr/bin/python3（pg check 就是这样红的）
        path = os.pathsep.join([str(Path(sys.executable).parent), os.environ.get("PATH", "")])
        return subprocess.run(["bash", "-c", MOCKS + "\nretire_mid_legacy"], capture_output=True, text=True,
                              env={**os.environ, "PATH": path, "REPOSITORY": str(REPOSITORY), "CASE_DIR": str(self.root),
                                   **environment})

    def events(self) -> list[str]:
        path = self.root / "events"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def legacy_id(self) -> str:
        config = json.loads((self.root / "config" / "config.json").read_text(encoding="utf-8"))
        return config["inbounds"][0]["settings"]["clients"][0]["id"]

    def state_uuid(self) -> str:
        text = (self.root / "vless-manager-public").read_text(encoding="utf-8")
        return shlex.split(next(line for line in text.splitlines() if line.startswith("VLESS_PUBLIC_UUID="))
                           .split("=", 1)[1])[0]

    def test_retire_refreshes_first_then_swaps_the_shared_uuid_everywhere_it_is_kept(self) -> None:
        result = self.run_shell()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.events(), ["refresh-clash", "activate", "refresh-clash"])
        new = self.legacy_id()
        self.assertNotEqual(new, LEGACY_ID)
        # 改伪装域名、前门、监听事务都从状态文件读 UUID 再写回：状态文件不跟着换，旧值会被写回去
        self.assertEqual(self.state_uuid(), new)
        state = (self.root / "vless-manager-public").read_text(encoding="utf-8").splitlines()
        # 手加的键留着（审查一低 3）；记上退役标记（低 4：订阅骨架带进摘要，没了身份密钥时拒发）
        self.assertIn('VLESS_PUBLIC_CLIENT_ADDRESS="203.0.113.7"', state)
        self.assertEqual(state.count('VLESS_PUBLIC_MID_LEGACY_RETIRED="1"'), 1)
        self.assertNotIn(LEGACY_ID, (self.root / "server-kit" / "public-vless-clash.yaml").read_text(encoding="utf-8"))
        self.assertNotIn(LEGACY_ID, result.stdout + result.stderr)
        self.assertNotIn(new, result.stdout + result.stderr)   # 新值不往终端打
        # 再跑一次：已经退役过，不换、不重启
        os.unlink(self.root / "events")
        again = self.run_shell()
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertNotIn("activate", self.events())
        self.assertEqual(self.legacy_id(), new)
        self.assertEqual((self.root / "vless-manager-public").read_text(encoding="utf-8").count("MID_LEGACY_RETIRED"), 1)

    def test_state_file_lines_in_odd_forms_do_not_shadow_the_new_uuid(self) -> None:
        """审查二低 1：export、行首空格的旧行 source 时会盖掉新值；状态文件只带过两个已知键，写完再读一次核。"""
        path = self.root / "vless-manager-public"
        original = path.read_text(encoding="utf-8")
        for odd in (f'export VLESS_PUBLIC_UUID="{LEGACY_ID}"', f'  VLESS_PUBLIC_UUID="{LEGACY_ID}"'):
            with self.subTest(odd=odd):
                path.write_text(original + odd + "\n", encoding="utf-8")
                (self.root / "config" / "config.json").write_text(self.installed, encoding="utf-8")
                result = self.run_shell()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.state_uuid(), self.legacy_id())
                self.assertNotIn(LEGACY_ID, path.read_text(encoding="utf-8"))
                self.assertIn('VLESS_PUBLIC_CLIENT_ADDRESS="203.0.113.7"', path.read_text(encoding="utf-8"))

    def test_state_file_that_cannot_be_rewritten_is_reported(self) -> None:
        """写完再读一次核：状态文件写不进（这里是只读）、读回的还是共用 UUID 时照实报错，不当退役做完了。"""
        if os.geteuid() == 0:
            self.skipTest("root 不受只读权限挡")
        (self.root / "vless-manager-public").chmod(0o400)
        result = self.run_shell()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("读回的 UUID 不是退役值", result.stderr)

    def test_refuses_while_a_published_subscription_still_carries_the_shared_uuid(self) -> None:
        self.publish("old-device", LEGACY_ID)
        result = self.run_shell()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clash-old-device.yaml", result.stderr)
        self.assertNotIn("activate", self.events())
        self.assertEqual(self.legacy_id(), LEGACY_ID)
        self.assertEqual(self.state_uuid(), LEGACY_ID)

    def test_failed_first_refresh_or_activation_changes_nothing(self) -> None:
        for environment in ({"PUBLISH_FAIL": "1"}, {"ACTIVATE_FAIL": "1"}):
            with self.subTest(environment=environment):
                result = self.run_shell(**environment)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.legacy_id(), LEGACY_ID)
                self.assertEqual(self.state_uuid(), LEGACY_ID)

    def test_command_is_wired_and_takes_the_change_lock(self) -> None:
        text = (REPOSITORY / "debian_vless_manager.sh").read_text(encoding="utf-8")
        self.assertRegex(text, r"\|mid-legacy-retire\)\n\s+take_change_lock")
        self.assertRegex(text, r"\n    mid-legacy-retire\)\n[^\n]*\n\s+retire_mid_legacy\n")


if __name__ == "__main__":
    unittest.main()

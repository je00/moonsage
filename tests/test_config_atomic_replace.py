"""98 订阅配置原子写：发布、改端口、失败回滚换 clash-config.json 时，同时读的人只读到整份旧的或整份新的。

96 在 Lima 上测出 `install -m 640 … clash-config.json` 是先删再建：1500 次换里 755 次读到「不在」、2 次读到半份。
这里打到真的管理函数（refresh_clash_subscriptions、set_service_port，含两处失败回滚），install 用真的
（只去掉 -o/-g，非 root 跑；照 GNU install 先删再建），一边换一边在另一个线程里死读，一次「不在」、一次半份都不许有。
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ROUNDS = 3         # 一次刷新换一到两回配置
PORT_ROUNDS = 3    # 改端口快些；单数轮，换成了的话最后是 9002

STUBS = r'''source "$1"
use_clash_service
# 真 install，只去掉 -o/-g（非 root 改不了属主）；照 GNU install（生产 Debian 13）换已有文件那样先删再建：
# macOS 的 BSD install 不删，不先删的话旧写法在 mac 上也是绿的
install() {
  local operands=()
  while (($#)); do case "$1" in -o|-g) shift 2 ;; *) operands+=("$1"); shift ;; esac; done
  rm -f -- "${operands[${#operands[@]}-1]}"   # bash 3.2 没有负下标
  command install "${operands[@]}"
}
chown() { return 0; }
resolve_source_file() { printf '%s\n' "$1"; }
sync_server_relay_if_configured() { return 0; }
render_clash_skeleton() { cp "$1" "$2"; printf '{}' > "$3"; }
verify_clash_vless_relay_bundle() { return 0; }
verify_mid_identity_bundle() { return 0; }
generate_clash_bundle() {
  python3 - "$2" "$5" "${CONFIG_PATH}" <<'PY'
import json, pathlib, sys
staging, candidate, current = map(pathlib.Path, sys.argv[1:])
config = json.loads(current.read_text())
config["generation"] = config.get("generation", 0) + 1
(staging / "clash-desk.yaml").write_text("new")
candidate.write_text(json.dumps(config))
PY
}
'''


class ReplaceBed(unittest.TestCase):
    """台子：一份大配置、假 systemctl/ss/sleep；一边跑管理函数一边死读。本身没有题。"""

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
        # 配置写大一点（约 0.5 MB），先删再建的那一下读的人才撞得上
        self.config.write_text(json.dumps({
            "mode": "clash", "port": 9001, "server_address": "vpn.example.com",
            "downloads": [{"peer_name": f"n{index}", "token": "ab" * 32, "download_name": f"clash-n{index}.yaml",
                           "payload_path": str(self.payload / f"clash-n{index}.yaml")} for index in range(3000)]}))
        self.config.chmod(0o640)
        (self.path / "clash-inputs.json").write_text("{}")
        self.fakebin = self.path / "bin"
        self.fakebin.mkdir()
        # SYSTEMCTL_RESTART_FAILS=1：restart 失败，走回滚；SS_LISTENING=0：改端口后端口没起来，走回滚
        self.write_fake("systemctl", '[ "$1" = restart ] && [ "${SYSTEMCTL_RESTART_FAILS:-0}" = 1 ] && exit 1\nexit 0\n')
        self.write_fake("ss", '[ "${SS_LISTENING:-1}" = 1 ] && echo "LISTEN 0 128 *:9001 *:*"\nexit 0\n')
        self.write_fake("sleep", "exit 0\n")
        self.environment = {
            **os.environ,
            "PATH": os.pathsep.join([str(self.fakebin), str(Path(sys.executable).parent), os.environ["PATH"]]),
            "CONFIG_DIR": str(self.config_dir), "DATA_DIR": str(self.data), "SERVER_KIT_CONFIG_DIR": str(self.path),
            "CLASH_CONFIG_PATH": str(self.config),
        }

    def write_fake(self, name: str, body: str) -> None:
        (self.fakebin / name).write_text("#!/bin/sh\n" + body)
        (self.fakebin / name).chmod(0o700)

    def replace_while_reading(self, loop: str, **environment: str) -> dict:
        seen = {"好": 0, "不在": 0, "半份": 0}
        stop = threading.Event()

        def read() -> None:
            while not stop.is_set():
                try:
                    json.loads(self.config.read_bytes())
                    seen["好"] += 1
                except FileNotFoundError:
                    seen["不在"] += 1
                except ValueError:
                    seen["半份"] += 1

        reader = threading.Thread(target=read)
        reader.start()
        try:
            result = subprocess.run(["bash", "-c", STUBS + loop, "test", str(ROOT / "debian_file_manager.sh")],
                                    capture_output=True, text=True, env={**self.environment, **environment})
        finally:
            stop.set()
            reader.join()
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertGreater(seen["好"], 0)
        return seen

    def assert_config_intact(self) -> None:
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o640)
        self.assertEqual(sorted(path.name for path in self.config_dir.iterdir()), ["clash-config.json"])


class RefreshGapTests(ReplaceBed):
    def test_refresh_publishes_without_a_gap(self) -> None:
        seen = self.replace_while_reading(
            f'for round in $(seq {ROUNDS}); do refresh_clash_subscriptions >/dev/null || exit 1; done')
        self.assertEqual((seen["不在"], seen["半份"]), (0, 0), seen)
        self.assertEqual(json.loads(self.config.read_text())["generation"], ROUNDS)
        self.assert_config_intact()

    def test_refresh_rollback_after_failed_restart_has_no_gap(self) -> None:
        seen = self.replace_while_reading(
            f'for round in $(seq {ROUNDS}); do ! refresh_clash_subscriptions 2>/dev/null || exit 1; done',
            SYSTEMCTL_RESTART_FAILS="1")
        self.assertEqual((seen["不在"], seen["半份"]), (0, 0), seen)
        self.assertNotIn("generation", json.loads(self.config.read_text()))
        self.assert_config_intact()


class PortGapTests(ReplaceBed):
    LOOP = (f'for round in $(seq {PORT_ROUNDS}); do '
            'port="$(read_config_field port)"; set_service_port "$((port == 9001 ? 9002 : 9001))" '
            '>/dev/null 2>&1 || true; done')

    def test_port_change_has_no_gap(self) -> None:
        seen = self.replace_while_reading(self.LOOP)
        self.assertEqual((seen["不在"], seen["半份"]), (0, 0), seen)
        self.assertEqual(json.loads(self.config.read_text())["port"], 9002)
        self.assert_config_intact()

    def test_port_rollback_has_no_gap(self) -> None:
        seen = self.replace_while_reading(self.LOOP, SS_LISTENING="0")
        self.assertEqual((seen["不在"], seen["半份"]), (0, 0), seen)
        self.assertEqual(json.loads(self.config.read_text())["port"], 9001)
        self.assert_config_intact()


class ReplaceHelperTests(ReplaceBed):
    def test_helper_keeps_target_on_failure(self) -> None:
        """换不成（装临时文件失败）：目标一字不动，临时文件不留。"""
        before = self.config.read_bytes()
        result = subprocess.run(["bash", "-c", 'source "$1"; install() { return 1; }\n'
                                 'replace_file_atomically "$2" "$3" 640 root secure-file',
                                 "test", str(ROOT / "lib/atomic_file_replace.sh"), str(self.path / "clash-inputs.json"),
                                 str(self.config)], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.config.read_bytes(), before)
        self.assert_config_intact()

    def test_helper_without_attributes_keeps_the_source_ones(self) -> None:
        """前门回滚那处不给属性：照 cp -a 存的备份的权限。"""
        backup = self.path / "backup.json"
        backup.write_text('{"restored": true}')
        backup.chmod(0o604)
        result = subprocess.run(["bash", "-c", 'source "$1"; replace_file_atomically "$2" "$3"', "test",
                                 str(ROOT / "lib/atomic_file_replace.sh"), str(backup), str(self.config)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.config.read_text()), {"restored": True})
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o604)
        self.assertEqual(sorted(path.name for path in self.config_dir.iterdir()), ["clash-config.json"])


class NoDirectWritesTests(unittest.TestCase):
    """结构题：两个脚本里不再有直接以配置路径为目标的 install、cp、mv；都 source 那份函数。"""

    def test_no_direct_install_cp_or_mv_onto_the_config(self) -> None:
        for script, variable in (("debian_file_manager.sh", "CONFIG_PATH"), ("server-kit-manager.sh", "CLASH_CONFIG")):
            text = (ROOT / script).read_text(encoding="utf-8")
            with self.subTest(script=script):
                direct = [line.strip() for line in text.splitlines()
                          if re.search(r"^\s*(?:if !\s+|!\s+|\|\|\s+)?(?:install|cp|mv)\b.*\"\$\{" + variable
                                       + r"\}(?:\.[^\"]*)?\"\s*(?:\|\||;|$)", line)]
                self.assertEqual(direct, [])
                self.assertIn('source "${SCRIPT_DIR}/lib/atomic_file_replace.sh"', text)
                self.assertIn("replace_file_atomically", text)


if __name__ == "__main__":
    unittest.main()

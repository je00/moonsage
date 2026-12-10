#!/usr/bin/env python3
"""amneziawg-setup.sh 里哪些操作在规则装上以后清连接（X10）：改访问策略一律清（主线 11-19），停用、删除、换钥匙清；
清失败不改返回值；规则先装后清；命令行 apply-rules 拿锁、有待应用策略时拒绝；clear-connections 有错退非 0。
备份恢复以后的 restore-sync：照现在的代码重新生成、装上规则（补上 pickup）再清；规则装不上就不清，只记一次失败。

只在本机跑：nft、清连接那一步都是假的，策略的渲染、提交用真件。
"""

from __future__ import annotations

import base64
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEY = base64.b64encode(b"k" * 32).decode()
NEW_KEY = base64.b64encode(b"n" * 32).decode()

SCRIPT = r'''
source "$1/amneziawg-setup.sh"
SCRIPT_DIR="$1"
root="$2"
fail="$3"
AWG_DIR="$root"
AWG_ACCESS_PATH="$root/active.json"
AWG_ACCESS_PENDING_PATH="$root/pending.json"
PEER_DB="$root/peers.tsv"
DISABLED_PEER_DB="$root/peers.disabled.tsv"
PEER_CREDENTIAL_DB="$root/credentials.tsv"
NFT_RULES_PATH="$root/rules.nft"
MANAGEMENT_LOCK_PATH="$root/management-change.lock"
AWG_PRIMARY_PORT=443
AWG_BACKUP_PORT1=1848
AWG_BACKUP_PORT2=""
AWG_SERVER_IP=10.20.0.1
AWG_SUBNET_CIDR=10.20.0.0/24
DRY_RUN=0
load_state() { :; }
ensure_layout() { :; }
validate_settings() { :; }
record_audit() { :; }
green() { :; }
ensure_server_key() { SERVER_PUBLIC_KEY=server; }
enrollment_pending() { return 1; }
rekey_applied() { return 0; }
# 先后顺序都记进 events：装规则（nft -f、apply_configuration）和清连接谁先谁后
event() { printf '%s|%s\n' "$step" "$*" >> "$root/events"; }
render_configuration() { render_nft_rules; }
apply_configuration() { event apply; nft --check -f "${NFT_RULES_PATH}" && nft -f "${NFT_RULES_PATH}"; }
nft() { event nft "$@"; }
timeout() { shift; "$@"; }
clear_error=""
python3() {
  if [[ " $* " == *" clear-conntrack "* ]]; then
    local all="$*"
    event clear
    printf '%s|%s\n' "$step" "${all##*clear-conntrack }" >> "$root/clears"
    [[ "$fail" != clear ]] || return 1
    printf '{"at": "%s", "error": "%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$clear_error" > "$root/conntrack-clear.json"
    [[ -z "$clear_error" ]]
    return
  fi
  command python3 "$@"
}
run() { step="$1"; shift; local code=0; "$@" || code=$?; printf '%s=%s\n' "$step" "$code" >> "$root/status"; }
run allow change_access_policy allow a b
run mode-restricted change_access_policy mode a restricted
run deny change_access_policy deny a b
run mode-unrestricted change_access_policy mode a unrestricted
run block-on change_access_policy peer-ports on
run block-off change_access_policy peer-ports off
run batch change_access_policy allow-batch a <<< '[{"target": "b", "network": "tcp", "ports": "22"}]'
run mode-restricted-again change_access_policy mode a restricted
run allow-all change_access_policy allow a all
run disable set_peer_enabled c 0
run enable set_peer_enabled c 1
run rekey rekey_peer b "$4" <<< "$5"
run remove remove_peer c
modprobe() { printf 'modprobe %s\n' "$*" >> "$root/modprobe"; }
nft() { event nft "$@"; printf 'nft %s\n' "$*" >> "$root/nft"; }
CONNTRACK_MODULES_LOAD="$root/modules-load.d/server-kit-conntrack.conf"
run module ensure_conntrack_module
run apply reapply_rules
# 命令行 apply-rules：拿管理变更锁；有待应用的策略、锁被占着都拒绝
flock() { return 0; }
nft() { event nft "$@"; }
run apply-command apply_rules_command
printf '{}\n' > "$root/pending.json"
run apply-pending apply_rules_command 2> "$root/apply-pending.err"
rm -f -- "$root/pending.json"
flock() { return 1; }
run apply-busy apply_rules_command 2> "$root/apply-busy.err"
# 命令行 clear-connections：清出错、这一次没写出结果都退非 0
run clear-command clear_connections_command > "$root/clear-command.out"
clear_error="netlink 出错"
run clear-command-error clear_connections_command > /dev/null
clear_error=""
# 正在跑的：awg0 的 [Interface] 和盘上的一样（awg showconf 读 running.conf），nat 把备用口 1848 转到 443。
# 第三个参数 showconf：照生产上 awg showconf 的样子（主线 11-19 只读核的字段名），[Interface] 多 6 个、每个 [Peer]
# 多 1 个盘上没有的字段；比对只比点名的那 14 个，多出来的不算不同。
CONF="$root/awg0.conf"
interface() {
  printf '[Interface]\nPrivateKey = %s\nListenPort = %s\n' "$1" "$2"
  [[ "${3:-}" != showconf ]] || printf 'ContentPaddingAddition = 0\nKeepaliveTimeout = 10\nMaxHandshakeAttempts = 20\nRejectAfterTime = 180\nRekeyAfterTime = 120\nRekeyTimeout = 5\n'
  printf 'Jc = 4\nJmin = 40\nJmax = 70\nS1 = 0\nH1 = 11\nH2 = 12\nH3 = 13\nH4 = 14\n\n[Peer]\nPublicKey = p\n'
  [[ "${3:-}" != showconf ]] || printf 'AdvancedSecurity = off\n'
  printf 'AllowedIPs = 10.20.0.10/32\n'
}
interface disk-key 443 > "$CONF"
interface disk-key 443 showconf > "$root/running.conf"
running_nat='udp dport 1848 counter packets 0 bytes 0 redirect to :443 comment "server-kit AWG 备用入口"'
awg() { [[ "$1" == showconf ]] && cat "$root/running.conf"; }
awg-quick() { [[ "$1" == strip ]] && grep -v '^S1 = ' "$2"; }   # S1 = 0 不打也算一样
nft_list() { [[ "$1" == list ]] && printf '%s\n' "$running_nat"; }
old_rules() { printf 'table inet server_kit_amneziawg_filter {\n}\n' > "$root/rules.nft"; }
# 恢复了一份 X10 之前的备份：规则文件是旧的，没有 pickup 链
old_rules
nft() { nft_list "$@" && return; event nft "$@"; printf 'nft %s\n' "$*" >> "$root/nft-restore"; }
run restore-sync sync_after_restore
cp "$root/rules.nft" "$root/rules-after-restore.nft"
nft() { nft_list "$@" && return; event nft "$@"; printf 'nft %s\n' "$*" >> "$root/nft-restore"; return 1; }   # 装不上
run restore-sync-fail sync_after_restore 2> "$root/restore-sync-fail.err"
# 恢复改了 AWG 端口：awg0 还听着旧主端口；或者 nat 里装的是旧备用口。不装、不清，规则文件照样写到盘上
nft() { nft_list "$@" && return; event nft "$@"; printf 'nft %s\n' "$*" >> "$root/nft-restore"; }
old_rules
interface disk-key 51820 showconf > "$root/running.conf"
run restore-sync-port sync_after_restore 2> "$root/restore-sync-port.err"
cp "$root/rules.nft" "$root/rules-after-port.nft"
old_rules
interface disk-key 443 showconf > "$root/running.conf"
running_nat='udp dport 8443 counter packets 0 bytes 0 redirect to :443 comment "server-kit AWG 备用入口"'
run restore-sync-backup sync_after_restore 2> "$root/restore-sync-backup.err"
'''

EXPECTED_FAILURES = {"apply-pending", "apply-busy", "clear-command-error"}
MISMATCH = "恢复后的 AWG 和正在跑的不一致"


class RevokeHookTests(unittest.TestCase):
    """脚本每种模式只跑一次（一次 3 秒多，钱花在 49 次起 awg_access.py），两种模式同时跑，各项检查读同一份结果。

    只留一道题 test_hooks、各项检查是它里面的 subTest：pg check 把测试按编号轮流分成几份、各在自己的进程里跑，
    拆成几道题就会每份各跑一遍脚本（X18 量过：7 遍、29–46 秒）。别拆回几道 test_。
    """

    def test_hooks(self) -> None:
        started = {mode: self.start_script(mode) for mode in ("ok", "clear")}
        self.runs: dict[str, tuple[Path, dict[str, str], list[str]]] = {}
        for mode, (root, process) in started.items():
            _stdout, stderr = process.communicate(timeout=120)   # wait: 兜底，正常 3–4 秒跑完
            self.assertEqual(process.returncode, 0, stderr)
            status = dict(line.split("=", 1) for line in (root / "status").read_text(encoding="utf-8").split())
            clears = (root / "clears").read_text(encoding="utf-8").splitlines()
            self.runs[mode] = (root, status, clears)
        for name in sorted(name for name in dir(self) if name.startswith("check_")):
            with self.subTest(check=name.removeprefix("check_")):
                getattr(self, name)()

    def start_script(self, mode: str) -> tuple[Path, subprocess.Popen]:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        (root / "peers.tsv").write_text("a\t10.20.0.10\nb\t10.20.0.11\nc\t10.20.0.12\n", encoding="utf-8")
        (root / "peers.disabled.tsv").write_text("", encoding="utf-8")
        (root / "credentials.tsv").write_text(
            "".join(f"{name}\t{base64.b64encode(name.encode() * 32).decode()}\t{KEY}\tclient\n" for name in "abc"),
            encoding="utf-8")
        process = subprocess.Popen(["bash", "-c", SCRIPT, "hooks", str(ROOT), str(root), mode, NEW_KEY, KEY],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                   env={**os.environ, "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}"})
        self.addCleanup(lambda: process.poll() is None and (process.kill(), process.wait()))
        return root, process

    def run_script(self, mode: str) -> tuple[dict[str, str], list[str]]:
        self.root, status, clears = self.runs[mode]
        return status, clears

    def check_every_access_change_and_node_removal_clears(self) -> None:
        """改访问策略一律清一次（主线 11-19）：看着是放宽的 allow X all、mode unrestricted 也清；停用、删除、换钥匙清；
        启用、命令行 apply-rules 不清。"""
        status, clears = self.run_script("ok")
        self.assertEqual({step for step, code in status.items() if code != "0"}, EXPECTED_FAILURES, status)
        policy = f"--policy {self.root}/active.json --status {self.root}/conntrack-clear.json"
        self.assertEqual(clears, [
            f"allow|{policy}",
            f"mode-restricted|{policy}",
            f"deny|{policy}",
            f"mode-unrestricted|{policy}",
            f"block-on|{policy}",
            f"block-off|{policy}",
            f"batch|{policy}",
            f"mode-restricted-again|{policy}",
            f"allow-all|{policy}",
            f"disable|{policy} --gone 10.20.0.12",
            f"rekey|{policy} --gone 10.20.0.11",
            f"remove|{policy} --gone 10.20.0.12",
            f"clear-command|{policy}",
            f"clear-command-error|{policy}",
            f"restore-sync|{policy}",
            f"restore-sync-fail|{policy} --not-cleared 恢复后重配 AWG 失败（awg syncconf、装规则），没清连接",
            f"restore-sync-port|{policy} --not-cleared {MISMATCH}（awg0 配置里 ListenPort 不同），没重配、没清连接",
            f"restore-sync-backup|{policy} --not-cleared {MISMATCH}（备用端口：恢复后 1848，正在跑 8443），没重配、没清连接",
        ])

    def check_rules_are_installed_before_connections_are_cleared(self) -> None:
        """每一步真清的（不是 --not-cleared 只记失败的），清之前这一步已经装过规则（nft -f 或 apply_configuration）。"""
        self.run_script("ok")
        events = (self.root / "events").read_text(encoding="utf-8").splitlines()
        cleared = [index for index, line in enumerate(events) if line.endswith("|clear")]
        for index in cleared:
            step = events[index].split("|", 1)[0]
            if step.startswith("clear-command") or step in {"restore-sync-fail", "restore-sync-port", "restore-sync-backup"}:
                continue
            with self.subTest(step=step):
                installed = [line for line in events[:index]
                             if line.split("|", 1)[0] == step and (line.endswith("|apply") or "|nft -f " in line)]
                self.assertTrue(installed, f"{step} 还没装规则就清了")
        for step in ("restore-sync-port", "restore-sync-backup"):   # 端口不一致：一条 nft 都不装
            self.assertFalse([line for line in events if line.startswith(f"{step}|") and not line.endswith("|clear")])

    def check_module_is_loaded_explicitly_and_rules_reapply_without_clearing(self) -> None:
        status, clears = self.run_script("ok")
        self.assertEqual((status["module"], status["apply"], status["apply-command"]), ("0", "0", "0"))
        self.assertEqual((self.root / "modprobe").read_text(encoding="utf-8"), "modprobe nf_conntrack_netlink\n")
        load = (self.root / "modules-load.d/server-kit-conntrack.conf").read_text(encoding="utf-8").splitlines()
        self.assertEqual(load[1:], ["nf_conntrack_netlink"])
        self.assertEqual((self.root / "nft").read_text(encoding="utf-8").splitlines(),
                         [f"nft --check -f {self.root}/rules.nft", f"nft -f {self.root}/rules.nft"])
        self.assertIn("chain pickup", (self.root / "rules.nft").read_text(encoding="utf-8"))
        self.assertFalse(any(line.startswith(("module|", "apply|", "apply-")) for line in clears))

    def check_apply_rules_command_refuses_pending_policy_and_busy_lock(self) -> None:
        status, _clears = self.run_script("ok")
        self.assertEqual((status["apply-pending"], status["apply-busy"]), ("1", "1"))
        self.assertIn("有待应用的访问策略", (self.root / "apply-pending.err").read_text(encoding="utf-8"))
        self.assertIn("已有管理变更正在执行", (self.root / "apply-busy.err").read_text(encoding="utf-8"))
        events = (self.root / "events").read_text(encoding="utf-8")
        self.assertNotIn("apply-pending|nft", events)
        self.assertNotIn("apply-busy|nft", events)

    def check_clear_connections_command_exit_code(self) -> None:
        """clear-connections：这一次写出了结果、没有错才退 0；清出错退非 0；这一次没写出结果（被杀）退非 0、不打印旧文件。"""
        status, _clears = self.run_script("ok")
        self.assertEqual((status["clear-command"], status["clear-command-error"]), ("0", "1"))
        self.assertIn('"at"', (self.root / "clear-command.out").read_text(encoding="utf-8"))
        status, _clears = self.run_script("clear")   # 清连接的进程失败、没写状态文件
        self.assertEqual(status["clear-command"], "1")

    def check_failed_clear_only_warns(self) -> None:
        status, clears = self.run_script("clear")
        failed = {step for step, code in status.items() if code != "0"}
        self.assertEqual(failed, EXPECTED_FAILURES | {"clear-command"}, status)
        self.assertEqual(len(clears), 18)

    def check_restore_sync_reinstalls_rules_with_pickup_then_clears(self) -> None:
        """恢复写回了没有 pickup 的旧规则文件：照恢复后的策略重新生成、装上的规则里有 jump pickup，装上以后才清。"""
        status, _clears = self.run_script("ok")
        self.assertEqual({status[step] for step in ("restore-sync", "restore-sync-fail", "restore-sync-port",
                                                     "restore-sync-backup")}, {"0"})
        self.assertIn("jump pickup", (self.root / "rules-after-restore.nft").read_text(encoding="utf-8"))
        rules = self.root / "rules.nft"
        self.assertEqual((self.root / "nft-restore").read_text(encoding="utf-8").splitlines(), [
            f"nft --check -f {rules}", f"nft -f {rules}",   # 装上，再清
            f"nft --check -f {rules}",                      # 装不上：不装、不清，只记一次失败
        ])                                                  # 端口不一致的两次：一条 nft 都没装
        error = (self.root / "restore-sync-fail.err").read_text(encoding="utf-8")
        self.assertIn("重启 AWG", error)
        self.assertIn("clear-connections", error)

    def check_showconf_extra_fields_do_not_count_as_different(self) -> None:
        """生产上 awg showconf 比盘上多打 7 个字段（[Interface] 6 个、每个 [Peer] 1 个，主线 11-19 只读核的）：
        整段一样时照常重配、清连接（restore-sync 在 clears 里不带 --not-cleared），端口不同时只报 ListenPort。"""
        _status, clears = self.run_script("ok")
        restore = [line for line in clears if line.startswith(("restore-sync|", "restore-sync-port|"))]
        self.assertEqual(len(restore), 2)
        self.assertNotIn("--not-cleared", restore[0])
        self.assertIn("（awg0 配置里 ListenPort 不同）", restore[1])
        self.assertIn("ContentPaddingAddition", (self.root / "running.conf").read_text(encoding="utf-8"))

    def check_restore_sync_with_other_ports_only_writes_the_rules_file(self) -> None:
        """恢复改了 AWG 端口、awg0 没重启：装了 nat 里的备用入口就对不上，所以不装、不清、记失败（clears 见上），
        规则文件照恢复后的策略写到盘上（AWG 重启时 PostUp 装它，带 pickup），提示重启以后再补。"""
        self.run_script("ok")
        self.assertIn("jump pickup", (self.root / "rules-after-port.nft").read_text(encoding="utf-8"))
        for step in ("restore-sync-port", "restore-sync-backup"):
            error = (self.root / f"{step}.err").read_text(encoding="utf-8")
            self.assertIn("重启 AWG", error)
            self.assertIn("clear-connections", error)
            self.assertNotIn("disk-key", error)   # 私钥不进提示


if __name__ == "__main__":
    unittest.main()

"""Read-only platform tests; no real services or firewall changes."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAC = ROOT / 'web/dashboard/script_templates/moonsage-ssh-macos.sh'


class MacRecoveryTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('zsh'), 'requires zsh')
    def test_network_recovery_and_noop(self):
        with tempfile.TemporaryDirectory() as directory:
            script = r'''
set -e
source "$SOURCE"
CONFIG="$TEST_ROOT/sshd_config"; PLIST="$TEST_ROOT/service.plist"
AUTH_TRANSACTION="$TEST_ROOT/transaction"
PORT=22
print -r -- 'Port 22
ListenAddress 192.0.2.10
Match Address *,!192.0.2.0/24
    DenyUsers *
Match all' > "$CONFIG"
touch "$PLIST"
ips=192.0.2.10; live=192.0.2.10; disabled=0
managed_addresses() { print -r -- "$ips"; }
allowed_networks() { print 192.0.2.0/24; }
lsof() { [[ -z "$live" ]] || print "sshd 1 root 3u IPv4 0 0t0 TCP $live:22 (LISTEN)"; }
launchctl() { ((disabled == 0)) || print '"com.server-kit.sshd" => true'; return 0; }
require_root() { }
install_network_recovery() { }
systemsetup() { print 'unexpected systemsetup' >&2; return 99; }
network_applied
enable_ssh
repairs=0
enable_ssh() { repairs=$((repairs+1)); }
reconcile_network
((repairs == 0))
live=''; reconcile_network
((repairs == 1))
ips=''; reconcile_network
((repairs == 1))
ips=192.0.2.11; disabled=1; reconcile_network
((repairs == 1))
disabled=0; touch "$AUTH_TRANSACTION"; reconcile_network
((repairs == 1))
print 'PASS: macOS no-op and network recovery guards'
'''
            result = subprocess.run(['zsh', '-c', script], capture_output=True, text=True,
                                    env={**os.environ, 'SERVER_KIT_LIBRARY_ONLY': '1',
                                         'SOURCE': str(MAC), 'TEST_ROOT': directory})
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which('zsh'), 'requires zsh')
    def test_installed_copies_are_this_script_not_a_function_name(self):
        """zsh 函数里的 $0 是函数名：从别的目录运行时，复制的必须还是脚本本身（曾报
        install: ~/Downloads/install_network_recovery: No such file or directory）。"""
        with tempfile.TemporaryDirectory() as directory:
            script = r'''
set -e
source "$SOURCE"
cd "$TEST_ROOT"
installed=()
install() { installed+=("${@[-2]}"); }
launchctl() { return 0; }
plutil() { return 0; }
cmp() { return 1; }
RECOVERY_PLIST="$TEST_ROOT/recovery.plist"
AUTH_ROLLBACK_PLIST="$TEST_ROOT/rollback.plist"
install_network_recovery
schedule_auth_rollback
for source_path in "${installed[@]}"; do print -r -- "$source_path"; done
'''
            result = subprocess.run(['zsh', '-c', script], capture_output=True, text=True,
                                    env={**os.environ, 'SERVER_KIT_LIBRARY_ONLY': '1',
                                         'SOURCE': str(MAC), 'TEST_ROOT': directory})
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            copied = [line for line in result.stdout.splitlines() if not line.startswith('-')]
            # 两处都把脚本本身复制出去（另外几次 install 是建目录、装 plist）
            self.assertEqual(copied.count(str(MAC)), 2, result.stdout)
            self.assertNotIn('install_network_recovery', result.stdout)
            self.assertNotIn('schedule_auth_rollback', result.stdout)

    @unittest.skipUnless(shutil.which('zsh'), 'requires zsh')
    def test_copy_failure_is_reported_and_installed_copy_is_not_recopied(self):
        """复制失败时两个函数都要返回失败（调用处在 if ! … 里，set -e 不生效），
        自动回滚任务也不能登记；已经从安装位置运行时不再复制自己。"""
        with tempfile.TemporaryDirectory() as directory:
            script = r'''
source "$SOURCE"
cd "$TEST_ROOT"
bootstrapped=0
launchctl() { [[ "$1" != bootstrap ]] || bootstrapped=1; return 0; }
plutil() { return 0; }
cmp() { return 1; }
RECOVERY_PLIST="$TEST_ROOT/recovery.plist"
AUTH_ROLLBACK_PLIST="$TEST_ROOT/rollback.plist"
install() { [[ "$1" == -d ]] && return 0; [[ "${@[-2]}" == "$SELF" ]] && return 1; return 0; }
if install_network_recovery; then print 'FAIL recovery copy failure ignored'; fi
if schedule_auth_rollback; then print 'FAIL rollback copy failure ignored'; fi
((bootstrapped == 0)) || print 'FAIL rollback job registered without its script'
copied=0
install() { [[ "${@[-2]}" == "$SELF" ]] && copied=1; return 0; }
SELF="$RECOVERY_SCRIPT"
install_network_recovery || print 'FAIL installed recovery copy refused'
((copied == 0)) || print 'FAIL recovery copy copied onto itself'
SELF="$AUTH_INSTALLED_SCRIPT"
schedule_auth_rollback || print 'FAIL installed rollback copy refused'
((copied == 0)) || print 'FAIL rollback copy copied onto itself'
print DONE
'''
            result = subprocess.run(['zsh', '-c', script], capture_output=True, text=True,
                                    env={**os.environ, 'SERVER_KIT_LIBRARY_ONLY': '1',
                                         'SOURCE': str(MAC), 'TEST_ROOT': directory})
            self.assertIn('DONE', result.stdout, result.stdout + result.stderr)
            self.assertNotIn('FAIL', result.stdout, result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which('zsh'), 'requires zsh')
    def test_usage_names_the_script(self):
        result = subprocess.run(['zsh', str(MAC), 'no-such-action'], capture_output=True, text=True,
                                cwd=tempfile.gettempdir())
        output = result.stdout + result.stderr
        # 路径里有空格等字符时会带引号，去掉引号再比
        self.assertIn(f'sudo zsh {MAC}', output.replace("'", ''))
        self.assertNotIn('用法：usage', result.stdout + result.stderr)

    def test_script_syntax(self):
        if not shutil.which('zsh'):
            self.skipTest('requires zsh')
        subprocess.run(['zsh', '-n', str(MAC)], check=True)


if __name__ == '__main__':
    unittest.main()

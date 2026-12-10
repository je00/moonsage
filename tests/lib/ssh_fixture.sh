# shellcheck shell=bash
# SSH 监听切换、认证加固、防火墙前置题共用的替身台子（test_ssh_listen_transition.sh、test_ssh_auth_admin_user.sh、
# test_firewall_rules_compat.sh source 它）。只放替身，不 source 被测脚本。
#
# ssh_fixture_init <目录>：在目录下搭一台假机器，设好被测脚本读的路径变量（全局），导出 SSH_FIXTURE_ROOT。
# 替身都按 SSH_FIXTURE_ROOT 找状态，被测脚本另起的子进程（防火墙管理器、python）也认得：
#   bin/sshd     照 etc/ssh/sshd_config.d/*.conf（按名排序、等于主配置开头 Include）再加主配置 etc/ssh/sshd_config，
#                模拟 sshd -T：多数关键字先到先得，ListenAddress、Port 累加；有 ListenAddress 时不带端口的才用 Port；
#                没有 ListenAddress 时按 Port × AddressFamily 展开；prohibit-password 显示成 without-password。
#                -t 时有 sshd-t-fail 就失败。每次调用的参数记进 sshd.log（systemctl 刷监听时不记）。
#   bin/ss       照 listeners（一行一个「地址:端口」）出 ss -H -lntp 的行，进程名按 mode：service 是 sshd、socket 是 systemd；
#                带 u 的调用（端口事实）前面加 netid。ss-extra 里的整行原样追加（别的进程占口）。
#   bin/systemctl  mode 是 service（经典 ssh.service）或 socket（Ubuntu 24.04 的 ssh.socket，ssh.service 没在跑）。
#                reload/restart ssh.service 在 service 模式下把 sshd -T 的监听刷进 listeners；restart ssh.socket 在 socket
#                模式下同样刷。bind-fail 里列的「地址:端口」刷的时候绑不上。reload-fail 存在时 reload/restart 都失败。
#                调用记进 systemctl.log（去掉 --quiet）。
#   bin/getent   passwd root → home/root，passwd ops → home/ops。
#   bin/public_endpoint.py  public-ipv4：有 public-ipv4 文件就打印它、退 0，没有就退 1。
#   bin/firewall-manager    记进 firewall.log；apply 写防火墙事务文件，有 firewall-fail-apply 就失败；confirm/rollback 删事务。
#   proc-ipv6/conf/all/disable_ipv6  给 IPV6_SYSCTL_DIR 用，默认 0。
# 替身都不在管道右边，不读标准输入。

ssh_fixture_init() {
  local root="$1"
  rm -rf -- "${root}"
  mkdir -p -- "${root}/bin" "${root}/etc/ssh/sshd_config.d" "${root}/server-kit" "${root}/home/root/.ssh" \
    "${root}/home/ops/.ssh" "${root}/proc-ipv6/conf/all" "${root}/systemd/ssh.service.d"
  SSH_FIXTURE_ROOT="${root}"
  export SSH_FIXTURE_ROOT
  printf 'service\n' > "${root}/mode"
  : > "${root}/listeners"
  : > "${root}/bind-fail"
  : > "${root}/sshd.log"
  : > "${root}/systemctl.log"
  : > "${root}/firewall.log"
  printf '0\n' > "${root}/proc-ipv6/conf/all/disable_ipv6"
  printf '203.0.113.10\n' > "${root}/public-ipv4"
  printf '# 假机器的主配置\nInclude /etc/ssh/sshd_config.d/*.conf\n' > "${root}/etc/ssh/sshd_config"
  printf 'AWG_IFACE=awg0\nAWG_SERVER_IP=10.20.0.1\nAWG_SUBNET_CIDR=10.20.0.0/24\n' > "${root}/awg.conf"
  _ssh_fixture_write_bins "${root}"

  SERVER_KIT_DIR="${root}/server-kit"
  PORTS_PATH="${SERVER_KIT_DIR}/ports.json"
  SECURITY_CONFIG_PATH="${SERVER_KIT_DIR}/security.json"
  SSH_TRANSACTION_PATH="${SERVER_KIT_DIR}/ssh-transaction.json"
  SSH_BACKUP_DIR="${SERVER_KIT_DIR}/backups/ssh"
  SSH_AUTH_TRANSACTION_PATH="${SERVER_KIT_DIR}/ssh-auth-transaction.json"
  SSH_AUTH_BACKUP_DIR="${SERVER_KIT_DIR}/backups/ssh-auth"
  SSH_KEY_PENDING_DIR="${SERVER_KIT_DIR}/ssh-key-pending"
  MANAGEMENT_STATE_PATH="${SERVER_KIT_DIR}/management.conf"
  MOSH_STATE_PATH="${SERVER_KIT_DIR}/mosh.conf"
  FIREWALL_TRANSACTION_PATH="${SERVER_KIT_DIR}/firewall-transaction.json"
  AWG_STATE_PATH="${root}/awg.conf"
  SSHD_MAIN_CONFIG="${root}/etc/ssh/sshd_config"
  SSHD_CONFIG_DIR="${root}/etc/ssh/sshd_config.d"
  SSH_DROPIN_PATH="${SSHD_CONFIG_DIR}/20-server-kit-listen.conf"
  SSH_AUTH_DROPIN_PATH="${SSHD_CONFIG_DIR}/30-server-kit-auth.conf"
  SSH_ORDERING_PATH="${root}/systemd/ssh.service.d/20-server-kit-ordering.conf"
  # 空：按 sshd -T 的 authorizedkeysfile 和管理用户家目录推（测试不给显式路径）
  SSH_AUTHORIZED_KEYS_PATH=""
  IPV6_SYSCTL_DIR="${root}/proc-ipv6"
  SSHD_BIN="${root}/bin/sshd"
  SS_BIN="${root}/bin/ss"
  SYSTEMCTL_BIN="${root}/bin/systemctl"
  GETENT_BIN="${root}/bin/getent"
  PUBLIC_ENDPOINT_HELPER="${root}/bin/public_endpoint.py"
  FIREWALL_MANAGER="${root}/bin/firewall-manager"
  ROLLBACK_SECONDS=300
}

# 切 ssh 的跑法：service 或 socket；切完把监听照当前配置刷一遍（等于机器本来就在这个状态）。
ssh_fixture_mode() {
  printf '%s\n' "$1" > "${SSH_FIXTURE_ROOT}/mode"
  ssh_fixture_sync
}

# 照当前 sshd -T 刷 listeners（去掉 bind-fail 里的）。
ssh_fixture_sync() {
  SSH_FIXTURE_QUIET=1 "${SSH_FIXTURE_ROOT}/bin/sshd" -T |
    awk '$1 == "listenaddress" {print $2}' |
    grep -vxF -f "${SSH_FIXTURE_ROOT}/bind-fail" > "${SSH_FIXTURE_ROOT}/listeners.new" || true
  mv -f -- "${SSH_FIXTURE_ROOT}/listeners.new" "${SSH_FIXTURE_ROOT}/listeners"
}

# 主配置正文（自动带开头的 Include）。
ssh_fixture_main_config() {
  { printf 'Include /etc/ssh/sshd_config.d/*.conf\n'; printf '%s\n' "$@"; } > "${SSH_FIXTURE_ROOT}/etc/ssh/sshd_config"
}

# 管理用户：给名字就写进 management.conf，不给就删掉这个文件（等于 root）。
ssh_fixture_admin() {
  if [[ -n "${1:-}" ]]; then
    printf 'MANAGEMENT_ENABLED=yes\nSSH_ADMIN_USER=%s\n' "$1" > "${MANAGEMENT_STATE_PATH}"
  else
    rm -f -- "${MANAGEMENT_STATE_PATH}"
  fi
}

# 给用户放一把钥匙：ssh_fixture_key <用户> [家目录下的相对路径]
ssh_fixture_key() {
  local key_path="${SSH_FIXTURE_ROOT}/home/$1/${2:-.ssh/authorized_keys}"
  mkdir -p -- "$(dirname -- "${key_path}")"
  printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFixtureKeyForTestsOnly000000000000000 %s@fixture\n' "$1" >> "${key_path}"
}

# dropin 里的 ListenAddress 值，排好序一行一个。
ssh_fixture_dropin_listens() {
  awk '$1 == "ListenAddress" {print $2}' "${1:-${SSH_DROPIN_PATH}}" | LC_ALL=C sort
}

_ssh_fixture_write_bins() {
  local root="$1"
  cat > "${root}/bin/sshd" <<'PYTHON'
#!/usr/bin/env python3
"""假 sshd：照配置目录加主配置模拟 sshd -t 和 sshd -T（见 tests/lib/ssh_fixture.sh 开头）。"""
import glob
import os
import sys

root = os.environ["SSH_FIXTURE_ROOT"]
args = sys.argv[1:]
if not os.environ.get("SSH_FIXTURE_QUIET"):
    with open(os.path.join(root, "sshd.log"), "a", encoding="utf-8") as log:
        log.write(" ".join(args) + "\n")
if "-t" in args:
    raise SystemExit(1 if os.path.exists(os.path.join(root, "sshd-t-fail")) else 0)
if "-T" not in args:
    raise SystemExit(0)

files = sorted(glob.glob(os.path.join(root, "etc/ssh/sshd_config.d/*.conf")))
files.append(os.path.join(root, "etc/ssh/sshd_config"))
first, listens, ports = {}, [], []
for path in files:
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except FileNotFoundError:
        continue
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        key, value = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")
        if key == "match":
            break
        if key == "include":
            continue
        if key == "listenaddress":
            listens.append(value)
        elif key == "port":
            ports.append(value)
        else:
            first.setdefault(key, value)

values = {
    "pubkeyauthentication": "yes",
    "passwordauthentication": "yes",
    "kbdinteractiveauthentication": "yes",
    "permitrootlogin": "without-password",
    "authenticationmethods": "any",
    "maxauthtries": "6",
    "addressfamily": "any",
    "authorizedkeysfile": ".ssh/authorized_keys .ssh/authorized_keys2",
    "authorizedkeyscommand": "none",
}
for key, value in first.items():
    values[key] = value if key.startswith("authorizedkeys") else value.lower()
if any(arg.startswith("user=root,") for arg in args) and os.path.exists(os.path.join(root, "sshd-root-policy-yes")):
    values["permitrootlogin"] = "yes"
if values["permitrootlogin"] == "prohibit-password":
    values["permitrootlogin"] = "without-password"
ports = ports or ["22"]
family = values["addressfamily"]


def endpoint(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


output = []
if listens:
    for item in listens:
        if item.startswith("["):
            host, _, port = item[1:].partition("]")
            port = port.lstrip(":")
        elif item.count(":") == 1:
            host, port = item.split(":")
        else:
            host, port = item, ""
        if family == "inet" and ":" in host or family == "inet6" and ":" not in host:
            continue
        output.extend(endpoint(host, value) for value in ([port] if port else ports))
else:
    hosts = {"any": ["::", "0.0.0.0"], "inet": ["0.0.0.0"], "inet6": ["::"]}[family]
    output.extend(endpoint(host, port) for port in ports for host in hosts)

for port in ports:
    print(f"port {port}")
print(f"addressfamily {family}")
for item in output:
    print(f"listenaddress {item}")
for key in sorted(values):
    if key != "addressfamily":
        print(f"{key} {values[key]}")
PYTHON

  cat > "${root}/bin/ss" <<'BASH'
#!/usr/bin/env bash
root="${SSH_FIXTURE_ROOT}"
process=sshd
[[ "$(cat "${root}/mode")" != socket ]] || process=systemd
netid=""
[[ "$*" != *-l*u* ]] || netid="tcp "
while IFS= read -r endpoint; do
  [[ -n "${endpoint}" ]] || continue
  peer='0.0.0.0:*'
  [[ "${endpoint}" != \[* ]] || peer='[::]:*'
  printf '%sLISTEN 0 128 %s %s users:(("%s",pid=101,fd=3))\n' "${netid}" "${endpoint}" "${peer}" "${process}"
done < "${root}/listeners"
if [[ -r "${root}/ss-extra" ]]; then
  while IFS= read -r line; do
    printf '%s%s\n' "${netid}" "${line}"
  done < "${root}/ss-extra"
fi
exit 0
BASH

  cat > "${root}/bin/systemctl" <<'BASH'
#!/usr/bin/env bash
root="${SSH_FIXTURE_ROOT}"
arguments=()
for argument in "$@"; do
  [[ "${argument}" == --quiet ]] || arguments+=("${argument}")
done
set -- "${arguments[@]}"
printf '%s\n' "$*" >> "${root}/systemctl.log"
mode="$(cat "${root}/mode")"
service_running() { [[ "${mode}" == service || -e "${root}/service-running" ]]; }
sync_listeners() {
  SSH_FIXTURE_QUIET=1 "${root}/bin/sshd" -T |
    awk '$1 == "listenaddress" {print $2}' |
    grep -vxF -f "${root}/bind-fail" > "${root}/listeners.new" || true
  mv -f -- "${root}/listeners.new" "${root}/listeners"
}
case "${1:-}" in
  is-active)
    case "${2:-}" in
      ssh.socket) [[ "${mode}" == socket ]] ;;
      ssh.service|ssh) service_running ;;
      *) exit 0 ;;
    esac
    ;;
  reload|restart|reload-or-restart|try-reload-or-restart)
    [[ ! -e "${root}/reload-fail" ]] || exit 1
    case "${2:-}" in
      ssh.socket)
        [[ "${mode}" == socket ]] || exit 1
        sync_listeners
        ;;
      ssh.service|ssh)
        service_running || exit 1
        # socket 模式下监听在 ssh.socket 手里，重载 ssh.service 换不了端口
        [[ "${mode}" != service ]] || sync_listeners
        ;;
    esac
    ;;
  show)
    shift
    for unit in "$@"; do
      [[ "${unit}" != --* ]] || continue
      active=active
      enabled=enabled
      case "${unit}" in
        ssh.socket)
          [[ "${mode}" == socket ]] || { active=inactive; enabled=disabled; } ;;
        ssh.service)
          service_running || active=inactive
          [[ "${mode}" == service ]] || enabled=disabled ;;
      esac
      printf 'Id=%s\nLoadState=loaded\nActiveState=%s\nUnitFileState=%s\n\n' "${unit}" "${active}" "${enabled}"
    done
    ;;
  *) exit 0 ;;
esac
BASH

  cat > "${root}/bin/getent" <<'BASH'
#!/usr/bin/env bash
[[ "${1:-}" == passwd ]] || exit 2
case "${2:-}" in
  root) printf 'root:x:0:0:root:%s/home/root:/bin/bash\n' "${SSH_FIXTURE_ROOT}" ;;
  ops) printf 'ops:x:1001:1001:ops:%s/home/ops:/bin/bash\n' "${SSH_FIXTURE_ROOT}" ;;
  *) exit 2 ;;
esac
BASH

  cat > "${root}/bin/public_endpoint.py" <<'PYTHON'
"""假的公网地址助手：只认 public-ipv4。"""
import os
import sys

root = os.environ["SSH_FIXTURE_ROOT"]
with open(os.path.join(root, "public-endpoint.log"), "a", encoding="utf-8") as log:
    log.write(" ".join(sys.argv[1:]) + "\n")
if sys.argv[1:2] != ["public-ipv4"]:
    raise SystemExit(2)
try:
    value = open(os.path.join(root, "public-ipv4"), encoding="utf-8").read().strip()
except FileNotFoundError:
    print("拿不到公网 IPv4，请用 --public-ip 指定。", file=sys.stderr)
    raise SystemExit(1)
print(value)
PYTHON

  cat > "${root}/bin/firewall-manager" <<'BASH'
#!/usr/bin/env bash
set -euo pipefail
root="${SSH_FIXTURE_ROOT}"
printf '%s\n' "$*" >> "${root}/firewall.log"
case "${1:-}" in
  open-transaction-temporary|close-transaction-temporary) ;;
  apply)
    [[ ! -e "${root}/firewall-fail-apply" ]] || exit 1
    printf '{}\n' > "${root}/server-kit/firewall-transaction.json"
    ;;
  confirm|rollback) rm -f -- "${root}/server-kit/firewall-transaction.json" ;;
  *) exit 1 ;;
esac
BASH
  chmod 755 "${root}/bin/sshd" "${root}/bin/ss" "${root}/bin/systemctl" "${root}/bin/getent" "${root}/bin/firewall-manager"
}

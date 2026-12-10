#!/usr/bin/env bash
# 直连名单对照题（方案 A2）：名单 ⇔ VPS 的 nft 两个方向对任何协议、端口的新连接都放行。
#
# 防什么：名单（lib/awg_access.py 的 D11 判定，投影服务照它给设备发直连名单）和 VPS 真正装上的防火墙
# （render_nft 的产物）说的不是一回事。名单多给了一对，设备就绕过 VPS 的权限直连；少给了，只是照旧经 VPS。
#
# 做法：tests/direct_cases.py 那张表的一份策略交给 render_nft，装进本测试自己的网络命名空间，
# 「VPS」是一个叫 awg0 的网桥（10.20.0.1/24，端口互相隔离，节点之间只能经它转发：iifname、oifname 都是 awg0，
# 和真 AWG 一样），每台节点一个命名空间、一个 /32 地址、默认经 10.20.0.1。每台往别的每一台探 TCP、UDP 的低端口和
# 临时端口段里的一个口、ICMP，两个方向全通的那几对，要和投影服务算出的名单、和表里的期望一样。
# 临时端口拦截关、开各一轮。
#
# 兜底（X13）：再挂一台不在登记里的（10.20.0.251，awg0 里多出来的那台）。它到 VPS（ping、上报口、22）、到每台节点都不通；
# 节点到它、VPS ping 它都不通（回包被丢）；节点到 VPS 上报口、VPS ping 节点照通。第一轮先按「它还在登记里」装规则、
# 建好它到 VPS 上报口的连接，再换成真登记的规则：兜底排在已建立的放行之前，这条连接要断。
#
# 只验放行和拦截，不验被拦时回应的方式和日志（主线 11-18）：检查机上的 WSL 和别的发行版共用一个内核，这道题
# 不许在任何检查机上触发内核模块自动加载，而 reject 要 nft_reject_inet、log 要 nft_log。所以装之前把 reject 换成
# drop、去掉 log 语句，放不放行不变，别的一字不差（direct_nft_lab.py rules 逐行核，改完还有 reject、log 直接红）。
# reject 回 RST、ICMP 的写法由 tests/test_awg_access.py 核 render_nft 文本的题管。
# 这道题要的模块（下面 MODULES）缺一个就跳过，不去加载。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
LAB="${SCRIPT_DIR}/direct_nft_lab.py"

if [[ "$(uname -s)" != "Linux" || "${EUID}" -ne 0 ]] || ! command -v nft >/dev/null || ! command -v unshare >/dev/null; then
  echo "A2 跳过：直连名单对照题要 Linux、root、nft 和 unshare。"
  exit 0
fi

# 这道题用到的内核模块：网桥、veth；nft 本体；改写后的规则里 ct state（nft_ct、nf_conntrack）、
# limit rate（nft_limit，拦截开那一轮）、nat 表（nft_chain_nat、nf_nat）。meta、payload、集合、counter 在 nf_tables 本体里。
# 已加载的（/proc/modules、/sys/module）或编进内核的（modules.builtin）才算在，缺一个就跳过，不自动加载。
MODULES=(veth bridge nf_tables nf_conntrack nft_ct nft_limit nf_nat nft_chain_nat)
module_ready() {
  [[ -d "/sys/module/$1" ]] && return 0
  grep -q "^$1 " /proc/modules 2>/dev/null && return 0
  grep -qE "/$1\.ko(\.[a-z]+)?\$" "/lib/modules/$(uname -r)/modules.builtin" 2>/dev/null
}
for module in "${MODULES[@]}"; do
  if ! module_ready "${module}"; then
    echo "A2 跳过：缺模块 ${module}，不自动加载。"
    exit 0
  fi
done

# 自己再开一层网络、挂载命名空间：单独跑也碰不到这台机器的网卡和 nft（检查机上 tools/shell_tests.sh 外面已经开了一层）。
if [[ -z "${DIRECT_LAB_INNER:-}" ]]; then
  DIRECT_LAB_INNER=1 exec unshare -m -n --propagation private bash "$0" "$@"
fi

fail() {
  echo "失败：$*" >&2
  exit 1
}

work="$(mktemp -d)"
declare -A NS_PID=()
cleanup() {
  local pid
  for pid in "${NS_PID[@]}"; do
    kill "${pid}" 2>/dev/null || true
  done
  jobs -p | xargs -r kill 2>/dev/null || true
  rm -rf -- "${work}"
}
trap cleanup EXIT

ip link set lo up
mapfile -t NODES < <(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); from direct_cases import NODES; print("\n".join(f"{n} {a}" for n, a in NODES.items()))' "${SCRIPT_DIR}")
((${#NODES[@]} >= 10)) || fail "表里的节点太少：${#NODES[@]}"

# 「VPS」：网桥 awg0。端口隔离（isolated）后节点之间二层不通，只能交给 VPS 三层转发；
# br_netfilter 在的话让它别把桥上的帧交给 nft（按命名空间设，不影响别处）。
ip link add awg0 type bridge
ip addr add 10.20.0.1/24 dev awg0
ip link set awg0 up
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.awg0.send_redirects=0 \
  net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.awg0.rp_filter=0
sysctl -qw net.bridge.bridge-nf-call-iptables=0 2>/dev/null || true

own_ns="$(readlink /proc/self/ns/net)"
add_ns() {   # $1 名字 $2 地址：开命名空间、挂到 awg0 上、起监听；pid 放进 NEW_PID
  local name="$1" address="$2" pid
  unshare -n sleep infinity &
  pid=$!
  NEW_PID="${pid}"
  # unshare 在后台开命名空间，开好以前不能往里放网卡
  for _ in $(seq 100); do
    [[ "$(readlink "/proc/${pid}/ns/net" 2>/dev/null)" != "${own_ns}" ]] && break
    sleep 0.05
  done
  [[ "$(readlink "/proc/${pid}/ns/net")" != "${own_ns}" ]] || fail "${name} 的命名空间没开起来"
  ip link add "v-${name}" type veth peer name "e-${name}"
  ip link set "v-${name}" master awg0
  ip link set dev "v-${name}" type bridge_slave isolated on
  ip link set "v-${name}" up
  ip link set "e-${name}" netns "${pid}"
  nsenter -t "${pid}" -n sh -ec "
    ip link set lo up
    ip link set e-${name} name eth0
    ip addr add ${address}/32 dev eth0
    ip link set eth0 up
    ip route add 10.20.0.1 dev eth0
    ip route add 10.20.0.0/24 via 10.20.0.1 dev eth0
    sysctl -qw net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.eth0.accept_redirects=0
  "
  nsenter -t "${pid}" -n python3 "${LAB}" serve "${work}/ready-${name}" &
}
wait_ready() {   # $1 就绪文件 $2 说什么没起来
  for _ in $(seq 200); do
    [[ -s "$1" ]] && return 0
    sleep 0.05
  done
  fail "$2"
}
for line in "${NODES[@]}"; do
  add_ns "${line% *}" "${line#* }"
  NS_PID["${line% *}"]="${NEW_PID}"
done
STRAY="$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import direct_nft_lab as lab; print(lab.STRAY)' "${SCRIPT_DIR}")"
for line in "${NODES[@]}"; do
  [[ "${line#* }" != "${STRAY}" ]] || fail "登记外那台的地址 ${STRAY} 在表里"
done
add_ns stray "${STRAY}"
STRAY_PID="${NEW_PID}"
NS_PID_NAMES=("${!NS_PID[@]}")
python3 "${LAB}" serve-vps "${work}/ready-vps" &
for name in "${NS_PID_NAMES[@]}" stray vps; do
  wait_ready "${work}/ready-${name}" "${name} 上的监听没起来"
done

install_rules() {   # $1 目录：照里面的 peers.tsv 和策略 render_nft、改写、装上
  python3 "${REPO_DIR}/lib/awg_access.py" --active "$1/awg-access.json" --pending "$1/awg-access.pending.json" \
    --peers "$1/peers.tsv" --server-ip 10.20.0.1 --network-cidr 10.20.0.0/24 \
    render-nft --policy "$1/awg-access.json" --iface awg0 --public-ports 51820 --output "$1/rules.nft" ||
    fail "render_nft 没生成 $1 的规则"
  python3 "${LAB}" rules "$1/rules.nft" "$1/load.nft" || fail "改写 render_nft 的产物时动了 reject、log 以外的东西"
  if grep -Eq '(^|[[:space:]])(reject|log)([[:space:]]|$)' "$1/load.nft"; then
    fail "改写后的规则里还有 reject 或 log（render_nft 多了新写法？），装上会自动加载模块"
  fi
  nft -f "$1/load.nft" || fail "装不上改写后的 render_nft 产物"
}

for block in 0 1; do
  dir="${work}/round-${block}"
  python3 "${LAB}" files "${dir}" "${block}"
  if ((block == 0)); then
    # 它还在登记里时的规则：建好它到 VPS 上报口的连接（conntrack 里是已建立的）
    mkdir -p "${work}/before"
    cp -- "${dir}"/* "${work}/before/"
    printf 'stray\t%s\n' "${STRAY}" >> "${work}/before/peers.tsv"
    install_rules "${work}/before"
    nsenter -t "${STRAY_PID}" -n python3 "${LAB}" hold "${work}/ready-hold" "${work}/go" "${work}/hold.json" &
    hold_pid=$!
    wait_ready "${work}/ready-hold" "登记外那台到 VPS 的连接没建起来"
  fi
  install_rules "${dir}"
  if ((block)); then
    grep -q 'th dport 49152-65535' "${dir}/rules.nft" || fail "拦截开着，规则里却没有临时端口拦截"
  fi
  if ((block == 0)); then
    : > "${work}/go"
    wait "${hold_pid}" || fail "hold 出错"
    [[ "$(cat "${work}/hold.json")" == '{"before": true, "after": false}' ]] ||
      fail "登记外那台已经建好的连接，换上真登记的规则以后没断（或者一开始就没建好）：$(cat "${work}/hold.json")"
    echo "兜底：登记外那台已经建好的到 VPS 上报口的连接，换上真登记的规则以后断了"
  fi
  checks=()
  nsenter -t "${STRAY_PID}" -n python3 "${LAB}" stray from-stray "${dir}/stray-from.json" & checks+=("$!")
  for name in "${NS_PID_NAMES[@]:0:2}"; do
    nsenter -t "${NS_PID[${name}]}" -n python3 "${LAB}" stray to-stray "${dir}/stray-to-${name}.json" "${name}" & checks+=("$!")
  done
  python3 "${LAB}" stray vps "${dir}/stray-vps.json" "${NS_PID_NAMES[0]}" & checks+=("$!")
  for pid in "${checks[@]}"; do
    wait "${pid}" || fail "兜底不对（拦截$( ((block)) && echo 开 || echo 关)），见上面"
  done
  probes=()
  for name in "${NS_PID_NAMES[@]}"; do
    nsenter -t "${NS_PID[${name}]}" -n python3 "${LAB}" probe "${name}" "${dir}/probe-${name}.json" &
    probes+=("$!")
  done
  for pid in "${probes[@]}"; do
    wait "${pid}" || fail "有一台的探测程序出错"
  done
  python3 "${LAB}" compare "${dir}" "${block}" "${dir}"/probe-*.json || fail "拦截$( ((block)) && echo 开 || echo 关)时名单和防火墙对不上"
done

echo "通过：直连名单和 render_nft 装上的防火墙一致（拦截关、开各一轮）。"

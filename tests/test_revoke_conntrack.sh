#!/usr/bin/env bash
# 收权限后清连接（X10）实测：真内核里，收了权限的经 VPS 的长连接 2 秒内断，没收的、VPS 自己的照常。
#
# 防什么：forward 链第一条放行已建立的连接，只重写 nft 不清 conntrack，收了权限的连接经 VPS 照样通。
#
# 做法：和 A2（test_direct_list_nft.sh）一样，「VPS」是本测试自己网络命名空间里一张叫 awg0 的网桥，端口互相隔离；
# a、b 各一个命名空间。a 受限，按改前的策略装上 render_nft 的产物，对 b 开 TCP、UDP 长连接，对 VPS 开一条 TCP
# （VPS 自己的连接，SSH 那类），b 还有一条一直往 a 推数据的。收权限的轮照 amneziawg-setup.sh 的顺序：装上改后的规则，
# 再 clear-conntrack；另两轮规则不动、只删 a ↔ b 的条目，看 pickup 链下的半路接续（全通的照常、受限的接不回来）。
# 每一轮（tests/revoke_lab.py 的 ROUNDS）看 2 秒和 8 秒两个时刻：要断的那几条再没收到回应、conntrack 里也没有；
# 别的照常收到、条目还在；2 秒时 a 再往 b 新建几条 TCP（带 SYN），核该通的通。
#
# 和 A2 一样不许在检查机上触发内核模块自动加载：reject 换成 drop、去掉 log（这几轮没开临时端口拦截，本来也没有）；
# 清连接走 netlink，要 nf_conntrack_netlink，检查机上一般没加载，那就醒目地跳过，不去加载。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
LAB="${SCRIPT_DIR}/revoke_lab.py"

if [[ "$(uname -s)" != "Linux" || "${EUID}" -ne 0 ]] || ! command -v nft >/dev/null || ! command -v unshare >/dev/null; then
  echo "X10 跳过：清连接实测要 Linux、root、nft 和 unshare。"
  exit 0
fi

# 网桥、veth；nft 本体和 ct state（nft_ct、nf_conntrack）、nat 表（nft_chain_nat、nf_nat）；
# 清连接的 netlink（nfnetlink、nf_conntrack_netlink）。缺一个就跳过：一个 netlink 请求都不能先发出去。
MODULES=(veth bridge nf_tables nf_conntrack nft_ct nf_nat nft_chain_nat nfnetlink nf_conntrack_netlink)
module_ready() {
  [[ -d "/sys/module/$1" ]] && return 0
  grep -q "^$1 " /proc/modules 2>/dev/null && return 0
  grep -qE "/$1\.ko(\.[a-z]+)?\$" "/lib/modules/$(uname -r)/modules.builtin" 2>/dev/null
}
for module in "${MODULES[@]}"; do
  if ! module_ready "${module}"; then
    echo "!!!! X10 跳过：缺模块 ${module}，不自动加载。清连接的真内核实测没跑。 !!!!"
    exit 0
  fi
done

if [[ -z "${REVOKE_LAB_INNER:-}" ]]; then
  REVOKE_LAB_INNER=1 exec unshare -m -n --propagation private bash "$0" "$@"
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
ip link add awg0 type bridge
ip addr add 10.20.0.1/24 dev awg0
ip link set awg0 up
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.awg0.send_redirects=0 \
  net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.awg0.rp_filter=0
sysctl -qw net.bridge.bridge-nf-call-iptables=0 2>/dev/null || true

own_ns="$(readlink /proc/self/ns/net)"
for line in "a 10.20.0.10" "b 10.20.0.11"; do
  name="${line% *}"
  address="${line#* }"
  unshare -n sleep infinity &
  pid=$!
  NS_PID["${name}"]="${pid}"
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
done
nsenter -t "${NS_PID[b]}" -n python3 "${LAB}" serve-node "${work}/ready-b" &
python3 "${LAB}" serve-vps "${work}/ready-vps" &
for ready in ready-b ready-vps; do
  for _ in $(seq 200); do
    [[ -s "${work}/${ready}" ]] && break
    sleep 0.05
  done
  [[ -s "${work}/${ready}" ]] || fail "${ready%%-*} 以外的监听没起来：${ready}"
done

install_rules() {   # $1：目录
  python3 "${REPO_DIR}/lib/awg_access.py" --active "$1/awg-access.json" --pending "$1/awg-access.pending.json" \
    --peers "$1/peers.tsv" --server-ip 10.20.0.1 --network-cidr 10.20.0.0/24 \
    render-nft --policy "$1/awg-access.json" --iface awg0 --public-ports 51820 --output "$1/rules.nft"
  python3 "${SCRIPT_DIR}/direct_nft_lab.py" rules "$1/rules.nft" "$1/load.nft" >/dev/null \
    || fail "改写 render_nft 的产物时动了 reject、log 以外的东西"
  if grep -Eq '(^|[[:space:]])(reject|log)([[:space:]]|$)' "$1/load.nft"; then
    fail "改写后的规则里还有 reject 或 log，装上会自动加载模块"
  fi
  nft -f "$1/load.nft" || fail "装不上 render_nft 的产物"
}

for round in 1 2 3 4 5; do
  echo "第 ${round} 轮：$(python3 "${LAB}" title "${round}")"
  before="${work}/round-${round}/before"
  after="${work}/round-${round}/after"
  python3 "${LAB}" files "${before}" "${round}" before
  python3 "${LAB}" files "${after}" "${round}" after
  ip link set v-b up
  install_rules "${before}"
  nsenter -t "${NS_PID[a]}" -n python3 "${LAB}" streams "${round}" "${work}/streams-${round}.json" &
  streams_pid=$!
  python3 "${LAB}" alive "${round}" "${work}/streams-${round}.json" || fail "第 ${round} 轮动手之前长连接就不通"
  action="$(python3 "${LAB}" action "${round}")"
  if [[ "${round}" == 1 ]]; then
    python3 "${LAB}" dump "${work}/dump-${round}-start.json"
    python3 "${LAB}" orient "${round}" start "${work}/streams-${round}.json" "${work}/dump-${round}-start.json" \
      || fail "握手建的条目方向或半路标记不对"
  fi
  if [[ "${action}" == forget-revoke ]]; then
    # 先删条目，等各条被半路接上（推的那条是 b 的包接上的），核方向和半路标记，再收权限
    python3 "${LAB}" forget "${work}/forgot-${round}"
    echo "  删掉 a ↔ b 的条目 $(cat "${work}/forgot-${round}") 条，等半路接上"
    sleep 1.5   # wait: 每条 0.1 秒一个包，1.5 秒够各条接上
    python3 "${LAB}" dump "${work}/dump-${round}-picked.json"
    python3 "${LAB}" orient "${round}" picked "${work}/streams-${round}.json" "${work}/dump-${round}-picked.json" \
      || fail "半路接上的条目方向或标记不对：清连接认不出它们"
  fi

  t0="$(python3 -c 'import time; print(time.time())')"
  if [[ "${action}" == forget ]]; then
    # 规则不动，只删 a ↔ b 的条目：看半路接续
    python3 "${LAB}" forget "${work}/forgot-${round}"
    echo "  删掉 a ↔ b 的条目 $(cat "${work}/forgot-${round}") 条"
  else
    # 照 amneziawg-setup.sh 的顺序：先装改后的规则（停用时 awg syncconf 同时拿掉了那台的 peer，这里把它的口关掉），
    # 规则装好以后再清连接
    install_rules "${after}"
    [[ "${round}" != 2 ]] || ip link set v-b down
    gone=()
    while read -r address; do
      [[ -z "${address}" ]] || gone+=(--gone "${address}")
    done < "${after}/gone"
    python3 "${REPO_DIR}/lib/awg_access.py" --active "${after}/awg-access.json" --pending "${after}/pending.json" \
      --peers "${after}/peers.tsv" --server-ip 10.20.0.1 --network-cidr 10.20.0.0/24 \
      clear-conntrack --policy "${after}/awg-access.json" --status "${after}/conntrack-clear.json" "${gone[@]}" \
      | sed 's/^/  /' || fail "第 ${round} 轮清连接出错"
  fi

  for at in 2 8; do
    sleep "$(python3 -c "import time; print(max(0, ${t0} + ${at} - time.time()))")"
    python3 "${LAB}" dump "${work}/dump-${round}-${at}.json"
    echo "  动手后 ${at} 秒："
    python3 "${LAB}" check "${round}" "${t0}" "${work}/streams-${round}.json" "${work}/dump-${round}-${at}.json" \
      || fail "第 ${round} 轮动手后 ${at} 秒，断的和留的不对"
    if [[ "${at}" == 2 ]]; then
      nsenter -t "${NS_PID[a]}" -n python3 "${LAB}" fresh "${round}" || fail "第 ${round} 轮新建连接该通的不通或反过来"
    fi
  done
  kill "${streams_pid}" 2>/dev/null || true
  wait "${streams_pid}" 2>/dev/null || true
  # 下一轮从干净的表开始：上一轮的连接都清掉
  nft flush ruleset
  python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); from lib.awg_conntrack import Conntrack
with Conntrack() as t:
    [t.delete(f) for f in t.flows()]' "${REPO_DIR}"
done

echo "通过：收权限、停用以后被收的经 VPS 的长连接 2 秒内断、conntrack 里没有，没收的和 VPS 自己的照常；"
echo "      全通的一对条目丢了照常半路接续；受限的一对合法方向新建照常（半路的接不回来，是接受的代价）。"

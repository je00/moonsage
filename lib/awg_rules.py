"""AWG 防火墙规则：forward 链的规则和判法，和 render-nft 写出的整份 nft 文件。

判法只有这一份（forward_rules）：生成规则照它写，直连名单（D11）照它判全通，面板显示（lib/awg_scope.py）照它推范围，
收权限清连接（X10）照它判哪些连接不再放行。策略经 lib/awg_policy.py 读；这里不导入命令行 lib/awg_access.py。
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
from dataclasses import dataclass, field

try:
    from lib.server_kit_port_ranges import format_ports
except ModuleNotFoundError:
    from server_kit_port_ranges import format_ports

try:
    from lib.server_kit_client_profile import REPORT_PORT
except ModuleNotFoundError:
    from server_kit_client_profile import REPORT_PORT

try:
    from lib.awg_registry import read_registry
except ModuleNotFoundError:
    from awg_registry import read_registry

try:
    from lib.awg_policy import (
        PEER_PORTS_KEY, PEER_PORTS_RANGE, PolicyError, clean_permissions, empty_policy, load_json, normalize_policy,
    )
except ModuleNotFoundError:
    from awg_policy import (
        PEER_PORTS_KEY, PEER_PORTS_RANGE, PolicyError, clean_permissions, empty_policy, load_json, normalize_policy,
    )


IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
# 临时端口拦截那几条规则的注释和日志前缀（peer_ports_rules 写；peer-ports-status 照注释数拦了几个包、照前缀找日志）
PEER_PORTS_COMMENT = "server-kit 节点互访不放行临时端口"
PEER_PORTS_LOG_PREFIX = "server-kit-peer-ports: "


def nft_port_set(ports: list[int]) -> str:
    return "{ " + format_ports(ports, separator=", ") + " }"


# ---- forward 链的策略：render_nft 照它写规则，直连名单（D11）照它判全通，两边只经这两个函数读策略 ----

def restricted_clients(policy: dict, peers: dict[str, str]) -> list[tuple[str, str, list[dict]]]:
    """受限、且在启用登记里的节点，按名字排：(名字, 来源地址, 清理过的授权)。不在登记里的（停用的）不生成规则。"""
    return [
        (name, peers[name], clean_permissions(client.get("allow", [])))
        for name, client in sorted(policy["clients"].items())
        if client.get("mode", "unrestricted") == "restricted" and name in peers
    ]


def forward_destination(permission: dict, peers: dict[str, str]) -> str | None:
    """一条授权在 forward 链上放行到哪（单个地址或网段）；授权 VPS 的、目标不在启用登记里的不进 forward 链。

    指名的授权用登记里此刻的地址，不用授权里存的 ip（节点换过地址也照新的放行）；target all 用存下的网段。
    """
    target = permission["target"]
    if target == "all":
        return permission["ip"]
    if target == "vps" or target not in peers:
        return None
    return peers[target]


def full_forward(policy: dict, peers: dict[str, str]) -> set[tuple[str, str]]:
    """D11：forward 链对 A→B 任何协议、任何端口的新连接都放行的有序对（A、B 都在启用登记里）。

    render_nft 的 forward 链依次是：兜底（登记外的来源全丢，A、B 都在登记里碰不到）；已建立的放行；每个受限节点逐条
    授权 accept，然后整个 drop；开着临时端口拦截时，TCP、UDP 到 49152–65535 的新连接 reject；最后全通。所以
    - A 受限：只有一条 network=all 的授权（指名 B，或 target all 的网段盖住 B）才全通，部分端口、单 TCP 或 UDP 的
      授权凑不出 ICMP，后面就是 drop；
    - A 不受限：没有按 A 来源的规则，开着临时端口拦截就不全通，关着就全通。
    规则按来源地址匹配，一个地址登记了两个名字时分不清是谁的规则，这两台一律不算。
    """
    counts: dict[str, int] = {}
    for address in peers.values():
        counts[address] = counts.get(address, 0) + 1
    unique = {name: address for name, address in peers.items() if counts[address] == 1}
    grants = {name: permissions for name, _address, permissions in restricted_clients(policy, peers)}
    block = policy.get(PEER_PORTS_KEY) is True
    result: set[tuple[str, str]] = set()
    for source in unique:
        if source in grants:
            networks = [
                ipaddress.ip_network(destination, strict=False)
                for destination in (
                    forward_destination(permission, peers) for permission in grants[source]
                    if permission["network"] == "all"
                )
                if destination is not None
            ]
            targets = {name for name, address in unique.items()
                       if any(ipaddress.ip_address(address) in network for network in networks)}
        else:
            targets = set() if block else set(unique)
        result.update((source, target) for target in targets if target != source)
    return result


def direct_pairs(policy: dict, peers: dict[str, str]) -> set[frozenset[str]]:
    """直连名单只放两个方向都全通的一对（方案 I1、D11）。"""
    full = full_forward(policy, peers)
    return {frozenset(pair) for pair in full if (pair[1], pair[0]) in full}


# ---- forward 链：render_nft 照这份结构写规则，收权限清连接（X10）照同一份判放不放行 ----

@dataclass(frozen=True)
class ForwardRule:
    """forward 链上 awg0 进来的一条规则：text 是 render_nft 写进去的那一行，其余字段是同一条规则拿来判的样子。

    verdict 是 accept、drop、reject，或 log（只记日志，不定放不放行）；source、destination 是 ip saddr、ip daddr
    （单个地址或网段），None 是不看；protocols 空的是不看协议；ports 为 None 是不看目的端口，有端口时只有 TCP、UDP
    匹配得上。outside 不是 None 时来源不在这些地址里才匹配（兜底那条，X13）；family 不是 None 时只配这一版的地址
    （nft 的 ip saddr 只配 IPv4，meta nfproto ipv6 只配 IPv6）。head 的那几条（兜底两条）在链上排在已建立的放行
    之前。节点授权那几条和兜底只写了 iifname，别的还写了 oifname；判的时候只判 awg0 进、awg0 出的，两种都匹配。
    """
    verdict: str
    text: str
    source: str | None = None
    destination: str | None = None
    protocols: frozenset[str] = frozenset()
    ports: frozenset[int] | range | None = None
    outside: frozenset[str] | None = None
    family: int | None = None
    head: bool = False

    def between(self, source: str, destination: str) -> bool:
        """来源、目的对得上（不看协议、端口）。"""
        if self.family is not None and ipaddress.ip_address(source).version != self.family:
            return False
        if self.outside is not None and source in self.outside:
            return False
        return (self.source is None or source == self.source) and (
            self.destination is None
            or ipaddress.ip_address(destination) in ipaddress.ip_network(self.destination, strict=False)
        )

    def matches(self, source: str, destination: str, protocol: str, port: int | None) -> bool:
        if not self.between(source, destination):
            return False
        if self.protocols and protocol not in self.protocols:
            return False
        return self.ports is None or (port is not None and port in self.ports)


def grant_text(iface: str, name: str, source_ip: str, target_ip: str, permission: dict) -> str:
    proto = permission["network"]
    port_match = "" if proto == "all" else f'{proto} dport {nft_port_set(permission["ports"])} '
    return (
        f'    iifname "{iface}" ip saddr {source_ip} ip daddr {target_ip} '
        f'{port_match}counter accept comment "server-kit {name} -> {permission["target"]}"'
    )


GUARD_COMMENT = "server-kit 没登记的来源一律丢"
IPV6_COMMENT = "server-kit awg0 不收 IPv6"


def address_set(addresses: frozenset[str]) -> str:
    ordered = sorted(addresses, key=lambda text: (ipaddress.ip_address(text).version, ipaddress.ip_address(text)))
    return "{ " + ", ".join(ordered) + " }"


def guard_rules(peers: dict[str, str], iface: str, allow_empty: bool = False) -> list[ForwardRule]:
    """兜底（X13）：awg0 进来、来源不在启用登记里的包一律丢。挡的是登记和运行态对不上（恢复、半截失败时 awg0 里多出
    一台）；input、forward 两条链都排在最前面（已建立的放行之前），连已经建立的连接也挡。VPS 自己发的包走 output，
    不经这两条链。登记是空的就报错，不写「谁都不在登记里」的兜底（全网断）；只有首次安装（allow_empty）awg0 里本来没有
    节点，写成 awg0 进来的一律丢。

    ip saddr 只配 IPv4，所以前面再放一条 awg0 进来的 IPv6 一律丢（审查低 4）：节点的 AllowedIPs 只有 IPv4 /32，
    AWG 本来就收不进 IPv6，这条是万一配错了也不漏。两条都是 head。"""
    addresses = frozenset(peers.values())
    if not addresses and not allow_empty:
        raise PolicyError("节点登记是空的：兜底会把 awg0 进来的包全丢（全网断），不生成规则。")
    ipv6 = ForwardRule("drop", f'    iifname "{iface}" meta nfproto ipv6 counter drop comment "{IPV6_COMMENT}"',
                       family=6, head=True)
    if not addresses:   # 首次安装：awg0 进来的一律丢（哪一版都丢）
        return [ipv6, ForwardRule("drop", f'    iifname "{iface}" counter drop comment "{GUARD_COMMENT}"',
                                  outside=addresses, head=True)]
    return [ipv6, ForwardRule(
        "drop", f'    iifname "{iface}" ip saddr != {address_set(addresses)} counter drop comment "{GUARD_COMMENT}"',
        outside=addresses, family=4, head=True)]


def forward_rules(policy: dict, peers: dict[str, str], iface: str, allow_empty: bool = False) -> list[ForwardRule]:
    """forward 链的规则（除了已建立的放行和跳 pickup 那两行），按链上的先后：兜底两条（head，排在已建立的放行之前）；
    每个受限节点逐条授权 accept、然后整个 drop；开着临时端口拦截时记日志、TCP 和 UDP 到 49152–65535 的新连接 reject；
    最后全通。peers 是启用登记，空的报错（见 guard_rules）。"""
    rules: list[ForwardRule] = guard_rules(peers, iface, allow_empty)
    for name, source_ip, permissions in restricted_clients(policy, peers):
        for permission in permissions:
            target_ip = forward_destination(permission, peers)
            if target_ip is None:
                continue
            proto = permission["network"]
            rules.append(ForwardRule(
                "accept", grant_text(iface, name, source_ip, target_ip, permission),
                source=source_ip, destination=target_ip,
                protocols=frozenset() if proto == "all" else frozenset({proto}),
                ports=None if proto == "all" else frozenset(permission["ports"]),
            ))
        rules.append(ForwardRule(
            "drop",
            f'    iifname "{iface}" oifname "{iface}" ip saddr {source_ip} '
            f'counter drop comment "server-kit 限制 {name} 横向访问"',
            source=source_ip,
        ))
    if policy.get(PEER_PORTS_KEY) is True:
        low, high = PEER_PORTS_RANGE
        ports = range(low, high + 1)
        log, tcp, udp = peer_ports_rules(iface)
        rules += [
            ForwardRule("log", log, protocols=frozenset({"tcp", "udp"}), ports=ports),
            ForwardRule("reject", tcp, protocols=frozenset({"tcp"}), ports=ports),
            ForwardRule("reject", udp, protocols=frozenset({"udp"}), ports=ports),
        ]
    rules.append(ForwardRule(
        "accept", f'    iifname "{iface}" oifname "{iface}" counter accept comment "server-kit AWG 普通节点互访"',
    ))
    return rules


def new_flow_allowed(rules: list[ForwardRule], source: str, destination: str, protocol: str, port: int | None) -> bool:
    """awg0 进、awg0 出的一条新连接（原始方向的第一个包）在 forward 链上放不放行；protocol 是 tcp、udp、icmp 或协议号。"""
    for rule in rules:
        if rule.verdict != "log" and rule.matches(source, destination, protocol, port):
            return rule.verdict == "accept"
    return True   # 链的 policy accept


PICKUP_CHAIN = "pickup"
PICKUP_COMMENT = "server-kit 半路接上的 TCP 两个方向都要放行"


def pickup_rules(rules: list[ForwardRule]) -> list[str]:
    """pickup 链（X10）：forward 链里没有 SYN 的新 TCP 包先跳到这里。

    这种包是条目没了（收权限清掉、过期、VPS 重启）以后半路接上的，分不出是哪头先连的。照同一份规则把源和目的对调、
    目的端口换成源端口再判一遍（就是把它当成对面那条连接的回包）：反过来不放行的 drop，放行的 return 回 forward 链，
    接着按正方向判。所以半路的连接只有两个方向都放行才接得上：收权限清掉条目以后，仍能访问对方的那头再发包也接不回来；
    两头全通的一对（Z13 直连回落 VPS 时靠半路接续）照常。UDP 没有 SYN，分不出谁先发，不经这里。
    """
    lines = []
    for rule in rules:
        if rule.verdict == "log" or (rule.protocols and "tcp" not in rule.protocols):
            continue
        match = []
        if rule.family == 6:
            match.append("meta nfproto ipv6")
        if rule.outside:   # 兜底反过来：回给登记外地址的包；空登记（首次安装）的兜底反过来也是全丢
            match.append(f"ip daddr != {address_set(rule.outside)}")
        if rule.destination is not None:
            match.append(f"ip saddr {rule.destination}")
        if rule.source is not None:
            match.append(f"ip daddr {rule.source}")
        if rule.ports is not None:
            ports = (f"{rule.ports.start}-{rule.ports.stop - 1}" if isinstance(rule.ports, range)
                     else nft_port_set(sorted(rule.ports)))
            match.append(f"tcp sport {ports}")
        lines.append("    " + " ".join([*match, "counter", "return" if rule.verdict == "accept" else "drop"]))
    return lines


def pickup_allowed(rules: list[ForwardRule], source: str, destination: str, source_port: int | None) -> bool:
    """pickup 链放不放过一个半路接上的 TCP 包（放过的再按正方向判）。"""
    return new_flow_allowed(rules, destination, source, "tcp", source_port)


@dataclass(frozen=True)
class Flow:
    """conntrack 表里一条连接的原始方向；handle 是删它时要交回内核的东西，不参与判。

    midstream：TCP 条目是半路接上的（内核接半路连接时给两个方向都打 BE_LIBERAL）。这种条目的原始方向是「谁先发了包」，
    不一定是谁先连的。
    """
    source: str
    destination: str
    protocol: str
    source_port: int | None = None
    destination_port: int | None = None
    handle: object = field(default=None, compare=False, repr=False)
    midstream: bool = field(default=False, compare=False)


def revoked_flows(
    policy: dict, peers: dict[str, str], server_ip: str, network_cidr: str, flows: list[Flow],
    gone: set[str] = frozenset(),
) -> list[Flow]:
    """新规则下不再放行的、经 VPS 转发的连接（awg0 进、awg0 出），要从 conntrack 里清掉的那些。

    conntrack 里没有网卡，按原始方向的地址认转发：源和目的都在 AWG 网段里、都不是 VPS 的地址（节点的 AllowedIPs
    只有 /32，网段里别的地址都在 awg0 后面）。VPS 自己的连接（源或目的是 VPS 地址、或不在网段里）一条不动。
    要清的：一头在 gone 里（停用、删除、换钥匙的那台），或一头不在启用登记里（来源不在的兜底也会判不放行），或原始方向的
    新连接现在不放行。登记是空的时 forward_rules 报错，一条不清（不把全网当成「不在登记里」）。
    半路接上的 TCP 条目分不出谁先连的，两个方向都放行才留：和 pickup 链接它时的判法一样，也就是「现在接得回来的才留」。
    否则 a 连 b、条目却是 b 的包接上的（记成 b → a），a 被收了权限也照样通。
    """
    network = ipaddress.ip_network(network_cidr, strict=False)
    server = str(ipaddress.ip_address(server_ip))
    registered = set(peers.values())
    rules = forward_rules(policy, peers, "awg0")
    result = []
    for flow in flows:
        ends = (flow.source, flow.destination)
        if server in ends or any(ipaddress.ip_address(end) not in network for end in ends):
            continue
        if (
            any(end in gone or end not in registered for end in ends)
            or not new_flow_allowed(rules, flow.source, flow.destination, flow.protocol, flow.destination_port)
            or (flow.midstream and flow.protocol == "tcp"
                and not new_flow_allowed(rules, flow.destination, flow.source, "tcp", flow.source_port))
        ):
            result.append(flow)
    return result


def peer_ports_rules(iface: str) -> list[str]:
    """开启时加进 forward 链、放在各节点授权之后和“普通节点互访”放行之前的规则。

    TCP 回 RST：Windows 建连时不理会 ICMP 不可达、会一直重试到超时，远控软件就迟迟不换路；
    UDP 回 ICMP“被管理员禁止”。两条拒绝规则用同一个注释，拦截次数按它们的计数相加。
    """
    low, high = PEER_PORTS_RANGE
    prefix = f'    iifname "{iface}" oifname "{iface}" ct state new '
    return [
        f'{prefix}meta l4proto {{ tcp, udp }} th dport {low}-{high} '
        f'limit rate 6/minute burst 6 packets log prefix "{PEER_PORTS_LOG_PREFIX}" level info',
        f'{prefix}tcp dport {low}-{high} counter reject with tcp reset comment "{PEER_PORTS_COMMENT}"',
        f'{prefix}udp dport {low}-{high} counter reject with icmpx type admin-prohibited comment "{PEER_PORTS_COMMENT}"',
    ]


def render_nft(args: argparse.Namespace) -> None:
    if not IFACE_RE.fullmatch(args.iface):
        raise PolicyError("AWG 接口名称无效。")
    server_ip = str(ipaddress.ip_address(args.server_ip))
    # 严格读登记（X13）：读不到、看不懂、空的都在写文件之前报错，盘上的规则文件不动
    empty_ok = getattr(args, "empty_ok", False)
    peers = read_registry(args.peers, args.network_cidr, server_ip, allow_empty=empty_ok)
    policy = normalize_policy(load_json(args.policy, empty_policy()))
    public_ports: list[int] = []
    for raw in args.public_ports.split(","):
        if not raw:
            continue
        value = int(raw)
        if value not in public_ports:
            public_ports.append(value)
    if not public_ports or any(not 1 <= value <= 65535 for value in public_ports):
        raise PolicyError("AWG 公网端口无效。")
    input_rules: list[str] = []
    for name, source_ip, permissions in restricted_clients(policy, peers):
        for permission in permissions:
            # 授权 VPS 的、授权 all 的（网段里也有 VPS 地址）进 input 链；授权 all 的同时在 forward 链（forward_rules）
            if permission["target"] == "vps":
                input_rules.append(grant_text(args.iface, name, source_ip, server_ip, permission))
            elif permission["target"] == "all":
                input_rules.append(grant_text(args.iface, name, source_ip, permission["ip"], permission))
        input_rules.append(
            f'    iifname "{args.iface}" ip saddr {source_ip} ip daddr {server_ip} '
            f'counter drop comment "server-kit 限制 {name} 访问 VPS"'
        )
    rules = forward_rules(policy, peers, args.iface, allow_empty=empty_ok)
    head = [rule.text for rule in rules if rule.head]
    body = [rule.text for rule in rules if not rule.head]
    lines = [
        "#!/usr/sbin/nft -f",
        "# 此文件由 server-kit 生成，请勿直接修改。",
        "table inet server_kit_amneziawg_filter { }",
        "flush table inet server_kit_amneziawg_filter",
        "table ip server_kit_amneziawg_nat { }",
        "flush table ip server_kit_amneziawg_nat",
        "",
        "table inet server_kit_amneziawg_filter {",
        "  chain input {",
        "    type filter hook input priority -5; policy accept;",
        *head,
        "    ct state established,related counter accept",
        f"    udp dport {nft_port_set(public_ports)} counter accept comment \"server-kit AmneziaWG 公网入口\"",
        # 客户端探测口和上报口（docs/client/客户端设计.md 5.1、7.2）：所有节点（受限的、等首次握手的也算）都能
        # ping VPS 的内网地址、连上报口，VPS 上别的口照旧按权限；排在各节点的 drop 前面。主防火墙那层的上报口
        # 等上报服务起来、登记了监听再放（端口事实只放有服务在听的口）。
        f'    iifname "{args.iface}" ip daddr {server_ip} icmp type echo-request counter accept '
        f'comment "server-kit 客户端探测口"',
        f'    iifname "{args.iface}" ip daddr {server_ip} tcp dport {REPORT_PORT} counter accept '
        f'comment "server-kit 客户端上报口"',
        *input_rules,
        "  }",
        "",
        f"  chain {PICKUP_CHAIN} {{",
        "    # 条目没了以后半路接上的 TCP 包（没有 SYN）：同一份规则反过来判，反方向不放行的丢掉，放行的回 forward 接着判。",
        "    # 收权限清掉的连接，仍能访问对方的那头再发包也接不回来；两头全通的一对照常接续。",
        "    # 代价：回应方够不到发起方临时端口的连接（受限的一对、开着临时端口拦截），VPS 重启或条目过期后接不回来，要应用重连。",
        *pickup_rules(rules),
        "  }",
        "",
        "  chain forward {",
        "    type filter hook forward priority -5; policy accept;",
        *head,
        "    ct state established,related counter accept",
        f'    iifname "{args.iface}" oifname "{args.iface}" ct state new tcp flags & (syn | ack) != syn '
        f'counter jump {PICKUP_CHAIN} comment "{PICKUP_COMMENT}"',
        *body,
        "  }",
        "}",
        "",
        "table ip server_kit_amneziawg_nat {",
        "  chain prerouting {",
        "    type nat hook prerouting priority dstnat; policy accept;",
    ]
    for port in public_ports[1:]:
        lines.append(
            f"    udp dport {port} counter redirect to :{public_ports[0]} "
            f"comment \"server-kit AWG 备用入口\""
        )
    lines.extend(["  }", "}", ""])
    temporary = args.output.with_name(f".{args.output.name}.tmp.{os.getpid()}")
    args.output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    os.chmod(temporary, 0o600)
    os.replace(temporary, args.output)

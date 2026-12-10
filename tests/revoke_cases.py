#!/usr/bin/env python3
"""收权限后清连接（X10）的情况表，单元测试和 netns 实测共用。

每一行：改之前的策略和登记、改之后的、「已撤地址」（停用、删除、换钥匙那台），一组改之前就在的连接（原始方向），
和其中要清的那几条。要清的是人照 render_nft 的链一条一条推出来的，不是拿实现算的；
单元测试另外核「改之前的规则下这些连接全都放行」，表本身写错了会红。
"""

from __future__ import annotations

SERVER_IP = "10.20.0.1"
NETWORK = "10.20.0.0/24"
A, B, C = "10.20.0.10", "10.20.0.11", "10.20.0.12"
PEERS = {"a": A, "b": B, "c": C}
EVERYONE = {"a": "unrestricted", "b": "unrestricted", "c": "unrestricted"}


def grant(target: str, network: str = "all", ports: list[int] | None = None) -> dict:
    address = NETWORK if target == "all" else SERVER_IP if target == "vps" else PEERS[target]
    return {"target": target, "ip": address, "ports": ports or [], "network": network}


def policy(block: bool = False, **clients: dict) -> dict:
    return {"version": 1, "peer_ephemeral_block": block, "clients": clients}


def restricted(*grants: dict) -> dict:
    return {"mode": "restricted", "allow": list(grants)}


def flow(source: str, destination: str, protocol: str, port: int | None = None, source_port: int | None = None) -> tuple:
    """(源, 目的, 协议, 源端口, 目的端口)；TCP、UDP 的源端口默认取一个临时端口，ICMP 没有端口。"""
    if protocol in {"tcp", "udp"} and source_port is None:
        source_port = 40000
    return (source, destination, protocol, source_port, port)


# VPS 自己的连接：每一行都放进去，哪一行都不许清
VPS_OWN = (
    flow(A, SERVER_IP, "tcp", 9081),          # 节点连上报口（input）
    flow(B, SERVER_IP, "tcp", 22),            # 节点 SSH 进 VPS（input）
    flow(SERVER_IP, A, "udp", 9082),          # VPS 发直连信号（output）
    flow(SERVER_IP, C, "icmp"),               # VPS ping 节点（output）
    flow("203.0.113.5", "198.51.100.7", "tcp", 22),      # 公网 SSH 进 VPS
    flow("198.51.100.7", "203.0.113.9", "tcp", 443),     # VPS 自己往外连（xray、wstunnel 出站）
    flow(A, "203.0.113.9", "tcp", 443),       # 节点经 VPS 出公网：不是 awg0 → awg0
)

# 每一行：(情况, 改前策略, 改前登记, 改后策略, 改后登记, 已撤地址, 改前就在的连接, 要清的)
ROWS = (
    (
        "整对收掉：a 从全通改成受限、没有授权",
        policy(), PEERS, policy(a=restricted()), PEERS, (),
        (flow(A, B, "tcp", 22), flow(A, B, "udp", 53), flow(A, B, "icmp"), flow(A, C, "tcp", 445),
         flow(B, A, "tcp", 22), flow(C, A, "udp", 53)),
        (flow(A, B, "tcp", 22), flow(A, B, "udp", 53), flow(A, B, "icmp"), flow(A, C, "tcp", 445)),
    ),
    (
        "只收一个端口：a → b 的 TCP 22、80 收成只剩 22",
        policy(a=restricted(grant("b", "tcp", [22, 80]))), PEERS,
        policy(a=restricted(grant("b", "tcp", [22]))), PEERS, (),
        (flow(A, B, "tcp", 22), flow(A, B, "tcp", 80), flow(B, A, "tcp", 80)),
        (flow(A, B, "tcp", 80),),
    ),
    (
        "只收一个方向：a、b 互相全通，收掉 a → b",
        policy(a=restricted(grant("b")), b=restricted(grant("a"))), PEERS,
        policy(a=restricted(), b=restricted(grant("a"))), PEERS, (),
        (flow(A, B, "tcp", 22), flow(A, B, "icmp"), flow(B, A, "tcp", 22), flow(B, A, "udp", 53)),
        (flow(A, B, "tcp", 22), flow(A, B, "icmp")),
    ),
    (
        "只收一个协议：a → b 从全部协议收成只有 TCP 全部端口",
        policy(a=restricted(grant("b"))), PEERS,
        policy(a=restricted(grant("b", "tcp", list(range(1, 65536))))), PEERS, (),
        (flow(A, B, "tcp", 22), flow(A, B, "udp", 53), flow(A, B, "icmp")),
        (flow(A, B, "udp", 53), flow(A, B, "icmp")),
    ),
    (
        "target all 的网段收窄：/24 改成 /25 以后 c 不在里面",
        policy(a=restricted(dict(grant("all"), ip="10.20.0.0/24"))), {**PEERS, "c": "10.20.0.200"},
        policy(a=restricted(dict(grant("all"), ip="10.20.0.0/25"))), {**PEERS, "c": "10.20.0.200"}, (),
        (flow(A, B, "tcp", 22), flow(A, "10.20.0.200", "tcp", 22)),
        (flow(A, "10.20.0.200", "tcp", 22),),
    ),
    (
        "拦截开关打开：全通的两台之间到 49152–65535 的 TCP、UDP 清掉，低端口和 ICMP 不动",
        policy(), PEERS, policy(block=True), PEERS, (),
        (flow(A, B, "tcp", 50000), flow(B, A, "udp", 60000), flow(A, B, "tcp", 22), flow(A, B, "udp", 53),
         flow(A, B, "icmp"), flow(A, B, "tcp", 49151)),
        (flow(A, B, "tcp", 50000), flow(B, A, "udp", 60000)),
    ),
    (
        "拦截开关打开：受限节点授权里写了临时端口的，授权在拦截前面，照放",
        policy(a=restricted(grant("b", "tcp", [50000]))), PEERS,
        policy(block=True, a=restricted(grant("b", "tcp", [50000]))), PEERS, (),
        (flow(A, B, "tcp", 50000), flow(C, B, "tcp", 50000)),
        (flow(C, B, "tcp", 50000),),
    ),
    (
        "停用 c：c 不在启用登记里，它为源或目的的全清",
        policy(), PEERS, policy(), {"a": A, "b": B}, (C,),
        (flow(A, C, "tcp", 22), flow(C, B, "udp", 53), flow(C, A, "icmp"), flow(A, B, "tcp", 22)),
        (flow(A, C, "tcp", 22), flow(C, B, "udp", 53), flow(C, A, "icmp")),
    ),
    (
        "删除受限的 c：策略里 c 的授权和别人给 c 的授权一起删（forget）",
        policy(c=restricted(grant("a")), a=restricted(grant("c"), grant("b"))), PEERS,
        policy(a=restricted(grant("b"))), {"a": A, "b": B}, (C,),
        (flow(C, A, "tcp", 22), flow(A, C, "tcp", 22), flow(A, B, "tcp", 22)),
        (flow(C, A, "tcp", 22), flow(A, C, "tcp", 22)),
    ),
    (
        "恢复了一份没有 c 的备份：c 受限、没进 --gone（restore-sync 不传），不在登记里就清；它在 awg0 里也被 syncconf 拿掉",
        policy(c=restricted(grant("a"))), PEERS,
        policy(), {"a": A, "b": B}, (),
        (flow(C, A, "tcp", 22), flow(A, C, "tcp", 22), flow(A, B, "tcp", 22)),
        (flow(C, A, "tcp", 22), flow(A, C, "tcp", 22)),
    ),
    (
        "换钥匙：b 的地址还在登记里，凭已撤地址全清",
        policy(), PEERS, policy(), PEERS, (B,),
        (flow(A, B, "tcp", 22), flow(B, C, "udp", 53), flow(A, C, "tcp", 22)),
        (flow(A, B, "tcp", 22), flow(B, C, "udp", 53)),
    ),
    (
        "放宽：a 从只有 TCP 22 改成全通，一条不清",
        policy(a=restricted(grant("b", "tcp", [22]))), PEERS, policy(a={"mode": "unrestricted", "allow": []}), PEERS, (),
        (flow(A, B, "tcp", 22), flow(B, A, "udp", 53), flow(C, A, "tcp", 22)),
        (),
    ),
    (
        "放宽：拦截开关关掉，一条不清",
        policy(block=True), PEERS, policy(), PEERS, (),
        (flow(A, B, "tcp", 22), flow(A, B, "tcp", 22, source_port=50000)),
        (),
    ),
    (
        "两个名字登记成同一个地址：nft 按地址匹配，受限那个名字的 drop 也管另一个",
        policy(), {**PEERS, "d": A}, policy(d=restricted()), {**PEERS, "d": A}, (),
        (flow(A, B, "tcp", 22), flow(B, A, "tcp", 22)),
        (flow(A, B, "tcp", 22),),
    ),
)

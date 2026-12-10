#!/usr/bin/env python3
"""直连名单的情况表（方案 D11、验收 A1、A2），单元测试和 netns 对照题共用。

一份策略把 A1 的每一行放在各自的两台节点上（地址各不相同，受限节点的规则只按自己的来源地址匹配，行和行互不影响），
外加两个状态：临时端口拦截关、开。期望的名单是人照 D11 一行一行推出来的，不是拿实现算的：
- 单元测试（tests/test_awg_access.py）核 D11 的判定和这张表一致；
- 对照题（tests/test_direct_list_nft.sh）把同一份策略交给 render_nft，在网络命名空间里装上、两个方向探新连接，
  核「探出来全通的那几对」和这张表、和投影服务算出的名单三者一致。
"""

from __future__ import annotations

# 节点 → AWG 地址。rn 故意放在 /25 外面（rm 的 target all 只给了 /25）。
NODES = {
    "ua": "10.20.0.10", "ub": "10.20.0.11", "ui": "10.20.0.12",
    "ra": "10.20.0.20", "rb": "10.20.0.21",
    "rc": "10.20.0.22", "rd": "10.20.0.23",
    "re": "10.20.0.24", "rf": "10.20.0.25",
    "rg": "10.20.0.26", "rh": "10.20.0.27",
    "rj": "10.20.0.28",
    "rk": "10.20.0.29", "rl": "10.20.0.30",
    "rm": "10.20.0.31", "rn": "10.20.0.200",
    "ro": "10.20.0.32", "rp": "10.20.0.33",
    "rq": "10.20.0.34", "rr": "10.20.0.35",
    "rs": "10.20.0.36", "rt": "10.20.0.37",
    "ru": "10.20.0.38", "vps": "10.20.0.39",   # 节点名就叫 vps、all：授权里这两个名字指 VPS 和网段，不指节点
    "rw": "10.20.0.40", "all": "10.20.0.41",
}
SERVER_IP = "10.20.0.1"
NETWORK = "10.20.0.0/24"
ALL_PORTS = list(range(1, 65536))


def grant(target: str, network: str = "all", ports: list[int] | None = None, ip: str | None = None) -> dict:
    """面板存下来的一条授权（awg_access.change 写的样子）；ip 默认是目标此刻的地址。"""
    address = ip if ip is not None else (NETWORK if target == "all" else SERVER_IP if target == "vps" else NODES[target])
    return {"target": target, "ip": address, "ports": ports or [], "network": network}


def restricted(*grants: dict) -> dict:
    return {"mode": "restricted", "allow": list(grants)}


# 没写的节点（ua、ub、ui）就是 unrestricted：新节点默认全通。
CLIENTS = {
    "ra": restricted(grant("rb")),
    "rb": restricted(grant("ra")),
    "rc": restricted(grant("rd", "tcp", ALL_PORTS)),
    "rd": restricted(grant("rc")),
    "re": restricted(grant("rf")),
    "rf": restricted(),
    "rg": restricted(grant("all")),
    "rh": restricted(grant("rg")),
    "rj": restricted(grant("ui")),
    "rk": restricted(grant("rl", "tcp", ALL_PORTS), grant("rl", "udp", ALL_PORTS)),
    "rl": restricted(grant("rk")),
    "rm": restricted(grant("all", ip="10.20.0.0/25")),
    "rn": restricted(grant("rm")),
    "ro": restricted(grant("rp", ip="10.20.0.250")),
    "rp": restricted(grant("ro")),
    "rq": restricted(grant("rr", ip="not-an-ip")),
    "rr": restricted(grant("rq")),
    "rs": restricted(grant("rt", "all", [22])),
    "rt": restricted(grant("rs")),
    "ru": restricted(grant("vps")),
    "vps": restricted(grant("ru")),
    "rw": restricted(grant("all", ip=NODES["all"])),
    "all": restricted(grant("rw")),
}


def policy(block: bool) -> dict:
    """awg-access.json 的样子；block 是节点互访临时端口拦截。"""
    return {"version": 1, "peer_ephemeral_block": block, "clients": CLIENTS}


# A1 的每一行：(情况, 一对节点, 拦截关时在不在名单, 拦截开时在不在名单)
ROWS = (
    ("两头都 unrestricted", ("ua", "ub"), True, False),
    ("两头 restricted、各有一条 network=all 指向对方", ("ra", "rb"), True, True),
    ("restricted 只给了 TCP 全部端口", ("rc", "rd"), False, False),
    ("单向：只有一头授权了对方", ("re", "rf"), False, False),
    ("target all（网段覆盖对方）加 network=all", ("rg", "rh"), True, True),
    ("unrestricted 对 restricted 带 network=all", ("ui", "rj"), True, False),
    ("TCP、UDP 都是全部端口，没有 ICMP", ("rk", "rl"), False, False),
    ("target all 的网段没覆盖对方", ("rm", "rn"), False, False),
    ("指名的授权 ip 过时了：nft 用登记里的地址", ("ro", "rp"), True, True),
    ("指名的授权 ip 看不懂：nft 丢掉这一条", ("rq", "rr"), False, False),
    ("network=all 还带着端口：端口不看，照全通", ("rs", "rt"), True, True),
    ("授权给 vps：进的是 VPS 的 input 链，给不到叫 vps 的那台节点", ("ru", "vps"), False, False),
    ("授权给 all、ip 是叫 all 那台的地址：照 target all 的网段算，正好盖住它", ("rw", "all"), True, True),
)


def _pairs(*pairs: tuple[str, str]) -> frozenset[frozenset[str]]:
    return frozenset(frozenset(pair) for pair in pairs)


# 整张表的名单（不止上面每行的那一对）：
# - 拦截关时 unrestricted 的 ua、ub、ui 往谁都全通；rg（target all /24）、rm（target all /25）往网段里的都全通，
#   所以它们和三台 unrestricted 两两成对，rg、rm 也互相成对；rj 只授权了 ui。
# - 拦截开时 unrestricted 的出向不再全通，只剩 restricted 之间各自写了 network=all 的几对。
EXPECTED = {
    False: _pairs(
        ("ua", "ub"), ("ua", "ui"), ("ub", "ui"),
        ("ua", "rg"), ("ub", "rg"), ("ui", "rg"),
        ("ua", "rm"), ("ub", "rm"), ("ui", "rm"),
        ("ui", "rj"), ("ra", "rb"), ("rg", "rh"), ("rg", "rm"), ("ro", "rp"), ("rs", "rt"), ("rw", "all"),
    ),
    True: _pairs(("ra", "rb"), ("rg", "rh"), ("rg", "rm"), ("ro", "rp"), ("rs", "rt"), ("rw", "all")),
}


def peers_tsv() -> str:
    return "".join(f"{name}\t{address}\n" for name, address in NODES.items())

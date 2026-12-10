#!/usr/bin/env python3
"""节点启用登记（/etc/amneziawg/peers.tsv，一行「节点名<TAB>地址」）的严格读法（X13）。

AWG 规则的兜底（awg0 进来、来源不在启用登记里的包一律丢）照这份写：读少了一台，那台在跑的节点就被整个挡在外面；
读成空的，全网断。所以读不到、不是 UTF-8、有一行看不懂、名字或地址重复、地址不是 AWG 网段里的节点地址（网段本身、
广播、VPS 自己），都报错，调的地方不重写规则、不清连接。一台都没有也报错，只有首次安装（allow_empty）例外：那时
awg0 里本来就没有节点。

一行要两列、名字照 NAME_RE、地址照 subnet_value contains-client，和 amneziawg-setup.sh 的 validate_peer_db 一样；
有两处比 bash 的 while read 严或宽：连着的、行尾多出的 tab 这里算格式不对（bash 的 IFS 会吞掉）；最后一行没有换行
这里照读（bash 读不到那一行，awg0.conf 里也就没有它）。都是安全的方向：兜底的集合只会比 awg0 里的多，不会少。
宽松的读法（lib/awg_policy.parse_peers_text，看不懂的行跳过）留给读错了也不断网的地方（直连名单、改权限时认节点名）。
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class RegistryError(ValueError):
    """节点登记读不出一份可信的名单：调的地方照旧不动规则、不清连接。"""


def read_registry(path: Path, network_cidr: str, server_ip: str, allow_empty: bool = False) -> dict[str, str]:
    """节点名 → 地址。报错时只说第几行、哪一种不对，不带行的内容。"""
    try:
        text = path.read_bytes().decode("utf-8")   # 不用 read_text：它把 \r\n 悄悄换成 \n
    except (OSError, UnicodeDecodeError) as error:
        raise RegistryError(f"读不到节点登记 {path}（{type(error).__name__}），没动规则") from error
    network = ipaddress.ip_network(network_cidr, strict=False)
    server = ipaddress.ip_address(server_ip)
    reserved = {network.network_address, network.broadcast_address, server}
    result: dict[str, str] = {}
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    for number, line in enumerate(lines, 1):
        if line == "":
            continue
        fields = line.split("\t")
        if len(fields) != 2 or not NAME_RE.fullmatch(fields[0]):
            raise RegistryError(f"节点登记 {path} 第 {number} 行格式不对，没动规则")
        try:
            address = ipaddress.ip_address(fields[1])
        except ValueError as error:
            raise RegistryError(f"节点登记 {path} 第 {number} 行的地址看不懂，没动规则") from error
        if address.version != network.version or address not in network or address in reserved:
            raise RegistryError(f"节点登记 {path} 第 {number} 行的地址不是 {network} 里的节点地址，没动规则")
        if fields[0] in result or str(address) in result.values():
            raise RegistryError(f"节点登记 {path} 第 {number} 行的名字或地址和前面重复，没动规则")
        result[fields[0]] = str(address)
    if not result and not allow_empty:
        raise RegistryError(
            f"节点登记 {path} 是空的：照它写兜底会把 awg0 进来的包全丢（全网断），没动规则。"
            "删最后一台节点、或登记被清空了都会这样；首次安装以外登记不该是空的")
    return result

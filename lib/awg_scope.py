#!/usr/bin/env python3
"""forward 链上 A→B 放行的范围（X11）：面板、设备视图照它显示。

和 lib/awg_rules.new_flow_allowed 同一份规则（forward_rules，render_nft 写进去的那份）、同一个判法，只是按端口段
一次判完，不逐个端口。
"""

from __future__ import annotations

from dataclasses import dataclass

try:
    from lib.awg_rules import ForwardRule
except ModuleNotFoundError:
    from awg_rules import ForwardRule


Intervals = list[tuple[int, int]]
ALL_PORTS: Intervals = [(1, 65535)]


@dataclass(frozen=True)
class ForwardScope:
    """A→B 新连接在 forward 链上放行的范围（X11 面板、设备视图照它显示）：TCP、UDP 各是放行的端口段（闭区间、
    排好、不相邻），other 是 ICMP 和别的协议放不放。和 new_flow_allowed 同一个判法，只是按段一次判完。"""
    tcp: Intervals
    udp: Intervals
    other: bool

    @property
    def full(self) -> bool:
        return self.tcp == ALL_PORTS and self.udp == ALL_PORTS and self.other


def _rule_intervals(ports: frozenset[int] | range) -> Intervals:
    if isinstance(ports, range):
        return [(ports.start, ports.stop - 1)] if len(ports) else []
    result: Intervals = []
    for port in sorted(ports):
        if result and port == result[-1][1] + 1:
            result[-1] = (result[-1][0], port)
        else:
            result.append((port, port))
    return result


def _split(remaining: Intervals, hit: Intervals) -> tuple[Intervals, Intervals]:
    """remaining 里落在 hit 内的、不落在的两份。"""
    inside: Intervals = []
    outside: Intervals = []
    for low, high in remaining:
        cursor = low
        for start, end in hit:
            if end < cursor or start > high:
                continue
            if start > cursor:
                outside.append((cursor, start - 1))
            inside.append((max(start, cursor), min(end, high)))
            cursor = min(end, high) + 1
            if cursor > high:
                break
        if cursor <= high:
            outside.append((cursor, high))
    return inside, outside


def _merge(intervals: Intervals) -> Intervals:
    result: Intervals = []
    for low, high in sorted(intervals):
        if result and low <= result[-1][1] + 1:
            result[-1] = (result[-1][0], max(result[-1][1], high))
        else:
            result.append((low, high))
    return result


def forward_scope(rules: list[ForwardRule], source: str, destination: str) -> ForwardScope:
    """按链上先后逐条判：每条规则把还没定的端口段里它匹配的那部分定成 accept 或拒；走完还没定的照链的 policy accept。"""
    pending: dict[str, Intervals] = {"tcp": list(ALL_PORTS), "udp": list(ALL_PORTS)}
    allowed: dict[str, Intervals] = {"tcp": [], "udp": []}
    other: bool | None = None
    for rule in rules:
        if rule.verdict == "log" or not rule.between(source, destination):
            continue
        accept = rule.verdict == "accept"
        for protocol in ("tcp", "udp"):
            if rule.protocols and protocol not in rule.protocols:
                continue
            hit = ALL_PORTS if rule.ports is None else _rule_intervals(rule.ports)
            inside, pending[protocol] = _split(pending[protocol], hit)
            if accept:
                allowed[protocol] += inside
        if other is None and not rule.protocols and rule.ports is None:
            other = accept
    return ForwardScope(_merge(allowed["tcp"] + pending["tcp"]), _merge(allowed["udp"] + pending["udp"]),
                        True if other is None else other)

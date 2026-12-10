#!/usr/bin/env python3
"""名单变了的信号（Z13b，设计 7.7「名单变了的信号」；方案接口二、D4）：上报口进程里的一条后台线。

投影服务每 2 秒和登记一起算好每台的直连名单，写进取数文件（它没有网络，发不了包）；上报口本来就在 10.20.0.1 上、
本来就读这一份文件，所以由它发：每秒读一次取数文件，名单变了的设备，从 10.20.0.1 往它的「隧道地址:9082/udp」
发一个固定内容的包（PAYLOAD），不带名单内容。设备收到就去取名单；撤只有取名单一条路，信号只是「去取」（D4），
收不到也不要紧，设备 15 秒一取兜底。

- 谁收：一对设备之间的那一项变了（加、删、换钥匙、换地址），两头各一个。名单里只有对端的公钥，A 换钥匙时变的是
  B 的名单，A 自己的没变；只比「这台的名单」A 就收不到，所以按对算（主线 11-18 定的「逐台比较」在这一点上改了，
  写进了决定）。只发给此刻登记里有地址的：停用的那台已经不在登记和 awg0 里，发不到，只有留下的那头收到。
- 基线：第一次读到（上报口起来、重启以后）只当基线，不群发；名单那一节是 null（名单口 503 direct）或整份取数文件
  不能用（503 registry）时不发、不当成「名单全变了」，丢掉基线和没发的，恢复时的那一份也只当基线。中间漏掉的变化
  靠设备 15 秒一取。
- 每台（按地址）最快 2 秒一个：2 秒内又变了，到满 2 秒时补发一个，几次变化并成一个，不丢最后那次。
- 发：一个非阻塞 UDP 套接字，源地址绑上报口听的地址（10.20.0.1），端口随系统给。发不出去（设备不在线、内核没有
  这个地址的 peer、缓冲满）只记计数，不重试、不阻塞。只发 PAYLOAD 这一种内容、只往登记里的地址的 9082 发。
- 不多出能力、不多读东西：只经上报口已有的 FactsReader 读取数文件，不读别的文件，不导入名单的算法
  （server_kit_client_direct、awg_rules），上报口的单元一字没改（它本来就能发 AF_INET 的包、没有 IPAddressDeny）。
"""

from __future__ import annotations

import errno
import socket
import sys
import threading
import time
from typing import Any, Callable, Mapping

try:
    from .server_kit_client_facts import Facts
except ImportError:
    from server_kit_client_facts import Facts

SIGNAL_PORT = 9082                   # 设备的协调口（方案 D9、接口二）
PAYLOAD = b"moonsage-direct v1"      # 固定内容：只说「去取名单」，不带名单
MIN_GAP_SECONDS = 2.0                # 同一台最快 2 秒一个（接口二；设备那头收到也节流 2 秒）
READ_SECONDS = 1.0                   # 多久读一次取数文件：投影服务 2 秒一轮，收权限到发出最多 2 + 1 秒


Peers = Mapping[str, Any]   # 取数文件 direct.nodes：节点名 → [{"name", "address", "public_key"}…]


def _entries(peers: object) -> dict[str, tuple[str, str]]:
    return {peer["name"]: (peer["address"], peer["public_key"]) for peer in peers or ()}


def changed_nodes(before: Peers, after: Peers) -> set[str]:
    """两份名单比出要收信号的节点：名单变了的那台，加上它名单里变了的那几项的对端（一对的两头各一个）。"""
    changed: set[str] = set()
    for name in set(before) | set(after):
        old, new = _entries(before.get(name)), _entries(after.get(name))
        if old == new:
            continue
        changed.add(name)
        changed.update(peer for peer in set(old) | set(new) if old.get(peer) != new.get(peer))
    return changed


class UdpSender:
    """非阻塞 UDP 套接字，源地址绑 source（上报口听的地址）。调用返回 None 是交给内核了，发不出去返回原因。"""

    def __init__(self, source: str, port: int = SIGNAL_PORT) -> None:
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.setblocking(False)
            self.sock.bind((source, 0))
        except OSError:
            self.sock.close()
            raise

    def __call__(self, address: str) -> str | None:
        try:
            self.sock.sendto(PAYLOAD, (address, self.port))
        except OSError as error:   # 设备不在线（ENOKEY：awg0 里没有这个地址的 peer）、缓冲满（EAGAIN）、ICMP 回来的错
            return errno.errorcode.get(error.errno or 0, type(error).__name__)
        return None

    def close(self) -> None:
        self.sock.close()


class DirectSignaler:
    """读一次取数文件、比名单、发该发的（step）；run 每秒调一次。facts、send、monotonic 都可以换成假的（单元题）。"""

    def __init__(self, facts: Callable[[], Facts | None], send: Callable[[str], str | None], *,
                 monotonic: Callable[[], float] = time.monotonic, gap: float = MIN_GAP_SECONDS,
                 log: Callable[[str], None] | None = None) -> None:
        self.facts, self.send, self.monotonic, self.gap = facts, send, monotonic, gap
        self.log = log or (lambda message: print(message, file=sys.stderr, flush=True))
        self.baseline: Peers | None = None
        self.pending: set[str] = set()           # 名单变了、还没发的节点名（等满 2 秒）
        self.last_sent: dict[str, float] = {}    # 地址 → 上次发的单调钟
        self.counts = {"sent": 0, "failed": 0, "no_address": 0}

    def step(self) -> None:
        facts = self.facts()
        direct = facts.direct if facts is not None else None
        if facts is None or direct is None:
            if self.baseline is not None:
                self.log("直连信号：名单读不到（取数文件不能用或名单算不出来），先不发；恢复后那一份只当基线")
            self.baseline, self.pending = None, set()
            return
        nodes = direct["nodes"]
        if self.baseline is None:
            self.baseline = nodes
            self.log(f"直连信号：以这一份名单为基线（{len(nodes)} 台），之后有变化才发")
        elif nodes != self.baseline:
            self.pending |= changed_nodes(self.baseline, nodes)
            self.baseline = nodes
        if self.pending:
            self._flush(facts.registry)

    def _flush(self, registry: Mapping[str, str]) -> None:
        now = self.monotonic()
        addresses = {name: address for address, name in registry.items()}
        sent, failed, gone, done = [], [], [], set()
        for name in sorted(self.pending):
            address = addresses.get(name)
            if address is None:   # 停用了、删了：不在登记里，也就不在 awg0 里，发不到
                gone.append(name)
                done.add(name)
                continue
            last = self.last_sent.get(address)
            if last is not None and 0 <= now - last < self.gap:
                continue          # 留着，满 2 秒那一轮补发
            self.last_sent[address] = now   # 发不出去也算发过：不重试，2 秒里也不再发
            reason = self.send(address)
            done.add(name)
            (sent if reason is None else failed).append(f"{name}（{address}）" + ("" if reason is None else f"：{reason}"))
        self.pending -= done
        self.counts["sent"] += len(sent)
        self.counts["failed"] += len(failed)
        self.counts["no_address"] += len(gone)
        if sent or failed or gone:
            parts = [f"发给 {'、'.join(sent)}" if sent else "", f"发不出去 {'、'.join(failed)}" if failed else "",
                     f"不在登记里不发 {'、'.join(gone)}" if gone else ""]
            self.log("直连信号：名单变了，" + "；".join(part for part in parts if part)
                     + f"（累计 发 {self.counts['sent']}、发不出去 {self.counts['failed']}）")
        self.last_sent = {address: at for address, at in self.last_sent.items() if 0 <= now - at < self.gap}

    def run(self, every: float = READ_SECONDS) -> None:
        while True:
            try:
                self.step()
            except Exception as error:  # noqa: BLE001 - 发信号出错不能让这条线停，更不能带累上报口：记一行，下一轮再来
                self.log(f"直连信号：出错（{type(error).__name__}），下一轮再来")
            time.sleep(every)   # wait: 按节奏读取数文件，节奏见 READ_SECONDS


def start(facts: Callable[[], Facts | None], source: str) -> threading.Thread | None:
    """上报口起来时调：绑不上源地址（例：没有这个地址）就只记一行、不发信号，上报口照常。"""
    try:
        sender = UdpSender(source)
    except OSError as error:
        print(f"直连信号：绑不上 {source}（{error}），不发信号，设备靠 15 秒一取", file=sys.stderr, flush=True)
        return None
    thread = threading.Thread(target=DirectSignaler(facts, sender).run, name="direct-signal", daemon=True)
    thread.start()
    return thread

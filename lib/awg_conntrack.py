#!/usr/bin/env python3
"""经 netlink（ctnetlink）列出、删除 IPv4 的 conntrack 条目（X10 收权限后清连接）。

生产上没有 conntrack 命令，也不为这个装包，只用 python 标准库。内核这头要 nfnetlink 和 nf_conntrack_netlink：没加载时，
第一个请求会让内核自动加载它们（request_module）。所以发请求之前先查 missing_modules()，缺了就不发：模块在不在只由安装
那一步（amneziawg-setup.sh conntrack-module）决定，清连接的进程不意外地加载模块（主线 11-18）。

删的时候把列出来的原始方向元组、zone、条目编号原样交回：编号对不上（中间旧的没了、同一个元组又建了新的）内核回 ENOENT，
不会误删新规则下才建起来的那条。

列表分几批回来，中间表变了内核会在消息头上打 NLM_F_DUMP_INTR：这一份可能漏了条目，丢掉从头再列，最多 DUMP_ATTEMPTS 次，
都被打断就报错（主线 11-19），算一次清连接失败。
"""

from __future__ import annotations

import errno
import ipaddress
import os
import socket
import struct
from pathlib import Path

try:
    from lib.awg_rules import Flow
except ModuleNotFoundError:
    from awg_rules import Flow

NETLINK_NETFILTER = 12
NFNL_SUBSYS_CTNETLINK = 1
IPCTNL_MSG_CT_GET = 1
IPCTNL_MSG_CT_DELETE = 2
NLM_F_REQUEST = 0x1
NLM_F_ACK = 0x4
NLM_F_DUMP_INTR = 0x10
NLM_F_DUMP = 0x300
NLMSG_ERROR = 0x2
NLMSG_DONE = 0x3
NLA_F_NESTED = 0x8000
NLA_TYPE_MASK = 0x3FFF
CTA_TUPLE_ORIG = 1
CTA_ID = 12
CTA_ZONE = 18
CTA_TUPLE_IP = 1
CTA_TUPLE_PROTO = 2
CTA_IP_V4_SRC = 1
CTA_IP_V4_DST = 2
CTA_PROTO_NUM = 1
CTA_PROTO_SRC_PORT = 2
CTA_PROTO_DST_PORT = 3
CTA_PROTOINFO = 4
CTA_PROTOINFO_TCP = 1
CTA_PROTOINFO_TCP_FLAGS_ORIGINAL = 4
CTA_PROTOINFO_TCP_FLAGS_REPLY = 5
IP_CT_TCP_FLAG_BE_LIBERAL = 0x08
PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp"}
HEADER = struct.Struct("=IHHII")   # nlmsghdr：长度、类型、标志、序号、端口号
NFGEN = struct.Struct("=BBH")      # nfgenmsg：地址族、版本、res_id
ATTR = struct.Struct("=HH")
RECEIVE = 1 << 18
DUMP_ATTEMPTS = 3


MODULES = ("nfnetlink", "nf_conntrack_netlink")


def module_ready(name: str, root: Path = Path("/")) -> bool:
    """已加载（/sys/module、/proc/modules）或编进内核（modules.builtin）的才算在；只读，不加载。"""
    if (root / "sys/module" / name).is_dir():
        return True
    try:
        if any(line.split(" ", 1)[0] == name for line in (root / "proc/modules").read_text().splitlines()):
            return True
    except OSError:
        pass
    try:
        builtin = (root / "lib/modules" / os.uname().release / "modules.builtin").read_text()
    except OSError:
        return False
    return any(line.rsplit("/", 1)[-1].split(".ko", 1)[0] == name for line in builtin.splitlines())


def missing_modules(root: Path = Path("/")) -> list[str]:
    return [name for name in MODULES if not module_ready(name, root)]


class ConntrackError(RuntimeError):
    """netlink 请求失败或回来的东西看不懂。"""


def attribute(kind: int, payload: bytes) -> bytes:
    data = ATTR.pack(ATTR.size + len(payload), kind) + payload
    return data + b"\0" * (-len(data) % 4)


def attributes(data: bytes) -> dict[int, bytes]:
    """一层 netlink 属性 → 类型（去掉标志位）到内容。"""
    result: dict[int, bytes] = {}
    offset = 0
    while offset + ATTR.size <= len(data):
        length, kind = ATTR.unpack_from(data, offset)
        if length < ATTR.size or offset + length > len(data):
            raise ConntrackError("netlink 属性长度不对")
        result[kind & NLA_TYPE_MASK] = data[offset + ATTR.size:offset + length]
        offset += (length + 3) & ~3
    return result


def frames(data: bytes):
    """一次 recv 里的 netlink 消息：(类型, 标志, 序号, 消息体)。"""
    offset = 0
    while offset + HEADER.size <= len(data):
        length, kind, flags, sequence, _port = HEADER.unpack_from(data, offset)
        if length < HEADER.size or offset + length > len(data):
            raise ConntrackError("netlink 消息长度不对")
        yield kind, flags, sequence, data[offset + HEADER.size:offset + length]
        offset += (length + 3) & ~3


def messages(data: bytes):
    """同 frames，不带标志：(类型, 序号, 消息体)。"""
    for kind, _flags, sequence, body in frames(data):
        yield kind, sequence, body


def error_code(body: bytes, what: str) -> int:
    """NLMSG_ERROR、NLMSG_DONE 消息体开头的 int（0 或负的 errno）；过短的算看不懂，不抛 struct.error。"""
    if len(body) < 4:
        raise ConntrackError(f"netlink {what} 消息过短")
    return struct.unpack_from("=i", body)[0]


def request(kind: int, flags: int, sequence: int, payload: bytes = b"") -> bytes:
    body = NFGEN.pack(socket.AF_INET, 0, 0) + payload
    return HEADER.pack(HEADER.size + len(body), (NFNL_SUBSYS_CTNETLINK << 8) | kind, flags, sequence, 0) + body


def parse_flow(body: bytes) -> Flow | None:
    """IPCTNL_MSG_CT_NEW 的消息体（dump 回来的一条）→ Flow；不是 IPv4、缺字段的回 None。"""
    top = attributes(body[NFGEN.size:])
    original = top.get(CTA_TUPLE_ORIG)
    if original is None:
        return None
    tuple_ = attributes(original)
    address = attributes(tuple_.get(CTA_TUPLE_IP, b""))
    proto = attributes(tuple_.get(CTA_TUPLE_PROTO, b""))
    source, destination = address.get(CTA_IP_V4_SRC), address.get(CTA_IP_V4_DST)
    number = proto.get(CTA_PROTO_NUM)
    if source is None or destination is None or len(source) != 4 or len(destination) != 4 or not number:
        return None

    def port(kind: int) -> int | None:
        value = proto.get(kind)
        return struct.unpack("!H", value)[0] if value is not None and len(value) == 2 else None

    # 内核接半路的 TCP 时给两个方向都打 BE_LIBERAL（nf_conntrack_proto_tcp.c 的 tcp_new）；正常握手建的不打。
    # 全局 nf_conntrack_tcp_be_liberal=1 不改这一点（它在判窗口时单独看，不往条目上打标记）：Lima 6.12 上实测，
    # =0 和 =1 时握手建的都是 0x23、半路接上的都是 0x2a（11-19）。
    tcp = attributes(attributes(top.get(CTA_PROTOINFO, b"")).get(CTA_PROTOINFO_TCP, b""))
    flags = [tcp.get(kind) for kind in (CTA_PROTOINFO_TCP_FLAGS_ORIGINAL, CTA_PROTOINFO_TCP_FLAGS_REPLY)]
    midstream = all(value is not None and len(value) >= 1 and value[0] & IP_CT_TCP_FLAG_BE_LIBERAL for value in flags)
    return Flow(
        str(ipaddress.IPv4Address(source)), str(ipaddress.IPv4Address(destination)),
        PROTOCOLS.get(number[0], str(number[0])), port(CTA_PROTO_SRC_PORT), port(CTA_PROTO_DST_PORT),
        handle=(original, top.get(CTA_ID), top.get(CTA_ZONE)), midstream=midstream,
    )


def delete_payload(flow: Flow) -> bytes:
    original, identity, zone = flow.handle
    payload = attribute(CTA_TUPLE_ORIG | NLA_F_NESTED, original)
    if zone is not None:
        payload += attribute(CTA_ZONE, zone)
    if identity is not None:
        payload += attribute(CTA_ID, identity)
    return payload


class Conntrack:
    """当前网络命名空间的 conntrack 表。"""

    def __init__(self, timeout: float = 5.0, sock: socket.socket | None = None) -> None:
        if sock is None:   # 题里传假的
            sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
            sock.settimeout(timeout)
            sock.bind((0, 0))
        self.socket = sock
        self.sequence = 0

    def __enter__(self) -> "Conntrack":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.socket.close()

    def _send(self, kind: int, flags: int, payload: bytes = b"") -> int:
        self.sequence += 1
        self.socket.send(request(kind, flags, self.sequence, payload))
        return self.sequence

    def _replies(self, sequence: int):
        while True:
            for kind, flags, got, body in frames(self.socket.recv(RECEIVE)):
                if got == sequence:
                    yield kind, flags, body

    def flows(self) -> list[Flow]:
        for _attempt in range(DUMP_ATTEMPTS):
            result, interrupted = self._dump()
            if not interrupted:
                return result
        raise ConntrackError(f"列 conntrack 连着 {DUMP_ATTEMPTS} 次被打断（NLM_F_DUMP_INTR），可能漏条目，没清")

    def _dump(self) -> tuple[list[Flow], bool]:
        """列一遍，读到 NLMSG_DONE 为止；(条目, 中途有没有被打断)。"""
        sequence = self._send(IPCTNL_MSG_CT_GET, NLM_F_REQUEST | NLM_F_DUMP)
        result: list[Flow] = []
        interrupted = False
        for kind, flags, body in self._replies(sequence):
            interrupted = interrupted or bool(flags & NLM_F_DUMP_INTR)
            if kind == NLMSG_DONE:   # 列到一半出错时，内核把错误码放在 DONE 里
                code = error_code(body, "DONE")
                if code < 0:
                    raise ConntrackError(f"列 conntrack 中途出错：{os.strerror(-code)}")
                return result, interrupted
            if kind == NLMSG_ERROR:
                code = error_code(body, "ERROR")
                if code:
                    raise ConntrackError(f"列不出 conntrack：{os.strerror(-code)}")
                continue
            flow = parse_flow(body)
            if flow is not None:
                result.append(flow)

    def delete(self, flow: Flow) -> bool:
        """删一条；True 是删了，False 是已经没了（过期、被别人删、编号对不上）。"""
        sequence = self._send(IPCTNL_MSG_CT_DELETE, NLM_F_REQUEST | NLM_F_ACK, delete_payload(flow))
        for kind, _flags, body in self._replies(sequence):
            if kind != NLMSG_ERROR:
                continue
            code = -error_code(body, "ERROR")
            if code == 0:
                return True
            if code == errno.ENOENT:
                return False
            raise ConntrackError(f"删不掉 {flow.source} → {flow.destination}：{os.strerror(code)}")
        return False

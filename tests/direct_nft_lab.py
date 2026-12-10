#!/usr/bin/env python3
"""直连名单对照题（方案 A2）的实验台小工具，tests/test_direct_list_nft.sh 在各个网络命名空间里调它。

  files <目录> <0|1>         写 peers.tsv、公钥、manager.conf、访问策略（tests/direct_cases.py 那张表）
  rules <render_nft 产物> <输出>  reject 换成 drop、去掉 log 语句，核别的一字不差，写出要装的那份
  serve <就绪文件>           在一台节点的命名空间里听 TCP、UDP 的低端口和临时端口段里的一个口，回一句话
  probe <来源> <目录>        从一台节点往别的每一台探 TCP、UDP 低端口和高端口、ICMP，结果写成 JSON
  compare <目录> <0|1> <结果…> 探出来全通的一对、投影服务算的名单、表里的期望，三者要一样
  serve-vps <就绪文件>       在「VPS」（主命名空间）上听上报口 TCP 9081（先回 ok，再原样回声）和 TCP 22
  hold <就绪> <开始> <结果>  在登记外那台上先连好 VPS 的 9081，等「开始」文件出现再发一次，看回声还回不回来
  stray <角色> <结果> [来源] 兜底（X13）的探测：from-stray 从登记外那台探 VPS 和每台节点；to-stray 从一台节点探登记外
                             那台（顺带核到 VPS 上报口照通）；vps 从 VPS ping 登记外那台和一台节点。不对就退 1

一次「通」只认完整的一来一回：TCP 连上且读到对方回的字，UDP 收到对方回的包，ICMP 收到 echo reply。
被拦的都等到超时，算不通。超时的探一次重来一次：只会把漏掉的「通」补回来，一个被拦的包重来也不会通。

只验放不放行，不验被拦时回什么包（主线 11-18）：检查机上的 WSL 和别的发行版共用一个内核，不许加载内核模块，
reject 要 nft_reject_inet、log 要 nft_log。所以装之前把 reject 换成 drop（一样不放行）、去掉 log 语句（不定放不放行），
别的一字不改，逐行核过。reject 回 RST、ICMP 的写法由 tests/test_awg_access.py 核 render_nft 文本的题管。
"""

from __future__ import annotations

import base64
import difflib
import json
import os
import re
import socket
import socketserver
import struct
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from direct_cases import EXPECTED, NETWORK, NODES, SERVER_IP, peers_tsv, policy  # noqa: E402

TCP_PORTS = (22, 50000)      # 一个平常的口，一个在临时端口段（49152–65535）里
STRAY = "10.20.0.251"        # 在 awg0 后面、不在登记里的那台（X13 兜底要丢它进来的包）
REPORT_PORT = 9081
UDP_PORTS = (53, 60000)
TIMEOUT = 2.0
KINDS = ("tcp-22", "tcp-50000", "udp-53", "udp-60000", "icmp")


def key(index: int) -> str:
    return base64.b64encode(bytes([index + 1]) * 32).decode()


def write_files(directory: Path, block: bool) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "peers.tsv").write_text(peers_tsv(), encoding="utf-8")
    (directory / "peer-credentials.tsv").write_text(
        "".join(f"{name}\t{key(index)}\t{key(100 + index)}\tclient\n" for index, name in enumerate(NODES)), encoding="utf-8")
    (directory / "manager.conf").write_text(f"AWG_SUBNET_CIDR={NETWORK}\nAWG_SERVER_IP={SERVER_IP}\n", encoding="utf-8")
    (directory / "awg-access.json").write_text(json.dumps(policy(block)), encoding="utf-8")


# ---- 要装的规则：reject 换成 drop、去掉 log，别的不动 ----

REJECT = re.compile(r"\breject(?: with (?:tcp reset|icmpx? type [a-z-]+|icmpv6 type [a-z-]+))?(?= |$)")
LOG = re.compile(r' log(?: prefix "[^"]*")?(?: level [a-z]+)?(?= |$)')


def without_reject_and_log(text: str) -> str:
    """只改这两种语句：reject（带不带 with）换成 drop，log 语句整个去掉。"""
    return "\n".join(LOG.sub("", REJECT.sub("drop", line)) for line in text.split("\n"))


def rewrite_problems(before: str, after: str) -> list[str]:
    """逐行核改写：行数一样；不一样的行只许一处不同，要么是一段 reject… 换成 drop，要么是删掉一段 log…；
    原文里的 reject、log 都改掉了。返回问题，空的就是一字不差。"""
    old_lines, new_lines = before.split("\n"), after.split("\n")
    if len(old_lines) != len(new_lines):
        return [f"行数变了：{len(old_lines)} → {len(new_lines)}"]
    problems = []
    for number, (old, new) in enumerate(zip(old_lines, new_lines), 1):
        old_words, new_words = old.split(" "), new.split(" ")
        if "reject" in new_words or "log" in new_words:
            problems.append(f"第 {number} 行改写后还有 reject 或 log：{new.strip()}")
        if old == new:
            continue
        edits = [op for op in difflib.SequenceMatcher(None, old_words, new_words, autojunk=False).get_opcodes()
                 if op[0] != "equal"]
        if len(edits) == 1:
            kind, start, end, new_start, new_end = edits[0]
            gone, came = " ".join(old_words[start:end]), new_words[new_start:new_end]
            if kind == "replace" and came == ["drop"] and REJECT.fullmatch(gone):
                continue
            if kind == "delete" and LOG.fullmatch(" " + gone):
                continue
        problems.append(f"第 {number} 行改了 reject、log 以外的东西：{old.strip()} → {new.strip()}")
    return problems


def write_rules(source: Path, out: Path) -> int:
    before = source.read_text(encoding="utf-8")
    after = without_reject_and_log(before)
    problems = rewrite_problems(before, after)
    for problem in problems:
        print(problem, file=sys.stderr)
    changed = sum(old != new for old, new in zip(before.split("\n"), after.split("\n")))
    print(f"要装的规则：{changed} 行把 reject 换成 drop 或去掉了 log，别的一字不差" if not problems else "改写不对")
    out.write_text(after, encoding="utf-8")
    return 1 if problems else 0


# ---- 听 ----

class Answer(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        if isinstance(self.request, tuple):   # UDP：(数据, 套接字)
            data, sock = self.request
            if data == b"ping":
                sock.sendto(b"pong", self.client_address)
        else:
            self.request.sendall(b"ok")


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


# 兜底丢掉登记外那台的包以后，这条连接两头关的时候 FIN 都送不到：孤儿套接字重传几分钟，把命名空间连同规则一起
# 留着（Lima 上 lsmod 的引用计数回不去）。两头都用 SO_LINGER 0 关，直接发 RST、不留孤儿。
ABORT = struct.pack("ii", 1, 0)


class Echo(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, ABORT)
        self.request.sendall(b"ok")
        while data := self.request.recv(64):
            self.request.sendall(data)


def serve_vps(ready: Path) -> None:
    servers = [TCPServer((SERVER_IP, REPORT_PORT), Echo), TCPServer((SERVER_IP, 22), Answer)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    ready.write_text("ready\n", encoding="utf-8")
    threading.Event().wait()


def hold(ready: Path, go: Path, out: Path) -> None:
    """先建好一条到 VPS 上报口的 TCP（装兜底之前，它那时还在登记里），装上新规则以后再发：兜底排在已建立的放行之前，
    回声应该回不来。"""
    with socket.create_connection((SERVER_IP, REPORT_PORT), timeout=TIMEOUT) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, ABORT)
        sock.settimeout(TIMEOUT)
        before = sock.recv(2) == b"ok" and (sock.sendall(b"a") or sock.recv(1) == b"a")
        ready.write_text("ready\n", encoding="utf-8")
        while not go.exists():
            time.sleep(0.05)
        try:
            sock.sendall(b"b")
            after = sock.recv(1) == b"b"
        except OSError:
            after = False
    out.write_text(json.dumps({"before": before, "after": after}), encoding="utf-8")


def stray(role: str, out: Path, source: str = "") -> int:
    """兜底的探测：期望不通的都要不通，顺带的「照通」要通。每样探两次（只会补回漏掉的通）。"""
    threading.stack_size(256 * 1024)
    if role == "from-stray":
        expect = {(SERVER_IP, kind): False for kind in ("icmp", f"tcp-{REPORT_PORT}", "tcp-22")}
        expect |= {(address, kind): False for address in NODES.values() for kind in KINDS}
    elif role == "to-stray":
        expect = {(STRAY, kind): False for kind in KINDS} | {(SERVER_IP, f"tcp-{REPORT_PORT}"): True}
    else:
        expect = {(STRAY, "icmp"): False, (NODES[source], "icmp"): True}
    results: dict[tuple[str, str], bool] = {}

    def run(index: int, address: str, kind: str) -> None:
        ident = (os.getpid() * 64 + index) & 0xFFFF
        results[(address, kind)] = probe_once(address, kind, ident) or probe_once(address, kind, ident ^ 0x8000)

    threads = [threading.Thread(target=run, args=(index, *job)) for index, job in enumerate(expect)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    wrong = sorted(f"{address} {kind}：{'通' if results[(address, kind)] else '不通'}"
                   for (address, kind), want in expect.items() if results[(address, kind)] != want)
    out.write_text(json.dumps({"role": role, "probes": len(expect), "wrong": wrong}, ensure_ascii=False), encoding="utf-8")
    print(f"兜底 {role}{('（' + source + '）') if source else ''}：探 {len(expect)} 次，"
          + ("都对" if not wrong else "不对：" + "；".join(wrong)))
    return 1 if wrong else 0


def serve(ready: Path) -> None:
    servers = [TCPServer(("0.0.0.0", port), Answer) for port in TCP_PORTS]
    servers += [socketserver.UDPServer(("0.0.0.0", port), Answer) for port in UDP_PORTS]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    ready.write_text("ready\n", encoding="utf-8")
    threading.Event().wait()


# ---- 探 ----

def _tcp(address: str, port: int) -> bool:
    try:
        with socket.create_connection((address, port), timeout=TIMEOUT) as sock:
            sock.settimeout(TIMEOUT)
            return sock.recv(2) == b"ok"
    except OSError:
        return False


def _udp(address: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(TIMEOUT)
        try:
            sock.connect((address, port))
            sock.send(b"ping")
            return sock.recv(16) == b"pong"
        except OSError:   # 超时、被 reject 回来的 ICMP（连上的 UDP 套接字报错）
            return False


def _checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


def _icmp(address: str, ident: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as sock:
        header = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
        payload = b"moonsage-direct-lab"
        sock.sendto(struct.pack("!BBHHH", 8, 0, _checksum(header + payload), ident, 1) + payload, (address, 0))
        deadline = time.monotonic() + TIMEOUT
        while (left := deadline - time.monotonic()) > 0:
            sock.settimeout(left)
            try:
                packet, (source, _) = sock.recvfrom(1024)
            except OSError:
                return False
            start = (packet[0] & 0x0F) * 4
            kind, _code, _sum, got = struct.unpack("!BBHH", packet[start:start + 6])
            if source == address and kind == 0 and got == ident:
                return True
        return False


def probe_once(address: str, kind: str, ident: int) -> bool:
    if kind == "icmp":
        return _icmp(address, ident)
    protocol, port = kind.split("-")
    return (_tcp if protocol == "tcp" else _udp)(address, int(port))


def probe(source: str, out: Path) -> None:
    threading.stack_size(256 * 1024)
    jobs = [(target, kind) for target in NODES if target != source for kind in KINDS]
    results: dict[tuple[str, str], bool] = {}

    def run(index: int, target: str, kind: str) -> None:
        ident = (os.getpid() * 64 + index) & 0xFFFF
        results[(target, kind)] = probe_once(NODES[target], kind, ident) or probe_once(NODES[target], kind, ident ^ 0x8000)

    threads = [threading.Thread(target=run, args=(index, *job)) for index, job in enumerate(jobs)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    document = {target: {kind: results[(target, kind)] for kind in KINDS} for target in NODES if target != source}
    out.write_text(json.dumps({"source": source, "results": document}), encoding="utf-8")


# ---- 对 ----

def listed_pairs(directory: Path) -> set[frozenset[str]]:
    """投影服务照这几份文件算出来的名单（和生产同一段代码），转成「两头互相在对方名单里」的对。"""
    from lib.server_kit_client_direct import Sources, build
    from lib.server_kit_client_facts import parse_registry
    text = (directory / "peers.tsv").read_text(encoding="utf-8")
    sources = Sources(access=directory / "awg-access.json", credentials=directory / "peer-credentials.tsv",
                      enrollments=directory / "enrollments.json", awg_state=directory / "manager.conf",
                      config=directory / "client-direct.json")
    nodes = build(text, parse_registry(text), sources)["nodes"]
    lists = {name: {peer["name"] for peer in peers} for name, peers in nodes.items()}
    return {frozenset((a, b)) for a, names in lists.items() for b in names if a in lists.get(b, set())}


def compare(directory: Path, block: bool, files: list[Path]) -> int:
    full: dict[str, set[str]] = {}
    probes = 0
    for path in files:
        document = json.loads(path.read_text(encoding="utf-8"))
        full[document["source"]] = {target for target, kinds in document["results"].items() if all(kinds.values())}
        probes += sum(len(kinds) for kinds in document["results"].values())
    seen = {frozenset((a, b)) for a, targets in full.items() for b in targets if a in full.get(b, set())}
    listed = listed_pairs(directory)
    expected = set(EXPECTED[block])
    show = lambda pairs: sorted("↔".join(sorted(pair)) for pair in pairs)
    label = "开" if block else "关"
    print(f"拦截{label}：{len(full)} 台 × {len(NODES) - 1} 个对端 × {len(KINDS)} 种，共探 {probes} 次；"
          f"两个方向全通 {len(seen)} 对，名单 {len(listed)} 对，表里 {len(expected)} 对")
    if len(full) != len(NODES) or probes != len(NODES) * (len(NODES) - 1) * len(KINDS):
        print("探的结果不全", file=sys.stderr)
        return 1
    failed = 0
    for name, pairs in (("名单", listed), ("表里", expected)):
        if pairs != seen:
            failed = 1
            print(f"拦截{label}：探出来全通、{name}没有：{show(seen - pairs)}；{name}有、探出来不全通：{show(pairs - seen)}",
                  file=sys.stderr)
    if not failed:
        print(f"拦截{label}：一致 {show(seen)}")
    return failed


def main(argv: list[str]) -> int:
    command, *rest = argv
    if command == "files":
        write_files(Path(rest[0]), rest[1] == "1")
    elif command == "rules":
        return write_rules(Path(rest[0]), Path(rest[1]))
    elif command == "serve":
        serve(Path(rest[0]))
    elif command == "probe":
        probe(rest[0], Path(rest[1]))
    elif command == "compare":
        return compare(Path(rest[0]), rest[1] == "1", [Path(item) for item in rest[2:]])
    elif command == "serve-vps":
        serve_vps(Path(rest[0]))
    elif command == "hold":
        hold(Path(rest[0]), Path(rest[1]), Path(rest[2]))
    elif command == "stray":
        return stray(rest[0], Path(rest[1]), *rest[2:])
    else:
        print(f"不认识的命令：{command}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

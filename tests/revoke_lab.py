#!/usr/bin/env python3
"""收权限后清连接（X10）实测台的小工具，tests/test_revoke_conntrack.sh 在各个网络命名空间里调它。

  files <目录> <轮> <before|after>  写这一轮改前、改后的 peers.tsv 和访问策略
  serve-node <就绪文件>         在 b 的命名空间里听：TCP 回声 5022、6022，TCP 一直往外推 7022，UDP 回声 5053、6053
  serve-vps <就绪文件>          在「VPS」自己听 10.20.0.1:2222 的 TCP 回声（VPS 自己的连接，SSH 那类）
  streams <轮> <输出>           在 a 的命名空间里对这一轮的每个口开一条长连接，每 0.1 秒发一个字（推的那条只收），
                                把每条最后一次收到回应的时刻每 0.1 秒写进输出
  dump <输出>                   在「VPS」里经 netlink 列出 conntrack，写成 JSON
  forget <输出>                 在「VPS」里删掉 a ↔ b 的条目，规则不动（看半路接续）
  fresh <轮>                    在 a 里往 b 新建 TCP 连接，核该通的通、该不通的不通
  alive <轮> <streams 输出>     等这一轮每条都在 0.5 秒内收到过回应（最多 5 秒）
  check <轮> <t0> <streams 输出> <dump 输出>  动作以后：要断的那几条 t0+2 秒以后再没收到过，conntrack 里也没有；
                                别的、VPS 自己的照常通，conntrack 里还在（半路接上的算反方向那条）

推的那条（7022）是 b 一直往 a 发数据：条目删了以后，b 的下一个包会被当成新连接接上。它断不断，看的是 forward 链
有没有挡住这种半路接续。
"""

from __future__ import annotations

import json
import os
import socket
import socketserver
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

SERVER_IP, A, B = "10.20.0.1", "10.20.0.10", "10.20.0.11"
TCP_ECHO, TCP_PUSH, UDP_ECHO, VPS_PORT = (5022, 6022), 7022, (5053, 6053), 2222
# 名字：(协议, 目的地址, 端口, 回声还是推)
STREAMS = {
    "tcp-5022": ("tcp", B, 5022, "echo"),
    "tcp-6022": ("tcp", B, 6022, "echo"),
    "tcp-7022-push": ("tcp", B, 7022, "push"),
    "udp-5053": ("udp", B, 5053, "echo"),
    "udp-6053": ("udp", B, 6053, "echo"),
    "vps-tcp-2222": ("tcp", SERVER_IP, VPS_PORT, "echo"),
}
# 每一轮：改前、改后的登记和策略（clients），已撤地址，这一轮开哪几条长连接，动作，要断的那几条，
# 动作之后 a 新建（带 SYN）的 TCP 连接各该通不通。动作 revoke 是装改后的规则再 clear-conntrack（amneziawg-setup.sh 的顺序）；
# forget 是规则不变、把 a ↔ b 的条目删掉，看半路接续（VPS 重启、条目过期、Z13 直连回落 VPS 时就是这样）。
GRANTS_BEFORE = [
    {"target": "b", "ip": B, "network": "tcp", "ports": [5022, 6022, 7022]},
    {"target": "b", "ip": B, "network": "udp", "ports": [5053, 6053]},
    {"target": "vps", "ip": SERVER_IP, "network": "tcp", "ports": [VPS_PORT]},
]
GRANTS_AFTER = [
    {"target": "b", "ip": B, "network": "tcp", "ports": [6022]},
    {"target": "b", "ip": B, "network": "udp", "ports": [6053]},
    {"target": "vps", "ip": SERVER_IP, "network": "tcp", "ports": [VPS_PORT]},
]
RESTRICTED_A = {"a": {"mode": "restricted", "allow": GRANTS_BEFORE}}
BOTH = {"a": A, "b": B}
ROUNDS = {
    "1": {
        "title": "收端口（a 受限、b 不受限）：TCP 5022、b 往 a 推的 7022、UDP 5053 收掉，TCP 6022、UDP 6053、VPS 的 2222 留着",
        "before": (BOTH, RESTRICTED_A), "after": (BOTH, {"a": {"mode": "restricted", "allow": GRANTS_AFTER}}),
        "gone": [], "streams": list(STREAMS), "action": "revoke",
        "revoked": {"tcp-5022", "tcp-7022-push", "udp-5053"}, "fresh": {6022: True, 5022: False, 7022: False},
        # 动手之前：握手建的条目，原始方向是 a 这头，不带半路标记
        "orient": {"start": {name: (False, False) for name in STREAMS}},
    },
    "2": {
        "title": "停用 b：a ↔ b 全断，a 连 VPS 的 2222 照常",
        "before": (BOTH, RESTRICTED_A), "after": ({"a": A}, RESTRICTED_A), "gone": [B],
        "streams": list(STREAMS), "action": "revoke",
        "revoked": {"tcp-5022", "tcp-6022", "tcp-7022-push", "udp-5053", "udp-6053"}, "fresh": {},
    },
    "3": {
        "title": "全通的一对、条目丢了：两头都不受限，a ↔ b 的条目删掉，各条照常从半路接上",
        "before": (BOTH, {}), "after": (BOTH, {}), "gone": [], "streams": list(STREAMS), "action": "forget",
        "revoked": set(), "fresh": {5022: True, 7022: True},
    },
    "4": {
        "title": "受限的一对、条目丢了：a 只许连 b 的 TCP 6022，b 谁都不许连；合法方向新建照常，半路的接不回来（主线接受的代价）",
        "before": (BOTH, {"a": {"mode": "restricted", "allow": [GRANTS_AFTER[0], GRANTS_AFTER[2]]},
                          "b": {"mode": "restricted", "allow": []}}),
        "after": (BOTH, {"a": {"mode": "restricted", "allow": [GRANTS_AFTER[0], GRANTS_AFTER[2]]},
                         "b": {"mode": "restricted", "allow": []}}),
        "gone": [], "streams": ["tcp-6022", "vps-tcp-2222"], "action": "forget",
        "revoked": {"tcp-6022"}, "fresh": {6022: True, 5022: False},
    },
    "5": {
        "title": "先接后收：两头全通时删掉条目，b 往 a 推的那条被 b 的包接上（记成 b → a）；再把 a 收成只许 TCP 6022",
        "before": (BOTH, {}), "after": (BOTH, {"a": {"mode": "restricted", "allow": [GRANTS_AFTER[0], GRANTS_AFTER[2]]}}),
        "gone": [], "streams": ["tcp-5022", "tcp-6022", "tcp-7022-push", "vps-tcp-2222"], "action": "forget-revoke",
        "revoked": {"tcp-5022", "tcp-7022-push"}, "fresh": {6022: True, 7022: False},
        # 接上以后：a 先发的两条原始方向还是 a，推的那条成了 b → a，三条都带半路标记；VPS 的那条没动
        "orient": {"picked": {"tcp-5022": (False, True), "tcp-6022": (False, True), "tcp-7022-push": (True, True),
                              "vps-tcp-2222": (False, False)}},
    },
}


def write_files(directory: Path, round_: str, phase: str) -> None:
    peers, clients = ROUNDS[round_][phase]
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "peers.tsv").write_text("".join(f"{n}\t{a}\n" for n, a in peers.items()), encoding="utf-8")
    policy = {"version": 1, "clients": clients}
    (directory / "awg-access.json").write_text(json.dumps(policy), encoding="utf-8")
    (directory / "gone").write_text("".join(f"{a}\n" for a in ROUNDS[round_]["gone"]), encoding="utf-8")


# ---- 听 ----

class Echo(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        if isinstance(self.request, tuple):
            data, sock = self.request
            sock.sendto(data, self.client_address)
            return
        try:
            while data := self.request.recv(256):
                self.request.sendall(data)
        except OSError:
            pass


class Push(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        try:
            while True:
                self.request.sendall(b"d" * 64)
                time.sleep(0.1)
        except OSError:
            pass


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(ready: Path, servers: list) -> None:
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    ready.write_text("ready\n", encoding="utf-8")
    threading.Event().wait()


# ---- 长连接 ----

def stream(name: str, last: dict[str, float], ports: dict[str, int]) -> None:
    protocol, address, port, kind = STREAMS[name]
    if protocol == "udp":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect((address, port))
    else:
        sock = socket.create_connection((address, port), timeout=3)
    ports[name] = sock.getsockname()[1]   # UDP 在 connect 时也定下了源端口
    sock.settimeout(0.1)
    sent = 0.0
    while True:
        now = time.monotonic()
        if kind == "echo" and now - sent >= 0.1:
            sent = now
            try:
                sock.send(b"p")
            except (BlockingIOError, socket.timeout):
                pass
            except OSError:   # UDP 被拒回来的 ICMP、TCP 被 RST
                pass
        try:
            if sock.recv(4096):
                last[name] = time.time()
            elif protocol == "tcp":
                return   # 对方关了
        except socket.timeout:
            continue
        except OSError:
            if protocol == "tcp":
                return
            time.sleep(0.1)


def streams(round_: str, out: Path) -> None:
    names = ROUNDS[round_]["streams"]
    last: dict[str, float] = {name: 0.0 for name in names}
    ports: dict[str, int] = {}
    for name in names:
        threading.Thread(target=stream, args=(name, last, ports), daemon=True).start()
    temporary = out.with_name(out.name + ".tmp")
    while True:
        temporary.write_text(json.dumps({"last": last, "ports": ports}), encoding="utf-8")
        os.replace(temporary, out)
        time.sleep(0.1)


# ---- 看 ----

def dump(out: Path) -> None:
    from lib.awg_conntrack import Conntrack
    with Conntrack() as table:
        flows = table.flows()
    out.write_text(json.dumps([
        [f.source, f.destination, f.protocol, f.source_port, f.destination_port, f.midstream] for f in flows
    ]), encoding="utf-8")


def forget(out: Path) -> None:
    """规则不动，把 a ↔ b 的条目删掉（VPS 自己的不动）；删了几条写进输出。"""
    from lib.awg_conntrack import Conntrack
    with Conntrack() as table:
        gone = [f for f in table.flows() if {f.source, f.destination} == {A, B}]
        deleted = sum(table.delete(f) for f in gone)
    out.write_text(f"{deleted}\n", encoding="utf-8")


def fresh(round_: str) -> int:
    """a 往 b 新建 TCP 连接（带 SYN）、发一个字等回应，各该通的通、该不通的不通。"""
    failed = 0
    for port, expected in ROUNDS[round_]["fresh"].items():
        got = False
        try:
            with socket.create_connection((B, port), timeout=2) as sock:
                sock.settimeout(2)
                sock.sendall(b"s")
                got = bool(sock.recv(64))
        except OSError:
            pass
        print(f"  新建 a → b:{port}：{'通' if got else '不通'}{'' if got == expected else '  ← 不对'}")
        failed |= got != expected
    return 1 if failed else 0


def alive(round_: str, path: Path) -> int:
    names = ROUNDS[round_]["streams"]
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            last = json.loads(path.read_text(encoding="utf-8"))["last"]
        except (OSError, ValueError, KeyError):
            last = {}
        stale = [name for name in names if time.time() - last.get(name, 0) > 0.5]
        if not stale:
            print("  长连接都通了：" + "、".join(names))
            return 0
        time.sleep(0.2)
    print(f"有长连接没通：{stale}", file=sys.stderr)
    return 1


def entries_for(flows: list, name: str, local: int) -> list:
    """conntrack 里属于这条长连接的条目（按 a 这头的源端口认，不和 fresh 新建的混）：原始方向 a:源端口 → 目的:端口，
    或被对面接回来时的反方向 目的:端口 → a:源端口。"""
    protocol, address, port, _kind = STREAMS[name]
    return [f for f in flows if f[2] == protocol and (
        (f[0] == A and f[1] == address and f[3] == local and f[4] == port)
        or (f[0] == address and f[1] == A and f[3] == port and f[4] == local))]


def orient(round_: str, phase: str, streams_path: Path, dump_path: Path) -> int:
    """每条长连接在 conntrack 里恰好一条，原始方向（a 这头先还是对面先）和半路标记照 ROUNDS 里写的。"""
    document = json.loads(streams_path.read_text(encoding="utf-8"))
    flows = json.loads(dump_path.read_text(encoding="utf-8"))
    failed = 0
    for name, (reverse, midstream) in ROUNDS[round_]["orient"][phase].items():
        entries = entries_for(flows, name, document["ports"][name])
        got = [(entry[0] != A, bool(entry[5])) for entry in entries]
        ok = got == [(reverse, midstream)]
        shown = "、".join(f"{'对面 → a' if r else 'a → 对面'}{'，半路接上的' if m else '，握手建的'}" for r, m in got) or "没有"
        print(f"  条目 {name}：{shown}{'' if ok else '  ← 不对'}")
        failed |= not ok
    return 1 if failed else 0


STILL_ALIVE = 1.0   # 秒：留着的连接最近这么久里收到过回应


def check(round_: str, t0: float, streams_path: Path, dump_path: Path) -> int:
    revoked = ROUNDS[round_]["revoked"]
    document = json.loads(streams_path.read_text(encoding="utf-8"))
    last, ports = document["last"], document["ports"]
    flows = json.loads(dump_path.read_text(encoding="utf-8"))
    now = time.time()
    failed = 0
    for name in ROUNDS[round_]["streams"]:
        entries = entries_for(flows, name, ports[name])
        since = last.get(name, 0) - t0
        if name in revoked:
            ok = since < 2 and not entries
            state = f"最后一次回应在收权限后 {since:+.1f} 秒，conntrack 里 {len(entries)} 条"
        else:
            # 0.1 秒一个包；虚拟机偶尔整个停 0.5 秒多（留的和 VPS 自己的那条一起停过），线放到 1 秒。
            # 断的那几条在 2 秒那次检查时已经停了将近 2 秒，照样分得开。
            ok = now - last.get(name, 0) < STILL_ALIVE and bool(entries)
            state = f"{now - last.get(name, 0):.1f} 秒前还有回应，conntrack 里 {len(entries)} 条"
        print(f"  {'断' if name in revoked else '留'} {name}：{state}{'' if ok else '  ← 不对'}")
        failed |= not ok
    return 1 if failed else 0


def main(argv: list[str]) -> int:
    command, *rest = argv
    if command == "files":
        write_files(Path(rest[0]), rest[1], rest[2])
    elif command == "title":
        print(ROUNDS[rest[0]]["title"])
    elif command == "serve-node":
        serve(Path(rest[0]), [TCPServer(("0.0.0.0", p), Echo) for p in TCP_ECHO]
              + [TCPServer(("0.0.0.0", TCP_PUSH), Push)]
              + [socketserver.UDPServer(("0.0.0.0", p), Echo) for p in UDP_ECHO])
    elif command == "serve-vps":
        serve(Path(rest[0]), [TCPServer((SERVER_IP, VPS_PORT), Echo)])
    elif command == "streams":
        streams(rest[0], Path(rest[1]))
    elif command == "action":
        print(ROUNDS[rest[0]]["action"])
    elif command == "forget":
        forget(Path(rest[0]))
    elif command == "fresh":
        return fresh(rest[0])
    elif command == "dump":
        dump(Path(rest[0]))
    elif command == "alive":
        return alive(rest[0], Path(rest[1]))
    elif command == "orient":
        return orient(rest[0], rest[1], Path(rest[2]), Path(rest[3]))
    elif command == "check":
        return check(rest[0], float(rest[1]), Path(rest[2]), Path(rest[3]))
    else:
        print(f"不认识的命令：{command}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

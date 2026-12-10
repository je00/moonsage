#!/usr/bin/env python3
"""上报口和 root 之间的文件（设计 7.2、7.5、7.6；X7 上报口降权）。

上报口以专用用户 server-kit-client-report 跑，碰不到 root 600 的配置，也连不上管理代理。它要的三样由投影服务
（lib/server_kit_client_peers.py：root、零能力、没有网络）写成一份取数文件，上报口只读这一份：
- 节点登记：AWG 内网地址 → 节点名（peers.tsv 解析好的，认身份用）；
- 家里网络：登记的名字、网关、网关 MAC 三项（核网关上报用），没登记是 {"network": null}；
- 设备视图：每台登记节点的 7.5 回应，和面板连接视图同源；概览取不到时整个是 null；
- 直连名单（Z13a，7.7）：STUN 地址和每台登记节点的名单（名单里对端的名字、地址、公钥）；算不出来时整个是 null。
  公钥只在这一节，只有名单里的对端；PSK、私钥、端点都不进这个文件。
- 档案摘要（91，7.1、7.2）：{节点名: 已发布档案的 sha256}，只有 AWG 节点、发了档案的；订阅配置读不到（投影服务照用上一份
  30 秒以后）、订阅服务没装是 null。令牌、下载路径不进这个文件。上报口回 204 时把来源那台的这一项放进 X-MoonSage-Profile。

反方向：上报口写在自己状态目录里的 reports.json、home-gateways.json 由 root（管理代理）读。那个目录归专用用户，
被攻破的上报口能在里面放符号链接、FIFO，所以 root 一律经 read_report_state 读：不跟符号链接、不等 FIFO、只读普通文件。
上报口写这两个文件、删设备收拾（root）撤其中一台，都在 state_dir_lock 里读—改—写（X17）：不然收拾刚撤掉的那条，
上报口拿手里的旧份一写就回来了。

文件格式、原子写（0640，属组跟投影服务的 Group=）、带过期的读都只在这里，两头共用。
"""

from __future__ import annotations

import contextlib
import fcntl
import ipaddress
import json
import os
import pwd
import re
import stat
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

SCHEMA = 1
DEFAULT_PATH = Path("/run/server-kit-client-facts/facts.json")
MAX_BYTES = 8 * 1024 * 1024
# 投影服务每 2 秒重读登记（只读本机文件，不会卡）：这么久没刷新就是它停了，旧登记不能当真（整口 503 registry）。
STALE_SECONDS = 30.0
# 设备视图每 3 秒重算一次，但管理代理卡住时一轮要等满两次超时（概览 20 秒、在线 5 秒）才轮到重算；
# 概览能沿用多久由投影服务自己管（60 秒）。这里只防投影服务取数那条线整个停了：90 秒没重算就不给（503 agent）。
VIEWS_STALE_SECONDS = 90.0
FUTURE_SLACK_SECONDS = 5.0   # 钟往回调过：时间戳比现在晚一点还认，晚太多当坏了（下一次写就好）
NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}\Z")   # 档案的 sha256，hashlib 写的小写十六进制
REPORT_USER = "server-kit-client-report"   # 上报口的专用用户（单元 User=），它的状态目录里的文件都该是它的


def parse_registry(text: str) -> dict[str, str]:
    """peers.tsv（每行「节点名<TAB>内网地址」）→ 地址到节点名。

    口径和遥测读同一份文件时一样（server_kit_telemetry._registry）：节点名不合法整份不认；某一行列数不对、
    地址看不懂，只废那一个节点；一个名字出现两次、一个地址对着两个名字的都不认（宁可不收，不收错）。
    两边口径一致，面板上看得到实时状态的节点，上报也收得下。
    """
    names: dict[str, str | None] = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        if not NAME_PATTERN.fullmatch(fields[0]):
            raise ValueError("peers.tsv 里有不合法的节点名")
        try:
            address = str(ipaddress.ip_address(fields[1])) if len(fields) == 2 else None
        except ValueError:
            address = None
        names[fields[0]] = None if fields[0] in names else address
    by_address: dict[str, list[str]] = {}
    for name, address in names.items():
        if address is not None:
            by_address.setdefault(address, []).append(name)
    return {address: found[0] for address, found in by_address.items() if len(found) == 1}


STATE_LOCK_SECONDS = 5.0   # 上报口等锁最多这么久，等不到回 503（收拾一次只改一两个小文件，正常几毫秒）
_LOCK_POLL_SECONDS = 0.02


@contextlib.contextmanager
def state_dir_lock(directory: Path, timeout: float = STATE_LOCK_SECONDS, *,
                   follow_symlinks: bool = False) -> Iterator[int]:
    """上报口状态目录的锁：flock 锁目录本身，不另建锁文件（目录归专用用户，root 不在里面建东西）。

    root（删设备收拾）用缺省的：目录用 O_DIRECTORY|O_NOFOLLOW 打开，是符号链接就打不开（OSError），不跟进别处。
    上报口锁的是自己的目录，follow_symlinks=True 跟链接（GCP 实测：DynamicUser 的状态目录是 /var/lib/<名字> →
    private/<名字> 的链接，不跟的话一报就 503）；两头锁到的是同一个目录。等 timeout 秒拿不到抛 TimeoutError（也是
    OSError）。给出目录的 fd，读写可以相对它做（dir_fd），不再经路径。
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0) | (0 if follow_symlinks else os.O_NOFOLLOW)
    descriptor = os.open(directory, flags)
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"等不到状态目录的锁：{directory}") from None
                time.sleep(_LOCK_POLL_SECONDS)
        yield descriptor
    finally:
        os.close(descriptor)   # 关了 fd 锁就放了


def report_owner() -> int:
    """上报口专用用户的 uid；这台机器上没有这个用户（开发机、单元测试）时就是自己。"""
    try:
        return pwd.getpwnam(REPORT_USER).pw_uid
    except KeyError:
        return os.geteuid()


def read_report_state(path: Path, limit: int, owner: int | None = None, *, dir_fd: int | None = None) -> bytes:
    """root 读上报口写的文件，拒了抛 OSError；最多读 limit + 1 字节。

    不跟符号链接，FIFO 不等写端，只读普通文件。还要硬链接数是 1（不是从别处链进来的）、属主是上报口的专用用户
    （owner 默认 report_owner()）。给了 dir_fd（state_dir_lock 给的）就相对它按文件名读。
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path.name if dir_fd is not None else path, flags, dir_fd=dir_fd)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OSError(f"不是普通文件，或者有别的硬链接：{path}")
        if info.st_uid != (report_owner() if owner is None else owner):
            raise OSError(f"属主不是上报口的专用用户：{path}")
        chunks, left = [], limit + 1
        while left > 0:
            chunk = os.read(descriptor, min(left, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def write_facts(path: Path, document: dict[str, Any]) -> None:
    """整份换：先写同目录的临时文件，再改名（读的人看不到半份）。

    上报口靠属组读它：临时文件改名前就定好属组和权限——属组跟目录（运行目录 root:server-kit-client-report），
    权限 0640，都不靠 umask，也不靠写的人当时是什么组（例：有人以 root:root 手动跑了一次投影服务）。
    """
    data = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    group = os.stat(path.parent).st_gid
    handle, temporary = tempfile.mkstemp(prefix=".facts.", dir=path.parent)
    try:
        with os.fdopen(handle, "wb") as stream:
            os.fchown(stream.fileno(), -1, group)
            os.fchmod(stream.fileno(), 0o640)
            stream.write(data)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


@dataclass(frozen=True)
class Facts:
    """上报口这一刻能用的：登记一定有；家里网络读不了是 None；设备视图过期或概览取不到是 None；
    直连名单、档案摘要算不出来、文件是还没有这一节的旧格式、形状不对是 None。"""
    registry: Mapping[str, str]
    home_lan: dict[str, Any] | None
    views: dict[str, Any] | None
    direct: dict[str, Any] | None = None
    profiles: Mapping[str, str] | None = None


def _fresh(stamp: object, now: float, within: float = STALE_SECONDS) -> bool:
    return type(stamp) is int and now - within <= stamp <= now + FUTURE_SLACK_SECONDS


def _direct(value: object) -> dict[str, Any] | None:
    """名单那一节的形状：{"stun": [字符串…], "stun_error": 原因或 null, "nodes": {节点名: [{"name", "address", "public_key"} 都是字符串…]}}。
    内容（谁和谁、地址合不合格）由投影服务管，这里只防文件坏了时回出不成样的 200。"""
    if not isinstance(value, dict):
        return None
    stun, nodes = value.get("stun"), value.get("nodes")
    if not isinstance(stun, list) or not all(isinstance(item, str) for item in stun) or not isinstance(nodes, dict):
        return None
    if not isinstance(value.get("stun_error"), (str, type(None))):   # STUN 配置坏了的原因，只给人看
        return None
    for peers in nodes.values():
        if not isinstance(peers, list) or not all(
                isinstance(peer, dict) and set(peer) == {"name", "address", "public_key"}
                and all(isinstance(item, str) for item in peer.values()) for peer in peers):
            return None
    return value


def _profiles(value: object) -> dict[str, str] | None:
    """档案摘要那一节的形状：{节点名: 64 位小写十六进制}。哪一项不对整节当没有（上报回应不带头，设备照旧靠 6 小时那次）。"""
    if not isinstance(value, dict):
        return None
    if not all(isinstance(name, str) and NAME_PATTERN.fullmatch(name) and isinstance(digest, str)
               and DIGEST_PATTERN.fullmatch(digest) for name, digest in value.items()):
        return None
    return value


def _registry(value: object) -> dict[str, str] | None:
    if not isinstance(value, dict):
        return None
    if not all(isinstance(address, str) and isinstance(name, str) and NAME_PATTERN.fullmatch(name)
               for address, name in value.items()):
        return None
    return value


class FactsReader:
    """上报口这头：文件没变就用上次解析的；每次都按 VPS 的钟核一遍过期。读不到、过期、登记是 null 时返回 None。"""

    def __init__(self, path: Path, clock: Callable[[], float] = time.time) -> None:
        self.path = path
        self.clock = clock
        self._lock = threading.Lock()
        self._stamp: tuple[int, int, int] | None = None
        self._document: dict[str, Any] | None = None
        self._broken: str | None = None   # 上一次不能用的原因；只在变坏、变好的那一下各记一行

    def _load(self) -> dict[str, Any] | None:
        info = self.path.stat()
        stamp = (info.st_ino, info.st_size, info.st_mtime_ns)
        if stamp != self._stamp:
            self._stamp, self._document = None, None
            if info.st_size > MAX_BYTES:
                raise ValueError("取数文件太大")
            document = json.loads(self.path.read_bytes())
            self._document = document if isinstance(document, dict) else None
            self._stamp = stamp
        return self._document

    def current(self) -> Facts | None:
        with self._lock:
            now = self.clock()
            try:
                document = self._load()
            except (OSError, ValueError, UnicodeError, RecursionError) as error:
                return self._fail(f"读不了：{type(error).__name__}")
            if document is None or document.get("schema") != SCHEMA:
                return self._fail("格式不对")
            if not _fresh(document.get("registry_at"), now):
                return self._fail("投影服务没在刷新")
            registry = _registry(document.get("registry"))
            if registry is None:
                return self._fail("节点登记读不了")
            if self._broken is not None:
                print(f"上报口：取数文件 {self.path} 又能用了，恢复收上报", file=sys.stderr, flush=True)
                self._broken = None
            home_lan = document.get("home_lan")
            views = document.get("views")
            return Facts(
                registry=registry,
                home_lan=home_lan if isinstance(home_lan, dict) and "network" in home_lan else None,
                views=views if isinstance(views, dict) and _fresh(document.get("views_at"), now, VIEWS_STALE_SECONDS) else None,
                # 这两节和登记同一轮算的（投影服务两秒一轮），登记新鲜它们就新鲜
                direct=_direct(document.get("direct")),
                profiles=_profiles(document.get("profiles")),
            )

    def _fail(self, reason: str) -> None:
        if self._broken is None:
            # 只在变坏的那一下记一行：和「来源没登记」不一样，这时谁报都收不下
            print(f"上报口：取数文件 {self.path} {reason}，暂停收上报", file=sys.stderr, flush=True)
        self._broken = reason
        return None

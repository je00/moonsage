#!/usr/bin/env python3
"""一次性取档案令牌的待取清单（docs/client/客户端设计.md 7.4）。

面板批准新设备时登记「这台设备的档案挂在哪个一次性令牌下、几点作废」；生成订阅时把还没作废的发成一次性下载；
订阅服务取过一次就在自己的状态目录里留个记号（文件名是令牌的 sha256）。到点或取过的，下次登记、生成时从清单里清掉；
记号要留到令牌到点以后才删：跑着的订阅服务要等下次刷新重启才撤掉那条路由，记号先删了，取过的令牌就能再取一次。
令牌是凭据：只从标准输入读，不进命令行参数和日志。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


SCHEMA_VERSION = 1
TTL_SECONDS = 300  # 设计 7.4：5 分钟没人取就作废，和首次握手窗口一样（主会话 11-16 定）
DOWNLOAD_NAME = "moonsage-enroll.json"
NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
TOKEN_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
MAX_ITEMS = 32


class TokenStateError(ValueError):
    """待取清单读不懂，或要登记的东西不合法。"""


def marker_name(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def payload_name(node: str) -> str:
    """发布目录里的文件名（每台一份）；对外的文件名一律是 DOWNLOAD_NAME，看不出是哪台。

    用节点名里不许出现的「+」隔开：写成 moonsage-enroll-<节点> 的话，节点 pc 的这份和节点 enroll-pc 的常规档案
    moonsage-enroll-pc.json 同名，后写的盖掉先写的，新设备可能拿到别的节点的档案。
    """
    if not NAME_PATTERN.fullmatch(node):
        raise TokenStateError("节点名称无效")
    return f"moonsage-enroll+{node}.json"


def load(path: Path) -> dict[str, dict[str, Any]]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as error:
        raise TokenStateError("一次性令牌清单读不出来") from error
    items = value.get("items") if isinstance(value, dict) and value.get("schema_version") == SCHEMA_VERSION else None
    if not isinstance(items, dict) or len(items) > MAX_ITEMS:
        raise TokenStateError("一次性令牌清单格式无效")
    for node, item in items.items():
        if (not isinstance(node, str) or not NAME_PATTERN.fullmatch(node) or not isinstance(item, dict)
                or set(item) != {"token", "expires_epoch"}
                or not isinstance(item["token"], str) or not TOKEN_PATTERN.fullmatch(item["token"])
                or not isinstance(item["expires_epoch"], int) or isinstance(item["expires_epoch"], bool)):
            raise TokenStateError("一次性令牌清单内容无效")
    return items


def pending(path: Path, now: float, marker_dir: Path) -> dict[str, dict[str, Any]]:
    """还能取的：没到点、订阅服务还没留「已取」记号。"""
    return {node: item for node, item in load(path).items()
            if now < item["expires_epoch"] and not (marker_dir / marker_name(item["token"])).exists()}


def _write(path: Path, items: dict[str, dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            json.dump({"schema_version": SCHEMA_VERSION, "items": items}, handle, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def prune(path: Path, now: float, marker_dir: Path) -> dict[str, dict[str, Any]]:
    """清单里清掉到点的、取过的；「已取」记号建了满 TTL_SECONDS 才删（删不掉不要紧，它只会让一个已作废的令牌继续作废）。

    记号是取的那一刻建的，取一定在批准之后，所以建了满 TTL_SECONDS 时那个令牌一定已经到点，
    订阅服务按自己配置里的 expires_epoch 也不会再给它；在这之前删，取过的令牌在订阅服务重启前能再取一次。
    """
    items = pending(path, now, marker_dir)
    if path.exists():
        _write(path, items)
    live = {marker_name(item["token"]) for item in items.values()}
    try:
        for marker in marker_dir.iterdir():
            if (re.fullmatch(r"[0-9a-f]{64}", marker.name) and marker.name not in live
                    and now - marker.stat().st_mtime >= TTL_SECONDS):
                marker.unlink(missing_ok=True)
    except OSError:
        pass
    return items


def add(path: Path, node: str, token: str, now: float, marker_dir: Path) -> int:
    """登记一台：同一台再登记就换成新令牌；返回作废时刻。"""
    if not NAME_PATTERN.fullmatch(node) or not TOKEN_PATTERN.fullmatch(token):
        raise TokenStateError("节点名称或一次性令牌格式无效")
    if (marker_dir / marker_name(token)).exists():
        raise TokenStateError("这个一次性令牌已经用过")
    items = prune(path, now, marker_dir)
    if any(item["token"] == token for other, item in items.items() if other != node):
        raise TokenStateError("这个一次性令牌已经挂在别的设备上")
    if node not in items and len(items) >= MAX_ITEMS:
        raise TokenStateError("待取的新设备太多，稍后再批准")
    expires = int(now) + TTL_SECONDS
    items[node] = {"token": token, "expires_epoch": expires}
    _write(path, items)
    return expires


def remove(path: Path, node: str, token: str, now: float, marker_dir: Path) -> bool:
    """批准半路失败时撤掉刚登记的那条：只删令牌对得上的，同名设备后来又批准过（换了令牌）就不动。"""
    if not NAME_PATTERN.fullmatch(node) or not TOKEN_PATTERN.fullmatch(token):
        raise TokenStateError("节点名称或一次性令牌格式无效")
    items = load(path)
    if items.get(node, {}).get("token") != token:
        prune(path, now, marker_dir)
        return False
    del items[node]
    _write(path, items)
    prune(path, now, marker_dir)
    return True


def forget_node(path: Path, node: str, now: float, marker_dir: Path) -> bool:
    """设备删掉了（X16）：不管令牌是哪个，它那条一律撤掉；「已取」记号不动（照 prune 的规矩到点才删）。"""
    if not NAME_PATTERN.fullmatch(node):
        raise TokenStateError("节点名称无效")
    items = load(path)
    if node not in items:
        prune(path, now, marker_dir)
        return False
    del items[node]
    _write(path, items)
    prune(path, now, marker_dir)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("add", "remove", "forget", "prune"))
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--markers", type=Path, required=True)
    parser.add_argument("--node", default="")
    args = parser.parse_args()
    try:
        if args.operation == "add":
            token = sys.stdin.readline(129).strip()
            expires = add(args.state, args.node, token, time.time(), args.markers)
            json.dump({"schema_version": 1, "node": args.node, "expires_epoch": expires}, sys.stdout)
            sys.stdout.write("\n")
        elif args.operation == "remove":
            token = sys.stdin.readline(129).strip()
            remove(args.state, args.node, token, time.time(), args.markers)
        elif args.operation == "forget":
            forget_node(args.state, args.node, time.time(), args.markers)
        else:
            prune(args.state, time.time(), args.markers)
    except (TokenStateError, OSError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

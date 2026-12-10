#!/usr/bin/env python3
"""管理 AmneziaWG 普通节点的按来源访问策略并生成 nftables 规则。"""

# 命令行入口：amneziawg-setup.sh、lib/awg_access.sh、lib/awg_node_change.sh 当脚本跑它。策略的读写在 lib/awg_policy.py，
# 规则和判法在 lib/awg_rules.py；那两个不反过来导入这里（当脚本跑时这里叫 __main__，反过来导入会多出一份类，
# main() 的 except PolicyError 就接不住）。

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import signal
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from lib.server_kit_permission_batch import append_rule, read_rules
except ModuleNotFoundError:
    from server_kit_permission_batch import append_rule, read_rules

try:
    from lib.awg_registry import read_registry
except ModuleNotFoundError:
    from awg_registry import read_registry

try:
    from lib.awg_policy import (
        PEER_PORTS_KEY, PEER_PORTS_RANGE, PolicyError, empty_policy, load_json, normalize_policy, parse_peers,
        parse_ports, pending_policy, validate_name, write_json,
    )
except ModuleNotFoundError:
    from awg_policy import (
        PEER_PORTS_KEY, PEER_PORTS_RANGE, PolicyError, empty_policy, load_json, normalize_policy, parse_peers,
        parse_ports, pending_policy, validate_name, write_json,
    )

try:
    from lib.awg_rules import PEER_PORTS_COMMENT, PEER_PORTS_LOG_PREFIX, render_nft, revoked_flows
except ModuleNotFoundError:
    from awg_rules import PEER_PORTS_COMMENT, PEER_PORTS_LOG_PREFIX, render_nft, revoked_flows

PEER_PORTS_RECENT_LIMIT = 20
NFT_TABLE = ("inet", "server_kit_amneziawg_filter")


def require_client(name: str, peers: dict[str, str]) -> None:
    validate_name(name, "节点名称")
    if name not in peers:
        raise PolicyError(f"找不到已启用的 AmneziaWG 节点：{name}")


def resolve_target(
    target: str, peers: dict[str, str], server_ip: str, network_cidr: str,
) -> tuple[str, str]:
    validate_name(target, "目标名称")
    if target == "all":
        return target, str(ipaddress.ip_network(network_cidr, strict=False))
    if target == "vps":
        return target, str(ipaddress.ip_address(server_ip))
    if target not in peers:
        raise PolicyError(f"找不到已启用的目标节点：{target}")
    return target, peers[target]


def change(args: argparse.Namespace) -> None:
    peers = parse_peers(args.peers)
    require_client(args.client, peers)
    policy = pending_policy(args.active, args.pending)
    client = policy["clients"].setdefault(
        args.client, {"mode": "unrestricted", "allow": []}
    )
    client.setdefault("allow", [])
    if args.operation == "mode":
        if len(args.arguments) != 1 or args.arguments[0] not in {"unrestricted", "restricted"}:
            raise PolicyError("访问模式只能是 unrestricted 或 restricted。")
        client["mode"] = args.arguments[0]
    elif args.operation == "allow":
        if len(args.arguments) == 1:
            target_name = args.arguments[0]
            ports: list[int] = []
            network = "all"
        elif len(args.arguments) == 3:
            target_name, ports_text, network = args.arguments
            ports = parse_ports(ports_text)
        else:
            raise PolicyError("allow 需要目标，或目标、端口列表和协议。")
        target, address = resolve_target(
            target_name, peers, args.server_ip, args.network_cidr,
        )
        if target == args.client:
            raise PolicyError("不能把节点自身作为访问目标。")
        if network not in {"all", "tcp", "udp"}:
            raise PolicyError("协议只能是全部、TCP 或 UDP。")
        if target == "all" and network == "all":
            client["mode"] = "unrestricted"
            write_json(args.pending, policy)
            return
        entries = client["allow"]
        entry = {
            "target": target,
            "ip": address,
            "ports": ports,
            "network": network,
        }
        if any(
            item.get("target") == target
            and item.get("network") == network
            and item.get("ports") == ports
            for item in entries
            if isinstance(item, dict)
        ):
            raise PolicyError(f"相同权限已经存在：{args.client} -> {target}")
        entries.append(entry)
        client["allow"] = sorted(
            entries,
            key=lambda item: (
                str(item.get("target", "")).lower(),
                str(item.get("network", "")), tuple(item.get("ports", [])),
            ),
        )
    else:
        if len(args.arguments) not in {1, 3}:
            raise PolicyError("deny 需要目标，或目标、端口列表和协议。")
        target_name = validate_name(args.arguments[0], "目标名称")
        before = client["allow"]
        exact = len(args.arguments) == 3
        if exact:
            ports_text, network = args.arguments[1:]
            if network == "all":
                if ports_text:
                    raise PolicyError("全部协议权限不接受端口列表。")
                ports = []
            elif network in {"tcp", "udp"}:
                ports = parse_ports(ports_text)
            else:
                raise PolicyError("协议只能是全部、TCP 或 UDP。")
            client["allow"] = [
                item for item in before
                if not (
                    item.get("target") == target_name
                    and item.get("network") == network
                    and item.get("ports") == ports
                )
            ]
        else:
            client["allow"] = [item for item in before if item.get("target") != target_name]
        removed_default_all = (
            target_name == "all"
            and client.get("mode", "unrestricted") == "unrestricted"
            and (not exact or network == "all")
        )
        if removed_default_all:
            client["mode"] = "restricted"
        if len(before) == len(client["allow"]) and not removed_default_all:
            raise PolicyError(f"未找到权限：{args.client} -> {target_name}")
    write_json(args.pending, policy)


def allow_batch(args: argparse.Namespace) -> None:
    """Stage one complete candidate; a bad later row never writes a partial batch."""
    rules = read_rules(sys.stdin)
    peers = parse_peers(args.peers)
    require_client(args.client, peers)
    if args.pending.exists():
        raise PolicyError("存在尚未处理的 AWG 待应用策略。")
    policy = normalize_policy(load_json(args.active, empty_policy()))
    client = policy["clients"].setdefault(args.client, {"mode": "unrestricted", "allow": []})
    for rule in rules:
        target, address = resolve_target(rule["target"], peers, args.server_ip, args.network_cidr)
        if target == args.client:
            raise PolicyError("不能把节点自身作为访问目标。")
        if target == "all" and rule["network"] == "all":
            if client.get("mode", "unrestricted") == "unrestricted":
                raise PolicyError("该节点已经具有全部访问权限。")
            client["mode"] = "unrestricted"
        else:
            append_rule(client["allow"], rule, address)
    # Only append permissions / broaden access; never remove management access.
    write_json(args.pending, policy)


def set_peer_ports(args: argparse.Namespace) -> None:
    """把节点互访临时端口拦截写进待应用策略；和当前一样时报错，不产生空变更。"""
    policy = pending_policy(args.active, args.pending)
    desired = args.state == "on"
    if policy.get(PEER_PORTS_KEY, False) is desired:
        raise PolicyError(f"节点互访临时端口拦截已经是{'开启' if desired else '关闭'}状态。")
    policy[PEER_PORTS_KEY] = desired
    write_json(args.pending, policy)


def _run(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)


def live_peer_ports_rule() -> tuple[bool | None, int | None]:
    """（规则在不在内核里，拦截了多少个包）；读不到防火墙时是 (None, None)。"""
    try:
        completed = _run(["nft", "-j", "list", "chain", *NFT_TABLE, "forward"])
    except (OSError, subprocess.SubprocessError):
        return None, None
    if completed.returncode != 0:
        # 表或链不存在（AWG 没装、规则没加载）：确实没有这条规则
        return (False, None) if "No such file or directory" in completed.stderr else (None, None)
    try:
        items = json.loads(completed.stdout).get("nftables", [])
    except (ValueError, AttributeError):
        return None, None
    found, total = False, 0
    for item in items:
        rule = item.get("rule") if isinstance(item, dict) else None
        if not isinstance(rule, dict) or rule.get("comment") != PEER_PORTS_COMMENT:
            continue
        found = True
        counters = [
            expression["counter"]["packets"] for expression in rule.get("expr", [])
            if isinstance(expression, dict) and isinstance(expression.get("counter"), dict)
            and type(expression["counter"].get("packets")) is int
        ]
        if not counters:
            total = None
        elif total is not None:
            total += counters[0]
    return (True, total) if found else (False, None)


LOG_FIELD_RE = re.compile(r"\b(SRC|DST|PROTO|DPT)=(\S+)")


def recent_peer_ports_blocks(peers: dict[str, str]) -> list[dict] | None:
    """最近 24 小时内核日志里被拦的连接（限速记录，不是每一次），新的在前；读不到日志时是 None。"""
    names = {address: name for name, address in peers.items()}
    try:
        # 不用 -k：-k 只看本次开机，VPS 重启后就看不到重启前 24 小时的记录
        completed = _run([
            "journalctl", "_TRANSPORT=kernel", "--since", "-24h", "--no-pager", "-o", "json", "-r",
            "-n", "200", "--grep", PEER_PORTS_LOG_PREFIX.strip(),
        ])
    except (OSError, subprocess.SubprocessError):
        return None
    # 没有匹配时 journalctl 返回 1、没有输出也没有报错；别的错误同样返回 1，但会报错，不能当成“没有记录”
    if completed.returncode == 1 and (completed.stdout.strip() or completed.stderr.strip()):
        return None
    if completed.returncode not in {0, 1}:
        return None
    result: list[dict] = []
    for line in completed.stdout.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        message = entry.get("MESSAGE") if isinstance(entry, dict) else None
        if not isinstance(message, str) or PEER_PORTS_LOG_PREFIX.strip() not in message:
            continue
        fields = dict(LOG_FIELD_RE.findall(message))
        try:
            source = str(ipaddress.ip_address(fields.get("SRC", "")))
            target = str(ipaddress.ip_address(fields.get("DST", "")))
            port = int(fields.get("DPT", ""))
            moment = datetime.fromtimestamp(int(entry.get("__REALTIME_TIMESTAMP", "")) / 1_000_000, timezone.utc)
        except (ValueError, TypeError, OverflowError):
            continue
        protocol = fields.get("PROTO", "").upper()
        result.append({
            "at": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": source, "source_name": names.get(source, ""),
            "target": target, "target_name": names.get(target, ""),
            "protocol": protocol if protocol in {"TCP", "UDP"} else "",
            "port": port,
        })
        if len(result) >= PEER_PORTS_RECENT_LIMIT:
            break
    return result


def peer_ports_status(args: argparse.Namespace) -> None:
    """节点互访临时端口拦截的状态：开关、内核里有没有、拦了多少、最近拦了谁。只读。"""
    errors: list[str] = []
    enabled = False
    try:
        enabled = normalize_policy(load_json(args.active, empty_policy())).get(PEER_PORTS_KEY) is True
    except PolicyError as error:
        errors.append(f"访问策略读不出来：{error}")
    active, blocked = live_peer_ports_rule()
    if active is None:
        errors.append("读不到 VPS 防火墙规则。")
    recent = recent_peer_ports_blocks(parse_peers(args.peers))
    if recent is None:
        errors.append("读不到内核日志里的拦截记录。")
    json.dump({
        "schema_version": 1,
        "enabled": enabled,
        "pending": args.pending.exists(),
        "active": active,
        "blocked": blocked,
        "range": list(PEER_PORTS_RANGE),
        "recent": recent or [],
        "error": " ".join(errors),
    }, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")


class Terminated(PolicyError):
    """清连接的进程收到 SIGTERM（amneziawg-setup.sh 用 timeout 30 跑它）。继承 PolicyError：万一漏到 main()，
    也是报一行错、退 1，不打 traceback。"""


def _terminated(_signum: int, _frame: object) -> None:
    raise Terminated("收到 SIGTERM（多半是 30 秒的 timeout 到了），没清完")


def clear_conntrack(args: argparse.Namespace) -> None:
    """规则装上以后，清掉新规则下不再放行的转发连接（X10）。

    只在 nft 应用成功之后调。清不动只报错、记进状态文件（上次结果和累计失败次数），不回滚规则：规则是对的，
    最坏只是旧连接多活一会儿。--gone 是停用、删除、换钥匙的那台的地址：它为源或目的的转发连接全清。
    --not-cleared 原因：前面一步没做成、这次不清（备份恢复后规则没装上，照旧规则清没意义），只照样记一次失败。

    凡是没清成都记一次失败、一条不删或者删到哪算哪：辅助模块缺了、节点登记读不到、看不懂或是空的（当成「谁都不在
    登记里」会清掉全网的转发连接；读法和 render_nft 同一份，lib/awg_registry.py）、策略读坏、缺内核模块、netlink 出错、被 timeout 杀掉（SIGTERM）。SIGTERM 落在哪儿都记：
    清的时候落下的，里层接住、留着已经清了几条；落在里层记错误的那几行里的，外层接住；记结果的时候不许再打断。
    """
    result = {"examined": 0, "revoked": 0, "cleared": 0, "vanished": 0, "error": ""}
    handler = signal.getsignal(signal.SIGTERM)
    try:
        signal.signal(signal.SIGTERM, _terminated)
        try:
            _clear_flows(args, result)
        except (OSError, RuntimeError, ValueError) as error:   # ConntrackError、PolicyError、Terminated 都是 RuntimeError
            result["error"] = str(error) or type(error).__name__
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    except Terminated as error:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        result["error"] = str(error)
    try:
        failures = _record_clear(args, result)
    finally:
        signal.signal(signal.SIGTERM, handler)
    print(f"转发连接：看了 {result['examined']} 条，新规则下不放行 {result['revoked']} 条，"
          f"清掉 {result['cleared']} 条，{result['vanished']} 条已经没了")
    if result["error"]:
        raise PolicyError(f"清旧连接没做完（累计 {failures} 次）：{result['error']}")


def _clear_flows(args: argparse.Namespace, result: dict) -> None:
    """clear_conntrack 的里层：读登记和策略、列条目、删不再放行的，计数写进 result；没清成就抛。"""
    not_cleared = getattr(args, "not_cleared", "")
    if not_cleared:
        raise RuntimeError(not_cleared)
    try:
        try:
            from lib import awg_conntrack
        except ModuleNotFoundError:
            import awg_conntrack
    except ImportError as error:   # 发布漏了 lib/awg_conntrack.py：照样记进失败计数
        raise OSError(f"读不进 awg_conntrack：{error}") from error
    try:
        peers = read_registry(args.peers, args.network_cidr, args.server_ip)
    except ValueError as error:
        raise PolicyError(f"{error}；一条没清") from error
    policy = normalize_policy(load_json(args.policy, empty_policy()))
    gone = {str(ipaddress.ip_address(address)) for address in args.gone}
    missing = awg_conntrack.missing_modules()
    if missing:
        # 不发 netlink 请求：一发内核就会自己去加载
        raise awg_conntrack.ConntrackError(
            f"缺内核模块 {'、'.join(missing)}，没清（不自动加载；装：amneziawg-setup.sh conntrack-module）")
    with awg_conntrack.Conntrack() as table:
        flows = table.flows()
        revoked = revoked_flows(policy, peers, args.server_ip, args.network_cidr, flows, gone)
        result.update(examined=len(flows), revoked=len(revoked))
        for flow in revoked:
            if table.delete(flow):
                result["cleared"] += 1
            else:
                result["vanished"] += 1


def _record_clear(args: argparse.Namespace, result: dict) -> int:
    """把这一次的结果写进状态文件；有错就把累计失败次数加一。回累计失败次数。"""
    try:
        previous = load_json(args.status, {}) if args.status else {}
    except PolicyError:
        previous = {}
    failures = previous.get("failures_total") if type(previous.get("failures_total")) is int else 0
    if result["error"]:
        failures += 1
    if args.status:
        write_json(args.status, {
            "schema_version": 1, "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            **result, "failures_total": failures,
        })
    return failures


def check_registry(args: argparse.Namespace) -> None:
    read_registry(args.peers, args.network_cidr, args.server_ip)


def commit(args: argparse.Namespace) -> None:
    policy = pending_policy(args.active, args.pending)
    write_json(args.active, policy)
    args.pending.unlink(missing_ok=True)


def discard(args: argparse.Namespace) -> None:
    args.pending.unlink(missing_ok=True)


def forget(args: argparse.Namespace) -> None:
    """删除已移除节点遗留的策略，保证同名新节点仍从完全互通开始。"""
    client = validate_name(args.client, "节点名称")
    policy = pending_policy(args.active, args.pending)
    policy["clients"].pop(client, None)
    for value in policy["clients"].values():
        if not isinstance(value, dict) or not isinstance(value.get("allow"), list):
            continue
        value["allow"] = [
            item for item in value["allow"]
            if not isinstance(item, dict) or item.get("target") != client
        ]
    write_json(args.pending, policy)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--active", type=Path, required=True)
    parser.add_argument("--pending", type=Path, required=True)
    parser.add_argument("--peers", type=Path, required=True)
    parser.add_argument("--server-ip", required=True)
    parser.add_argument("--network-cidr", default="10.20.0.0/24")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("change")
    command.add_argument("operation", choices=("mode", "allow", "deny"))
    command.add_argument("client")
    command.add_argument("arguments", nargs="*")
    command.set_defaults(function=change)
    command = commands.add_parser("allow-batch")
    command.add_argument("client")
    command.set_defaults(function=allow_batch)
    command = commands.add_parser("render-nft")
    command.add_argument("--policy", type=Path, required=True)
    command.add_argument("--iface", required=True)
    command.add_argument("--public-ports", required=True)
    command.add_argument("--output", type=Path, required=True)
    command.add_argument("--empty-ok", action="store_true", help="只有首次安装用：登记是空的也生成（awg0 进来的一律丢）")
    command.set_defaults(function=render_nft)
    command = commands.add_parser("check-registry", help="严格读一遍节点登记（X13），读不出可信的名单就报错")
    command.set_defaults(function=check_registry)
    command = commands.add_parser("set-peer-ports")
    command.add_argument("state", choices=("on", "off"))
    command.set_defaults(function=set_peer_ports)
    commands.add_parser("peer-ports-status").set_defaults(function=peer_ports_status)
    command = commands.add_parser("clear-conntrack")
    command.add_argument("--policy", type=Path, required=True)
    command.add_argument("--gone", action="append", default=[])
    command.add_argument("--status", type=Path)
    command.add_argument("--not-cleared", default="", help="这次不清，只把这个原因记成一次失败")
    command.set_defaults(function=clear_conntrack)
    commands.add_parser("commit").set_defaults(function=commit)
    commands.add_parser("discard").set_defaults(function=discard)
    command = commands.add_parser("forget")
    command.add_argument("client")
    command.set_defaults(function=forget)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        args.function(args)
    except (PolicyError, OSError, ValueError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

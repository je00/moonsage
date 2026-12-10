#!/usr/bin/env python3
"""删掉的设备留下的东西（X16）：订阅文件、档案、enroll 文件、取档案令牌、首次握手记录、服务端转发身份的盐，和按名字存
的设置——节点域名、在家直连、上报口记的待确认网关和上报、订阅停发和纯净模式、出口选择。

amneziawg-setup.sh 的 remove_peer 删成一台就在「待收拾」清单里记它的名字（面板、命令行、入网超时、订阅发布失败撤销
都走它）；server-kit-manager.sh 的 network node cleanup 把清单排空：这里逐台、逐份清按名字存的，manager 再整份刷新
订阅（订阅目录整个换成按现有节点生成的，删掉的那台的文件、下载路由和转发身份就没了），都成了才从清单里销。
哪一份读不懂只算那一台没清成、留在清单里重试，不挡整份刷新（撤订阅要紧）；每步都可以重做。

同名的还在清单里就不许导入（has）：没收拾的订阅配置里还挂着旧设备的令牌，之后哪次刷新都会按名字沿用，旧链接就取到
新设备的订阅。manager 新建（AWG 导入、批准，VLESS 新建客户端）前先排空它，排不空就不新建；直接跑 amneziawg-setup.sh、
debian_vless_manager.sh 新建的见名字在清单里也拒绝。新建时 forget-settings 再清一遍按名字存的设置（X16 以前删的设备
留下的）。清单里的名字又成了现有节点（清单坏过、被手工改过才会）：按名字存的设置、转发身份的盐可能已经是新设备的，
不动；只清 AWG 独有、新设备是 VLESS 时用不上的取档案令牌和首次握手记录，然后销掉。

入网对账跑在沙箱里写不了订阅目录：它只看 due（到点没有，失败后按次数拉长间隔），到点交给沙箱外的临时 unit 排空。
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import re
import stat
import sys
import tempfile
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

try:
    from .awg_enrollment import EnrollmentError, EnrollmentStore
    from .server_kit_client_facts import read_report_state, state_dir_lock
    from .server_kit_client_report import MAX_STATE_BYTES as MAX_REPORTS_BYTES
    from .server_kit_home_lan import MAX_FILE_BYTES, HomeLanError, atomic_write_json as write_home_lan, \
        delete_node as home_lan_without, load_config as load_home_lan
    from .server_kit_publication_state import PublicationStateError, load as load_publications, \
        write as write_publications
    from .server_kit_node_domains import NodeDomainError, delete_node as forget_node_domains
    from .server_kit_profile_tokens import TokenStateError, forget_node as forget_profile_token
    from .server_kit_proxy_resources import ProxyResourceError, forget_exit_selection
    from .server_kit_relay import forget_identity
    from .server_kit_relay_config import RelayError
except ImportError:  # 作为独立脚本运行时，lib 目录位于 sys.path。
    from awg_enrollment import EnrollmentError, EnrollmentStore
    from server_kit_client_facts import read_report_state, state_dir_lock
    from server_kit_client_report import MAX_STATE_BYTES as MAX_REPORTS_BYTES
    from server_kit_home_lan import MAX_FILE_BYTES, HomeLanError, atomic_write_json as write_home_lan, \
        delete_node as home_lan_without, load_config as load_home_lan
    from server_kit_publication_state import PublicationStateError, load as load_publications, \
        write as write_publications
    from server_kit_node_domains import NodeDomainError, delete_node as forget_node_domains
    from server_kit_profile_tokens import TokenStateError, forget_node as forget_profile_token
    from server_kit_proxy_resources import ProxyResourceError, forget_exit_selection
    from server_kit_relay import forget_identity
    from server_kit_relay_config import RelayError


SCHEMA_VERSION = 1
NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
MAX_NAMES = 256
REPORT_LOCK_SECONDS = 10.0   # 等上报口放状态目录的锁最多这么久；等不到算这台这份没清成，留在清单里下次再清
FIRST_RETRY_SECONDS = 15   # 入网对账的定时器间隔
MAX_RETRY_SECONDS = 3600


class CleanupError(ValueError):
    """清单读不懂、名字不合法，或者某一份收拾不了。"""


REASON_PATTERN = re.compile(r"[a-z][a-z_]{0,31}\Z")
SETTINGS_ERRORS = (NodeDomainError, HomeLanError, PublicationStateError, ProxyResourceError, RelayError,
                   TokenStateError, EnrollmentError, CleanupError, OSError, ValueError)


@dataclass(frozen=True)
class Places:
    """按名字存东西的那几份（None 的不管）。"""
    node_domains: Path | None = None
    home_lan: Path | None = None
    home_gateways: Path | None = None      # 上报口记的待确认网关
    reports: Path | None = None            # 上报口记的线路上报
    publications: Path | None = None       # 订阅停发和纯净模式
    clash_inputs: Path | None = None       # 出口选择（awg_exit_selections）
    server_relay: Path | None = None       # 服务端转发身份的盐
    profile_tokens: Path | None = None
    markers: Path | None = None
    enrollments: Path | None = None
    vless_policy: Path | None = None       # 现有的 VLESS 客户端（这些名字不清）


def load(path: Path) -> dict[str, dict[str, object]]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as error:
        raise CleanupError("待收拾清单读不出来") from error
    names = value.get("names") if isinstance(value, dict) and value.get("schema_version") == SCHEMA_VERSION else None
    if not isinstance(names, dict) or len(names) > MAX_NAMES:
        raise CleanupError("待收拾清单格式无效")
    for name, item in names.items():
        if (not isinstance(name, str) or not NAME_PATTERN.fullmatch(name) or not isinstance(item, dict)
                or not {"attempts", "next_epoch"} <= set(item) <= {"attempts", "next_epoch", "reason"}
                or any(type(item[key]) is not int or item[key] < 0 for key in ("attempts", "next_epoch"))
                or not REASON_PATTERN.fullmatch(str(item.get("reason", "none")))):
            raise CleanupError("待收拾清单内容无效")
    return names


def _write(path: Path, names: dict[str, dict[str, object]]) -> None:
    if not names and not path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            json.dump({"schema_version": SCHEMA_VERSION, "names": names}, handle, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _check_name(name: str) -> None:
    if not NAME_PATTERN.fullmatch(name):
        raise CleanupError("节点名称无效")


def mark(path: Path, name: str) -> None:
    """记一台待收拾；已经在清单里的马上到点（失败次数、原因留着，审计靠它判是不是头一次）。"""
    _check_name(name)
    names = load(path)
    names[name] = {**names.get(name, {"attempts": 0}), "next_epoch": 0}
    if len(names) > MAX_NAMES:
        raise CleanupError("待收拾的设备太多，先排空清单")
    _write(path, names)


def listed(path: Path, name: str) -> bool:
    _check_name(name)
    return name in load(path)


def due(path: Path, now: float) -> bool:
    return any(int(item["next_epoch"]) <= now for item in load(path).values())


def finish(path: Path, done: list[str]) -> None:
    names = load(path)
    for name in done:
        names.pop(name, None)
    _write(path, names)


def failed(path: Path, now: float, reasons: dict[str, str]) -> None:
    """这次没排空：清单里每台的下次时间往后拉（15 秒起，每次翻倍，最长一小时），记下这台为什么没成。"""
    names = load(path)
    for name, item in names.items():
        attempts = int(item["attempts"]) + 1
        delay = min(FIRST_RETRY_SECONDS * 2 ** min(attempts - 1, 16), MAX_RETRY_SECONDS)
        # 整体是要人工处理的（订阅目录没挪回去、转发恢复没做完），压过这台自己按名字没清成的：人不处理，重试不会成
        reason = "manual" if reasons.get("*") == "manual" else reasons.get(
            name, reasons.get("*", str(item.get("reason", "failed"))))
        if not REASON_PATTERN.fullmatch(reason):
            raise CleanupError("没收拾成的原因无效")
        names[name] = {"attempts": attempts, "next_epoch": int(now) + delay, "reason": reason}
    _write(path, names)


def _registry_names(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except OSError as error:
        raise CleanupError(f"节点登记读不出来：{path}") from error
    return [line.split("\t", 1)[0] for line in text.splitlines() if line.strip()]


def _vless_clients(path: Path | None) -> dict[str, object]:
    if path is None:
        return {}
    try:
        clients = json.loads(path.read_text(encoding="utf-8")).get("clients", {})
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, AttributeError) as error:
        raise CleanupError(f"VLESS 客户端读不出来：{path}") from error
    if not isinstance(clients, dict):
        raise CleanupError(f"VLESS 客户端读不出来：{path}")
    return clients


def current_nodes(registries: list[Path], vless_policy: Path | None = None) -> set[str]:
    """现在在用的名字：peers.tsv、peers.disabled.tsv 的第一列，加上 VLESS 客户端（发布状态、出口选择、转发身份两类
    节点共用）。读不出来就不知道哪些在用，整个不做。"""
    names = {name for path in registries for name in _registry_names(path)}
    return names | set(_vless_clients(vless_policy))


def publishable_count(active_peers: Path, vless_policy: Path | None) -> int:
    """订阅要发给几台：启用的 AWG 加启用的 VLESS 客户端（和 clash_bundle 一样数）。peers.tsv 不在、读不懂就是不知道
    （-1）：clash_bundle 把不在的当空的，这正是「一台都没有不发空的」那道护栏要挡的，不能当成删到一台不剩。"""
    if not active_peers.is_file():
        return -1
    try:
        clients = _vless_clients(vless_policy)
    except CleanupError:
        return -1
    return len(set(_registry_names(active_peers)) | {
        name for name, client in clients.items() if isinstance(client, dict) and client.get("enabled", True)})


def _forget_report_entry(path: Path, name: str, limit: int = MAX_FILE_BYTES) -> None:
    """上报口自己状态目录里的一份（待确认网关 home-gateways.json、线路上报 reports.json）撤掉这台：读的那边只认名字加
    地址，同名同地址的新设备会看到旧设备报的那份。文件归上报口的专用用户：照它的属主、权限写回（读的那边核属主和
    硬链接数）；读的那边当没有的（属主、硬链接不对，看不懂）这里也不动。

    X17：在上报口状态目录的锁里读—改—写（上报口也拿它，不然它拿着旧份一写，撤掉的就回来了）；等不到锁抛错，这台
    留在清单里重试。目录用 O_NOFOLLOW 打开、读写都相对目录 fd 做：目录换成符号链接时 root 不跟进去。"""
    with state_dir_lock(path.parent, REPORT_LOCK_SECONDS) as directory:
        try:
            info = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            return
        if not stat.S_ISREG(info.st_mode):
            return
        try:
            raw = read_report_state(path, limit, dir_fd=directory)
        except OSError:
            return
        try:
            document = json.loads(raw) if len(raw) <= limit else None
        except ValueError:
            return
        nodes = document.get("nodes") if isinstance(document, dict) else None
        if not isinstance(nodes, dict) or name not in nodes:
            return
        del nodes[name]
        data = (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        temporary = f".{path.name}.{secrets.token_hex(8)}"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                             0o600, dir_fd=directory)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fchmod(handle.fileno(), stat.S_IMODE(info.st_mode))
                if os.geteuid() == 0:
                    os.fchown(handle.fileno(), info.st_uid, info.st_gid)
                os.fsync(handle.fileno())
            os.replace(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            try:
                os.unlink(temporary, dir_fd=directory)
            except OSError:
                pass
            raise


def forget_home_gateway(path: Path, name: str) -> None:
    _forget_report_entry(path, name)


def _forget_home_lan(path: Path, name: str) -> None:
    config = load_home_lan(path)
    cleaned = home_lan_without(config, name)
    if cleaned != config:
        write_home_lan(path, cleaned)


def _forget_publications(path: Path, name: str) -> None:
    state = load_publications(path)
    if name in state["disabled"] or name in state["clean_mode"]:
        state["disabled"] = [item for item in state["disabled"] if item != name]
        state["clean_mode"] = [item for item in state["clean_mode"] if item != name]
        write_publications(path, state)


def _settings_steps(places: Places) -> list[tuple[str, Path | None, Callable[[Path, str], object]]]:
    """按名字存的设置：（叫什么，在哪，怎么清）。文件不在就不管。"""
    return [
        ("node_domains", places.node_domains, forget_node_domains),
        ("home_lan", places.home_lan, _forget_home_lan),
        ("home_gateways", places.home_gateways, _forget_report_entry),
        ("reports", places.reports, lambda path, name: _forget_report_entry(path, name, MAX_REPORTS_BYTES)),
        ("publications", places.publications, _forget_publications),
        ("exit_selection", places.clash_inputs, forget_exit_selection),
    ]


def _try(steps: list[tuple[str, Path | None, Callable[[Path, str], object]]], name: str) -> dict[str, str]:
    """一步失败不挡下一步；返回没成的「叫什么 → 为什么」。"""
    failures: dict[str, str] = {}
    for label, path, forget in steps:
        if path is None or not path.exists():
            continue
        try:
            forget(path, name)
        except SETTINGS_ERRORS as error:
            failures[label] = str(error) or type(error).__name__
    return failures


def forget_settings(name: str, places: Places, lenient: frozenset[str] = frozenset()) -> dict[str, str]:
    """按名字存的设置里它那条清掉；lenient 里那几样清不掉只算警告（返回它们）、别的清不掉抛错。"""
    _check_name(name)
    failures = _try(_settings_steps(places), name)
    hard = {label: reason for label, reason in failures.items() if label not in lenient}
    if hard:
        raise CleanupError(f"{name} 按名字存的设置清不掉："
                           + "；".join(f"{label}（{reason}）" for label, reason in sorted(hard.items())))
    return {label: reason for label, reason in failures.items() if label in lenient}


def run(path: Path, registries: list[Path], places: Places, now: float) -> dict[str, dict[str, str]]:
    """清单里每台按名字存的都清掉（逐台、逐份，一份没成不挡别的）；返回「名字 → 没成的那几份」，空的就是清干净了。
    又成了现有节点的直接销掉、不在结果里。刷新订阅成了，manager 再 finish 清干净的那些。"""
    names = load(path)
    live = current_nodes(registries, places.vless_policy)
    awg_live = current_nodes(registries)
    reused = [name for name in names if name in live]
    result_leftovers: dict[str, dict[str, str]] = {}
    for name in reused:
        if name not in awg_live:   # 现在是 VLESS 客户端：AWG 独有的那两份照清（清不掉就留着重试）
            leftovers = _try([
                ("profile_token", places.profile_tokens,
                 lambda target, node: forget_profile_token(target, node, now, places.markers or target.parent)),
                ("enrollment", places.enrollments,
                 lambda target, node: EnrollmentStore(target, now=lambda: now).remove(node)),
            ], name)
            if leftovers:   # 出一行没清成：manager 照样记失败、往后拉，不当成没事每 15 秒交一次临时 unit
                result_leftovers[name] = leftovers
                continue
        finish(path, [name])
    result: dict[str, dict[str, str]] = dict(result_leftovers)
    for name in sorted(set(names) - live):
        steps = _settings_steps(places) + [
            ("profile_token", places.profile_tokens,
             lambda target, node: forget_profile_token(target, node, now, places.markers or target.parent)),
            ("enrollment", places.enrollments,
             lambda target, node: EnrollmentStore(target, now=lambda: now).remove(node)),
            ("relay_identity", places.server_relay, forget_identity),
        ]
        failures = _try(steps, name)
        # 在家直连读不懂：和导入时、和 clash_bundle 一个口径（主线 11-19），警告、跳过这一份、这台算清了
        if "home_lan" in failures:
            print(f"警告：{name} 的 home_lan 没清（{failures.pop('home_lan')}），在家直连读不懂，跳过。", file=sys.stderr)
        result[name] = failures
    return result


def empty_allowed(path: Path, clash_config: Path, disabled_peers: Path | None = None,
                  vless_policy: Path | None = None, removed: Iterable[str] = ()) -> bool:
    return not empty_blockers(path, clash_config, disabled_peers, vless_policy, removed)


def empty_blockers(path: Path, clash_config: Path, disabled_peers: Path | None = None,
                   vless_policy: Path | None = None, removed: Iterable[str] = ()) -> list[str]:
    """删到一台不剩时挡着发空订阅的那几台，空的就是许。

    现在发着的（clash-config.json 的 downloads）全是待收拾清单里的、刚删掉的（removed：清单写不进、没记上的那台）、
    或者是停用的（停用不刷新订阅，它的条目会留到下一次整份刷新）才许。peers.tsv 坏成空的时，发着的里面有启用的
    设备，不许，免得整份刷新丢掉所有设备的订阅令牌。读不懂（清单不在算空的）就是「?」，不许。"""
    try:
        downloads = json.loads(clash_config.read_text(encoding="utf-8"))["downloads"]
        published = {item["peer_name"] for item in downloads}
        stopped = set(_registry_names(disabled_peers)) if disabled_peers is not None else set()
        stopped |= {name for name, client in _vless_clients(vless_policy).items()
                    if isinstance(client, dict) and not client.get("enabled", True)}
        pending = set(load(path)) if path is not None else set()
    except (OSError, ValueError, KeyError, TypeError, CleanupError):
        return ["?"]
    return sorted(published - pending - set(removed) - stopped)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("mark", "has", "list", "due", "run", "finish", "failed", "forget-settings",
                                              "empty-allowed"))
    parser.add_argument("--state", type=Path)
    parser.add_argument("--name", action="append", default=[])
    parser.add_argument("--reason", default="failed")
    parser.add_argument("--peers", type=Path, action="append", default=[], help="现有节点的登记（启用、停用都给）")
    parser.add_argument("--active-peers", type=Path, help="启用的 AWG 节点登记（数订阅要发给几台）")
    parser.add_argument("--vless-policy", type=Path)
    parser.add_argument("--lenient", action="append", default=[], help="forget-settings：这几样清不掉只警告")
    parser.add_argument("--clash-config", type=Path, help="empty-allowed：现在发着的订阅配置")
    parser.add_argument("--disabled-peers", type=Path, help="empty-allowed：停用的 AWG 节点登记")
    for option in ("node-domains", "home-lan", "home-gateways", "reports", "publication-state", "clash-inputs",
                   "server-relay", "profile-tokens", "markers", "enrollments"):
        parser.add_argument(f"--{option}", type=Path)
    args = parser.parse_args()
    places = Places(args.node_domains, args.home_lan, args.home_gateways, args.reports, args.publication_state,
                    args.clash_inputs, args.server_relay, args.profile_tokens, args.markers, args.enrollments,
                    args.vless_policy)
    now = time.time()
    try:
        if args.operation == "forget-settings":
            if len(args.name) != 1:
                raise CleanupError("要一个节点名称")
            if args.name[0] in current_nodes(args.peers, args.vless_policy):
                raise CleanupError(f"{args.name[0]} 是现有节点，不清它的设置")
            for label, reason in sorted(forget_settings(args.name[0], places, frozenset(args.lenient)).items()):
                print(f"警告：{args.name[0]} 的 {label} 没清（{reason}），照常导入。", file=sys.stderr)
            return 0
        if args.state is None:
            raise CleanupError("缺 --state")
        if args.operation == "mark":
            for name in args.name:
                mark(args.state, name)
        elif args.operation == "has":
            if len(args.name) != 1:
                raise CleanupError("要一个节点名称")
            return 0 if listed(args.state, args.name[0]) else 1
        elif args.operation == "list":   # 「名字<TAB>失败次数<TAB>原因」一行一个：manager 据此记审计
            sys.stdout.write("".join(f"{name}\t{item['attempts']}\t{item.get('reason', '-')}\n"
                                     for name, item in sorted(load(args.state).items())))
        elif args.operation == "due":
            return 0 if due(args.state, now) else 1
        elif args.operation == "empty-allowed":   # 0 许发空的；1 不许，标准输出打挡着的那几台（空格分开）
            if args.clash_config is None:
                return 1
            # --name：刚删掉、可清单写不进没记上的那台（manager 强制刷新时给）
            blockers = empty_blockers(args.state, args.clash_config, args.disabled_peers, args.vless_policy, args.name)
            if blockers:
                print(" ".join(blockers))
                return 1
            return 0
        elif args.operation == "run":
            # 第一行「live<TAB>订阅要发给几台」（manager 据此判删到一台不剩），之后一台一行：清干净的「名字<TAB>ok」，
            # 没清成的「名字<TAB>failed<TAB>哪几份」；原因走标准错误
            try:
                count = publishable_count(args.active_peers, args.vless_policy) if args.active_peers else -1
            except CleanupError:
                count = -1
            lines = [f"live\t{count}"]
            for name, failures in run(args.state, args.peers, places, now).items():
                if failures:
                    lines.append(f"{name}\tfailed\t{','.join(sorted(failures))}")
                    for label, reason in sorted(failures.items()):
                        print(f"{name} 的 {label} 没清：{reason}", file=sys.stderr)
                else:
                    lines.append(f"{name}\tok")
            sys.stdout.write("".join(f"{line}\n" for line in lines))
        elif args.operation == "finish":
            finish(args.state, args.name)
        else:
            if not REASON_PATTERN.fullmatch(args.reason):
                raise CleanupError("原因无效")
            reasons = {"*": args.reason}
            for item in args.name:   # 「名字=原因」：这几台另记
                name, _, reason = item.partition("=")
                reasons[name] = reason or args.reason
            failed(args.state, now, reasons)
    except (CleanupError, OSError) as error:
        print(str(error), file=sys.stderr)
        return 2   # has、due 用 1 说「不在」「没到点」
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

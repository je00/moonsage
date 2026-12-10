#!/usr/bin/env python3
"""xray 拨号那一刻挡本机和私网（X20，方案页 docs/x20-xray-dial-guard-方案.md，主线 11-19 定）。

X17 第一段只在 xray 路由层挡。DNS 来回换答案（路由那次和 freedom 拨号那次解析不同）、UDP 同会话后发的包、路由时解析
失败落到第一个出站 direct，这三种路由层堵不住；26.3.27 的 freedom 也没有按实际拨的地址挡的字段。所以：
- xray 配置里每个 freedom 出站打 sockopt mark：受限 VLESS 的放行出站（server-kit-vless-allow:<名字>）各打一个号，
  别的都打「挡私网」的 G。socks（转发出口，可能在私网）、blackhole、统计口不打；
- 主机一张表 inet server_kit_xray_guard 挂 output：G 挡本机任何地址（fib local）和私网，放行出站只放它的路由规则点名的
  （地址、协议、端口），我们号段里的其余一律拒绝；TCP 用 reset 拒绝（drop 会让拨号挂到超时，E2 实测）；
- 表的内容全从 xray 配置推出来。xray 单元的 drop-in 每次启动前按它要跑的那份配置重装（load），所以表和配置一起换。

开关在 /etc/server-kit/xray-dial-guard.json（不进备份）。enable、confirm、disable 也在这里，debian_vless_manager.sh dial-guard
只转过来：开启装 drop-in 和表、不重启 xray、挂自动退回定时器；关掉删表、删 drop-in、不重启 xray；中途出错一律退回到关着。
load 失败一律放开：删表、记审计、照样退出 0，xray 照起（路由层那道还在）；表装上了但有出站漏挡、单元打不上 mark 的，
也记审计、写 journal（独立审查第一轮，主线 11-19）。打 mark 只由这里做，relay、vless_access 两个渲染器出配置前都调
apply_dial_marks。
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

try:
    from .server_kit_audit import append_audit
    from .server_kit_mid_identity import LOCAL_TARGETS, PRIVATE_TARGETS
except ImportError:
    from server_kit_audit import append_audit
    from server_kit_mid_identity import LOCAL_TARGETS, PRIVATE_TARGETS


TABLE = "server_kit_xray_guard"
MARK_NAMESPACE = 0x5a200000
MARK_MASK = 0xffff0000
GUARD_MARK = 0x5a200001
ALLOW_MARK_BASE = 0x5a201000
ALLOW_MARK_LIMIT = 0x1000
ALLOW_TAG_PREFIX = "server-kit-vless-allow:"
# 路由层那份私网段、本机几段（server_kit_mid_identity）再补齐到 geoip:private 那份（独立审查第一轮）：
# 保留、测试、组播、NAT64 各段。拨号这一层没有理由去这些地方。出表前合并去重，重叠的段 nft 会拒收。
EXTRA_TARGETS = ("192.0.0.0/24", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4", "::/127", "64:ff9b::/96", "ff00::/8")
# 按用户目标拨号的出站：freedom（direct 是它的别名，认不认都打上，不认的话配置本来就过不了 -test）打 mark；
# dns、loopback、wireguard 也按目标拨，不打 mark，status 和 load 报出来（生产没有）。
FREEDOM_PROTOCOLS = ("freedom", "direct")
UNGUARDED_PROTOCOLS = ("dns", "loopback", "wireguard")
AUDIT_SERVICE = "xray-dial-guard"
DEFAULT_CONFIG = Path("/usr/local/etc/xray/config.json")
DEFAULT_STATE = Path("/etc/server-kit/xray-dial-guard.json")
DEFAULT_AUDIT = Path("/var/log/server-kit/management-actions.jsonl")
DIGEST_PATTERN = re.compile(r"config sha256:([0-9a-f]{64})")
# load（xray 启动时）和关（_off，含自动退回）共用这把锁：不然 load 读到开着、关整个跑完、load 的 nft 才落下，表就留着
# 没人删（第二轮低 3）。等不到锁就照做，不挡 xray 启动。
LOCK_NAME = ".xray-dial-guard.lock"
LOCK_SECONDS = 20.0


class DialGuardError(ValueError):
    """配置没法照拨号挡法打 mark、出表。"""


def _mark(outbound: dict) -> int | None:
    settings = outbound.get("streamSettings")
    sockopt = settings.get("sockopt") if isinstance(settings, dict) else None
    value = sockopt.get("mark") if isinstance(sockopt, dict) else None
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _ours(mark: int | None) -> bool:
    return mark is not None and mark & MARK_MASK == MARK_NAMESPACE


def _set_mark(outbound: dict, mark: int | None) -> None:
    settings = outbound.get("streamSettings")
    if mark is None:
        if isinstance(settings, dict) and isinstance(settings.get("sockopt"), dict) and _ours(_mark(outbound)):
            settings["sockopt"].pop("mark")
            if not settings["sockopt"]:
                settings.pop("sockopt")
            if not settings:
                outbound.pop("streamSettings")
        return
    if settings is None:
        settings = outbound["streamSettings"] = {}
    if not isinstance(settings, dict) or not isinstance(settings.setdefault("sockopt", {}), dict):
        raise DialGuardError(f"出站 {outbound.get('tag', '')} 的 streamSettings 格式无效，打不了 mark。")
    settings["sockopt"]["mark"] = mark


def apply_dial_marks(xray: dict) -> dict:
    """照出站种类打 mark（原地改，返回同一个对象）。放行出站按 tag 排序编号；表每次从配置推，号不用另存。"""
    outbounds = xray.get("outbounds", [])
    if not isinstance(outbounds, list):
        raise DialGuardError("Xray 的 outbounds 格式无效。")
    freedoms = [item for item in outbounds if isinstance(item, dict) and item.get("protocol") in FREEDOM_PROTOCOLS]
    allow_tags = sorted(str(item.get("tag", "")) for item in freedoms
                        if str(item.get("tag", "")).startswith(ALLOW_TAG_PREFIX))
    if len(allow_tags) > ALLOW_MARK_LIMIT:
        raise DialGuardError(f"受限 VLESS 的放行出站超过 {ALLOW_MARK_LIMIT} 个，拨号挡法的号不够。")
    numbers = {tag: index for index, tag in enumerate(allow_tags)}
    for item in outbounds:
        if not isinstance(item, dict):
            continue
        if item.get("protocol") not in FREEDOM_PROTOCOLS:
            _set_mark(item, None)
        elif str(item.get("tag", "")) in numbers:
            _set_mark(item, ALLOW_MARK_BASE + numbers[str(item["tag"])])
        else:
            _set_mark(item, GUARD_MARK)
    return xray


def unmarked_freedom(xray: dict) -> list[str]:
    """没打上我们的 mark 的 freedom 出站（恢复了旧备份、刚 install 完、手写了还没刷新）。"""
    return [str(item.get("tag", "")) for item in xray.get("outbounds", [])
            if isinstance(item, dict) and item.get("protocol") in FREEDOM_PROTOCOLS and not _ours(_mark(item))]


def unguarded_outbounds(xray: dict) -> list[str]:
    """会按用户目标拨号、却不打 mark 的出站（dns、loopback、wireguard）。"""
    return [str(item.get("tag", "")) for item in xray.get("outbounds", [])
            if isinstance(item, dict) and item.get("protocol") in UNGUARDED_PROTOCOLS]


def without_mark(outbound: dict) -> dict:
    """去掉我们的 mark 的副本：比对出站形状（面板拓扑）时号随客户端排序变，不算形状。"""
    result = copy.deepcopy(outbound)
    _set_mark(result, None)
    return result


def _address(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str:
    return str(network.network_address) if network.prefixlen == network.max_prefixlen else str(network)


def _braced(values: list[str]) -> str:
    return values[0] if len(values) == 1 else "{ " + ", ".join(values) + " }"


def _ports(value: object) -> list[str]:
    if isinstance(value, int) and not isinstance(value, bool):
        return [str(value)]
    if not isinstance(value, str) or not value.strip():
        return []
    items = [item.strip() for item in value.split(",") if item.strip()]
    for item in items:
        bounds = [int(part) for part in item.split("-")] if re.fullmatch(r"\d{1,5}(-\d{1,5})?", item) else []
        if not bounds or not all(1 <= bound <= 65535 for bound in bounds) or bounds != sorted(bounds):
            raise DialGuardError(f"放行规则的端口写法看不懂：{value}")
    return items


def _layer4(rule: dict) -> str:
    network = rule.get("network")
    protocols = [item.strip() for item in str(network).split(",") if item.strip()] if network else []
    ports = _ports(rule.get("port"))
    if ports and not protocols:
        protocols = ["tcp", "udp"]
    if not protocols:
        return ""
    if any(item not in {"tcp", "udp"} for item in protocols):
        raise DialGuardError(f"放行规则的协议看不懂：{network}")
    protocols = sorted(set(protocols), key=["tcp", "udp"].index)
    if len(protocols) == 1:
        return f" {protocols[0]} dport {_braced(ports)}" if ports else f" meta l4proto {protocols[0]}"
    both = " meta l4proto { tcp, udp }"
    return f"{both} th dport {_braced(ports)}" if ports else both


def _allow_lines(xray: dict, tag: str, skipped: list[str]) -> list[str]:
    """路由规则里指向这个放行出站的，照（地址、协议、端口）放；不是地址的（geoip、域名）不放。写不成 nft 的那条跳过、
    记进 skipped（放行链少放，不整张表放开）。"""
    lines: list[str] = []
    for rule in xray.get("routing", {}).get("rules", []):
        if not isinstance(rule, dict) or rule.get("outboundTag") != tag or not isinstance(rule.get("ip"), list):
            continue
        families: dict[str, list[str]] = {"ip": [], "ip6": []}
        for item in rule["ip"]:
            try:
                network = ipaddress.ip_network(str(item), strict=False)
            except ValueError:
                continue
            families["ip" if network.version == 4 else "ip6"].append(_address(network))
        try:
            layer4 = _layer4(rule)
        except DialGuardError as error:
            skipped.append(f"{tag}：{error}")
            continue
        for family, addresses in families.items():
            if addresses:
                lines.append(f"{family} daddr {_braced(addresses)}{layer4} accept")
    return lines


def _denied_networks(xray: dict) -> tuple[list, list]:
    """G 拒绝的地址：固定那几段，加配置里挡法规则已经列出的（指向黑洞、带 geoip:private 的规则；renderer 出的挡法都这样）。
    后者是路由层那份 VPS 自己的地址：不在网卡上的公网地址（NAT 后、AWG_PUBLIC_IP）fib local 管不到（审查中 4）。"""
    networks = [ipaddress.ip_network(item) for item in (*PRIVATE_TARGETS, *LOCAL_TARGETS, *EXTRA_TARGETS)]
    blackholes = {item.get("tag") for item in xray.get("outbounds", [])
                  if isinstance(item, dict) and item.get("protocol") == "blackhole"}
    for rule in xray.get("routing", {}).get("rules", []):
        if (not isinstance(rule, dict) or rule.get("outboundTag") not in blackholes
                or not isinstance(rule.get("ip"), list) or "geoip:private" not in rule["ip"]):
            continue
        for item in rule["ip"]:
            try:
                networks.append(ipaddress.ip_network(str(item), strict=False))
            except ValueError:
                continue
    return ([*ipaddress.collapse_addresses(net for net in networks if net.version == 4)],
            [*ipaddress.collapse_addresses(net for net in networks if net.version == 6)])


def render_table(xray: dict, digest: str, skipped: list[str] | None = None) -> str:
    """表的完整定义（不带先删旧表那两行）。digest 是配置文件的 sha256，记在注释里给 status 比。
    写不成 nft 的放行规则跳过、记进 skipped。"""
    skipped = [] if skipped is None else skipped
    v4, v6 = _denied_networks(xray)
    allows = sorted((mark, str(item.get("tag", ""))) for item in xray.get("outbounds", [])
                    if isinstance(item, dict) and item.get("protocol") in FREEDOM_PROTOCOLS
                    for mark in [_mark(item)]
                    if mark is not None and ALLOW_MARK_BASE <= mark < ALLOW_MARK_BASE + ALLOW_MARK_LIMIT)
    verdicts = [f"0x{GUARD_MARK:08x} : goto guard",
                *(f"0x{mark:08x} : goto allow_{mark - ALLOW_MARK_BASE}" for mark, _tag in allows)]
    lines = [
        f"table inet {TABLE} {{",
        "\tchain output {",
        "\t\ttype filter hook output priority filter; policy accept;",
        f'\t\tmeta mark & 0x{MARK_MASK:08x} != 0x{MARK_NAMESPACE:08x} accept comment "config sha256:{digest}"',
        "\t\tmeta mark vmap { " + ", ".join(verdicts) + " }",
        "\t\tgoto deny",
        "\t}",
        "\tchain guard {",
        "\t\tfib daddr type local goto deny",
        "\t\tip daddr { " + ", ".join(_address(item) for item in v4) + " } goto deny",
        "\t\tip6 daddr { " + ", ".join(_address(item) for item in v6) + " } goto deny",
        "\t\taccept",
        "\t}",
    ]
    for mark, tag in allows:
        lines += [f"\tchain allow_{mark - ALLOW_MARK_BASE} {{",
                  *(f"\t\t{line}" for line in _allow_lines(xray, tag, skipped)), "\t\tgoto deny", "\t}"]
    lines += ["\tchain deny {", "\t\tmeta l4proto tcp reject with tcp reset", "\t\tdrop", "\t}", "}"]
    return "\n".join(lines) + "\n"


DELETE_BATCH = f"table inet {TABLE}\ndelete table inet {TABLE}\n"


@contextlib.contextmanager
def _locked(state: Path):
    """开关文件旁边一把 flock。目录不在（从没开过）就不锁；等 LOCK_SECONDS 还拿不到，照做并说一声。"""
    try:
        descriptor = os.open(state.parent / LOCK_NAME, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError:
        yield
        return
    try:
        deadline = time.monotonic() + LOCK_SECONDS
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    print(f"警告：{LOCK_SECONDS:.0f} 秒没等到拨号挡法的锁，照做。", file=sys.stderr)
                    break
                time.sleep(0.05)
        yield
    finally:
        os.close(descriptor)


def _enabled(state_path: Path) -> bool:
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False
    except (OSError, ValueError) as error:
        raise DialGuardError(f"开关文件读不出来：{state_path}（{error}）") from error
    return isinstance(state, dict) and state.get("enabled") is True


def _nft(nft: str, batch: str) -> None:
    try:
        completed = subprocess.run([nft, "-f", "-"], input=batch, capture_output=True, text=True, timeout=30,
                                   check=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise DialGuardError(f"nft 跑不起来或超时：{error}") from error
    if completed.returncode != 0:
        raise DialGuardError(f"nft 装表失败：{completed.stderr.strip()[:300]}")


def _audit(audit: Path, actor: str, operation: str, outcome: str) -> None:
    try:
        append_audit(audit, actor, AUDIT_SERVICE, operation, outcome[:200])
    except Exception as error:   # noqa: BLE001 —— 审计记不上不改变结果，只照实说
        print(f"警告：审计没记上：{error}", file=sys.stderr)


def load(config: Path, state: Path, audit: Path, nft: str, systemctl: str = "systemctl", service: str = "xray") -> int:
    """按配置重装表；开关关着就删表。出错一律放开（删表）、记审计、退出 0，不挡 xray 启动。
    表装上了但挡法不全（有 freedom 没打 mark、单元打不上 mark、不打 mark 的拨号出站、跳过的放行规则）也记审计、写 stderr
    （xray 单元的 ExecStartPre 跑，stderr 进 journal）：后果和放开一样，要响（独立审查第一轮中 3）。"""
    try:
        with _locked(state):
            if not _enabled(state):
                _nft(nft, DELETE_BATCH)
                return 0
            raw = config.read_bytes()
            xray = json.loads(raw)
            skipped: list[str] = []
            _nft(nft, DELETE_BATCH + render_table(xray, hashlib.sha256(raw).hexdigest(), skipped))
    except Exception as error:   # noqa: BLE001 —— 放开要兜住一切，xray 照起
        print(f"警告：xray 拨号挡法的表没装上，已放开（只剩路由层那道挡法）：{error}", file=sys.stderr)
        try:
            _nft(nft, DELETE_BATCH)
        except Exception as cleanup:   # noqa: BLE001
            print(f"警告：旧表也没删掉：{cleanup}", file=sys.stderr)
        _audit(audit, "system", "load", "failed")
        return 0
    degraded: dict[str, str] = {}
    try:
        if unmarked_freedom(xray):
            degraded["unmarked_freedom"] = "、".join(unmarked_freedom(xray))
        if _unit(systemctl, service)["capable"] is not True:
            degraded["no_capability"] = f"{service} 单元"
        if unguarded_outbounds(xray):
            degraded["unguarded_outbound"] = "、".join(unguarded_outbounds(xray))
        if skipped:
            degraded["allow_rule_skipped"] = "；".join(skipped)
    except Exception as error:   # noqa: BLE001
        degraded["check_failed"] = str(error)
    if degraded:
        for problem, detail in degraded.items():
            print(f"警告：xray 拨号挡法装上了但不全：{problem}（{PROBLEM_TEXT.get(problem, problem)}）：{detail}",
                  file=sys.stderr)
        _audit(audit, "system", "load_degraded", ",".join(degraded))
    return 0


def _unit(systemctl: str, service: str) -> dict:
    """xray 单元的合并视图（unit 加全部 drop-in）：以谁跑、capability、加载了没有、要不要 daemon-reload、ExecStartPre。
    设得了 SO_MARK：root 要 cap_net_admin 在 bounding set 里；别的用户要 ambient 和 bounding 都有。读不出或单元没加载，
    capable 是 None。Xray-install 升级会重写 xray.service（新版 User=xray），升级以后看 status。"""
    properties = ("User", "AmbientCapabilities", "CapabilityBoundingSet", "LoadState", "NeedDaemonReload", "ExecStartPre")
    command = [systemctl, "show", f"{service}.service"]
    for name in properties:
        command += ["-p", name]
    values: dict[str, list[str]] = {}
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
        if completed.returncode == 0:
            for line in completed.stdout.splitlines():
                key, separator, value = line.partition("=")
                if separator:
                    values.setdefault(key, []).append(value.strip())
    except (OSError, subprocess.SubprocessError):
        pass
    first = {key: items[0] for key, items in values.items()}
    loaded = first.get("LoadState") == "loaded"
    ambient = sorted(first.get("AmbientCapabilities", "").lower().split())
    bounding = set(first.get("CapabilityBoundingSet", "").lower().split())
    user = (first.get("User") or "root") if loaded else None
    user = "root" if user == "0" else user
    if user is None:
        capable = None
    elif user == "root":
        capable = "cap_net_admin" in bounding
    else:
        capable = "cap_net_admin" in ambient and "cap_net_admin" in bounding
    return {"user": user, "capabilities": ambient, "capable": capable, "loaded": loaded,
            "needs_reload": first.get("NeedDaemonReload") == "yes", "exec_start_pre": values.get("ExecStartPre", [])}


def _dropin_helper(dropin: Path) -> Path | None:
    """drop-in 里 ExecStartPre 指的帮手。"""
    try:
        text = dropin.read_text(encoding="utf-8")
    except OSError:
        return None
    match = re.search(r"^ExecStartPre=\S*?python3\s+(\S+xray_dial_guard\.py)\s+load\b", text, re.M)
    return Path(match.group(1)) if match else None


def status(config: Path, state: Path, nft: str, systemctl: str, service: str, dropin: Path) -> dict:
    enabled = _enabled(state)
    try:
        listed = subprocess.run([nft, "list", "table", "inet", TABLE], capture_output=True, text=True,
                                timeout=10, check=False)
        present, text = listed.returncode == 0, listed.stdout
    except (OSError, subprocess.SubprocessError):
        present, text = False, ""
    found = DIGEST_PATTERN.search(text) if present else None
    skipped: list[str] = []
    try:
        raw = config.read_bytes()
        xray = json.loads(raw)
        if not isinstance(xray, dict):
            raise ValueError("xray 配置不是 JSON 对象")
        digest = hashlib.sha256(raw).hexdigest()
        unmarked, unguarded = unmarked_freedom(xray), unguarded_outbounds(xray)
        render_table(xray, digest, skipped)
    except (OSError, ValueError):
        digest, unmarked, unguarded = "", [], []
    unit = _unit(systemctl, service)
    dropin_present = dropin.exists()
    helper = _dropin_helper(dropin) if dropin_present else None
    effective = any("xray_dial_guard.py" in item and " load" in item for item in unit["exec_start_pre"])
    problems: list[str] = []
    if enabled:
        checks = (
            ("config_unreadable", not digest),
            ("table_missing", not present),
            ("table_stale", present and (not found or found.group(1) != digest)),
            ("unit_not_loaded", not unit["loaded"]),
            ("no_capability", unit["capable"] is not True),
            ("unit_needs_reload", unit["needs_reload"]),
            ("dropin_missing", not dropin_present),
            ("dropin_helper_missing", dropin_present and not (helper and helper.is_file())),
            ("dropin_not_effective", dropin_present and unit["loaded"] and not effective),
            ("unmarked_freedom", bool(unmarked)),
            ("unguarded_outbound", bool(unguarded)),
            ("allow_rule_skipped", bool(skipped)),
        )
        problems = [name for name, broken in checks if broken]
    else:
        problems = [name for name, broken in (("table_left_over", present), ("dropin_left_over", dropin_present)) if broken]
    return {"schema_version": 1, "enabled": enabled, "table_present": present,
            "table_matches_config": bool(found and digest and found.group(1) == digest),
            "unit_user": unit["user"], "unit_capabilities": unit["capabilities"], "capability": unit["capable"],
            "unit_loaded": unit["loaded"], "unit_needs_reload": unit["needs_reload"], "dropin_present": dropin_present,
            "unmarked_freedom": unmarked, "unguarded_outbounds": unguarded, "skipped_allow_rules": skipped,
            "problems": problems, "ok": not problems}


class _Interrupted(BaseException):
    """开启期间收到 SIGHUP、SIGTERM：当成异常往外抛，走退回。不是 Exception，里面的 except Exception 接不住它。"""


class _trapped_signals(contextlib.AbstractContextManager):
    """开启期间把 SIGHUP、SIGTERM 变成 _Interrupted（Python 默认只这样处理 SIGINT）；出来时还原原来的处理。
    不在主线程（signal 装不上）就不管。"""

    NUMBERS = (signal.SIGHUP, signal.SIGTERM)

    def __enter__(self):
        self.previous = {}
        for number in self.NUMBERS:
            try:
                self.previous[number] = signal.signal(number, self._raise)
            except ValueError:
                pass
        return self

    @staticmethod
    def _raise(signum, _frame):
        raise _Interrupted(f"收到信号 {signal.Signals(signum).name}")

    def ignore(self) -> None:
        for number in self.previous:
            signal.signal(number, signal.SIG_IGN)

    def __exit__(self, *_exc):
        for number, handler in self.previous.items():
            signal.signal(number, handler)
        return False


class Switch:
    """开、确认、关：manager 传进来的路径和命令都在这里。每一步出错都退回到关着（_off），不留半截。"""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args

    def _run(self, *command: str) -> bool:
        try:
            return subprocess.run(list(command), capture_output=True, text=True, timeout=60, check=False).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def _systemctl(self, *command: str) -> bool:
        return self._run(self.args.systemctl, *command)

    def _write(self, path: Path, text: str, mode: int, directory_mode: int) -> None:
        path.parent.mkdir(mode=directory_mode, parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.chmod(temporary, mode)
            os.replace(temporary, path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise

    def _write_state(self, enabled: bool) -> None:
        self._write(self.args.state, json.dumps({"schema_version": 1, "enabled": enabled}) + "\n", 0o600, 0o700)

    def _dropin(self) -> str:
        helper = self.args.app_dir / "lib" / "xray_dial_guard.py"
        return (f"# server-kit X20：每次 xray 启动前按它要跑的配置重装拨号挡法的 nft 表（inet {TABLE}）。\n"
                f"# 开关 {self.args.state}；关掉用 debian_vless_manager.sh dial-guard disable。装表失败只放开，不挡 xray 启动。\n"
                "[Service]\n"
                f"ExecStartPre=-+/usr/bin/python3 {helper} load --config {self.args.config} --state {self.args.state} "
                f"--audit {self.args.audit} --service {self.args.service}\n")

    def _status(self) -> dict:
        return status(self.args.config, self.args.state, self.args.nft, self.args.systemctl, self.args.service,
                      self.args.dropin)

    def _audit(self, operation: str, outcome: str) -> None:
        _audit(self.args.audit, "root", operation, outcome)

    def _reload(self) -> None:
        if not self._systemctl("daemon-reload"):
            raise DialGuardError("systemctl daemon-reload 失败")

    def _off(self) -> bool:
        """关开关、删 drop-in、daemon-reload、最后删表；和 load 共用一把锁。删表放最后：drop-in 没了、reload 过，再没有
        load 会把表装回来。不重启 xray：连接不断、当场生效。每一步都照做（一步抛异常也接着做下一步），有一步不成返回 False。"""
        done = True
        steps = (("开关写不进", lambda: self._write_state(False)),
                 ("drop-in 删不掉", lambda: self.args.dropin.unlink(missing_ok=True)),
                 ("daemon-reload 失败", self._reload),
                 ("表删不掉", lambda: _nft(self.args.nft, DELETE_BATCH)))
        with _locked(self.args.state):
            for label, step in steps:
                try:
                    step()
                except Exception as error:   # noqa: BLE001 —— 关要尽量关干净
                    self._say(f"{label}：{error}")
                    done = False
        return done

    def _manual(self) -> str:
        unit = self.args.rollback_unit
        return (f"手工：systemctl stop {unit}.timer {unit}.service；把 {self.args.state} 写成 "
                f'{{"schema_version": 1, "enabled": false}}；rm {self.args.dropin} && systemctl daemon-reload；'
                f"nft delete table inet {TABLE}。")

    def _stop_rollback(self, service: bool) -> None:
        """停自动退回：定时器，和（手动关、重开时）已经触发的退回服务。自动退回自己跑时不停服务（那就是它自己）。"""
        unit = self.args.rollback_unit
        self._systemctl("stop", f"{unit}.timer", *([f"{unit}.service"] if service else []))

    def _rollback_running(self) -> bool:
        try:
            completed = subprocess.run([self.args.systemctl, "show", f"{self.args.rollback_unit}.service", "-p",
                                        "ActiveState"], capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            return True   # 看不出就当它在跑：confirm 宁可拒
        return completed.stdout.strip().partition("=")[2] in {"activating", "active"}

    @staticmethod
    def _say(text: str, stream=None) -> None:
        """SSH 断线以后终端没了，打印会抛 EPIPE、EIO；这时退回已经做完，不让打印把结果盖掉。"""
        try:
            print(text, file=stream or sys.stderr)
        except OSError:
            pass

    def _refuse(self, reason: str) -> int:
        self._say(reason)
        return 1

    def enable(self) -> int:
        try:
            if _unit(self.args.systemctl, self.args.service)["capable"] is not True:
                return self._refuse("xray 单元没有 CAP_NET_ADMIN（也不是带它的 root），或者读不出单元，mark 打不上，"
                                    "不开拨号挡法。")
            if not (self.args.app_dir / "lib" / "xray_dial_guard.py").is_file():
                return self._refuse(f"{self.args.app_dir}/lib/xray_dial_guard.py 不在，xray 启动时装不了表，不开。")
            if self._status()["unmarked_freedom"]:
                return self._refuse("xray 配置里有没打 mark 的 freedom 出站，先跑 debian_vless_manager.sh relay-refresh "
                                    "和 refresh-domains 再开。")
        except Exception as error:   # noqa: BLE001 —— 还没动任何东西
            return self._refuse(f"开之前核不了，没开：{error}")
        # 先停旧的、挂好自动退回，再写开关（第二轮中 1）：被 SIGKILL 杀掉也有定时器兜底。开启没成时定时器留着无害。
        unit = self.args.rollback_unit
        self._stop_rollback(service=True)
        self._systemctl("reset-failed", f"{unit}.timer", f"{unit}.service")
        if not self._run(self.args.systemd_run, "--quiet", f"--unit={unit}",
                         f"--on-active={self.args.rollback_seconds}s", "--timer-property=AccuracySec=1s",
                         "--property=Restart=on-failure", "--property=RestartSec=10s",
                         "/bin/bash", str(self.args.manager), "dial-guard", "disable", "--automatic"):
            return self._refuse("挂不上自动退回定时器，没开。")
        # 从写开关起，任何一步出错（含超时、SSH 断线的 SIGHUP、SIGTERM）都退回到关着，不留半截（审查第一轮中 1）
        with _trapped_signals() as trapped:
            try:
                self._write_state(True)
                self._write(self.args.dropin, self._dropin(), 0o644, 0o755)
                self._reload()
                load(self.args.config, self.args.state, self.args.audit, self.args.nft, self.args.systemctl,
                     self.args.service)
                report = self._status()
                if not report["ok"] or not report["enabled"]:
                    raise DialGuardError("表没装上、挡法不全或已经被关掉："
                                         + "；".join(PROBLEM_TEXT[item] for item in report["problems"]))
            except BaseException as error:
                trapped.ignore()   # 退回时再来的信号不打断退回
                rolled = self._off()
                self._audit("enable", "failed")
                self._audit("enable_rollback", "success" if rolled else "failed")
                if rolled:
                    self._stop_rollback(service=False)
                    return self._refuse(f"拨号挡法没开成，已经退回（关开关、删 drop-in、删表）：{error}")
                return self._refuse(f"拨号挡法没开成，退回也没做完（见上）：{error}。自动退回定时器还挂着，"
                                    f"{self.args.rollback_seconds} 秒内会再试；{self._manual()}")
        self._audit("enable", "success")
        self._say(f"拨号挡法已开启；{self.args.rollback_seconds} 秒内不跑 dial-guard confirm 就自动关掉。", sys.stdout)
        return 0

    def confirm(self) -> int:
        report = self._status()
        if not report["ok"] or not report["enabled"]:
            return self._refuse("拨号挡法现在不对或没开，先别确认；定时器照旧会关掉它："
                                + "；".join(PROBLEM_TEXT[item] for item in report["problems"]))
        self._stop_rollback(service=False)
        # 停定时器停不了已经触发的退回服务；它还在跑、或者恰好在上面核完以后跑完了，都不算确认（第二轮低 4）
        if self._rollback_running():
            return self._refuse("自动退回正在跑，没确认；等它跑完看 dial-guard status，要开就重新 enable。")
        after = self._status()
        if not after["enabled"] or not after["ok"]:
            return self._refuse("停定时器的时候自动退回已经先关掉了挡法，没确认；要开就重新 dial-guard enable。")
        self._audit("confirm", "success")
        self._say("拨号挡法已确认，自动退回撤了。", sys.stdout)
        return 0

    def disable(self, automatic: bool) -> int:
        operation = "auto_rollback" if automatic else "disable"
        if not automatic:   # 手动关：定时器和已经触发、在重试的退回服务都停掉（第二轮低 7）
            self._stop_rollback(service=True)
        if not self._off():
            self._audit(operation, "failed")
            return self._refuse(f"拨号挡法没关干净（见上）；{self._manual()}")
        self._audit(operation, "success")
        self._say("拨号挡法已关（表删了，xray 没重启）。", sys.stdout)
        return 0


PROBLEM_TEXT = {
    "config_unreadable": "xray 配置读不出来",
    "table_missing": "开着但表不在（装表失败放开了，看审计和 xray 的日志）",
    "table_stale": "表不是照现在的配置装的",
    "unit_not_loaded": "xray 单元没加载或读不出",
    "no_capability": "xray 单元没有 CAP_NET_ADMIN（root 要它在 bounding set 里），mark 打不上，挡法不生效",
    "unit_needs_reload": "xray 单元改过还没 daemon-reload，看到的不一定是在用的",
    "dropin_missing": "开着但 drop-in 不在：xray 下次启动不会重装表",
    "dropin_helper_missing": "drop-in 指的 xray_dial_guard.py 不在",
    "dropin_not_effective": "单元合并视图里没有我们那条 ExecStartPre（override.conf 写了 ExecStartPre= 清空？）",
    "unmarked_freedom": "有没打 mark 的 freedom 出站（先跑 relay-refresh、refresh-domains）",
    "unguarded_outbound": "有按目标拨号却不打 mark 的出站（dns、loopback、wireguard）",
    "allow_rule_skipped": "有放行规则写不成 nft，那几条没放",
    "check_failed": "装表后的检查没跑完",
    "table_left_over": "关着但表还在",
    "dropin_left_over": "关着但 drop-in 还在（恢复备份带回了开关？跑 dial-guard disable 或 enable 对齐）",
}


def main() -> int:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    common.add_argument("--state", type=Path, default=DEFAULT_STATE)
    common.add_argument("--audit", type=Path, default=DEFAULT_AUDIT)
    common.add_argument("--nft", default="nft")
    common.add_argument("--systemctl", default="systemctl")
    common.add_argument("--service", default="xray")
    common.add_argument("--dropin", type=Path,
                        default=Path("/etc/systemd/system/xray.service.d/50-server-kit-dial-guard.conf"))
    switch = argparse.ArgumentParser(add_help=False)
    switch.add_argument("--app-dir", type=Path, default=Path("/opt/server-kit/current"))
    switch.add_argument("--systemd-run", default="systemd-run")
    switch.add_argument("--rollback-seconds", type=int, default=600)
    switch.add_argument("--rollback-unit", default="server-kit-xray-dial-guard-rollback")
    switch.add_argument("--manager", type=Path, default=Path("/opt/server-kit/current/debian_vless_manager.sh"))
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("load", parents=[common], help="按配置重装表（xray 单元的 ExecStartPre 跑）")
    show = commands.add_parser("status", parents=[common], help="开关、表、capability、没打 mark 的出站")
    show.add_argument("--json", action="store_true")
    commands.add_parser("render", parents=[common], help="打印照配置推出来的表")
    commands.add_parser("enable", parents=[common, switch], help="开：drop-in、表、自动退回定时器，不重启 xray")
    commands.add_parser("confirm", parents=[common, switch], help="撤自动退回")
    off = commands.add_parser("disable", parents=[common, switch], help="关：删表、删 drop-in，不重启 xray")
    off.add_argument("--automatic", action="store_true", help="自动退回定时器到点时跑")
    args = parser.parse_args()
    if args.command == "load":
        return load(args.config, args.state, args.audit, args.nft, args.systemctl, args.service)
    try:
        if args.command == "enable":
            return Switch(args).enable()
        if args.command == "confirm":
            return Switch(args).confirm()
        if args.command == "disable":
            return Switch(args).disable(args.automatic)
        if args.command == "render":
            raw = args.config.read_bytes()
            sys.stdout.write(render_table(json.loads(raw), hashlib.sha256(raw).hexdigest()))
            return 0
        report = status(args.config, args.state, args.nft, args.systemctl, args.service, args.dropin)
    except (DialGuardError, OSError, ValueError) as error:
        print(f"拨号挡法：{error}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, ensure_ascii=False))
    else:
        print(f"拨号挡法：{'开着' if report['enabled'] else '关着'}，表{'在' if report['table_present'] else '不在'}")
        mark = {True: "打得上", False: "打不上", None: "读不出单元"}[report["capability"]]
        print(f"  xray 单元：用户 {report['unit_user'] or '读不出'}，capability "
              f"{' '.join(report['unit_capabilities']) or '无'}，mark {mark}")
        for problem in report["problems"]:
            print(f"  问题：{PROBLEM_TEXT[problem]}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

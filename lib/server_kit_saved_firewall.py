"""检查已确认规则的公网接口绑定，需要时仅重写这些绑定。"""

import os
import re
import sys
from pathlib import Path


INTERFACE = r"[A-Za-z0-9_.:-]{1,32}"
MARKER = "# 此文件由 debian_firewall_manager.sh 生成，请勿直接修改。\n"
PUBLIC_RULE = re.compile(
    rf'^(?P<prefix>[ \t]*(?P<legacy>meta nfproto ipv4 )?iifname ")'
    rf'(?P<interface>{INTERFACE})'
    r'(?P<suffix>" (?P<set>tcp dport @(?:public_tcp_ports|temporary_public_tcp_ports)'
    r'|udp dport @(?:public_udp_ports|temporary_public_udp_ports)) counter accept[ \t]*)$',
    re.MULTILINE,
)
DHCP6_RULE = re.compile(
    rf'^(?P<prefix>[ \t]*iifname ")(?P<interface>{INTERFACE})'
    r'(?P<suffix>" ip6 saddr fe80::/10 udp sport 547 udp dport 546 counter accept[ \t]*)$',
    re.MULTILINE,
)
PUBLIC_SETS = {
    "tcp dport @public_tcp_ports",
    "tcp dport @temporary_public_tcp_ports",
    "udp dport @public_udp_ports",
    "udp dport @temporary_public_udp_ports",
}


def public_interface(text: str) -> str:
    if not text.startswith(MARKER):
        raise ValueError("持久防火墙规则不是 MoonSage 生成的文件")
    rules = list(PUBLIC_RULE.finditer(text))
    interfaces = {match["interface"] for match in rules}
    modes = {bool(match["legacy"]) for match in rules}
    if len(rules) != 4 or {rule["set"] for rule in rules} != PUBLIC_SETS or len(interfaces) != 1 or len(modes) != 1:
        raise ValueError("持久防火墙规则的公网接口绑定结构无效")
    interface = interfaces.pop()
    dhcp = [match["interface"] for match in DHCP6_RULE.finditer(text)]
    if dhcp != ([] if modes.pop() else [interface]):
        raise ValueError("持久防火墙规则的 DHCPv6 接口绑定结构无效")
    return interface


def main() -> None:
    source, *rewrite = sys.argv[1:]
    text = Path(source).read_text(encoding="utf-8")
    previous = public_interface(text)
    if rewrite:
        target, interface = rewrite
        if not re.fullmatch(INTERFACE, interface):
            raise ValueError("探测到的公网接口名无效")

        def replace(match: re.Match) -> str:
            return match["prefix"] + interface + match["suffix"]

        with Path(target).open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(DHCP6_RULE.sub(replace, PUBLIC_RULE.sub(replace, text)))
            stream.flush()
            os.fsync(stream.fileno())
    print(previous)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        raise SystemExit(str(error)) from error

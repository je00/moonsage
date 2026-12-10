#!/usr/bin/env python3
"""电脑上 Clash Verge「虚拟网卡模式」怎么设：只在这里写一份。

面板部署向导「开启虚拟网卡模式」那一步照它出说明，客户端档案照它下发、自动配置时由 App 写进
Clash Verge 自己的设置（docs/client/客户端设计.md 6.5、7.1）。改这里，两边一起跟上。
"""

from __future__ import annotations

import ipaddress


# mihomo 的 tun 写法：Clash Verge 的虚拟网卡对话框存进它自己 config.yaml 的就是这些键。
TUN_SETTINGS = {
    "stack": "mixed",
    "auto-route": True,
    "strict-route": True,
    "auto-detect-interface": True,
    "dns-hijack": ["any:53"],
    "mtu": 1500,
}
# 家里、公司常见的局域网段不进虚拟网卡；AWG 网段和 VPS 的公网地址另加（按这台 VPS 当时的值）。
LAN_EXCLUSIONS = ("192.168.0.0/16", "172.16.0.0/12")
# AWG 网段也排除（Z14，老板 11-17「照推荐办」）：内网的包任何时候都不经 mihomo，和订阅的 tun 段一致
# （docs/client/客户端设计.md 6.5，实测见 docs/client/实测/结果.md 的「Z8」一节）。
DEFAULT_AWG_NETWORK = "10.20.0.0/24"

# 界面上的叫法（Clash Verge Rev「首页 → 网络设置 → 虚拟网卡模式 ⚙」）。
STACK_LABELS = {"mixed": "Mixed", "gvisor": "gVisor", "system": "System"}
SWITCH_LABELS = {"auto-route": "全局路由", "strict-route": "严格路由", "auto-detect-interface": "自动选择出口"}
VPS_PLACEHOLDER = "VPS 公网 IP/32"


def _network(awg_network: str) -> str:
    return str(ipaddress.ip_network(awg_network, strict=False))


def profile_tun(vps_ipv4: str, awg_network: str) -> dict[str, object]:
    """档案里的 tun 段：开着，参数照上面，依次排除局域网、AWG 网段（AWG_SUBNET_CIDR）和 VPS 公网地址；
    取不到 VPS 地址就不写最后这一条。"""
    excludes = [*LAN_EXCLUSIONS, _network(awg_network)]
    if vps_ipv4:
        excludes.append(f"{ipaddress.IPv4Address(vps_ipv4)}/32")
    return {"enable": True, **{key: list(value) if isinstance(value, list) else value
                               for key, value in TUN_SETTINGS.items()},
            "route-exclude-address": excludes}


def wizard_tun(awg_network: str = DEFAULT_AWG_NETWORK) -> dict[str, object]:
    """用界面里的叫法显示当前 AWG 网段和虚拟网卡参数。"""
    return {
        "stack": STACK_LABELS[str(TUN_SETTINGS["stack"])],
        "switches": [label for key, label in SWITCH_LABELS.items() if TUN_SETTINGS[key] is True],
        "dns_hijack": list(TUN_SETTINGS["dns-hijack"]),
        "mtu": TUN_SETTINGS["mtu"],
        "excludes": [*LAN_EXCLUSIONS, _network(awg_network), VPS_PLACEHOLDER],
    }

"""把跨平台接入流程建模为稳定旅程，平台差异只存在于本模块。"""

from __future__ import annotations

from dataclasses import dataclass

from lib.server_kit_client_tun import DEFAULT_AWG_NETWORK, wizard_tun


@dataclass(frozen=True)
class PlatformGuide:
    platform: str
    tab: str
    eyebrow: str
    title: str
    description: str
    badge: str
    steps: tuple[dict[str, object], ...]


APP_CATALOG = {
    # MoonSage 自己的客户端：电脑装 App（自带 AWG 和代理），没桌面的 Linux、NAS 装客户端包；面板「下载客户端」页有带 sha256 的同一批包。
    "moonsage-app-windows": ("MoonSage App", "下载 Windows x64 安装程序 ↗", "https://github.com/je00/moonsage-app/releases/latest"),
    "moonsage-app-linux": ("MoonSage App", "选 amd64 或 arm64 的 .deb ↗", "https://github.com/je00/moonsage-app/releases/latest"),
    "moonsage-app-macos": ("MoonSage App", "Apple 芯片选 aarch64，Intel 选 x64 ↗", "https://github.com/je00/moonsage-app/releases/latest"),
    "moonsage-client": ("MoonSage 客户端", "没有桌面的 Linux、NAS ↗", "https://github.com/je00/moonsage/releases/latest"),
    # 第三方客户端：手工导入 AWG 配置和订阅时用。
    "awg-windows": ("AmneziaWG", "下载 Windows x64 版 ↗", "https://github.com/amnezia-vpn/amneziawg-windows-client/releases/latest"),
    "awg-linux": ("AmneziaWG", "综合脚本会自动安装 · 查看项目 ↗", "https://github.com/amnezia-vpn/amneziawg-linux-kernel-module"),
    "awg-macos": ("AmneziaWG", "从 Mac App Store 安装 ↗", "https://apps.apple.com/app/amneziawg/id6478942365"),
    "clash-windows": ("Clash Verge", "下载 Windows x64 正常版 ↗", "https://github.com/Clash-Verge-rev/clash-verge-rev/releases/latest"),
    "clash-linux": ("Clash Verge", "选择 DEB 或 RPM ↗", "https://github.com/Clash-Verge-rev/clash-verge-rev/releases/latest"),
    "clash-macos": ("Clash Verge", "选择 Intel 或 Apple 芯片版 ↗", "https://github.com/Clash-Verge-rev/clash-verge-rev/releases/latest"),
    "stash-macos": ("Stash（可选）", "已有用户可继续使用 ↗", "https://apps.apple.com/app/stash-rule-based-proxy/id1596063349?platform=mac"),
    "stash-ios": ("Stash", "从 App Store 安装 ↗", "https://apps.apple.com/app/stash-rule-based-proxy/id1596063349"),
    "flclash-android": ("FlClash", "多数手机选择 arm64-v8a APK ↗", "https://github.com/chen08209/FlClash/releases/latest"),
}


DESKTOP_PLATFORMS = ("windows", "linux", "macos")


def _apps(*keys: str) -> tuple[dict[str, str], ...]:
    return tuple(
        {"name": APP_CATALOG[key][0], "note": APP_CATALOG[key][1], "url": APP_CATALOG[key][2]}
        for key in keys
    )


def _manager_step(
    platform: str,
    role: str,
    *,
    apps: tuple[dict[str, str], ...] = (),
    vless: bool = False,
) -> dict[str, object]:
    node = role == "node"
    if platform == "linux" and node:
        text = (
            "先下载主/备两个入口配置和 Linux 综合脚本，放在同一目录。直接运行脚本进入菜单，"
            "选择“安装或更新 AWG，并导入双入口配置”；脚本会自动安装 AmneziaWG、导入配置并启用主入口。"
        )
    elif vless and node:
        text = "创建以本设备命名的 VLESS 节点，只授权确实需要访问的设备和端口。"
    elif node:
        text = "先安装本步骤的 AmneziaWG，再创建普通节点；下载主/备两个入口并全部导入，只开启主入口。"
    else:
        text = "先安装本步骤的代理客户端，再找到与本设备同名的订阅；从 URL 导入，手机也可以扫描二维码。"
    return {
        "role": role,
        "kind": "授权" if vless and node else "内网" if node else "订阅",
        "type": "manager",
        "title": "创建 VLESS 节点" if vless and node else "创建并导入 AWG 节点" if node else "安装并导入本机订阅",
        "text": text,
        "apps": apps,
        "manager_url": "network-nodes" if node else "network-subscriptions",
        "manager_anchor": "node-create" if node else "subscription-list",
        "button": "打开节点管理" if node else "领取订阅",
        "element_id": f"guide-{platform}-{role}",
        "linux_awg_setup": bool(platform == "linux" and node),
        "windows_awg_autostart": bool(platform == "windows" and node),
    }


def _ssh_step(platform: str) -> dict[str, object]:
    termux = platform == "android"
    return {
        "role": "ssh", "kind": "可选", "type": "ssh",
        "title": "SSH 管理（Termux，可选）" if termux else "SSH 管理（可选）",
        "text": (
            "仅供已安装 Termux 的设备使用。需另有 AWG 内网地址；VLESS 不提供入站 SSH。"
            if termux else
            "脚本可安装 SSH、调整端口和允许来源网段、管理公钥；关闭密码认证时会保留 5 分钟自动回滚。"
        ),
        "platform": platform,
        "download_label": {
            "windows": "下载 Windows SSH 脚本",
            "linux": "下载 Linux 综合脚本",
            "macos": "下载 macOS SSH 脚本",
            "android": "下载 Termux SSH 脚本",
        }[platform],
    }


# 电脑装 MoonSage App：装好、登记、批准，订阅和虚拟网卡由 App 的自动配置按面板配好；
# 第三方客户端的手工步骤收进「备选」，手机仍走订阅。
DESKTOP_ROLES = ("app", "approve", "verify", "manual", "ssh")
MANUAL_ROLES = ("node", "subscription", "tunnel")
MOBILE_ROLES = ("node", "subscription", "tunnel", "verify")

_APP_INSTALL = {
    "windows": "运行安装程序（SmartScreen 拦下时点「更多信息 → 仍要运行」），装的时候在提权弹框（UAC）里点「是」。",
    "linux": "用 sudo apt install ./MoonSage_<版本>_<架构>.deb 安装（Ubuntu 24.04、Debian 13 起）；第一次登记要输一次管理员密码，AmneziaWG 和 MoonSage 服务一起装好。",
    "macos": "拖进「应用程序」后先双击打开一次（会被拦下），再到「系统设置 → 隐私与安全性」点 MoonSage 那条的「仍要打开」；App 提示装 MoonSage 服务时照做，要输一次电脑密码。",
}


def _app_step(platform: str) -> dict[str, object]:
    apps = ("moonsage-app-linux", "moonsage-client") if platform == "linux" else (f"moonsage-app-{platform}",)
    text = (
        _APP_INSTALL[platform]
        + "打开 App，在「登记这台电脑」填「服务器配对地址」（域名或公网 IPv4，可带端口，如 203.0.113.5:8444），"
        "点「生成登记码」。钥匙在本机生成，私钥不离开这台电脑；登记码 5 分钟后作废，作废了在 App 里重新生成。"
    )
    if platform == "linux":
        text += "没有桌面的 Linux 装 MoonSage 客户端，运行 sudo moonsage enroll，终端里同样显示二维码和登记码。"
    return {
        "role": "app", "kind": "安装", "type": "text",
        "title": "安装 MoonSage App 并生成登记码",
        "text": text,
        "apps": _apps(*apps),
        "element_id": f"guide-{platform}-app",
    }


def _approve_step(platform: str) -> dict[str, object]:
    return {
        "role": "approve", "kind": "批准", "type": "manager",
        "title": "在面板批准这台电脑",
        "text": (
            "用已连内网的手机扫 App 上的二维码，或打开「批准新设备」贴登记码；预览里的公钥指纹要和 App 上显示的一样，再点批准。"
            "批准后 App 自动连上内网、加上本机订阅，并按面板配好虚拟网卡（App 的「自动配置」），不用手工导入。"
        ),
        "manager_url": "network-device-approve",
        "manager_anchor": "",
        "button": "打开批准新设备",
        "element_id": f"guide-{platform}-approve",
        "offline_note": True,
    }


def _desktop_verify_step() -> dict[str, object]:
    return {
        "role": "verify", "kind": "验证", "type": "text", "title": "确认接入成功",
        "text": (
            "App 显示「已连上内网」后，用 SSH 连接服务端的 AWG 地址，不要只用 Ping 判断。"
            "配置了代理时，App 会自动打开虚拟网卡（提示要装系统服务就点「安装」），再测试网页访问；只连内网的设备上网照旧走本机。"
        ),
    }


def _manual_step(platform: str, clash: dict[str, object]) -> dict[str, object]:
    awg = {"windows": "awg-windows", "linux": "awg-linux", "macos": "awg-macos"}[platform]
    proxies = ("clash-macos", "stash-macos") if platform == "macos" else (f"clash-{platform}",)
    return {
        "role": "manual", "kind": "备选", "type": "manual",
        "title": "不装 App：手工接入",
        "text": "装不了 MoonSage App，或想继续用 AmneziaWG、Clash Verge 时，照下面三步手工接入；装了 App 的跳过这一步。",
        "summary": "展开手工步骤：AmneziaWG + Clash Verge",
        "parts": (
            _manager_step(platform, "node", apps=_apps(awg)),
            _manager_step(platform, "subscription", apps=_apps(*proxies)),
            {**clash, "stash_note": platform == "macos"},
        ),
        "verify_text": "开启 AmneziaWG，用 SSH 连接服务端的 AWG 地址；配置了代理时，再开启 Clash Verge 虚拟网卡模式并测试网页访问。",
    }


def _desktop_guide(platform: str, tab: str, eyebrow: str, clash: dict[str, object]) -> PlatformGuide:
    return PlatformGuide(
        platform, tab, eyebrow, tab,
        "装 MoonSage App，批准后自动连上内网（AWG）和本机订阅，设备之间可以双向访问。", "AWG",
        (
            _app_step(platform),
            _approve_step(platform),
            _desktop_verify_step(),
            _manual_step(platform, clash),
            _ssh_step(platform),
        ),
    )


def build_deployment_journey(awg_network: str = DEFAULT_AWG_NETWORK) -> tuple[PlatformGuide, ...]:
    """返回顺序稳定、可由模板直接呈现的五平台接入旅程。"""
    clash = {
        "role": "tunnel", "kind": "代理", "type": "clash_tun",
        "title": "开启虚拟网卡模式",
        # 参数和客户端档案同一份（lib/server_kit_client_tun.py），页面只换成界面上的叫法。
        "tun": wizard_tun(awg_network),
    }
    guides = (
        _desktop_guide("windows", "Windows", "Windows 10 / 11", clash),
        _desktop_guide("linux", "Linux", "Debian / Ubuntu", clash),
        _desktop_guide("macos", "Mac", "macOS", clash),
        PlatformGuide("iphone", "iPhone", "iOS 16+", "iPhone", "Stash 通过 VLESS 访问明确授权的内网设备。", "VLESS", (
            _manager_step("iphone", "node", vless=True),
            _manager_step("iphone", "subscription", apps=_apps("stash-ios"), vless=True),
            {"role": "tunnel", "kind": "必做", "type": "stash_route", "title": "删除冲突的跳过路由"},
            {"role": "verify", "kind": "验证", "type": "text", "title": "确认授权生效", "text": "连接目标的 AWG 地址。已授权设备应能连接，未授权设备必须失败。"},
        )),
        PlatformGuide("android", "Android", "Android 7+", "Android", "FlClash 通过 VLESS 访问明确授权的内网设备。", "VLESS", (
            _manager_step("android", "node", vless=True),
            _manager_step("android", "subscription", apps=_apps("flclash-android"), vless=True),
            {"role": "tunnel", "kind": "导入", "type": "text", "title": "启用订阅", "text": "打开“FlClash → 配置 → 从 URL 导入”，粘贴链接并启用。"},
            {"role": "verify", "kind": "验证", "type": "text", "title": "确认授权生效", "text": "连接目标的 AWG 地址。已授权设备应能连接，未授权设备必须失败。"},
            _ssh_step("android"),
        )),
    )
    _validate_journey(guides)
    return guides


def _validate_journey(guides: tuple[PlatformGuide, ...]) -> None:
    for guide in guides:
        roles = tuple(str(step["role"]) for step in guide.steps)
        if guide.platform in DESKTOP_PLATFORMS:
            app = guide.steps[0]["apps"]
            manual = guide.steps[3]
            if roles != DESKTOP_ROLES or not app or app[0]["name"] != "MoonSage App":
                raise RuntimeError(f"{guide.platform} 电脑接入旅程要先装 MoonSage App")
            parts = manual["parts"]
            if tuple(part["role"] for part in parts) != MANUAL_ROLES or not all(part.get("apps") for part in parts[:2]):
                raise RuntimeError(f"{guide.platform} 手工接入缺少 AWG 或代理客户端")
            continue
        if roles[:4] != MOBILE_ROLES:
            raise RuntimeError(f"{guide.platform} 接入旅程顺序不完整")
        if not guide.steps[1].get("apps"):
            raise RuntimeError(f"{guide.platform} 的订阅步骤缺少客户端")

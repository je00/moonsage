#!/usr/bin/env python3
"""面板对外可见的文字统一成 MoonSage（方案页 3.1 最后一条）。

看三处：模板（web/templates）、面板 Python 模块里除文档字符串以外的字符串（web/dashboard
顶层除测试以外的 .py）、供下载脚本给人看的那几行（script_templates 里的输出语句、打到终端的
用法说明和抬头注释）。另看供下载的文件名和地址是 moonsage-*，以及面板和
server-kit-manager.sh 提示的主机命令写 moonsage-server …（跨块约定 C3）。

不改的内部名字（方案 3.1 兼容条）出现时照实写，由 INTERNAL_NAMES 放行；名单只收真实存在、
改了就会认不出旧状态的名字，每条写了为什么。
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "web" / "templates"
DASHBOARD = ROOT / "web" / "dashboard"
SCRIPT_TEMPLATES = DASHBOARD / "script_templates"
MANAGER = ROOT / "server-kit-manager.sh"

BRAND = re.compile(r"server[-_ ]?kit", re.IGNORECASE)

# 放行的内部名字：品牌字样只有整个落在其中一条匹配里才算照实写。
INTERNAL_NAMES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("环境变量和下载脚本的载荷分隔标记，运行时读的名字，方案 3.1 不改 SERVER_KIT_*",
     re.compile(r"SERVER_KIT_[A-Z0-9_]+")),
    ("服务端配置、程序、状态、日志、运行目录，方案 3.1 兼容条不改",
     re.compile(r"/(?:etc|opt|run|var/lib|var/log)/server-kit[\w./-]*")),
    ("服务端 systemd 单元名，方案 3.1 兼容条不改",
     re.compile(r"server-kit-[a-z0-9-]+(?:@[\w-]*)?\.(?:service|socket|timer|path)")),
    ("macOS 节点上旧版本装下的锁和 pid 文件，脚本要认得已经在跑的那份",
     re.compile(r"/var/run/server-kit-sshd?\.(?:pid|lock)")),
    ("写进节点 sshd 配置的标记行，旧版本和 Windows 脚本靠它认自己的配置块",
     re.compile(r"# 由 server-kit 管理：")),
    ("会话标识哈希的固定前缀，改了正在进行的高风险安全事务就对不上会话",
     re.compile(r"server-kit-security:")),
    ("下载脚本内部的 PowerShell 函数名（动词-ServerKit名词），只被调用、不打印",
     re.compile(r"\b[A-Z][a-z]+-ServerKit[A-Za-z0-9]+\b")),
    ("仓库源文件路径（服务登记表），面板照实指给要加组件的人，文件名不归这步改",
     re.compile(r"lib/server_kit_[a-z_]+\.py")),
)

# 方案 3.1 和跨块约定 C3 里的旧入口：面板和提示一律写 moonsage-server。
OLD_ENTRY = re.compile(
    r"server-kit-manager\.sh|install-server-kit\.sh|amneziawg-setup\.sh"
    r"|debian_(?:security|firewall|file|vless|mosh)_manager\.sh"
    r"|(?<![\w/.-])server-kit(?=\s+(?:preflight|init|update-web|update|status|recovery"
    r"|service|tasks?|approve)\b)"
)
MOONSAGE_SERVER = re.compile(r"moonsage-server\s+([a-z][\w-]*)")
MOONSAGE_SERVER_SUBCOMMANDS = frozenset({
    "preflight", "init", "status", "recovery", "service", "task", "tasks", "approve", "update",
    "ssh", "firewall", "awg", "files", "xray", "mosh", "manager",
})

# 下载脚本里给人看的行：输出语句、读输入的提示、抛出的错误。
SCRIPT_DISPLAY = re.compile(
    r"\becho\b|\bprintf\b|\bread\s+-r\s+-p\b|Write-(?:Host|Warning|Error|Output)\b|\bthrow\b|Read-Host\b"
)
# 不带重定向的 cat <<EOF：正文直接打到终端（用法说明）；带 > 的是写文件，不算。
PRINTED_HEREDOC = re.compile(r"^\s*cat\s+<<-?\s*['\"]?(\w+)['\"]?\s*$")
DOWNLOAD_FILENAMES = {
    "windows": "moonsage-ssh.cmd",
    "linux": "moonsage-node-linux.sh",
    "macos": "moonsage-ssh.sh",
    "android": "moonsage-ssh.sh",
}
TEMPLATE_COMMENT = re.compile(r"\{#.*?#\}|\{%\s*comment\s*%\}.*?\{%\s*endcomment\s*%\}", re.DOTALL)


def brand_leaks(text: str) -> list[str]:
    """返回 text 里没被内部名字放行的品牌字样，各带一点上下文。"""

    allowed = [m.span() for _, pattern in INTERNAL_NAMES for m in pattern.finditer(text)]
    leaks = []
    for match in BRAND.finditer(text):
        start, end = match.span()
        if not any(a <= start and end <= b for a, b in allowed):
            leaks.append(text[max(0, start - 30):end + 30].replace("\n", " "))
    return leaks


def panel_texts() -> list[tuple[str, str]]:
    """面板对外可见的文字，按 (位置, 文字) 列出。"""

    return template_texts() + module_strings() + script_display_lines()


def template_texts() -> list[tuple[str, str]]:
    texts = []
    for path in sorted(TEMPLATES.rglob("*")):
        if path.is_file():
            text = TEMPLATE_COMMENT.sub("", path.read_text(encoding="utf-8"))
            for number, line in enumerate(text.splitlines(), 1):
                texts.append((f"{path.relative_to(ROOT)}:{number}", line))
    return texts


def dashboard_modules() -> list[Path]:
    """面板 Python 模块：测试、迁移、manage 命令不给浏览器看，不收。"""

    return [
        path for path in sorted(DASHBOARD.glob("*.py"))
        if not path.name.startswith("test") and path.name != "tests.py"
    ]


def module_strings() -> list[tuple[str, str]]:
    texts = []
    for path in dashboard_modules():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        docstrings = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
                texts.append((f"{path.relative_to(ROOT)}:{node.lineno}", node.value))
    return texts


def script_display_lines() -> list[tuple[str, str]]:
    """供下载脚本的抬头注释（打开文件第一眼看到的）、输出给人看的行和打到终端的用法说明。"""

    texts = []
    for path in sorted(SCRIPT_TEMPLATES.iterdir()):
        lines = path.read_text(encoding="utf-8-sig").splitlines()
        header = next(
            (n for n, line in enumerate(lines[:3], 1) if line.startswith("#") and not line.startswith("#!")),
            None,
        )
        heredoc_end = None
        for number, line in enumerate(lines, 1):
            if heredoc_end is not None:
                if line.strip() == heredoc_end:
                    heredoc_end = None
                else:
                    texts.append((f"{path.relative_to(ROOT)}:{number}", line))
                continue
            printed = PRINTED_HEREDOC.match(line)
            if printed:
                heredoc_end = printed.group(1)
            elif number == header or (not line.lstrip().startswith("#") and SCRIPT_DISPLAY.search(line)):
                texts.append((f"{path.relative_to(ROOT)}:{number}", line))
    return texts


def manager_prompt_lines() -> list[tuple[str, str]]:
    """server-kit-manager.sh 除注释以外的行；带路径前缀的是真去执行的脚本，不算提示。"""

    texts = []
    for number, line in enumerate(MANAGER.read_text(encoding="utf-8").splitlines(), 1):
        if not line.lstrip().startswith("#"):
            texts.append((f"server-kit-manager.sh:{number}", line))
    return texts


def old_entries(text: str, *, allow_paths: bool = False) -> list[str]:
    found = []
    for match in OLD_ENTRY.finditer(text):
        if allow_paths and match.start() > 0 and text[match.start() - 1] == "/":
            continue
        found.append(match.group(0))
    return found


def report(rows: list[tuple[str, object]]) -> str:
    return f"共 {len(rows)} 处：\n" + "\n".join(f"  {where}: {what}" for where, what in rows)


class ScannerTests(unittest.TestCase):
    """先核扫描本身：内部名字放得过，给人看的品牌和旧入口拦得住。"""

    def test_internal_names_pass_and_brand_is_caught(self) -> None:
        for text in (
            "journalctl -u server-kit-agent.service -n 50",
            "systemctl status server-kit-agent.socket",
            "/etc/server-kit/wstunnel.d/tls.crt",
            "/var/log/server-kit/management-actions.jsonl",
            "/var/lib/server-kit-web",
            "SERVER_KIT_NETWORK_WRITES=1 moonsage-server manager network node cleanup x",
            "echo '# 由 server-kit 管理：只监听允许网段对应的本机地址'",
            "PidFile /var/run/server-kit-sshd.pid",
        ):
            with self.subTest(text=text):
                self.assertEqual(brand_leaks(text), [])
        for text in (
            "由 server-kit init 完成",
            "Server Kit 管理网站",
            "ServerKit",
            "sudo bash ./server-kit-node-linux.sh",
            "/usr/local/bin/server-kit",
            "server-kit-agent.service.d 之外的 server-kit 字样",
            "已移除 server-kit 管理的 Linux AWG 配置",
            "# server-kit macOS SSH 综合管理器",
            "Invoke-ServerKitAction 之外 server-kit 的提示",
            "lib/server_kit_services.py 和 server_kit_web",
        ):
            with self.subTest(text=text):
                self.assertTrue(brand_leaks(text))

    def test_old_entries_are_caught(self) -> None:
        for text in (
            "server-kit-manager.sh network frontdoor status --json",
            "由 server-kit init 完成",
            "运行 server-kit recovery",
            "bash debian_firewall_manager.sh apply --yes",
            "amneziawg-setup.sh clear-connections",
        ):
            with self.subTest(text=text):
                self.assertTrue(old_entries(text))
        self.assertEqual(old_entries('X="${SCRIPT_DIR}/debian_vless_manager.sh"', allow_paths=True), [])
        self.assertEqual(old_entries("journalctl -u server-kit-agent.service"), [])
        self.assertEqual(old_entries("moonsage-server manager network frontdoor status --json"), [])
        subcommands = [m.group(1) for m in MOONSAGE_SERVER.finditer(
            "sudo moonsage-server update；moonsage-server update-web；moonsage-server firewall apply --yes")]
        self.assertEqual([s for s in subcommands if s not in MOONSAGE_SERVER_SUBCOMMANDS], ["update-web"])

    def test_scan_reaches_known_places(self) -> None:
        """扫描范围真的覆盖了模板、视图字符串、下载脚本的输出行和抬头。"""

        where = {location.split(":")[0] for location, _ in panel_texts()}
        for expected in (
            "web/templates/dashboard/deployment_wizard.html",
            "web/templates/dashboard/node_deployment_guide.html",
            "web/dashboard/wstunnel_views.py",
            "web/dashboard/ssh_scripts.py",
            "web/dashboard/urls.py",
        ):
            self.assertIn(expected, where)
        usage = [text for location, text in panel_texts() if "awg-linux" in location and "awg-remove --yes" in text]
        self.assertTrue(usage, "下载脚本打到终端的用法说明没扫到")
        self.assertGreaterEqual(sum(1 for w in where if w.startswith("web/dashboard/script_templates/")), 5)


class PanelBrandTests(unittest.TestCase):
    def test_panel_text_has_no_server_kit_brand(self) -> None:
        rows = [(where, leak) for where, text in panel_texts() for leak in brand_leaks(text)]
        self.assertEqual(rows, [], "面板对外可见文字里还有 server-kit 品牌字样，" + report(rows))

    def test_panel_commands_use_moonsage_server(self) -> None:
        rows = [(where, entry) for where, text in panel_texts() for entry in old_entries(text)]
        self.assertEqual(rows, [], "面板提示在主机上运行的命令要写 moonsage-server …，" + report(rows))

    def test_moonsage_server_subcommands_exist(self) -> None:
        rows = [
            (where, match.group(0))
            for where, text in panel_texts() + manager_prompt_lines()
            for match in MOONSAGE_SERVER.finditer(text)
            if match.group(1) not in MOONSAGE_SERVER_SUBCOMMANDS
        ]
        self.assertEqual(rows, [], "moonsage-server 后面跟了约定 C3 里没有的子命令，" + report(rows))

    def test_manager_prompts_use_moonsage_server(self) -> None:
        rows = [
            (where, entry)
            for where, text in manager_prompt_lines()
            for entry in old_entries(text, allow_paths=True)
        ]
        self.assertEqual(rows, [], "server-kit-manager.sh 的提示和帮助里还写旧入口名，" + report(rows))


class DownloadNameTests(unittest.TestCase):
    def test_download_filenames_are_moonsage(self) -> None:
        from web.dashboard.ssh_scripts import ADAPTERS, SshScriptBundle

        bundle = SshScriptBundle(SCRIPT_TEMPLATES)
        for platform, expected in DOWNLOAD_FILENAMES.items():
            with self.subTest(platform=platform):
                self.assertEqual(ADAPTERS[platform].filename, expected)
                self.assertEqual(bundle.download(platform).filename, expected)

    def test_script_template_files_are_moonsage(self) -> None:
        names = sorted(path.name for path in SCRIPT_TEMPLATES.iterdir())
        self.assertTrue(names)
        self.assertEqual([name for name in names if not name.startswith("moonsage-")], [])

    def test_linux_download_url_is_moonsage(self) -> None:
        tree = ast.parse((DASHBOARD / "urls.py").read_text(encoding="utf-8"))
        routes = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "path":
                name = next((k.value.value for k in node.keywords if k.arg == "name"), None)
                if name and node.args and isinstance(node.args[0], ast.Constant):
                    routes[name] = node.args[0].value
        self.assertTrue(routes["linux-node-script-download"].endswith("/moonsage-node-linux.sh"))
        leaks = [route for route in routes.values() if BRAND.search(route)]
        self.assertEqual(leaks, [], "下载地址里还有 server-kit")


if __name__ == "__main__":
    unittest.main()

"""验证系统 Python 的私有依赖目录。

Ubuntu 22.04/24.04、Debian 12 自带的 ruamel.yaml 是 0.17，往带合并键的映射里插键会展开继承来的键、挪注释，订阅排版
和生产（Debian 13，0.18.10）不一样。改法：按 management/pydeps.lock 装一份 0.18.10 到 /opt/server-kit/pydeps（装法归
server-kit），用 ruamel 的代码在 `import ruamel` 之前先导入 lib/server_kit_pydeps.py，它只做一件事：目录在就插到
sys.path 最前。目录不在时什么也不做，退回系统自带的那份。
"""

from __future__ import annotations

import ast
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

# 方案点名的五个模块和 debian_file_manager.sh 的内嵌 Python；新加用 ruamel 的地方，要么加进来、要么先导入它。
RUAMEL_MODULES = (
    "lib/clash_bundle.py", "lib/clash_airport_projection.py", "lib/server_kit_mid_identity.py",
    "lib/server_kit_proxy_resources.py", "lib/stash_bootstrap.py",
)
RUAMEL_SHELL = ("debian_file_manager.sh",)
RUAMEL_IMPORT = re.compile(r"^\s*(?:from|import)\s+ruamel\b", re.MULTILINE)
PYDEPS_IMPORT = re.compile(r"^\s*(?:import\s+server_kit_pydeps\b|from\s+(?:\.|lib)\s+import\s+server_kit_pydeps\b"
                           r"|import\s+lib\.server_kit_pydeps\b)", re.MULTILINE)
HEREDOC = re.compile(r"<<'PYTHON'\n(.*?)\nPYTHON\n", re.DOTALL)


def _imports_ruamel(node: ast.AST) -> bool:
    if isinstance(node, ast.Import):
        return any(alias.name.split(".")[0] == "ruamel" for alias in node.names)
    return isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "ruamel" and node.level == 0


def _imports_pydeps(node: ast.AST) -> bool:
    if isinstance(node, ast.Import):
        return any(alias.name in {"server_kit_pydeps", "lib.server_kit_pydeps"} for alias in node.names)
    return isinstance(node, ast.ImportFrom) and node.module in {None, "lib"} and \
        any(alias.name == "server_kit_pydeps" for alias in node.names)


def _module_level(tree: ast.Module):
    """模块顶层的语句，连 try/except 里的（`from . import x` 失败退回 `import x` 的写法）。"""
    for node in tree.body:
        yield node
        if isinstance(node, ast.Try):
            for inner in [*node.body, *(stmt for handler in node.handlers for stmt in handler.body)]:
                yield inner


class ActivateTests(unittest.TestCase):
    def setUp(self):
        from lib import server_kit_pydeps
        self.pydeps = server_kit_pydeps
        saved = list(sys.path)
        self.addCleanup(lambda: sys.path.__setitem__(slice(None), saved))
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_default_directory_is_the_switched_symlink(self):
        self.assertEqual(self.pydeps.PYDEPS_DIR, Path("/opt/server-kit/pydeps"))

    def test_existing_directory_goes_first_once(self):
        self.assertTrue(self.pydeps.activate(self.root))
        self.assertEqual(sys.path[0], str(self.root))
        self.pydeps.activate(self.root)
        self.assertEqual(sys.path.count(str(self.root)), 1)
        self.assertEqual(sys.path[0], str(self.root))

    def test_missing_directory_changes_nothing(self):
        before = list(sys.path)
        self.assertFalse(self.pydeps.activate(self.root / "missing"))
        self.assertEqual(sys.path, before)

    def test_private_copy_shadows_the_system_package(self):
        # 另起进程：导入过的 ruamel 不会因为改了 sys.path 换掉，只能在干净的进程里核「先导入它、再 import ruamel」。
        package = self.root / "ruamel" / "yaml"
        package.mkdir(parents=True)
        (package.parent / "__init__.py").write_text("", encoding="utf-8")
        (package / "__init__.py").write_text("PRIVATE = True\n", encoding="utf-8")
        code = (
            "import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]);"
            "import server_kit_pydeps; server_kit_pydeps.activate(Path(sys.argv[2]));"
            "import ruamel.yaml; print(getattr(ruamel.yaml, 'PRIVATE', False))"
        )
        completed = subprocess.run([sys.executable, "-I", "-c", code, str(REPO / "lib"), str(self.root)],
                                   capture_output=True, text=True, check=False)
        self.assertEqual((completed.returncode, completed.stdout.strip()), (0, "True"), completed.stderr)


class ImportOrderTests(unittest.TestCase):
    def test_modules_activate_pydeps_before_any_ruamel_import(self):
        for relative in RUAMEL_MODULES:
            with self.subTest(module=relative):
                tree = ast.parse((REPO / relative).read_text(encoding="utf-8"))
                ruamel_lines = [node.lineno for node in ast.walk(tree) if _imports_ruamel(node)]
                self.assertTrue(ruamel_lines, "这个模块不再用 ruamel：从清单里拿掉")
                pydeps_lines = [node.lineno for node in _module_level(tree) if _imports_pydeps(node)]
                self.assertTrue(pydeps_lines, "模块顶层没有导入 server_kit_pydeps")
                self.assertLess(min(pydeps_lines), min(ruamel_lines))

    def test_inline_python_in_shell_activates_pydeps_first(self):
        for relative in RUAMEL_SHELL:
            bodies = [body for body in HEREDOC.findall((REPO / relative).read_text(encoding="utf-8"))
                      if RUAMEL_IMPORT.search(body)]
            self.assertEqual(len(bodies), 2, f"{relative} 里导入 ruamel 的内嵌 Python 段数变了，核一遍")
            for index, body in enumerate(bodies):
                with self.subTest(script=relative, block=index):
                    pydeps = PYDEPS_IMPORT.search(body)
                    self.assertIsNotNone(pydeps, "内嵌 Python 没有导入 server_kit_pydeps")
                    self.assertLess(pydeps.start(), RUAMEL_IMPORT.search(body).start())

    def test_no_other_runtime_code_imports_ruamel(self):
        listed = subprocess.run(["git", "ls-files", "-z"], cwd=REPO, capture_output=True, text=True, check=True)
        users = set()
        for name in listed.stdout.split("\0"):
            if not name or name.startswith(("tests/", "docs/", "tools/", "client/", "web/dashboard/test")):
                continue
            path = REPO / name
            if path.suffix not in {".py", ".sh", ""} or not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if RUAMEL_IMPORT.search(text):
                users.add(name)
        # 安装器先将暂存目录放到 sys.path 开头，再验证其中的 wheel。
        self.assertEqual(users, set(RUAMEL_MODULES) | set(RUAMEL_SHELL) | {"lib/server_kit_install_pydeps.sh"})


if __name__ == "__main__":
    unittest.main()

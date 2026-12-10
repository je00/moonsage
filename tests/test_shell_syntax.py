"""所有 bash 脚本（*.sh 及 bash shebang 入口）必须通过 `bash -n` 语法检查。"""

import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "node_modules", "web-venv", ".venv"}


def bash_scripts() -> list[Path]:
    found: list[Path] = []
    for path in sorted(REPO.rglob("*")):
        if not path.is_file() or SKIP_DIRS.intersection(path.relative_to(REPO).parts):
            continue
        try:
            with path.open("rb") as handle:
                first = handle.readline(200)
        except OSError:
            continue
        if first.startswith(b"#!"):
            if b"bash" in first or (first.rstrip().endswith(b"/sh") and path.suffix == ".sh"):
                found.append(path)
        elif path.suffix == ".sh":
            found.append(path)
    return found


class ShellSyntaxTest(unittest.TestCase):
    def test_entrypoints_present(self) -> None:
        names = {path.relative_to(REPO).as_posix() for path in bash_scripts()}
        for required in ("server-kit-manager.sh", "server-kit", "debian_firewall_manager.sh"):
            self.assertIn(required, names)

    def test_bash_n(self) -> None:
        failures = []
        for path in bash_scripts():
            result = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
            if result.returncode != 0:
                failures.append(f"{path.relative_to(REPO)}: {result.stderr.strip()}")
        self.assertEqual(failures, [], "\n".join(failures))


if __name__ == "__main__":
    unittest.main()

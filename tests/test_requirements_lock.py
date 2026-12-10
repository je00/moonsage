"""验证服务端依赖锁覆盖支持的 Python 版本和架构。

支持的四种系统用四个版本的 Python（Ubuntu 22.04 是 3.10、Debian 12 是 3.11、Ubuntu 24.04 是 3.12、Debian 13 是 3.13），
两种架构（amd64 = x86_64、arm64 = aarch64）。`pip install --require-hashes --only-binary=:all:` 在每一格都得找得到
一个哈希对得上的 wheel，缺一格那格的机器就装不上（现有锁只给 cffi 锁了 cp313 的两个哈希，Debian 12 上就装不上）。

锁文件里每个 `--hash` 都要在它上面的注释表里写明是哪个文件：

    # wheel: cffi-2.0.0-cp310-cp310-manylinux2014_x86_64.manylinux_2_17_x86_64.whl sha256:<64 位十六进制>

这道检查不联网：照注释表里的 wheel 文件名判断每个哈希管哪几格，再核 `--hash` 和注释表一一对上。
升级锁的办法见 docs/testing.md「服务端 Python 依赖锁」。
"""

from __future__ import annotations

import re
import unittest
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
WEB_LOCK = REPO / "web/requirements.lock"
PYDEPS_LOCK = REPO / "management/pydeps.lock"

PYTHON_MINORS = (10, 11, 12, 13)
ARCHES = ("x86_64", "aarch64")
CELLS = tuple((minor, arch) for minor in PYTHON_MINORS for arch in ARCHES)
# 四种系统里最老的 glibc：Ubuntu 22.04 的 2.35。标签要求更新 glibc 的 manylinux wheel 在它上面装不上。
MIN_GLIBC = (2, 35)
# 照各包在 PyPI 上登记的依赖（requires_dist）：asgiref 3.12.1、uvicorn 0.52.1 在 Python 3.11 以前要 typing_extensions。
# 升级这些包时照新版本的依赖核一遍这张表。
CONDITIONAL_REQUIREMENTS = {minor: {"typing-extensions"} for minor in PYTHON_MINORS if minor < 11}

WHEEL_COMMENT = re.compile(r"#\s*wheel:\s*(?P<file>\S+)\s+sha256:(?P<digest>[0-9a-f]{64})\s*$")
REQUIREMENT = re.compile(r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)==(?P<version>[A-Za-z0-9.+!-]+)\s*(?:;\s*(?P<marker>[^-]*?))?\s*(?P<options>(?:--hash=\S+\s*)*)$")
HASH_OPTION = re.compile(r"--hash=sha256:(?P<digest>[0-9a-f]{64})")
MARKER_CLAUSE = re.compile(r'^(?P<var>[a-z_]+)\s*(?P<op>==|!=|<=|>=|<|>)\s*"(?P<value>[^"]*)"$')


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class Requirement:
    name: str
    version: str
    marker: str
    hashes: list[str] = field(default_factory=list)


@dataclass
class Lock:
    requirements: list[Requirement]
    wheels: dict[str, str]          # sha256 → 文件名
    problems: list[str]


def parse_lock(text: str) -> Lock:
    requirements: list[Requirement] = []
    wheels: dict[str, str] = {}
    problems: list[str] = []
    logical, pending = [], ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("#"):
            if pending:
                problems.append(f"续行中间夹了注释（pip 会把后面的哈希当注释丢掉）：{stripped}")
            match = WHEEL_COMMENT.fullmatch(stripped)
            if match:
                if match["digest"] in wheels:
                    problems.append(f"注释表里哈希重复：{match['digest']}")
                wheels[match["digest"]] = match["file"]
            elif stripped.startswith("# wheel"):
                problems.append(f"认不出的 wheel 注释：{stripped}")
            continue
        if stripped.endswith("\\"):
            pending += stripped[:-1] + " "
            continue
        line = (pending + stripped).strip()
        pending = ""
        if line:
            logical.append(line)
    if pending:
        logical.append(pending.strip())
    for line in logical:
        match = REQUIREMENT.fullmatch(line)
        if not match:
            problems.append(f"认不出的锁行（要求 名字==版本 [; 条件] --hash=sha256:…）：{line}")
            continue
        hashes = HASH_OPTION.findall(match["options"])
        requirements.append(Requirement(match["name"], match["version"], (match["marker"] or "").strip(), hashes))
    return Lock(requirements, wheels, problems)


def marker_applies(marker: str, minor: int, arch: str) -> bool:
    """支持的 Linux 机器上这个条件成不成立。只认锁里会出现的几种写法（and 连起来的单个比较），别的报错。"""
    if not marker:
        return True
    environment = {
        "python_version": f"3.{minor}", "sys_platform": "linux", "platform_system": "Linux",
        "platform_machine": arch, "implementation_name": "cpython", "platform_python_implementation": "CPython",
        "os_name": "posix",
    }
    result = True
    for clause in re.split(r"\s+and\s+", marker.strip()):
        match = MARKER_CLAUSE.fullmatch(clause.strip())
        if not match or match["var"] not in environment:
            raise ValueError(f"认不出的条件写法（扩这道检查再用）：{marker}")
        left, op, right = environment[match["var"]], match["op"], match["value"]
        if match["var"] == "python_version":
            left_key = tuple(int(part) for part in left.split("."))
            right_key = tuple(int(part) for part in right.split("."))
        elif op in {"==", "!="}:
            left_key, right_key = left, right
        else:
            raise ValueError(f"字符串条件只认 == 和 !=：{marker}")
        result = result and {
            "==": left_key == right_key, "!=": left_key != right_key, "<": left_key < right_key,
            "<=": left_key <= right_key, ">": left_key > right_key, ">=": left_key >= right_key,
        }[op]
    return result


def _platform_ok(platform: str, arch: str) -> bool:
    if platform == "any":
        return True
    legacy = {"manylinux1": (2, 5), "manylinux2010": (2, 12), "manylinux2014": (2, 17)}
    match = re.fullmatch(r"(manylinux1|manylinux2010|manylinux2014|manylinux_(\d+)_(\d+))_(\w+)", platform)
    if not match or match.group(4) != arch:
        return False
    glibc = legacy.get(match.group(1)) or (int(match.group(2)), int(match.group(3)))
    return glibc <= MIN_GLIBC


def _python_ok(python_tag: str, abi: str, minor: int) -> bool:
    if abi == "none":
        return python_tag in {"py3", f"py3{minor}", f"cp3{minor}"}
    if abi == f"cp3{minor}":
        return python_tag == f"cp3{minor}"
    if abi == "abi3":
        match = re.fullmatch(r"cp3(\d+)", python_tag)
        return bool(match) and int(match.group(1)) <= minor
    return False


def wheel_covers(filename: str, minor: int, arch: str) -> bool:
    if not filename.endswith(".whl"):
        return False
    parts = filename[:-4].split("-")
    if len(parts) not in (5, 6):
        return False
    python_tags, abis, platforms = parts[-3].split("."), parts[-2].split("."), parts[-1].split(".")
    return any(_python_ok(py, abi, minor) for py in python_tags for abi in abis) and \
        any(_platform_ok(platform, arch) for platform in platforms)


def wheel_name_version(filename: str) -> tuple[str, str]:
    parts = filename.removesuffix(".whl").split("-")
    return normalize(parts[0]), parts[1] if len(parts) > 1 else ""


def lock_problems(text: str, *, web_dependencies: bool = True) -> list[str]:
    lock = parse_lock(text)
    problems = list(lock.problems)
    names = [normalize(item.name) for item in lock.requirements]
    for duplicate in sorted({name for name in names if names.count(name) > 1}):
        problems.append(f"{duplicate} 锁了不止一次")
    explained: set[str] = set()
    for requirement in lock.requirements:
        name = normalize(requirement.name)
        if not requirement.hashes:
            problems.append(f"{name} 没有哈希")
        for digest in requirement.hashes:
            filename = lock.wheels.get(digest)
            if filename is None:
                problems.append(f"{name} 的哈希 {digest[:12]}… 在注释表里没有写是哪个文件")
                continue
            explained.add(digest)
            if not filename.endswith(".whl"):
                problems.append(f"{name} 锁了源码包（只许 wheel）：{filename}")
            elif wheel_name_version(filename) != (name, requirement.version):
                problems.append(f"{name}=={requirement.version} 的哈希对的是别的包或版本：{filename}")
        for digest, filename in lock.wheels.items():
            if wheel_name_version(filename) == (name, requirement.version) and digest not in requirement.hashes:
                problems.append(f"{name} 少了 --hash：注释表里有 {filename}")
        for minor, arch in CELLS:
            try:
                applies = marker_applies(requirement.marker, minor, arch)
            except ValueError as error:
                problems.append(str(error))
                break
            if applies and not any(wheel_covers(lock.wheels.get(digest, ""), minor, arch)
                                   for digest in requirement.hashes):
                problems.append(f"{name} 在 cp3{minor} {arch} 上没有可装的 wheel 哈希")
    for digest, filename in sorted(lock.wheels.items(), key=lambda item: item[1]):
        if digest not in explained and not any(wheel_name_version(filename) == (normalize(r.name), r.version)
                                               for r in lock.requirements):
            problems.append(f"注释表里的 {filename} 没有对应的锁行")
    for minor, required in (CONDITIONAL_REQUIREMENTS.items() if web_dependencies else ()):
        for arch in ARCHES:
            present = {normalize(r.name) for r in lock.requirements if _safe_applies(r.marker, minor, arch)}
            for missing in sorted(required - present):
                problems.append(f"cp3{minor} {arch} 缺条件依赖 {missing}")
    return problems


def _safe_applies(marker: str, minor: int, arch: str) -> bool:
    try:
        return marker_applies(marker, minor, arch)
    except ValueError:
        return False


def without_line(text: str, needle: str) -> str:
    """删掉一个 --hash 续行，保持续行接得上（删的是最后一个哈希时把上一行的反斜杠去掉）。"""
    lines = text.splitlines()
    index = next(i for i, line in enumerate(lines) if needle in line and line.strip().startswith("--hash"))
    removed = lines.pop(index)
    if not removed.rstrip().endswith("\\"):
        lines[index - 1] = lines[index - 1].rstrip().removesuffix("\\").rstrip()
    return "\n".join(lines) + "\n"


def _wheel(filename: str, digest: str) -> str:
    return f"# wheel: {filename} sha256:{digest}\n"


CFFI_TAGS = {
    (minor, arch): f"cffi-2.0.0-cp3{minor}-cp3{minor}-manylinux2014_{arch}.manylinux_2_17_{arch}.whl"
    for minor in PYTHON_MINORS for arch in ARCHES
}


def _synthetic(cells=CELLS, *, extra: str = "", typing: bool = True) -> str:
    text, hashes = "", []
    for index, cell in enumerate(cells):
        digest = f"{index + 1:064x}"
        text += _wheel(CFFI_TAGS[cell], digest)
        hashes.append(digest)
    text += "cffi==2.0.0 \\\n" + " \\\n".join(f"    --hash=sha256:{digest}" for digest in hashes) + "\n"
    if typing:
        digest = "e" * 64
        text += _wheel("typing_extensions-4.16.0-py3-none-any.whl", digest)
        text += f'typing_extensions==4.16.0; python_version < "3.11" \\\n    --hash=sha256:{digest}\n'
    return text + extra


class CheckerSelfTests(unittest.TestCase):
    """先确认这道检查自己判得对：拿造出来的锁核，不依赖仓库里的锁。"""

    def test_a_full_matrix_passes(self):
        self.assertEqual(lock_problems(_synthetic()), [])

    def test_a_missing_cell_names_that_cell(self):
        problems = lock_problems(_synthetic(cells=[cell for cell in CELLS if cell != (11, "x86_64")]))
        self.assertTrue(any("cp311 x86_64" in problem for problem in problems), problems)

    def test_sdist_and_unexplained_hashes_are_rejected(self):
        sdist = _wheel("argon2_cffi_bindings-25.1.0.tar.gz", "f" * 64) + \
            f"argon2-cffi-bindings==25.1.0 \\\n    --hash=sha256:{'f' * 64}\n"
        self.assertTrue(any("源码包" in problem for problem in lock_problems(_synthetic(extra=sdist))))
        loose = f"h11==0.16.0 \\\n    --hash=sha256:{'d' * 64}\n"
        self.assertTrue(any("没有写是哪个文件" in problem for problem in lock_problems(_synthetic(extra=loose))))

    def test_musllinux_and_too_new_glibc_do_not_count(self):
        self.assertFalse(wheel_covers("cffi-2.0.0-cp310-cp310-musllinux_1_2_x86_64.whl", 10, "x86_64"))
        self.assertFalse(wheel_covers("x-1-cp310-cp310-manylinux_2_38_x86_64.whl", 10, "x86_64"))
        self.assertTrue(wheel_covers(
            "argon2_cffi_bindings-25.1.0-cp39-abi3-manylinux_2_26_aarch64.manylinux_2_28_aarch64.whl", 13, "aarch64"))
        self.assertFalse(wheel_covers(
            "argon2_cffi_bindings-25.1.0-cp39-abi3-manylinux_2_26_aarch64.manylinux_2_28_aarch64.whl", 13, "x86_64"))
        self.assertTrue(wheel_covers("ruamel.yaml-0.18.10-py3-none-any.whl", 10, "aarch64"))

    def test_python_310_needs_typing_extensions(self):
        problems = lock_problems(_synthetic(typing=False))
        self.assertTrue(any("cp310" in problem and "typing-extensions" in problem for problem in problems), problems)

    def test_windows_only_packages_need_no_linux_cell(self):
        windows = _wheel("colorama-0.4.6-py2.py3-none-any.whl", "c" * 64) + \
            f'colorama==0.4.6; platform_system == "Windows" \\\n    --hash=sha256:{"c" * 64}\n'
        self.assertEqual(lock_problems(_synthetic(extra=windows)), [])

    def test_a_hash_dropped_from_the_requirement_is_caught(self):
        text = _synthetic()
        self.assertTrue(lock_problems(without_line(text, f"{3:064x}")))


class WebLockTests(unittest.TestCase):
    def setUp(self):
        self.text = WEB_LOCK.read_text(encoding="utf-8")

    def test_every_supported_python_and_arch_has_a_wheel_hash(self):
        self.assertEqual(lock_problems(self.text), [])

    def test_dropping_any_cffi_hash_turns_the_check_red(self):
        # cffi 的每个哈希都覆盖一个矩阵单元，删任意一个都必须报错。
        self.assertEqual(lock_problems(self.text), [])
        cffi = next(item for item in parse_lock(self.text).requirements if normalize(item.name) == "cffi")
        self.assertEqual(len(cffi.hashes), 8)
        for digest in cffi.hashes:
            with self.subTest(digest=digest[:12]):
                self.assertTrue(lock_problems(without_line(self.text, digest)))
                # 连注释表那行一起删（两处对得上，只剩矩阵这一道拦）也要红
                both = "".join(line for line in without_line(self.text, digest).splitlines(keepends=True)
                               if digest not in line)
                self.assertTrue(any("没有可装的 wheel 哈希" in problem for problem in lock_problems(both)))

    def test_header_tells_the_binary_only_install_command(self):
        self.assertIn("--only-binary=:all:", self.text.splitlines()[0])
        self.assertIn("--require-hashes", self.text.splitlines()[0])


class PydepsLockTests(unittest.TestCase):
    """系统 Python 的私有目录只安装带哈希校验的 ruamel.yaml 纯 Python wheel。"""

    def test_pins_ruamel_yaml_0_18_10_with_its_wheel_hash(self):
        text = PYDEPS_LOCK.read_text(encoding="utf-8")
        self.assertEqual(lock_problems(text, web_dependencies=False), [])
        lock = parse_lock(text)
        self.assertEqual([(normalize(item.name), item.version, item.marker) for item in lock.requirements],
                         [("ruamel-yaml", "0.18.10", "")])
        digest = "30f22513ab2301b3d2b577adc121c6471f28734d3d9728581245f1e76468b4f1"
        self.assertEqual(lock.requirements[0].hashes, [digest])
        self.assertEqual(lock.wheels[digest], "ruamel.yaml-0.18.10-py3-none-any.whl")


class CertbotLockTests(unittest.TestCase):
    def test_wheels_cover_ubuntu_and_debian(self):
        # Universal wheel tags don't describe Requires-Python. On 3.10,
        # use the versions before pycparser and pyrfc3339 raised their minimum.
        python_310_pins = {"pycparser": "3.11", "pyrfc3339": "2.1.0"}
        for package_arch, wheel_arch in (("amd64", "x86_64"), ("arm64", "aarch64")):
            lock_path = REPO / "lib" / f"certbot-requirements-{package_arch}.lock"
            lock = parse_lock(lock_path.read_text(encoding="utf-8"))
            self.assertEqual(lock.problems, [])
            for minor in PYTHON_MINORS:
                for name in ("cffi", "charset-normalizer", *python_310_pins):
                    with self.subTest(package=name, arch=wheel_arch, python=minor):
                        choices = [item for item in lock.requirements if normalize(item.name) == name
                                   and marker_applies(item.marker, minor, wheel_arch)]
                        self.assertEqual(len(choices), 1)
                        package = choices[0]
                        self.assertTrue(any(
                            wheel_covers(lock.wheels.get(digest, ""), minor, wheel_arch)
                            for digest in package.hashes
                        ))
                        if minor == 10 and name in python_310_pins:
                            self.assertEqual(package.version, python_310_pins[name])


if __name__ == "__main__":
    unittest.main()

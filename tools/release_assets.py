#!/usr/bin/env python3
"""发布流水线 release-client.yml 用的几样小活（docs/oss-ci-release-方案.md 第三节）。

    tools/release_assets.py tag <标签>                              核标签，打出 version=… 和 prerelease=true|false
    tools/release_assets.py server <标签> <owner/仓库> <输出目录>     服务端源码包 moonsage-server-<版本>.tar.gz 和 install.sh
    tools/release_assets.py client-manifest <标签> <目录> [--codesigned]   核五个客户端包，写 <目录>/client-packages.json
    tools/release_assets.py sums <目录>                             写 <目录>/SHA256SUMS（目录里除它以外的全部文件）
    tools/release_assets.py notes <标签> <owner/仓库> [--codesigned]  打出发布说明

标签 v<X.Y.Z> 发正式版，v<X.Y.Z>-rc.<N> 发预发布；包里的 VERSION 就是去掉 v 的标签。
client-packages.json 不放下载地址：读的一方按「仓库 + tag + file_name」自己拼。--codesigned 指 macOS 包里的
moonsaged、moonsage 有 Developer ID 签名。
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?\Z")
REPO = re.compile(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}\Z")
# id 和 platform 同名，也是 App 仓 moonsage-bundle.json 的键
PACKAGES = (
    ("linux-amd64", "Linux x86_64（含通用 NAS）", "moonsage-linux-amd64-{v}.tar.gz", "amd64"),
    ("linux-arm64", "Linux ARM64（含通用 NAS）", "moonsage-linux-arm64-{v}.tar.gz", "arm64"),
    ("darwin-arm64", "macOS 命令行版（Apple 芯片）", "moonsage-macos-arm64-{v}.tar.gz", "darwin-arm64"),
    ("darwin-amd64", "macOS 命令行版（Intel）", "moonsage-macos-amd64-{v}.tar.gz", "darwin-amd64"),
    ("windows-amd64", "Windows x64 命令行版", "moonsage-windows-amd64-{v}.zip", "windows-amd64"),
)


class ReleaseError(Exception):
    pass


def version_of(tag: str) -> tuple[str, bool]:
    if not TAG.fullmatch(tag):
        raise ReleaseError(f"标签要是 v<X.Y.Z> 或 v<X.Y.Z>-rc.<N>：{tag!r}")
    return tag[1:], "-rc." in tag


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _members(path: Path, top: str, names: tuple[str, ...]) -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    if path.name.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for name in names:
                try:
                    found[name] = z.read(f"{top}/{name}")
                except KeyError:
                    pass
    else:
        with tarfile.open(path, "r:gz") as t:
            for info in t.getmembers():
                name = info.name.removeprefix("./").removeprefix(f"{top}/")
                if info.isfile() and info.name.removeprefix("./").startswith(f"{top}/") and name in names:
                    found[name] = t.extractfile(info).read()
    return found


def client_manifest(tag: str, directory: Path, codesigned: bool) -> dict:
    version, _ = version_of(tag)
    packages = []
    for pid, label, pattern, arch in PACKAGES:
        file_name = pattern.format(v=version)
        path = directory / file_name
        if not path.is_file():
            raise ReleaseError(f"缺包 {file_name}")
        top = file_name.removesuffix(".tar.gz").removesuffix(".zip")
        inner = _members(path, top, ("SHA256SUMS", "VERSION", "ARCH"))
        if set(inner) != {"SHA256SUMS", "VERSION", "ARCH"}:
            raise ReleaseError(f"{file_name} 里缺 {top}/SHA256SUMS、VERSION 或 ARCH")
        if inner["VERSION"].decode().strip() != version or inner["ARCH"].decode().strip() != arch:
            raise ReleaseError(f"{file_name} 里的 VERSION/ARCH 是 {inner['VERSION']!r}/{inner['ARCH']!r}，"
                               f"应是 {version}/{arch}")
        packages.append({
            "id": pid, "label": label, "platform": pid, "version": version, "file_name": file_name,
            "size": path.stat().st_size, "sha256": sha256_file(path),
            "sums_sha256": hashlib.sha256(inner["SHA256SUMS"]).hexdigest(),
            "codesigned": codesigned and pid.startswith("darwin-"),
        })
    return {"schema_version": 2, "product": "client", "tag": tag, "version": version, "packages": packages}


def render_install(version: str, tarball_sha256: str, url: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", version) or not re.fullmatch(r"[0-9a-f]{64}", tarball_sha256) \
            or not re.fullmatch(r"https://[A-Za-z0-9./_-]+", url):
        raise ReleaseError("install.sh 的版本、sha256 或下载地址格式不对")
    text = (ROOT / "management" / "install.sh.in").read_text(encoding="utf-8")
    for key, value in (("@VERSION@", version), ("@TARBALL_SHA256@", tarball_sha256), ("@TARBALL_URL@", url)):
        if key not in text:
            raise ReleaseError(f"management/install.sh.in 里没有 {key}")
        text = text.replace(key, value)
    left = sorted(set(re.findall(r"@[A-Z0-9_]+@", text)))
    if left:
        raise ReleaseError(f"management/install.sh.in 里有不认识的占位符：{left}")
    return text


def server_assets(tag: str, repo: str, out: Path) -> list[Path]:
    version, _ = version_of(tag)
    if not REPO.fullmatch(repo):
        raise ReleaseError(f"仓库要写成 owner/name：{repo!r}")
    out.mkdir(parents=True, exist_ok=True)
    name = f"moonsage-server-{version}"
    tarball = out / f"{name}.tar.gz"
    subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar.gz", f"--prefix={name}/", "-o", str(tarball),
                    "HEAD"], check=True)
    url = f"https://github.com/{repo}/releases/download/{tag}/{tarball.name}"
    install = out / "install.sh"
    install.write_text(render_install(version, sha256_file(tarball), url), encoding="utf-8")
    return [tarball, install]


def write_sums(directory: Path) -> Path:
    files = sorted(p for p in directory.iterdir() if p.is_file() and p.name != "SHA256SUMS")
    if not files:
        raise ReleaseError(f"{directory} 里没有文件")
    sums = directory / "SHA256SUMS"
    sums.write_text("".join(f"{sha256_file(p)}  {p.name}\n" for p in files), encoding="utf-8")
    return sums


def notes(tag: str, repo: str, codesigned: bool) -> str:
    version, prerelease = version_of(tag)
    base = f"https://github.com/{repo}/releases/download/{tag}"
    lines = [
        f"MoonSage 客户端和服务端 {version}{'（预发布）' if prerelease else ''}。",
        "",
        "## 服务端一条命令安装",
        "",
        "```",
        f"curl -fsSL {base}/install.sh | sudo bash",
        "```",
        "",
        f"`install.sh` 里写死了这个版本服务端源码包 `moonsage-server-{version}.tar.gz` 的 sha256，下载后核对不上就不装。",
        "",
        "## 核对下载的文件",
        "",
        "每个文件的 sha256 都在 `SHA256SUMS` 里。Linux、macOS：把文件和 `SHA256SUMS` 放在同一个目录，跑",
        "`sha256sum --ignore-missing -c SHA256SUMS`（macOS 用 `shasum -a 256 --ignore-missing -c SHA256SUMS`）；",
        "Windows：`Get-FileHash <文件> -Algorithm SHA256`，和 `SHA256SUMS` 里那一行比。",
        f"这些文件都有 GitHub 构建来源证明：`gh attestation verify <文件> --repo {repo}`。",
        "",
        "## macOS",
        "",
    ]
    if codesigned:
        lines.append("macOS 包里的 `moonsaged`、`moonsage` 有 Developer ID 签名。")
    else:
        lines += [
            "**未公证**：这一版 macOS 包里的程序没有 Developer ID 签名。用 `curl` 下载、在终端里解包安装不受影响；",
            "用浏览器下载的，解包前先去掉隔离标记：`xattr -d com.apple.quarantine moonsage-macos-*.tar.gz`。",
        ]
    lines += [
        "",
        "## Windows",
        "",
        "Windows 包里的程序没有代码签名，Windows 可能提示「Windows 已保护你的电脑」：核对过 sha256 后点「更多信息」→「仍要运行」。",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    flag = "--codesigned" in argv
    args = [a for a in argv if a != "--codesigned"]
    try:
        if len(args) == 2 and args[0] == "tag":
            version, prerelease = version_of(args[1])
            print(f"version={version}\nprerelease={'true' if prerelease else 'false'}")
        elif len(args) == 4 and args[0] == "server":
            for path in server_assets(args[1], args[2], Path(args[3])):
                print(path)
        elif len(args) == 3 and args[0] == "client-manifest":
            directory = Path(args[2])
            manifest = client_manifest(args[1], directory, flag)
            (directory / "client-packages.json").write_text(
                json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        elif len(args) == 2 and args[0] == "sums":
            print(write_sums(Path(args[1])))
        elif len(args) == 3 and args[0] == "notes":
            if not REPO.fullmatch(args[2]):
                raise ReleaseError(f"仓库要写成 owner/name：{args[2]!r}")
            sys.stdout.write(notes(args[1], args[2], flag))
        else:
            print(__doc__.split("\n\n")[1], file=sys.stderr)
            return 2
    except (ReleaseError, OSError, tarfile.TarError, zipfile.BadZipFile, subprocess.CalledProcessError) as error:
        print(f"停：{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

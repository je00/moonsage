#!/usr/bin/env python3
"""下载客户端包要带的第三方文件，按仓库里钉的 sha256 核对；发布流水线和人手打包用同一个（docs/oss-ci-release-方案.md 第三节）。

    tools/fetch_binary.py wstunnel <darwin|linux|windows>-<amd64|arm64> <输出目录> [--upstream]
    tools/fetch_binary.py wintun <输出目录>
    tools/fetch_binary.py vcruntime <amd64|arm64> <输出目录>

- wstunnel：照 management/binaries/wstunnel-<平台>.json 下 archive_url、核 archive_sha256，从包里取 binary_name、
  核 binary_sha256，连同包里的 LICENSE 放进输出目录。--upstream 改用清单里的 upstream_archive_url、
  upstream_archive_sha256、upstream_binary_sha256（macOS 换成签过的那份以后，sign-wstunnel.yml 用它取上游原包）。
- wintun：照 client/windows/wintun.json 核 zip，原样放进输出目录（client/windows/package.sh 自己取 dll 再核）。
- vcruntime：照 client/windows/vcruntime.json 的 archives.<架构>，下 VS 2022 安装源里固定版本的运行库包（vsix 就是 zip），
  核包，取 member，核它在 binary_sha256.<架构> 里。runner 上装的 VS 每次可能不同，不从那里取。

只认 https（跳转也只认 https），单个下载超过 256 MiB 就停；核不过的文件不留在输出目录。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 256 * 1024 * 1024
TIMEOUT = 60
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
PLATFORM = re.compile(r"(darwin|linux|windows)-(amd64|arm64)\Z")


class FetchError(Exception):
    pass


class HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise FetchError(f"下载地址跳到了非 https 的地方：{newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener():
    return urllib.request.build_opener(HttpsOnlyRedirect)


def _want_sha(value, what: str) -> str:
    if not isinstance(value, str) or not SHA256.fullmatch(value):
        raise FetchError(f"{what} 不是 64 位小写十六进制的 sha256")
    return value


def download(url: str, sha256: str, directory: Path, opener=None) -> Path:
    """下到 directory 里的临时文件，边下边算 sha256；对上了返回路径，对不上删掉文件再报错。"""
    if not isinstance(url, str) or not url.startswith("https://"):
        raise FetchError(f"只认 https 的下载地址：{url!r}")
    _want_sha(sha256, url)
    handle, name = tempfile.mkstemp(dir=directory, prefix=".fetch-")
    path = Path(name)
    try:
        digest, size = hashlib.sha256(), 0
        with os.fdopen(handle, "wb") as out, (opener or _opener()).open(url, timeout=TIMEOUT) as response:
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > LIMIT:
                    raise FetchError(f"{url} 超过 {LIMIT // (1024 * 1024)} MiB，停下")
                digest.update(chunk)
                out.write(chunk)
        if digest.hexdigest() != sha256:
            raise FetchError(f"{url} 的 sha256 是 {digest.hexdigest()}，清单钉的是 {sha256}")
        return path
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _read_member(archive: Path, member: str) -> bytes | None:
    """从 tar.gz 或 zip 里按名字取一个普通文件；没有就给 None。不整包解开。"""
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            try:
                return z.read(member)
            except KeyError:
                return None
    with tarfile.open(archive, "r:gz") as t:
        for info in t.getmembers():
            if info.name.removeprefix("./") == member and info.isfile():
                return t.extractfile(info).read()
    return None


def _write(directory: Path, name: str, data: bytes, mode: int) -> Path:
    path = directory / name
    tmp = directory / f".{name}.part"
    tmp.write_bytes(data)
    tmp.chmod(mode)
    tmp.replace(path)
    return path


def extract(archive: Path, member: str, allowed: list[str], directory: Path, name: str, mode: int = 0o755) -> Path:
    data = _read_member(archive, member)
    if data is None:
        raise FetchError(f"{archive.name} 里没有 {member}")
    got = hashlib.sha256(data).hexdigest()
    if got not in allowed:
        raise FetchError(f"{member} 的 sha256 是 {got}，不在清单认可的 {allowed} 里")
    return _write(directory, name, data, mode)


def _load(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise FetchError(f"读不了清单 {path}：{error}") from error
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise FetchError(f"{path} 不是 schema_version 1 的清单")
    return value


def fetch_wstunnel(platform: str, directory: Path, upstream: bool = False, opener=None) -> Path:
    if not PLATFORM.fullmatch(platform):
        raise FetchError(f"平台只能是 darwin|linux|windows 加 -amd64|-arm64：{platform!r}")
    manifest = _load(ROOT / "management" / "binaries" / f"wstunnel-{platform}.json")
    prefix = "upstream_" if upstream else ""
    if upstream and f"{prefix}archive_url" not in manifest:
        prefix = ""  # 还没换成签过的包：清单里的就是上游原包
    name = manifest.get("binary_name")
    if name not in ("wstunnel", "wstunnel.exe"):
        raise FetchError(f"清单的 binary_name 不对：{name!r}")
    archive = download(manifest.get(f"{prefix}archive_url"), manifest.get(f"{prefix}archive_sha256"), directory, opener)
    try:
        out = extract(archive, name, [_want_sha(manifest.get(f"{prefix}binary_sha256"), "binary_sha256")],
                      directory, name)
        license_text = _read_member(archive, "LICENSE")
        if license_text is not None:
            _write(directory, "LICENSE", license_text, 0o644)
        return out
    finally:
        archive.unlink(missing_ok=True)


def fetch_wintun(directory: Path, opener=None) -> Path:
    manifest = _load(ROOT / "client" / "windows" / "wintun.json")
    url = manifest.get("archive_url")
    name = url.rsplit("/", 1)[-1] if isinstance(url, str) else ""
    if not re.fullmatch(r"wintun-[0-9.]+\.zip", name):
        raise FetchError(f"wintun.json 的 archive_url 不对：{url!r}")
    archive = download(url, manifest.get("archive_sha256"), directory, opener)
    archive.chmod(0o644)
    return Path(archive.replace(directory / name))


def fetch_vcruntime(arch: str, directory: Path, opener=None) -> Path:
    manifest = _load(ROOT / "client" / "windows" / "vcruntime.json")
    source = (manifest.get("archives") or {}).get(arch)
    allowed = (manifest.get("binary_sha256") or {}).get(arch)
    if not isinstance(source, dict) or not isinstance(allowed, list) or not allowed:
        raise FetchError(f"vcruntime.json 没有 {arch} 的下载来源或哈希")
    archive = download(source.get("url"), source.get("sha256"), directory, opener)
    try:
        return extract(archive, source.get("member", ""), [_want_sha(h, "binary_sha256") for h in allowed],
                       directory, "vcruntime140.dll", 0o644)
    finally:
        archive.unlink(missing_ok=True)


def main(argv: list[str]) -> int:
    usage = __doc__.split("\n\n")[1]
    try:
        if len(argv) in (3, 4) and argv[0] == "wstunnel" and argv[3:] in ([], ["--upstream"]):
            directory = Path(argv[2])
            directory.mkdir(parents=True, exist_ok=True)
            print(fetch_wstunnel(argv[1], directory, upstream=argv[3:] == ["--upstream"]))
        elif len(argv) == 2 and argv[0] == "wintun":
            directory = Path(argv[1])
            directory.mkdir(parents=True, exist_ok=True)
            print(fetch_wintun(directory))
        elif len(argv) == 3 and argv[0] == "vcruntime" and argv[1] in ("amd64", "arm64"):
            directory = Path(argv[2])
            directory.mkdir(parents=True, exist_ok=True)
            print(fetch_vcruntime(argv[1], directory))
        else:
            print("用法：\n" + usage, file=sys.stderr)
            return 2
    except (FetchError, OSError, tarfile.TarError, zipfile.BadZipFile) as error:
        print(f"停：{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

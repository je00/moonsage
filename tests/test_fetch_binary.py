"""tools/fetch_binary.py：只认 https、核包和二进制的 sha256、核不过不留文件；仓库里的清单都给得出下载来源。"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
import urllib.request
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("fetch_binary", ROOT / "tools" / "fetch_binary.py")
fetch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fetch)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeOpener:
    """代替 urllib 的 opener：按地址给内容，记下打开过哪些地址。"""

    def __init__(self, pages: dict[str, bytes]):
        self.pages, self.opened = pages, []

    def open(self, url, timeout):
        self.opened.append(url)
        return io.BytesIO(self.pages[url])


def tarball(members: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return out.getvalue()


class FetchTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def test_download_refuses_plain_http_and_bad_sha_leaves_nothing(self):
        with self.assertRaisesRegex(fetch.FetchError, "https"):
            fetch.download("http://example.invalid/x", "0" * 64, self.dir, FakeOpener({}))
        opener = FakeOpener({"https://example.invalid/x": b"payload"})
        with self.assertRaisesRegex(fetch.FetchError, "sha256"):
            fetch.download("https://example.invalid/x", "0" * 64, self.dir, opener)
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_download_stops_over_limit(self):
        opener = FakeOpener({"https://example.invalid/big": b"x" * 32})
        with mock.patch.object(fetch, "LIMIT", 16), self.assertRaisesRegex(fetch.FetchError, "MiB"):
            fetch.download("https://example.invalid/big", sha(b"x" * 32), self.dir, opener)
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_redirect_to_http_is_refused(self):
        handler = fetch.HttpsOnlyRedirect()
        request = urllib.request.Request("https://example.invalid/a")
        with self.assertRaisesRegex(fetch.FetchError, "非 https"):
            handler.redirect_request(request, None, 302, "Found", {}, "http://example.invalid/b")

    def test_extract_checks_binary_digest(self):
        archive = self.dir / "a.tar.gz"
        archive.write_bytes(tarball({"wstunnel": b"bin", "LICENSE": b"text"}))
        out = fetch.extract(archive, "wstunnel", [sha(b"bin")], self.dir, "wstunnel")
        self.assertEqual(out.read_bytes(), b"bin")
        self.assertEqual(out.stat().st_mode & 0o777, 0o755)
        out.unlink()
        with self.assertRaisesRegex(fetch.FetchError, "不在清单"):
            fetch.extract(archive, "wstunnel", ["0" * 64], self.dir, "wstunnel")
        self.assertFalse((self.dir / "wstunnel").exists())

    def test_vcruntime_comes_from_pinned_zip_member(self):
        dll = b"vcruntime-bytes"
        zipped = io.BytesIO()
        with zipfile.ZipFile(zipped, "w") as z:
            z.writestr("Contents/x64/vcruntime140.dll", dll)
        url = "https://download.invalid/crt.vsix"
        manifest = {"schema_version": 1, "archives": {"amd64": {
            "url": url, "sha256": sha(zipped.getvalue()), "member": "Contents/x64/vcruntime140.dll"}},
            "binary_sha256": {"amd64": [sha(dll)]}}
        with mock.patch.object(fetch, "_load", return_value=manifest):
            out = fetch.fetch_vcruntime("amd64", self.dir, FakeOpener({url: zipped.getvalue()}))
        self.assertEqual(out.read_bytes(), dll)
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["vcruntime140.dll"])

    def test_upstream_flag_uses_upstream_values(self):
        upstream = tarball({"wstunnel": b"upstream"})
        manifest = {"schema_version": 1, "binary_name": "wstunnel",
                    "archive_url": "https://signed.invalid/w.tar.gz", "archive_sha256": "1" * 64,
                    "binary_sha256": "2" * 64, "upstream_archive_url": "https://upstream.invalid/w.tar.gz",
                    "upstream_archive_sha256": sha(upstream), "upstream_binary_sha256": sha(b"upstream")}
        opener = FakeOpener({"https://upstream.invalid/w.tar.gz": upstream})
        with mock.patch.object(fetch, "_load", return_value=manifest):
            out = fetch.fetch_wstunnel("darwin-arm64", self.dir, upstream=True, opener=opener)
        self.assertEqual((out.read_bytes(), opener.opened), (b"upstream", ["https://upstream.invalid/w.tar.gz"]))

    def test_repo_manifests_name_https_sources_for_every_release_target(self):
        for platform in ("linux-amd64", "linux-arm64", "darwin-arm64", "darwin-amd64", "windows-amd64"):
            m = json.loads((ROOT / "management" / "binaries" / f"wstunnel-{platform}.json").read_text())
            self.assertTrue(m["archive_url"].startswith("https://"), platform)
            self.assertRegex(m["archive_sha256"] + m["binary_sha256"], r"\A[0-9a-f]{128}\Z", platform)
        vc = json.loads((ROOT / "client" / "windows" / "vcruntime.json").read_text())
        for arch in ("amd64", "arm64"):
            self.assertTrue(vc["archives"][arch]["url"].startswith("https://download.visualstudio.microsoft.com/"))
            self.assertRegex(vc["archives"][arch]["sha256"], r"\A[0-9a-f]{64}\Z")


if __name__ == "__main__":
    unittest.main()

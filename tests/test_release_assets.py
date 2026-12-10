"""tools/release_assets.py：标签规则、client-packages.json 的字段和包内核对、install.sh 渲染、发布说明。"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("release_assets", ROOT / "tools" / "release_assets.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

ARCH = {"linux-amd64": "amd64", "linux-arm64": "arm64", "darwin-arm64": "darwin-arm64",
        "darwin-amd64": "darwin-amd64", "windows-amd64": "windows-amd64"}


def make_package(directory: Path, file_name: str, version: str, arch: str) -> bytes:
    top = file_name.removesuffix(".tar.gz").removesuffix(".zip")
    sums = f"{'0' * 64}  moonsaged\n".encode()
    files = {"SHA256SUMS": sums, "VERSION": f"{version}\n".encode(), "ARCH": f"{arch}\n".encode()}
    path = directory / file_name
    if file_name.endswith(".zip"):
        with zipfile.ZipFile(path, "w") as z:
            for name, data in files.items():
                z.writestr(f"{top}/{name}", data)
    else:
        with tarfile.open(path, "w:gz") as t:
            for name, data in files.items():
                info = tarfile.TarInfo(f"{top}/{name}")
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
    return sums


class ReleaseAssetsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def test_tags(self):
        self.assertEqual(release.version_of("v0.7.0"), ("0.7.0", False))
        self.assertEqual(release.version_of("v1.10.2-rc.3"), ("1.10.2-rc.3", True))
        for bad in ("0.7.0", "v0.7", "v0.7.0-beta.1", "v01.2.3", "v1.2.3-rc.0", "v1.2.3\n"):
            with self.assertRaises(release.ReleaseError, msg=bad):
                release.version_of(bad)

    def test_client_manifest(self):
        sums = {}
        for pid, _label, pattern, _arch in release.PACKAGES:
            sums[pid] = make_package(self.dir, pattern.format(v="0.7.0-rc.1"), "0.7.0-rc.1", ARCH[pid])
        manifest = release.client_manifest("v0.7.0-rc.1", self.dir, codesigned=True)
        self.assertEqual((manifest["schema_version"], manifest["product"], manifest["tag"], manifest["version"]),
                         (2, "client", "v0.7.0-rc.1", "0.7.0-rc.1"))
        by_id = {p["id"]: p for p in manifest["packages"]}
        self.assertEqual(set(by_id), set(ARCH))
        for pid, item in by_id.items():
            path = self.dir / item["file_name"]
            self.assertEqual(item["platform"], pid)
            self.assertEqual(item["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(item["size"], path.stat().st_size)
            self.assertEqual(item["sums_sha256"], hashlib.sha256(sums[pid]).hexdigest())
            self.assertIs(item["codesigned"], pid.startswith("darwin-"))
            self.assertNotIn("url", item)

    def test_client_manifest_refuses_wrong_version_inside(self):
        for pid, _label, pattern, _arch in release.PACKAGES:
            make_package(self.dir, pattern.format(v="0.7.0"), "0.6.9" if pid == "linux-arm64" else "0.7.0", ARCH[pid])
        with self.assertRaisesRegex(release.ReleaseError, "moonsage-linux-arm64-0.7.0.tar.gz"):
            release.client_manifest("v0.7.0", self.dir, codesigned=False)

    def test_install_sh_has_no_placeholders_left(self):
        url = "https://github.com/je00/moonsage/releases/download/v0.7.0/moonsage-server-0.7.0.tar.gz"
        text = release.render_install("0.7.0", "a" * 64, url)
        self.assertIn(f"local version='0.7.0' sha256='{'a' * 64}' url='{url}'", text)
        self.assertNotRegex(text, r"@[A-Z0-9_]+@")
        with self.assertRaises(release.ReleaseError):
            release.render_install("0.7.0", "a" * 64, "http://example.invalid/x.tar.gz")

    def test_notes_mark_unsigned_macos(self):
        unsigned = release.notes("v0.7.0", "je00/moonsage", codesigned=False)
        self.assertIn("未公证", unsigned)
        self.assertIn("https://github.com/je00/moonsage/releases/download/v0.7.0/install.sh", unsigned)
        self.assertNotIn("未公证", release.notes("v0.7.0", "je00/moonsage", codesigned=True))


if __name__ == "__main__":
    unittest.main()

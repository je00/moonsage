"""验证 Ubuntu 和 Debian 的 AmneziaWG 软件源、内核头文件与网段配置。

- PPA 系列：`AWG_PPA_SERIES` 有值用它；否则 Ubuntu 用自己的 VERSION_CODENAME（jammy、noble），Debian 用 focal
  （PPA 没有 Debian 系列，focal 的包依赖最低，Debian 12、13 实测可用）。os-release 的路径给测试留了 OS_RELEASE_PATH。
- 头文件：先装 `linux-headers-$(uname -r)`，再装 `linux-headers-<内核类型>` 元包跟住以后的内核升级；认不出内核类型
  只装前者并警告「内核升级后要重跑」。任何情况下都不装 `linux-image-*`（不替用户换内核，也不写死 amd64）。
- 网段：只给 AWG_SUBNET_CIDR 时服务端地址跟着网段走（网段的第一个地址），不再固定 10.20.0.1。

脚本在 bash 里 source 进来，apt-get、apt-cache、uname 换成记账的替身，不动这台机器。
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "amneziawg-setup.sh"

OS_RELEASES = {
    "ubuntu-jammy": 'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="22.04"\nVERSION_CODENAME=jammy\n',
    "ubuntu-noble": 'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n',
    "debian-bookworm": 'ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n',
    "debian-trixie": 'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n',
    "fedora": 'ID=fedora\nVERSION_ID="41"\n',
}

# 替身：apt-get 把参数记一行；apt-cache show 只认 AVAILABLE 里列的包；uname -r 回 KERNEL。
FAKES = r'''
apt-get() { printf 'apt-get %s\n' "$*" >> "${FAKE_LOG}"; }
apt-cache() {
  [[ "${1:-}" == show ]] || return 1
  [[ " ${AVAILABLE} " == *" ${2:-} "* ]]
}
uname() { [[ "${1:-}" == -r ]] && printf '%s\n' "${KERNEL}" || command uname "$@"; }
dpkg-query() { return 1; }
'''


class AwgPlatformBase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.log = self.root / "calls.log"
        self.log.touch()

    def bash(self, body: str, **env: str) -> subprocess.CompletedProcess:
        environment = {
            "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}",
            "HOME": str(self.root), "LANG": "C.UTF-8", "FAKE_LOG": str(self.log),
            "AWG_DIR": str(self.root / "awg"), "SERVER_KIT_DIR": str(self.root / "server-kit"),
            **env,
        }
        script = f'set -euo pipefail\nsource "$1"\n{FAKES}\n{body}\n'
        return subprocess.run(["bash", "-c", script, "awg-platform", str(SCRIPT)], capture_output=True,
                              text=True, env=environment, check=False)

    def os_release(self, name: str) -> str:
        path = self.root / f"os-release-{name}"
        path.write_text(OS_RELEASES[name], encoding="utf-8")
        return str(path)

    def installs(self) -> list[str]:
        """apt-get install 装的包名，按装的先后。"""
        packages = []
        for line in self.log.read_text(encoding="utf-8").splitlines():
            words = line.split()
            if words[:2] == ["apt-get", "install"]:
                packages += [word for word in words[2:] if not word.startswith("-")]
        return packages


class PpaSeriesTests(AwgPlatformBase):
    def series(self, release: str, override: str = "") -> subprocess.CompletedProcess:
        return self.bash("awg_ppa_series", OS_RELEASE_PATH=self.os_release(release), AWG_PPA_SERIES=override)

    def test_ubuntu_uses_its_own_series_and_debian_uses_focal(self):
        for release, expected in (("ubuntu-jammy", "jammy"), ("ubuntu-noble", "noble"),
                                  ("debian-bookworm", "focal"), ("debian-trixie", "focal")):
            with self.subTest(release=release):
                completed = self.series(release)
                self.assertEqual((completed.returncode, completed.stdout.strip()), (0, expected), completed.stderr)

    def test_environment_override_wins(self):
        for release in ("ubuntu-noble", "debian-trixie"):
            with self.subTest(release=release):
                completed = self.series(release, override="resolute")
                self.assertEqual((completed.returncode, completed.stdout.strip()), (0, "resolute"), completed.stderr)

    def test_unknown_system_is_refused(self):
        completed = self.series("fedora")
        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout.strip(), "")
        self.assertIn("fedora", completed.stderr)

    def test_the_source_list_is_written_from_the_chosen_series(self):
        completed = self.bash("declare -f install_dependencies")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        for called in ("awg_ppa_series", "install_kernel_headers"):
            self.assertTrue(called in completed.stdout, f"install_dependencies 没调 {called}")


class KernelHeadersTests(AwgPlatformBase):
    def headers(self, kernel: str, available: str) -> subprocess.CompletedProcess:
        # 函数不在时退出 99：没写的函数不能让「失败、没装内核」那题白白通过
        return self.bash("declare -F install_kernel_headers >/dev/null || exit 99\ninstall_kernel_headers",
                         KERNEL=kernel, AVAILABLE=available)

    def test_running_kernel_headers_then_the_flavour_meta_package(self):
        for kernel, flavour in (("6.8.0-45-generic", "generic"), ("6.1.0-56-cloud-amd64", "cloud-amd64"),
                                ("6.12.48+deb13-cloud-arm64", "cloud-arm64"), ("6.8.0-1015-aws", "aws")):
            with self.subTest(kernel=kernel):
                self.log.write_text("", encoding="utf-8")
                completed = self.headers(kernel, f"linux-headers-{kernel} linux-headers-{flavour} linux-image-{flavour}")
                self.assertEqual(completed.returncode, 0, completed.stderr)
                packages = self.installs()
                self.assertIn(f"linux-headers-{kernel}", packages)
                self.assertIn(f"linux-headers-{flavour}", packages)
                self.assertLess(packages.index(f"linux-headers-{kernel}"), packages.index(f"linux-headers-{flavour}"))
                self.assertFalse([item for item in packages if item.startswith("linux-image")], packages)

    def test_unknown_flavour_installs_only_the_running_kernel_headers_and_warns(self):
        completed = self.headers("6.6.0", "linux-headers-6.6.0 linux-image-amd64 linux-headers-amd64")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(self.installs(), ["linux-headers-6.6.0"])
        self.assertIn("内核升级后要重跑", completed.stderr)

    def test_missing_running_kernel_headers_never_installs_a_kernel(self):
        # 当前内核的头文件没有候选（内核太旧）：以前会替用户装同类型或 amd64 的新内核；现在不换内核，报错让人处理。
        for kernel, available in (("6.1.0-40-cloud-amd64", "linux-image-cloud-amd64 linux-headers-cloud-amd64"),
                                  ("6.6.0", "linux-image-amd64 linux-headers-amd64")):
            with self.subTest(kernel=kernel):
                self.log.write_text("", encoding="utf-8")
                completed = self.headers(kernel, available)
                self.assertNotIn(completed.returncode, (0, 99), completed.stderr)
                self.assertIn(f"linux-headers-{kernel}", completed.stderr)
                self.assertFalse([item for item in self.installs() if item.startswith("linux-image")], self.installs())

    def test_no_kernel_image_is_named_anywhere_in_the_script(self):
        code = [line for line in SCRIPT.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#")]
        self.assertFalse([line for line in code if "linux-image" in line])


class SubnetTests(AwgPlatformBase):
    def settings(self, **env: str) -> subprocess.CompletedProcess:
        return self.bash('printf "%s %s %s\\n" "${AWG_IFACE}" "${AWG_SUBNET_CIDR}" "${AWG_SERVER_IP}"; '
                         'basename "${CONF}"; subnet_value prefix', **env)

    def test_defaults_stay_as_before(self):
        completed = self.settings()
        self.assertEqual(completed.stdout.split("\n")[:3], ["awg0 10.20.0.0/24 10.20.0.1", "awg0.conf", "24"],
                         completed.stderr)

    def test_server_address_follows_a_custom_subnet(self):
        completed = self.settings(AWG_IFACE="awg-lab", AWG_SUBNET_CIDR="10.66.0.0/22")
        self.assertEqual(completed.stdout.split("\n")[:3], ["awg-lab 10.66.0.0/22 10.66.0.1", "awg-lab.conf", "22"],
                         completed.stderr)

    def test_explicit_server_address_is_kept(self):
        completed = self.settings(AWG_SUBNET_CIDR="10.66.0.0/24", AWG_SERVER_IP="10.66.0.254")
        self.assertEqual(completed.stdout.split("\n")[0], "awg0 10.66.0.0/24 10.66.0.254", completed.stderr)


if __name__ == "__main__":
    unittest.main()

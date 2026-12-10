#!/usr/bin/env python3
"""验证 Linux 节点综合脚本只有一个外部入口。"""

from __future__ import annotations

import unittest
from pathlib import Path

from web.dashboard.ssh_scripts import SshScriptBundle


class LinuxNodeScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[1]
        self.bundle = SshScriptBundle(root / "web" / "dashboard" / "script_templates")

    def test_combined_script_exposes_awg_and_ssh_without_remote_shell_pipe(self) -> None:
        script = self.bundle.download("linux").payload.decode("utf-8")
        for action in (
            "awg-install", "awg-status", "awg-enable", "awg-use", "awg-autostart",
            "awg-disable", "awg-remove", "ssh-menu", "ssh-network-add",
        ):
            self.assertIn(action, script)
        self.assertIn("apt-get install -y amneziawg", script)
        self.assertIn("signed-by=/usr/share/keyrings/amnezia.gpg", script)
        self.assertIn('if [[ "$distribution" == "ubuntu" ]]', script)
        self.assertIn("apt-get install -y ca-certificates curl dkms gnupg", script)
        self.assertIn("apt-get install -y software-properties-common python3-launchpadlib", script)
        self.assertIn("linux-image-cloud-amd64 linux-headers-cloud-amd64", script)
        self.assertNotIn("curl | bash", script)
        self.assertNotIn("wget | bash", script)


if __name__ == "__main__":
    unittest.main()

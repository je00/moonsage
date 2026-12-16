#!/usr/bin/env python3
"""验证跨平台部署旅程的不变量与平台差异。"""

from __future__ import annotations

import unittest

from web.dashboard.deployment_guide import build_deployment_journey


class DeploymentJourneyTests(unittest.TestCase):
    def test_every_platform_follows_its_journey(self) -> None:
        guides = build_deployment_journey()
        self.assertEqual([guide.platform for guide in guides], ["windows", "linux", "macos", "iphone", "android"])
        for guide in guides:
            roles = [step["role"] for step in guide.steps]
            if guide.platform in ("windows", "linux", "macos"):
                self.assertEqual(roles, ["app", "approve", "verify", "manual", "ssh"])
                self.assertEqual([part["role"] for part in guide.steps[3]["parts"]], ["node", "subscription", "tunnel"])
            else:
                self.assertEqual(roles[:4], ["node", "subscription", "tunnel", "verify"])
                self.assertTrue(guide.steps[1]["apps"])
            self.assertNotIn("software", roles)

    def test_desktop_installs_the_app_and_keeps_third_party_clients_as_fallback(self) -> None:
        guides = {guide.platform: guide for guide in build_deployment_journey()}
        for platform in ("windows", "linux", "macos"):
            app, approve, verify, manual, ssh = guides[platform].steps
            self.assertEqual(guides[platform].badge, "AWG")
            self.assertEqual(app["apps"][0]["name"], "MoonSage App")
            self.assertIn("github.com/je00/moonsage-app/releases", app["apps"][0]["url"])
            self.assertIn("服务器配对地址", app["text"])
            self.assertNotIn("AmneziaWG", str(app["apps"]) + str(approve) + str(verify))
            self.assertNotIn("Clash Verge", str(app) + str(approve) + str(verify))
            self.assertEqual(approve["manager_url"], "network-device-approve")
            self.assertIn("公钥指纹", approve["text"])
            self.assertIn("自动配置", approve["text"])
            self.assertIn("已连上内网", verify["text"])
            self.assertIn("不要只用 Ping 判断", verify["text"])
            self.assertEqual(manual["kind"], "备选")
            node, subscription, tunnel = manual["parts"]
            self.assertIn("AmneziaWG", str(node["apps"]))
            self.assertIn("Clash Verge", str(subscription["apps"]))
            self.assertEqual(tunnel["type"], "clash_tun")
            self.assertNotIn("MoonSage", str(manual["parts"]))
            self.assertEqual(ssh["role"], "ssh")
        self.assertIn("MoonSage 客户端", str(guides["linux"].steps[0]["apps"]))
        self.assertIn("sudo moonsage enroll", guides["linux"].steps[0]["text"])
        self.assertTrue(guides["linux"].steps[3]["parts"][0]["linux_awg_setup"])
        self.assertTrue(guides["windows"].steps[3]["parts"][0]["windows_awg_autostart"])
        self.assertIn("Stash", str(guides["macos"].steps[3]["parts"][1]["apps"]))
        self.assertTrue(guides["macos"].steps[3]["parts"][2]["stash_note"])

    def test_mobile_keeps_the_subscription_journey(self) -> None:
        guides = {guide.platform: guide for guide in build_deployment_journey()}
        for platform in ("iphone", "android"):
            self.assertNotIn("MoonSage", str(guides[platform].steps))
        self.assertEqual(guides["iphone"].steps[2]["type"], "stash_route")
        self.assertFalse(guides["iphone"].steps[0]["apps"])
        self.assertIn("Stash", str(guides["iphone"].steps[1]["apps"]))
        self.assertIn("FlClash", str(guides["android"].steps[1]["apps"]))

    def test_termux_is_an_optional_android_step_not_an_iphone_or_vless_capability(self) -> None:
        guides = {guide.platform: guide for guide in build_deployment_journey()}
        android = guides["android"]
        self.assertEqual(android.badge, "VLESS")
        self.assertEqual([step["role"] for step in android.steps], ["node", "subscription", "tunnel", "verify", "ssh"])
        ssh = android.steps[-1]
        self.assertEqual(ssh["platform"], "android")
        self.assertEqual(ssh["kind"], "可选")
        self.assertIn("Termux", ssh["title"])
        self.assertIn("AWG 内网地址", str(ssh))
        self.assertIn("VLESS 不提供入站 SSH", str(ssh))
        for desktop_claim in ("允许来源网段", "5 分钟自动回滚", "安全启用仅公钥认证"):
            self.assertNotIn(desktop_claim, str(ssh))
        self.assertNotIn("ssh", [step["role"] for step in guides["iphone"].steps])


if __name__ == "__main__":
    unittest.main()

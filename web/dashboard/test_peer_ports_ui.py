"""「节点互访端口」页、内网节点页的提示条和内网访问概况；只用合成数据，不访问管理代理。"""

import copy
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from control_plane.client import AgentError
from dashboard import peer_ports_views

STATUS = {
    "schema_version": 1, "enabled": True, "pending": False, "active": True, "blocked": 37,
    "range": [49152, 65535], "error": "", "network_writes": True,
    "recent": [{"at": "2026-11-11T09:12:40Z", "source": "10.20.0.202", "source_name": "apie-p15v",
                "target": "10.20.0.110", "target_name": "mackbook", "protocol": "TCP", "port": 54063}],
}
TASK = {
    "id": "task-" + "b" * 32, "action": "network.peer_ports.enable", "actor": "pp-owner",
    "state": "waiting_confirmation", "state_label": "待确认", "terminal": False,
    "preview": {"title": "开启节点互访临时端口拦截", "summary": "开启后，远控软件不能再经 AWG 内网直连",
                "facts": {"改后": "节点之间新建到 49152–65535 端口的连接被 VPS 拒绝"}},
}


class PeerPortsPageTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model()
        cls.owner = users.objects.create_superuser("pp-owner", password="test-password-only")
        cls.viewer = users.objects.create_user("pp-viewer", password="test-password-only")

    def setUp(self):
        self.client.force_login(self.owner)
        self.url = reverse("network-peer-ports")
        self.status = self.mock("dashboard.peer_ports_views.peer_ports_status", return_value=copy.deepcopy(STATUS))
        self.preview = self.mock("dashboard.peer_ports_views.preview_peer_ports_task", return_value=copy.deepcopy(TASK))
        self.confirm = self.mock("dashboard.peer_ports_views.confirm_change_task", return_value={})

    def mock(self, target, **kwargs):
        patcher = patch(target, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def test_page_shows_state_counter_recent_blocks_and_switch(self):
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'data-peer-ports-state="已开启"')
        self.assertContains(response, "在拦 49152–65535")
        self.assertContains(response, "37 次")
        self.assertContains(response, "apie-p15v")
        self.assertContains(response, "TCP 54063")
        self.assertContains(response, 'name="operation" value="disable"')
        self.assertContains(response, "预览关闭")
        self.assertContains(response, "32768–49151")

    def test_off_and_mismatch_states(self):
        self.status.return_value = {**STATUS, "enabled": False, "active": False, "blocked": None, "recent": []}
        response = self.client.get(self.url)
        self.assertContains(response, 'data-peer-ports-state="已关闭"')
        self.assertContains(response, 'name="operation" value="enable"')
        self.assertContains(response, "开关关闭时不拦")
        self.status.return_value = {**STATUS, "active": False}
        self.assertContains(self.client.get(self.url), 'data-peer-ports-state="开启但没生效"')
        self.status.return_value = {**STATUS, "enabled": False, "active": True}
        self.assertContains(self.client.get(self.url), 'data-peer-ports-state="关闭但规则还在"')
        # 防火墙这次读不出来：不能说成“没生效”
        self.status.return_value = {**STATUS, "active": None, "blocked": None, "error": "读不到 VPS 防火墙规则。"}
        response = self.client.get(self.url)
        self.assertContains(response, 'data-peer-ports-state="已开启 · 防火墙读不到"')
        self.assertContains(response, "部分状态读不到")
        self.assertNotContains(response, "没生效")

    def test_blockers_hide_switch(self):
        for change, text in (({"pending": True}, "待应用策略"), ({"network_writes": False}, "网络写操作")):
            with self.subTest(change=change):
                self.status.return_value = {**STATUS, **change}
                response = self.client.get(self.url)
                self.assertContains(response, text)
                self.assertNotContains(response, "预览关闭")
        self.status.return_value = copy.deepcopy(STATUS)
        self.client.force_login(self.viewer)
        response = self.client.get(self.url)
        self.assertContains(response, "只能查看")
        self.assertNotContains(response, "预览关闭")
        self.assertEqual(self.client.post(reverse("network-peer-ports-preview"), {"operation": "disable"}).status_code, 403)
        self.assertEqual(self.client.post(reverse("network-peer-ports-execute"), {"task_id": TASK["id"]}).status_code, 403)

    def test_unreadable_status_is_reported_without_switch(self):
        self.status.side_effect = AgentError("读不到")
        response = self.client.get(self.url)
        self.assertContains(response, "无法加载当前状态")
        self.assertContains(response, "状态未知")
        self.assertNotContains(response, "预览")

    def test_preview_confirm_and_execute(self):
        response = self.client.post(reverse("network-peer-ports-preview"), {"operation": "enable"})
        self.assertEqual(response.status_code, 200)
        self.preview.assert_called_once_with("enable", "pp-owner")
        self.assertContains(response, "开启节点互访临时端口拦截")
        self.assertContains(response, "确认开启")
        self.assertContains(response, TASK["id"])
        self.assertEqual(self.client.post(reverse("network-peer-ports-preview"), {"operation": "toggle"}).status_code, 400)
        response = self.client.post(reverse("network-peer-ports-execute"), {"task_id": TASK["id"]})
        self.assertRedirects(response, reverse("change-task-detail", args=[TASK["id"]]), fetch_redirect_response=False)
        self.confirm.assert_called_once_with(TASK["id"], "pp-owner", "")
        self.assertEqual(self.client.post(reverse("network-peer-ports-execute"), {"task_id": "nope"}).status_code, 400)

    def test_preview_refusal_goes_back_with_reason(self):
        self.preview.side_effect = AgentError("节点互访临时端口拦截已经是开启状态。", "invalid_params")
        response = self.client.post(reverse("network-peer-ports-preview"), {"operation": "enable"}, follow=True)
        self.assertContains(response, "已经是开启状态")
        self.assertContains(response, "没有生成预览")

    def test_summary_texts(self):
        self.assertEqual(peer_ports_views.summary(None)["label"], "状态未知")
        self.assertIn("已拦截 37 次", peer_ports_views.summary(STATUS)["text"])
        self.assertIn("拦截次数读不到", peer_ports_views.summary({**STATUS, "blocked": None})["text"])


class PeerPortsVisibilityTests(TestCase):
    """开着拦截时，内网节点页和内网访问概况上都要看得见。"""

    @classmethod
    def setUpTestData(cls):
        cls.owner = get_user_model().objects.create_superuser("pp-owner2", password="test-password-only")

    def setUp(self):
        self.client.force_login(self.owner)
        patcher = patch("dashboard.peer_ports_views.peer_ports_status", return_value=copy.deepcopy(STATUS))
        self.addCleanup(patcher.stop)
        self.status = patcher.start()

    def test_nodes_page_banner_only_when_on_or_inconsistent(self):
        response = self.client.get(reverse("network-nodes"))
        self.assertContains(response, "data-peer-ports-banner")
        self.assertContains(response, "节点互访临时端口拦截：已开启")
        self.assertContains(response, reverse("network-peer-ports"))
        self.status.return_value = {**STATUS, "enabled": False, "active": False}
        self.assertNotContains(self.client.get(reverse("network-nodes")), "data-peer-ports-banner")
        self.status.side_effect = AgentError("读不到")
        self.assertNotContains(self.client.get(reverse("network-nodes")), "data-peer-ports-banner")
        self.status.side_effect = None
        self.status.return_value = {**STATUS, "enabled": False, "active": True}
        self.assertContains(self.client.get(reverse("network-nodes")), "关闭但规则还在")
        self.status.return_value = {**STATUS, "active": None}
        response = self.client.get(reverse("network-nodes"))
        self.assertContains(response, "已开启 · 防火墙读不到")
        self.assertContains(response, 'class="alert warning"')

    def test_access_overview_line(self):
        with patch("dashboard.access_views.wstunnel_status", side_effect=AgentError("x")):
            response = self.client.get(reverse("network-access"))
        self.assertContains(response, "data-peer-ports-summary")
        self.assertContains(response, "不放行 · 已开启")
        for state, text in (({"active": False}, "实际放行 · 开启但没生效"),
                            ({"enabled": False, "active": True}, "实际不放行 · 关闭但规则还在"),
                            ({"enabled": False, "active": False}, "放行 · 已关闭")):
            self.status.return_value = {**STATUS, **state}
            with patch("dashboard.access_views.wstunnel_status", side_effect=AgentError("x")):
                self.assertContains(self.client.get(reverse("network-access")), text)
        self.assertContains(response, reverse("network-peer-ports"))

"""「在家直连」页：登记、档案 home 段的样子、待确认的网关；只用合成数据，不访问管理代理。

MAC 用文档保留段 00:00:5e:00:53:xx，域名是 example：真实的家里数据不进仓库。
"""

import copy
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from control_plane.client import AgentError

REVISION = "e" * 64
CONFIG = {"version": 1, "network": {"name": "家里", "cidr": "192.168.0.0/24", "gateway": "192.168.0.1",
                                    "gateway_mac": "00:00:5e:00:53:01", "anchor": {"name": "git.example.net", "port": 443}},
          "addresses": {"home-nas": "192.168.0.101", "mac-studio": "192.168.0.105"},
          "names": {"hub.example.net": "mac-studio"}, "dismissed": {}}
STATUS = {
    "schema_version": 1, "error": "", "revision": REVISION, "config": CONFIG, "network_writes": True,
    "awg_network": "10.20.0.0/24", "address_domains": {}, "warnings": [], "now": 1_800_000_000,
    "nodes": [
        {"name": "home-nas", "address": "10.20.0.73", "active": True, "home_address": "192.168.0.101",
         "domains": ["git.example.net"], "wildcards": ["*.apps.example.net"]},
        {"name": "laptop", "address": "10.20.0.105", "active": True, "home_address": "", "domains": [], "wildcards": []},
        {"name": "mac-studio", "address": "10.20.0.111", "active": False, "home_address": "192.168.0.105",
         "domains": [], "wildcards": []},
    ],
    "resolved": {"name": "家里", "cidr": "192.168.0.0/24", "gateway": "192.168.0.1", "gateway_mac": "00:00:5e:00:53:01",
                 "anchor": {"host": "git.example.net", "address": "192.168.0.101", "port": 443},
                 "names": {"git.example.net": "192.168.0.101", "hub.example.net": "192.168.0.105"}},
    "pending": [{"node": "laptop", "address": "10.20.0.105", "received_at": 1_800_000_000 - 60, "network": "家里",
                 "gateway": "192.168.0.1", "gateway_mac": "00:00:5e:00:53:2a", "previous_mac": "00:00:5e:00:53:01"}],
}
EMPTY = {**STATUS, "config": {"version": 1, "network": None, "addresses": {}, "names": {}, "dismissed": {}},
         "resolved": None, "pending": []}
TASK = {"id": "task-" + "c" * 32, "action": "network.home_lan.save", "actor": "hl-owner",
        "state": "waiting_confirmation", "state_label": "待确认", "terminal": False,
        "preview": {"title": "保存在家直连登记", "summary": "客户端在家时把这些名字解析成家里地址",
                    "facts": {"在家时改解析": "git.example.net → 192.168.0.101", "提醒 1": "节点 x 停用中"}}}


class HomeLanPageTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model()
        cls.owner = users.objects.create_superuser("hl-owner", password="test-password-only")
        cls.viewer = users.objects.create_user("hl-viewer", password="test-password-only")

    def setUp(self):
        self.client.force_login(self.owner)
        self.url = reverse("network-home-lan")
        self.status = self.mock("dashboard.home_lan_views.home_lan_status", return_value=copy.deepcopy(STATUS))
        self.preview = self.mock("dashboard.home_lan_views.preview_home_lan_task", return_value=copy.deepcopy(TASK))
        self.confirm = self.mock("dashboard.home_lan_views.confirm_change_task", return_value={})

    def mock(self, target, **kwargs):
        patcher = patch(target, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def post(self, **fields):
        return self.client.post(reverse("network-home-lan-preview"), {"revision": REVISION, **fields})

    def test_page_shows_what_clients_get_pending_reports_and_the_form(self):
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "data-home-lan-state>已登记 · 家里")
        self.assertContains(response, 'aria-current="page">在家直连')
        self.assertContains(response, 'data-home-lan-name="hub.example.net"')
        self.assertContains(response, "单独登记 → mac-studio")
        self.assertContains(response, "节点 home-nas 的内网域名")
        self.assertContains(response, "不跟着切：*.apps.example.net")
        self.assertContains(response, "停用中")
        self.assertContains(response, 'data-home-lan-pending="laptop"')
        self.assertContains(response, "现在登记的是 00:00:5e:00:53:01")
        self.assertContains(response, 'name="home__home-nas" maxlength="15" value="192.168.0.101"')
        self.assertContains(response, 'value="confirm_gateway"')
        self.assertContains(response, "预览清除")

    def test_unregistered_and_read_only(self):
        self.status.return_value = copy.deepcopy(EMPTY)
        response = self.client.get(self.url)
        self.assertContains(response, "data-home-lan-state>未登记")
        self.assertContains(response, "没登记时档案里没有 home 段")
        self.assertNotContains(response, "预览清除")
        self.client.force_login(self.viewer)
        self.status.return_value = copy.deepcopy(STATUS)
        response = self.client.get(self.url)
        self.assertContains(response, "只有超级管理员")
        self.assertNotContains(response, 'value="confirm_gateway"')
        self.assertNotContains(response, "预览保存")
        self.assertEqual(self.post(operation="clear").status_code, 403)

    def test_save_sends_the_form_as_one_document(self):
        response = self.post(operation="save", network_name="家里", cidr="192.168.0.0/24", gateway="192.168.0.1",
                             gateway_mac="0:0:5e:0:53:1", anchor_name="git.example.net", anchor_port="443",
                             **{"home__home-nas": "192.168.0.101", "home__laptop": "", "home__mac-studio": "192.168.0.105"},
                             extra_name=["hub.example.net", ""], extra_node=["mac-studio", ""])
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "提醒 1")
        arguments = self.preview.call_args.args[0]
        self.assertEqual(arguments, {
            "operation": "save", "revision": REVISION,
            "network": {"name": "家里", "cidr": "192.168.0.0/24", "gateway": "192.168.0.1",
                        "gateway_mac": "0:0:5e:0:53:1", "anchor": {"name": "git.example.net", "port": 443}},
            "addresses": {"home-nas": "192.168.0.101", "mac-studio": "192.168.0.105"},
            "names": {"hub.example.net": "mac-studio"},
        })

    def test_refused_save_keeps_what_was_typed(self):
        self.preview.side_effect = AgentError("家里地址 192.168.1.9 不在家里网段里。", code="invalid_params")
        response = self.post(operation="save", network_name="家里", cidr="192.168.0.0/24", gateway="192.168.0.1",
                             anchor_name="git.example.net", anchor_port="443", **{"home__laptop": "192.168.1.9"},
                             extra_name=["new.example.net"], extra_node=["laptop"])
        self.assertEqual(response.status_code, 400)
        self.assertContains(response, "不在家里网段里。已填写的内容已保留。", status_code=400)
        self.assertContains(response, 'value="192.168.1.9"', status_code=400)
        self.assertContains(response, 'value="new.example.net"', status_code=400)
        self.preview.side_effect = None
        response = self.post(operation="save", anchor_port="x")
        self.assertContains(response, "锚点端口要是数字", status_code=400)

    def test_confirm_and_dismiss_carry_the_report_seen_on_the_page(self):
        self.post(operation="confirm_gateway", node="laptop", received_at=str(1_800_000_000 - 60),
                  gateway_mac="00:00:5e:00:53:2a")
        self.assertEqual(self.preview.call_args.args[0], {
            "operation": "confirm_gateway", "revision": REVISION, "node": "laptop",
            "received_at": 1_800_000_000 - 60, "gateway_mac": "00:00:5e:00:53:2a"})
        self.post(operation="dismiss_gateway", node="laptop", received_at=str(1_800_000_000 - 60))
        self.assertNotIn("gateway_mac", self.preview.call_args.args[0])
        self.preview.side_effect = AgentError("这份上报已经处理过", code="facts_changed")
        response = self.post(operation="dismiss_gateway", node="laptop", received_at="1")
        self.assertRedirects(response, self.url, fetch_redirect_response=False)
        self.assertEqual(self.post(operation="nope").status_code, 400)
        self.assertEqual(self.post(operation="dismiss_gateway", node="laptop", received_at="x").status_code, 302)

    def test_execute_goes_to_the_task(self):
        response = self.client.post(reverse("network-home-lan-execute"), {"task_id": TASK["id"]})
        self.assertRedirects(response, reverse("change-task-detail", args=[TASK["id"]]), fetch_redirect_response=False)
        self.confirm.assert_called_once_with(TASK["id"], "hl-owner", "")
        self.assertEqual(self.client.post(reverse("network-home-lan-execute"), {"task_id": "x"}).status_code, 400)

"""「按域名直通」页和内网访问架构图里的直通；只用合成数据，不访问管理代理。"""

import copy
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from control_plane.client import AgentError
from dashboard import access_map
from dashboard.test_access_ui import WS

HUB = {"sni": "hub.example.net", "upstream": "10.20.0.74:8444"}
STATUS = {
    "schema_version": 1, "error": "", "revision": "d" * 64, "network_writes": True,
    "config": {"schema_version": 1, "enabled": True, "fqdn": "www.example.net", "listen_port": 9443,
               "public_port": 443, "tls_cert": "", "tls_key": "", "exclusive": True, "site_port": 9444,
               "passthrough": [HUB]},
    "probe": {"ok": True}, "passthrough_checks": [
        {"sni": "hub.example.net", "upstream": "10.20.0.74:8444", "reachable": True, "dns": "ok",
         "addresses": ["203.0.113.45"], "frontdoor_addresses": ["203.0.113.45"]}],
}
NODES = {"nodes": [
    {"name": "web-node", "kind": "awg", "address": "10.20.0.74"},
    {"name": "home-nas", "kind": "awg", "address": "10.20.0.73"},
    {"name": "home-iphone", "kind": "vless", "address": ""},
]}
TASK = {
    "id": "task-" + "a" * 32, "action": "network.frontdoor.passthrough", "actor": "pt-owner",
    "state": "waiting_confirmation", "state_label": "待确认", "terminal": False,
    "preview": {"title": "修改按域名直通", "summary": "只改 nginx stream 的分流表",
                "facts": {"新增 app.example.net": "→ 10.20.0.73:8443", "改后共": "2 条"}},
}


class PassthroughTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model()
        cls.owner = users.objects.create_superuser("pt-owner", password="test-password-only")
        cls.viewer = users.objects.create_user("pt-viewer", password="test-password-only")

    def setUp(self):
        self.client.force_login(self.owner)
        self.url = reverse("network-passthrough")
        self.preview_url = reverse("network-passthrough-preview")
        self.status = self.mock("dashboard.passthrough_views.frontdoor_status", return_value=copy.deepcopy(STATUS))
        self.nodes = self.mock("dashboard.passthrough_views.network_overview", return_value=copy.deepcopy(NODES))
        self.preview = self.mock("dashboard.passthrough_views.preview_frontdoor_task", return_value=copy.deepcopy(TASK))
        self.confirm = self.mock("dashboard.passthrough_views.confirm_change_task", return_value={})

    def mock(self, target, **kwargs):
        patcher = patch(target, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def post(self, **fields):
        return self.client.post(self.preview_url, {"revision": "d" * 64, **fields})

    def test_entries_show_backend_node_dns_and_the_guide(self):
        html = self.client.get(self.url).content.decode()
        self.assertIn("https://hub.example.net → web-node（10.20.0.74:8444）", html)
        self.assertIn("后端在答", html)
        self.assertIn("已指向前门", html)
        self.assertIn("接入说明", html)
        self.assertIn("<code>www.example.net</code>", html)
        # 后端只从 AWG 设备里挑（VLESS 客户端不在下拉里）
        self.assertIn('<option value="10.20.0.73"', html)
        self.assertNotIn("home-iphone", html)

    def test_dns_and_backend_problems_say_what_to_do(self):
        status = copy.deepcopy(STATUS)
        status["passthrough_checks"][0].update(reachable=False, dns="other", addresses=["198.51.100.7"])
        self.status.return_value = status
        html = self.client.get(self.url).content.decode()
        self.assertIn("后端连不上", html)
        self.assertIn("hub.example.net 解析到 198.51.100.7，前门 www.example.net 是 203.0.113.45：改成 CNAME 指向 www.example.net。", html)
        status["passthrough_checks"][0].update(dns="missing", addresses=[])
        self.assertIn("在域名的 DNS 设置中给 hub.example.net 加一条 CNAME，指向 www.example.net", self.client.get(self.url).content.decode())
        # 没查出来（超时、临时失败）不叫人去加记录
        status["passthrough_checks"][0].update(dns="unknown")
        html = self.client.get(self.url).content.decode()
        self.assertIn("hub.example.net 这次没查出来（DNS 超时或临时出错），点“重新检测”再试。", html)
        self.assertNotIn("给 hub.example.net 加一条 CNAME", html)
        status["passthrough_checks"][0].update(frontdoor_addresses=[])
        self.assertIn("前门域名 www.example.net 这次没查出来，没法比", self.client.get(self.url).content.decode())

    def test_add_update_delete_send_the_whole_new_table(self):
        response = self.post(passthrough_operation="add", sni="App.example.net", target_choice="10.20.0.73", port="8443")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "新增 app.example.net")
        self.assertEqual(self.preview.call_args.args,
                         ("d" * 64, "pt-owner", [HUB, {"sni": "App.example.net", "upstream": "10.20.0.73:8443"}]))
        self.post(passthrough_operation="update", sni="hub.example.net", target_choice="other",
                  target_host="10.20.0.105", port="443")
        self.assertEqual(self.preview.call_args.args[2], [{"sni": "hub.example.net", "upstream": "10.20.0.105:443"}])
        response = self.post(passthrough_operation="delete", sni="hub.example.net")
        self.assertEqual(self.preview.call_args.args[2], [])
        self.assertContains(response, "确认删除")

    def test_form_errors_keep_values_and_never_reach_root(self):
        cases = (
            ({"sni": "www.example.net", "target_choice": "10.20.0.73", "port": "443"}, "前门自己的域名"),
            ({"sni": "hub.example.net", "target_choice": "10.20.0.73", "port": "443"}, "已经有一条直通"),
            ({"sni": "app.example.net", "target_choice": "10.20.0.73", "port": "0"}, "端口是 1–65535"),
            ({"sni": "app.example.net", "target_choice": "10.20.0.99", "port": "443"}, "选一台 AWG 设备"),
            ({"sni": "app.example.net", "target_choice": "other", "target_host": "127.0.0.1", "port": "9080"}, "私网"),
            ({"sni": "bad_name", "target_choice": "10.20.0.73", "port": "443"}, "格式不正确"),
        )
        for fields, text in cases:
            with self.subTest(text=text):
                response = self.post(passthrough_operation="add", **fields)
                self.assertContains(response, text)
                self.assertContains(response, f'value="{fields["sni"]}"')
        self.preview.assert_not_called()
        # 后端地址的错误挂在填地址的框下面，不挂到端口上
        response = self.post(passthrough_operation="add", sni="app.example.net", target_choice="other",
                             target_host="8.8.8.8", port="443")
        html = response.content.decode().split('id="passthrough-create"', 1)[1]
        field = html.split('name="target_host"', 1)[1].split("</label>", 1)[0]
        self.assertIn("form-error", field)
        self.assertNotIn("form-error", html.split('name="port"', 1)[1].split("</label>", 1)[0])

    def test_stale_page_and_missing_entry_reload_instead_of_previewing(self):
        response = self.client.post(self.preview_url, {"revision": "0" * 64, "passthrough_operation": "delete",
                                                       "sni": "hub.example.net"})
        self.assertRedirects(response, self.url, fetch_redirect_response=False)
        response = self.post(passthrough_operation="delete", sni="gone.example.net")
        self.assertRedirects(response, self.url, fetch_redirect_response=False)
        self.preview.assert_not_called()

    def test_root_refusal_is_shown_on_the_form(self):
        self.preview.side_effect = AgentError("hub.example.net 是 Reality 认的域名，不能直通。", "operation_forbidden")
        response = self.post(passthrough_operation="add", sni="app.example.net", target_choice="10.20.0.73", port="443")
        self.assertContains(response, "没有生成预览，配置保持不变：hub.example.net 是 Reality 认的域名，不能直通。")

    def test_execute_confirms_and_goes_to_the_task(self):
        response = self.client.post(reverse("network-passthrough-execute"), {"task_id": TASK["id"]})
        self.assertRedirects(response, reverse("change-task-detail", args=[TASK["id"]]), fetch_redirect_response=False)
        self.confirm.assert_called_once_with(TASK["id"], "pt-owner", "")
        self.assertEqual(self.client.post(reverse("network-passthrough-execute"), {"task_id": "x"}).status_code, 400)

    def test_viewers_and_disabled_writes_can_only_look(self):
        status = copy.deepcopy(STATUS)
        status["network_writes"] = False
        self.status.return_value = status
        html = self.client.get(self.url).content.decode()
        self.assertIn("当前主机未启用网络写操作", html)
        self.assertNotIn("预览新增", html)
        self.client.force_login(self.viewer)
        self.assertIn("只有超级管理员可以修改", self.client.get(self.url).content.decode())
        self.assertEqual(self.post(passthrough_operation="delete", sni="hub.example.net").status_code, 403)
        self.client.logout()
        self.assertEqual(self.client.get(reverse("network-passthrough-preview")).status_code, 302)

    def test_status_read_failure_changes_nothing(self):
        self.status.side_effect = AgentError("down")
        html = self.client.get(self.url).content.decode()
        self.assertIn("暂时无法读取公网前门状态", html)
        self.assertIn("已有的直通照常工作", html)


class PassthroughMapTests(TestCase):
    def test_access_map_draws_a_lane_from_public_visitors_to_the_awg_device(self):
        ws = copy.deepcopy(WS)
        ws["peers"].append({"name": "web-node", "address": "10.20.0.74"})
        ws["frontdoor"] = {"fqdn": "www.example.net", "port": 443, "exclusive": True, "passthrough": [HUB]}
        model = access_map.build(ws)
        self.assertEqual([lane["kind"] for lane in model["lanes"]], ["ws", "pt"])
        access = model["by_key"]["pt-hub.example.net"]
        self.assertEqual((access["target"], access["port"], access["who"]), ("web-node", "8444", ["公网访客"]))
        self.assertIn("passthrough-hubexamplenet", access["link"])
        visitors = next(box for box in model["sources"] if box["label"] == "公网访客")
        self.assertEqual(visitors["rows"][0]["label"], "https://hub.example.net")
        target = next(box for box in model["targets"] if box["address"] == "10.20.0.74")
        self.assertIn("直通 hub.example.net", target["ports"][0]["full"])
        path = next(item for item in model["paths"] if item["key"] == "pt-hub.example.net")
        self.assertEqual(path["d"].count("M"), 2)   # 访客 → 直通那一道 → 设备端口
        # 没有直通时只有隧道那一道
        ws["frontdoor"]["passthrough"] = []
        self.assertEqual([lane["kind"] for lane in access_map.build(ws)["lanes"]], ["ws"])

    def test_access_page_counts_passthrough_and_lists_it(self):
        users = get_user_model()
        self.client.force_login(users.objects.create_superuser("pt-map", password="test-password-only"))
        ws = copy.deepcopy(WS)
        ws["frontdoor"] = {"fqdn": "www.example.net", "port": 443, "exclusive": True, "passthrough": [HUB]}
        with patch("dashboard.access_views.wstunnel_status", return_value=ws):
            html = self.client.get(reverse("network-access")).content.decode()
        self.assertIn("1 个域名直通到 AWG 设备", html)
        self.assertIn("浏览器打开 https://hub.example.net", html)
        self.assertIn(reverse("network-passthrough"), html)

"""「内网访问」页：公网隧道通道列表、实时架构图和新增通道的向导；只用合成数据，不访问管理代理。"""

import copy
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from control_plane.client import AgentError
from dashboard import access_map


PEERS = [
    {"name": "bot-grok", "address": "10.20.0.150"},
    {"name": "office-pc", "address": "10.20.0.101"},
    {"name": "home-nas", "address": "10.20.0.73"},
]
# 设备通过 AWG 通道接入内网，另外登记 SSH 与 HTTPS 通道。
AWG = {"id": "awg", "name": "AWG 隧道", "protocol": "udp", "target_host": "127.0.0.1", "target_port": 443,
       "enabled": True, "local_port": 51820}
SSH = {"id": "storage-ssh", "name": "存储节点 SSH", "protocol": "tcp", "target_host": "10.20.0.73", "target_port": 22,
       "enabled": True, "local_port": 12222}
HTTPS = {"id": "storage-https", "name": "存储节点 HTTPS", "protocol": "tcp", "target_host": "10.20.0.73",
         "target_port": 443, "enabled": True, "local_port": 443}
WS = {
    "schema_version": 1, "available": True, "error": "", "revision": "e" * 64, "awg_udp_port": 443,
    "awg_address": "10.20.0.1",
    "config": {"enabled": True, "listen_port": 8444, "tls_enabled": False, "firewall_open": True,
               "channels": [AWG, SSH, HTTPS]},
    "path_prefix": "/" + "5" * 32, "public_host": "203.0.113.10", "hot_reload": True, "active_connections": 3,
    "service_active": True, "listening": True,
    "peers": PEERS,
    "channel_checks": {"awg": {"reachable": True, "latency_ms": None, "error": "", "note": "本机 AWG 正在监听"},
                       "storage-ssh": {"reachable": True, "latency_ms": 4, "error": "", "note": ""},
                       "storage-https": {"reachable": True, "latency_ms": 5, "error": "", "note": ""}},
    "instructions": {"client_command": "wstunnel client …", "channel_forwards": [
        {"id": "awg", "name": "AWG 隧道", "protocol": "udp", "local_port": 51820, "target": "127.0.0.1:443"},
        {"id": "storage-ssh", "name": "存储节点 SSH", "protocol": "tcp", "local_port": 12222, "target": "10.20.0.73:22"},
        {"id": "storage-https", "name": "存储节点 HTTPS", "protocol": "tcp", "local_port": 443, "target": "10.20.0.73:443"},
    ]},
}
TASK = {
    "id": "task-" + "f" * 32, "action": "network.wstunnel.channels", "actor": "access-owner",
    "state": "waiting_confirmation", "state_label": "待确认", "terminal": False,
    "preview": {"title": "更新转发通道 wstunnel", "summary": "预览", "facts": {}},
}


class AccessTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model()
        cls.owner = users.objects.create_superuser("access-owner", password="test-password-only")
        cls.viewer = users.objects.create_user("access-viewer", password="test-password-only")

    def setUp(self):
        self.client.force_login(self.owner)
        self.url = reverse("network-access")
        self.preview_url = reverse("network-access-preview")
        self.ws = self.mock("dashboard.access_views.wstunnel_status", return_value=copy.deepcopy(WS))
        self.ws_preview = self.mock("dashboard.wstunnel_views.preview_wstunnel_task", return_value=copy.deepcopy(TASK))

    def mock(self, target, **kwargs):
        patcher = patch(target, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def build(self, ws=None):
        from dashboard.access_map import build

        return build(copy.deepcopy(WS) if ws is None else ws)


class AccessPageTests(AccessTestCase):
    def test_every_channel_is_listed_as_who_what_how(self):
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        html = response.content.decode()
        rows = html.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
        self.assertEqual(rows.count("<td>跑隧道客户端的设备</td>"), 3)
        self.assertIn("<strong>home-nas</strong> · SSH（22）", rows)
        self.assertIn("<strong>home-nas</strong> · HTTPS（443）", rows)
        self.assertIn("经公网隧道<small>在客户端那台设备上连 127.0.0.1:12222</small>", rows)
        self.assertIn("经公网隧道<small>在客户端那台设备上连 127.0.0.1:443</small>", rows)
        self.assertIn("<strong>这台 VPS</strong> · AWG VPN 服务端", rows)
        self.assertIn("隧道 VPN · 受保护", rows)
        self.assertIn(f'href="{reverse("network-wstunnel")}#wstunnel-channel-storage-ssh"', rows)
        self.assertContains(response, "3 条通道 · 公网已放行")
        self.assertContains(response, "改通道不重启")
        self.assertContains(response, "3 台 AWG 设备 · 按权限直连")
        self.assertContains(response, f'href="{reverse("network-nodes")}"')
        self.assertContains(response, 'id="access-wizard"')
        self.assertNotContains(response, "5" * 32)
        # TCP 中转已下线：页面上不再有它的入口和说法
        self.assertNotContains(response, "TCP 中转")
        self.assertNotContains(response, "network/tcp-split")
        self.assertNotContains(response, 'name="route"')
        self.assertNotContains(response, 'name="peers"')
        self.assertContains(response, 'aria-current="page"><svg')

    def test_viewer_sees_the_list_but_not_the_wizard(self):
        self.client.force_login(self.viewer)
        response = self.client.get(self.url)
        self.assertContains(response, "<strong>home-nas</strong> · SSH（22）")
        self.assertNotContains(response, 'id="access-wizard"')
        self.assertNotContains(response, self.preview_url)
        self.assertContains(response, "只有超级管理员可以新增或修改内网访问")
        self.assertEqual(self.client.post(self.preview_url, {"target": "10.20.0.73"}).status_code, 403)
        self.ws_preview.assert_not_called()

    def test_unreadable_tunnel_still_renders_the_page(self):
        self.ws.side_effect = AgentError("down")
        with self.assertLogs("dashboard.views", level="ERROR"):
            response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "暂时读不到公网隧道的状态")
        self.assertContains(response, "读不到状态")
        self.assertContains(response, "还没有任何访问")


class AccessWizardTests(AccessTestCase):
    def post(self, **fields):
        return self.client.post(self.preview_url, {"target": "10.20.0.101", "service": "rdp", "port": "", "name": "",
                                                   **fields})

    def test_wizard_adds_one_tunnel_channel(self):
        response = self.post()
        self.assertEqual(response.status_code, 200)
        operation, _port, _tls, revision, actor, channels = self.ws_preview.call_args.args
        self.assertEqual((operation, revision, actor), ("channels", "e" * 64, "access-owner"))
        self.assertEqual([item["id"] for item in channels], ["awg", "storage-ssh", "storage-https", "office-pc"])
        self.assertEqual(
            {key: channels[-1][key] for key in ("name", "protocol", "target_host", "target_port")},
            {"name": "office-pc 远程桌面", "protocol": "tcp", "target_host": "10.20.0.101", "target_port": 3389},
        )
        # 已登记的本地端口原样带着，新通道由 root 分配
        self.assertEqual([item.get("local_port") for item in channels], [51820, 12222, 443, None])
        self.assertContains(response, "不重启 wstunnel，现有连接都不断")
        self.assertContains(response, f'<a class="back-link" href="{self.url}">')

    def test_this_host_becomes_a_channel_to_127_0_0_1(self):
        self.post(target="local", service="custom", port="8080")
        channel = self.ws_preview.call_args.args[5][-1]
        self.assertEqual((channel["name"], channel["target_host"], channel["target_port"]),
                         ("这台 VPS HTTP", "127.0.0.1", 8080))

    def test_missing_fields_are_marked_without_asking_root(self):
        response = self.post(target="", service="custom", port="0")
        self.assertRedirects(response, self.url, fetch_redirect_response=False)
        page = self.client.get(self.url)
        self.assertContains(page, "选一台设备。")
        self.assertContains(page, "端口必须是 1–65535 的整数。")
        self.ws_preview.assert_not_called()

    def test_root_refusal_keeps_the_draft(self):
        self.ws_preview.side_effect = AgentError("通道目标重复。", code="invalid_params")
        response = self.post()
        self.assertRedirects(response, self.url, fetch_redirect_response=False)
        page = self.client.get(self.url)
        self.assertContains(page, "没能生成预览，未执行任何变更")
        self.assertContains(page, '<option value="10.20.0.101" selected>office-pc（10.20.0.101）</option>')


class AccessMapTests(AccessTestCase):
    """架构图：左边客户端本地端口 → 中间通道 → 右边 AWG 内网里的设备端口，或绕回 VPS 自己的服务。"""

    def test_page_draws_one_path_per_access_and_links_rows(self):
        response = self.client.get(self.url)
        for key in ("ws-awg", "ws-storage-ssh", "ws-storage-https"):
            with self.subTest(key=key):
                self.assertContains(response, f'class="map-pill is-success" data-access="{key}"')
                self.assertContains(response, f'data-access-detail="{key}"')
                self.assertContains(response, f'data-access-row="{key}"')
        self.assertContains(response, f'data-map-endpoint="{reverse("network-access-map")}"')
        self.assertContains(response, 'data-refresh-seconds="30"')
        self.assertContains(response, "access_map.js")

    def test_hops_say_whose_127_0_0_1_and_where_it_lands(self):
        model = self.build()
        awg = model["by_key"]["ws-awg"]
        self.assertTrue(awg["protected"])
        self.assertEqual(awg["hops"][0]["title"], "在跑隧道客户端的设备上，连它自己的 UDP 127.0.0.1:51820")
        self.assertIn("Endpoint 写 127.0.0.1:51820", awg["hops"][0]["detail"])
        self.assertIn("指的是 VPS 本身", awg["hops"][2]["detail"])
        self.assertEqual(awg["hops"][3]["title"], "到这台 VPS 上的 AWG 服务端（UDP :443，内网地址 10.20.0.1）")
        self.assertIn("成了图上右边“AWG 内网”里的一员", awg["hops"][3]["detail"])
        self.assertEqual(awg["hops"][3]["check"], {"text": "VPS 上 AWG 正在监听", "tone": "success"})
        ssh = model["by_key"]["ws-storage-ssh"]
        self.assertIn("改连 127.0.0.1:12222", ssh["hops"][0]["detail"])
        self.assertEqual(ssh["hops"][3]["title"], "由这台 VPS 经 AWG 连到 home-nas 10.20.0.73:22（SSH（22））")
        for access in model["accesses"]:
            text = " ".join(hop["title"] + hop["detail"] for hop in access["hops"])
            self.assertNotIn("中转", text)

    def test_targets_sit_inside_the_awg_group_and_the_vps_itself_in_the_middle(self):
        model = self.build()
        group = model["group"]
        self.assertEqual((group["title"], group["note"]), ("AWG 内网", "VPS 经 AWG 连到这里的设备"))
        [nas] = model["targets"]
        self.assertEqual((nas["label"], nas["address"]), ("home-nas", "10.20.0.73"))
        self.assertEqual([port["label"] for port in nas["ports"]], [":22 SSH（22）", ":443 HTTPS（443）"])
        self.assertEqual([(box["label"], box["address"]) for box in model["peers"]],
                         [("bot-grok", "10.20.0.150"), ("office-pc", "10.20.0.101")])
        for box in [nas, *model["peers"]]:
            self.assertTrue(group["x"] < box["x"] and box["x"] + box["w"] < group["x"] + group["w"])
            self.assertTrue(group["y"] < box["y"] and box["y"] + box["h"] < group["y"] + group["h"])
        self.assertEqual([row["label"] for row in model["self_box"]["rows"]], ["AWG 服务端 10.20.0.1 · UDP :443"])
        self.assertNotIn("这台 VPS", [box["label"] for box in model["targets"]])
        self.assertEqual(model["host"]["note"], "公网 203.0.113.10 · AWG 内网 10.20.0.1")

    def test_awg_channel_joins_the_client_to_the_awg_group(self):
        model = self.build()
        carry, group, self_box, member = model["carry"], model["group"], model["self_box"], model["member"]
        # 外框里有“跑隧道客户端的设备”这一格，虚线从 AWG 服务端连到这一格的左边正中，不是连到外框上
        self.assertEqual((member["label"], member["note"]), ("跑隧道客户端的设备", "经 awg 通道连上后，也在这一组"))
        self.assertTrue(group["y"] < member["y"] and member["y"] + member["h"] < group["y"] + group["h"])
        self.assertTrue(carry["d"].startswith(f"M{self_box['x'] + self_box['w'] - 24},{self_box['y'] + self_box['h']} "))
        self.assertTrue(carry["d"].endswith(f"L{member['x'] - 2},{member['y'] + member['h'] // 2}"), carry["d"])
        html = self.client.get(self.url).content.decode()
        self.assertIn('<g class="map-group">', html)
        self.assertIn('<g class="map-node map-member" data-access-group="ws-awg">', html)
        self.assertIn("经 awg 通道连上后，也在这一组", html)
        # awg 通道停用、没有 AWG 设备时不画这条虚线
        ws = copy.deepcopy(WS)
        ws["config"]["channels"][0]["enabled"] = False
        self.assertIsNone(self.build(ws)["carry"])
        self.assertIsNone(self.build(ws)["member"])
        ws = copy.deepcopy(WS)
        ws["peers"] = []
        model = self.build(ws)
        self.assertIsNone(model["group"])
        self.assertIsNone(model["carry"])
        self.assertEqual(model["targets"][0]["label"], "10.20.0.73")

    def test_labels_are_only_shortened_when_they_do_not_fit(self):
        ws = copy.deepcopy(WS)
        ws["config"]["channels"].append({"id": "storage-admin", "name": "存储管理页", "protocol": "tcp",
                                         "target_host": "10.20.0.73", "target_port": 9443, "enabled": True, "local_port": 29443})
        ws["frontdoor"] = {"fqdn": "www.example.net", "port": 443, "exclusive": True}
        model = self.build(ws)
        pills = {pill["key"]: pill for pill in model["lanes"][0]["pills"]}
        # 通道条上写名称，标识放得下才跟在后面；整段都放得下就不缩写
        self.assertEqual((pills["ws-storage-https"]["label"], pills["ws-storage-https"]["tag"]), ("存储节点 HTTPS", "storage-https"))
        self.assertEqual(pills["ws-storage-admin"]["label"], "存储管理页")
        self.assertEqual(pills["ws-storage-admin"]["full"], "通道 storage-admin  存储管理页")
        self.assertFalse(any("…" in pill["label"] for pill in pills.values()))
        self.assertNotIn("…", model["lanes"][0]["subtitle"])
        self.assertNotIn("…", model["host"]["note"])
        # 真放不下时才截断，并且量的是宽度：中文比英文占地方
        ws["config"]["channels"][-1]["name"] = "家里那台 NAS 的管理网页（存储一号机，平时不要随便动）"
        pill = {pill["key"]: pill for pill in self.build(ws)["lanes"][0]["pills"]}["ws-storage-admin"]
        room = pill["w"] - 28 - 14
        self.assertTrue(pill["label"].endswith("…"), pill["label"])
        self.assertLessEqual(access_map._text_width(pill["label"], 11.5, True), room)
        # 同样的宽度，全是英文时能写得更长
        ws["config"]["channels"][-1]["name"] = "nas-admin-console-for-the-storage-box-number-one-please-be-careful"
        english = {pill["key"]: pill for pill in self.build(ws)["lanes"][0]["pills"]}["ws-storage-admin"]["label"]
        self.assertGreater(len(english), len(pill["label"]))
        self.assertLessEqual(access_map._text_width(english, 11.5, True), room)

    def test_client_box_lists_each_channels_own_local_port(self):
        ws = copy.deepcopy(WS)
        # 本地端口按每条通道记下的来，不是写死的；公网还没放行（没有客户端命令）时也照样写出来
        ws["config"]["channels"][0]["local_port"] = 40000
        ws["config"]["firewall_open"] = False
        ws["instructions"] = {"client_command": "", "channel_forwards": []}
        ws["config"]["channels"].append({"id": "nas-web", "name": "NAS 网页", "protocol": "tcp",
                                         "target_host": "10.20.0.73", "target_port": 5000, "enabled": True})
        model = self.build(ws)
        [client] = model["sources"]
        self.assertEqual((client["label"], client["note"], client["note2"]),
                         ("跑隧道客户端的设备", "可能不止一台，每台只跑它要的通道", "下面是它们各自的 127.0.0.1"))
        labels = [row["label"] for row in client["rows"]]
        # 指向 VPS 自己的 awg 通道排在最后，挨着本机服务方框
        self.assertEqual([labels[0], labels[1], labels[3]],
                         ["TCP 127.0.0.1:12222", "TCP 127.0.0.1:443", "UDP 127.0.0.1:40000"])
        self.assertRegex(labels[2], r"^TCP 127\.0\.0\.1:\d+$")
        awg = model["by_key"]["ws-awg"]
        self.assertIn("Endpoint 写 127.0.0.1:40000", awg["hops"][0]["detail"])
        self.assertIn("才给出客户端命令", awg["hops"][0]["detail"])
        self.assertNotIn("51820", " ".join(hop["title"] + hop["detail"] for hop in awg["hops"]))

    def test_channels_to_the_vps_itself_or_outside_awg_land_where_they_are(self):
        ws = copy.deepcopy(WS)
        ws["config"]["channels"] += [
            {"id": "vps-ssh", "name": "VPS SSH", "protocol": "tcp", "target_host": "10.20.0.1", "target_port": 22,
             "enabled": True, "local_port": 10023},
            {"id": "lan-cam", "name": "摄像头", "protocol": "tcp", "target_host": "192.168.1.20", "target_port": 80,
             "enabled": True, "local_port": 10080},
        ]
        model = self.build(ws)
        self.assertEqual(model["self_box"]["rows"][1]["accesses"], ["ws-vps-ssh"])
        cam = next(box for box in model["targets"] if box["label"] == "192.168.1.20")
        group = model["group"]
        self.assertGreaterEqual(cam["y"], group["y"] + group["h"])  # 不是 AWG 设备：画在外框下面
        self.assertIn("不是已登记的 AWG 设备", model["by_key"]["ws-lan-cam"]["hops"][3]["detail"])

    def test_many_idle_awg_devices_are_summarised(self):
        ws = copy.deepcopy(WS)
        ws["peers"] = PEERS + [{"name": f"phone-{index:02d}", "address": f"10.20.0.{20 + index}"} for index in range(10)]
        model = self.build(ws)
        self.assertEqual(len(model["peers"]), 8)
        self.assertEqual(model["group"]["more"], "另外 4 台")

    def test_tones_follow_firewall_service_and_switches(self):
        ws = copy.deepcopy(WS)
        ws["config"]["firewall_open"] = False
        ws["config"]["channels"][2]["enabled"] = False
        model = self.build(ws)
        self.assertEqual(model["by_key"]["ws-storage-ssh"]["tone"], "warning")
        self.assertEqual(model["by_key"]["ws-storage-https"]["tone"], "neutral")
        self.assertTrue(next(p for p in model["paths"] if p["key"] == "ws-storage-https")["dashed"])
        self.assertEqual(model["summary"], {"danger": 0, "warning": 2, "total": 3})
        ws["service_active"] = False
        ws["config"]["firewall_open"] = True
        self.assertEqual(self.build(ws)["by_key"]["ws-awg"]["tone"], "danger")

    def test_behind_the_frontdoor_the_entry_is_the_frontdoor_not_a_public_port(self):
        ws = copy.deepcopy(WS)
        ws["config"].update({"firewall_open": False, "listen_host": "127.0.0.1"})
        ws["frontdoor"] = {"fqdn": "www.example.net", "port": 443, "exclusive": True}
        self.ws.return_value = ws
        response = self.client.get(self.url)
        self.assertContains(response, "3 条通道 · 客户端连 wss://www.example.net:443")
        self.assertNotContains(response, "公网未放行")
        self.assertNotContains(response, "203.0.113.10:8444")
        model = self.build(ws)
        # 没在公网放行端口也不算“连不上”
        self.assertEqual(model["summary"], {"danger": 0, "warning": 0, "total": 3})
        hop = model["by_key"]["ws-storage-ssh"]["hops"][1]
        self.assertEqual(hop["title"], "经公网连到 wss://www.example.net:443（公网前门），转给 VPS 上的 wstunnel")
        self.assertTrue(hop["check"]["text"].startswith("经前门"))

    def test_every_path_starts_at_a_local_port_and_ends_at_a_port(self):
        model = self.build()
        for path in model["paths"]:
            with self.subTest(path=path["key"]):
                self.assertEqual(path["d"].count("M"), 2)  # 客户端本地端口 → 通道、通道 → 目标端口
        ends = [port for box in model["targets"] for port in box["ports"]] + model["self_box"]["rows"]
        self.assertEqual(sorted(sum((port["accesses"] for port in ends), [])),
                         sorted(access["key"] for access in model["accesses"]))

    def test_refresh_endpoint_returns_only_the_map_and_no_secret(self):
        url = reverse("network-access-map")
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertIn("no-store", response["Cache-Control"])
        body = response.content.decode()
        self.assertIn("data-map-body", body)
        self.assertNotIn("<html", body)
        self.assertNotIn("5" * 32, body)
        self.client.force_login(self.viewer)
        self.assertContains(self.client.get(url), 'data-access="ws-awg"')
        self.client.logout()
        self.assertEqual(self.client.get(url).status_code, 302)

    def test_refresh_survives_the_tunnel_being_unreadable(self):
        self.ws.side_effect = AgentError("down")
        with self.assertLogs("dashboard.views", level="ERROR"):
            response = self.client.get(reverse("network-access-map"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "读不到状态")

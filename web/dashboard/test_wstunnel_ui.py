"""UDP/TCP 隧道页把 root 的状态翻译成检查项、通道卡片和下一步；只用合成数据，不访问管理代理。"""

import copy
import json
import time
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from control_plane.client import AgentError


AWG = {"id": "awg", "name": "AWG 隧道", "protocol": "udp", "target_host": "127.0.0.1", "target_port": 443, "enabled": True}
SSH = {"id": "storage-ssh", "name": "存储节点 SSH", "protocol": "tcp", "target_host": "10.20.0.73", "target_port": 22, "enabled": True}
HTTPS = {"id": "storage-https", "name": "存储节点 HTTPS", "protocol": "tcp", "target_host": "10.20.0.73", "target_port": 443, "enabled": True}
COMMAND = "wstunnel client -L udp://127.0.0.1:51820:127.0.0.1:443 -L tcp://127.0.0.1:10022:10.20.0.73:22 ws://203.0.113.10:8444/" + "5" * 32
STATUS = {
    "schema_version": 1, "available": True, "error": "", "revision": "e" * 64,
    "config": {"schema_version": 1, "enabled": True, "listen_port": 8444, "tls_enabled": False,
               "firewall_open": True, "channels": [AWG, SSH, HTTPS]},
    "awg_udp_port": 443, "path_prefix": "/" + "5" * 32, "binary_installed": True,
    "unit": "server-kit-wstunnel.service", "service_enabled": True, "service_active": True, "listening": True,
    "firewall_active": True, "firewall_open_runtime": True, "firewall_temporary_runtime": False,
    "firewall_in_sync": True, "firewall_pending": False, "default_port": 8443,
    "reserved_ports": [22, 443, 9080], "network_writes": True, "awg_address": "10.20.0.1",
    "instructions": {
        "client_command": COMMAND,
        "channel_forwards": [
            {"id": "awg", "name": "AWG 隧道", "protocol": "udp", "local_port": 51820, "target": "127.0.0.1:443"},
            {"id": "storage-ssh", "name": "存储节点 SSH", "protocol": "tcp", "local_port": 10022, "target": "10.20.0.73:22"},
        ],
        "awg_endpoint": "127.0.0.1:51820", "mtu_note": "建议将 MTU 设为 1280。",
    },
}
FIREWALL = {
    "schema_version": 1, "transaction_type": "wstunnel_firewall", "title": "wstunnel 公网放行", "state": "idle",
    "remaining_seconds": 0, "writes_enabled": True, "ready": True, "blockers": [],
    "changes": [{"label": "公网 TCP 8444（wstunnel）", "current": "已放行", "target": "未放行", "changed": True}],
}
TASK = {
    "id": "task-" + "e" * 32, "action": "network.wstunnel.channels", "actor": "ws-owner",
    "state": "waiting_confirmation", "state_label": "待确认", "terminal": False,
    "preview": {"title": "更新转发通道 wstunnel", "summary": "只变更转发通道并重启 wstunnel 服务。",
                "facts": {"操作": "更新转发通道", "当前": "启用 · 端口 8444 · 公网放行 是", "变更后": "共 3 条通道"}},
}
ADD = {
    "operation": "channels", "channel_operation": "add", "revision": "e" * 64, "channel_id": "nas-ssh",
    "name": "NAS SSH", "protocol": "tcp", "target_host": "10.20.0.73", "target_port": "2200",
}


class WstunnelTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model()
        cls.owner = users.objects.create_superuser("ws-owner", password="test-password-only")
        cls.operator = users.objects.create_user("ws-operator", password="test-password-only", is_staff=True)

    def setUp(self):
        self.client.force_login(self.owner)
        self.url = reverse("network-wstunnel")
        self.preview_url = reverse("network-wstunnel-preview")
        mocks = {}
        for name, value in (
            ("wstunnel_status", copy.deepcopy(STATUS)),
            ("manage_security_transaction", copy.deepcopy(FIREWALL)),
            ("preview_wstunnel_task", copy.deepcopy(TASK)),
            ("confirm_change_task", {}),
        ):
            patcher = patch(f"dashboard.wstunnel_views.{name}", return_value=value)
            self.addCleanup(patcher.stop)
            mocks[name] = patcher.start()
        self.status, self.firewall = mocks["wstunnel_status"], mocks["manage_security_transaction"]
        self.preview, self.confirm = mocks["preview_wstunnel_task"], mocks["confirm_change_task"]

    def page(self, firewall=None, **fields):
        status = copy.deepcopy(STATUS)
        config = fields.pop("config", {})
        status.update(fields)
        status["config"].update(config)
        self.status.return_value = status
        if firewall is not None:
            self.firewall.return_value = {**copy.deepcopy(FIREWALL), **firewall}
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        return response

    def assertCheck(self, response, label, value, tone):
        self.assertContains(response, f'<div class="is-{tone}"><dt>{label}</dt><dd>{value}</dd></div>')

    def sent_channels(self):
        return self.preview.call_args.args[5]


class WstunnelPageTests(WstunnelTestCase):
    def test_healthy_tunnel_reads_as_checks_cards_and_a_client_command(self):
        response = self.page()
        self.assertContains(response, "已启用 · 公网已放行")
        self.assertCheck(response, "服务", "运行中", "success")
        self.assertCheck(response, "监听", "0.0.0.0:8444", "success")
        self.assertCheck(response, "公网放行", "已放行", "success")
        self.assertCheck(response, "转发通道", "3 / 3 条启用", "success")
        self.assertContains(response, "这台 VPS:8444 → UDP 127.0.0.1:443")
        self.assertContains(response, "<code>ws://这台 VPS:8444</code>")
        self.assertContains(response, '<span class="protected-badge">隧道 VPN · 受保护</span>', count=1)
        self.assertContains(response, "客户端本地 127.0.0.1:51820 · AWG 配置里的 Endpoint 指向这里")
        self.assertContains(response, 'aria-label="预览停用 存储节点 SSH"')
        self.assertContains(response, 'aria-label="预览删除 存储节点 HTTPS"')
        # 客户端命令打码显示；完整命令只能由超级管理员验证密码后按需复制。
        self.assertNotContains(response, "5" * 32)
        self.assertContains(response, COMMAND.replace("5" * 32, "‹路径密钥›"))
        self.assertContains(response, f'data-endpoint="{reverse("network-wstunnel-client-command")}"')
        self.assertContains(response, "data-sensitive-auth-modal")
        self.assertContains(response, "生成“关闭公网放行”预览")
        self.assertContains(response, reverse("security-transaction-preview", args=["wstunnel_firewall"]))
        # 不再要求手写 JSON，也不再写死与线上不符的默认端口。
        self.assertNotContains(response, "<textarea")
        self.assertNotContains(response, "8443")

    def test_operator_sees_state_without_any_change_form(self):
        self.client.force_login(self.operator)
        response = self.page()
        self.assertContains(response, "只有超级管理员可以变更公网隧道；当前账号只能查看状态。")
        self.assertNotContains(response, self.preview_url)
        self.assertNotContains(response, "security/transactions/wstunnel_firewall/preview/")
        # 只读账号看不到路径密钥原文，也没有复制完整命令的按钮。
        self.assertNotContains(response, "5" * 32)
        self.assertNotContains(response, reverse("network-wstunnel-client-command"))
        self.assertContains(response, "只有超级管理员能复制带路径密钥的完整命令。")

    def test_problems_come_with_a_next_step_and_host_commands(self):
        response = self.page(service_active=False, listening=False, firewall_in_sync=False)
        self.assertCheck(response, "服务", "未运行", "danger")
        self.assertCheck(response, "公网放行", "运行态不一致", "danger")
        self.assertContains(response, "<strong>server-kit-wstunnel.service 没有运行。</strong> 下一步：")
        self.assertContains(response, 'data-copy-text="systemctl restart server-kit-wstunnel.service"')
        self.assertContains(
            response, 'data-copy-text="SERVER_KIT_NETWORK_WRITES=1 moonsage-server manager network wstunnel firewall-restore --json"',
        )

    def test_enabled_but_closed_firewall_says_devices_cannot_connect_yet(self):
        response = self.page(config={"firewall_open": False}, instructions={"client_command": ""},
                             firewall={"changes": [{"label": "公网", "current": "未放行", "target": "已放行"}]})
        self.assertCheck(response, "公网放行", "未放行", "warning")
        self.assertContains(response, "还没有放行，受限网络里的设备暂时连不上。")
        self.assertContains(response, "生成“放行公网端口”预览")
        self.assertContains(response, "启用服务、放行公网端口并至少启用一条通道后，这里会给出客户端命令。")
        self.assertNotContains(response, "readonly")

    def test_pending_firewall_blocks_changes_and_points_to_security_page(self):
        response = self.page(firewall_pending=True, firewall={"state": "pending", "remaining_seconds": 200})
        self.assertCheck(response, "公网放行", "待确认", "warning")
        self.assertContains(response, "公网放行事务待确认，确认或回滚之前不能修改隧道。")
        self.assertContains(response, f'{reverse("security-transactions")}#transaction-wstunnel_firewall')
        self.assertNotContains(response, self.preview_url)

    def test_disabled_tunnel_keeps_channels_read_only_and_offers_enable(self):
        response = self.page(config={"enabled": False, "firewall_open": False}, service_active=False,
                             listening=False, instructions={"client_command": ""},
                             firewall={"ready": False, "blockers": ["请先启用 wstunnel 服务。"]})
        self.assertContains(response, "未启用")
        self.assertCheck(response, "服务", "已停用", "neutral")
        self.assertContains(response, "启用 wstunnel 后才能编辑通道")
        self.assertNotContains(response, "新增转发通道")
        self.assertNotContains(response, 'name="channel_operation"')
        self.assertContains(response, 'name="operation" value="enable"')
        self.assertContains(response, "<li>请先启用 wstunnel 服务。</li>")
        self.assertNotContains(response, "security/transactions/wstunnel_firewall/preview/")

    def test_behind_the_frontdoor_the_page_reads_as_the_frontdoor_config(self):
        """经公网前门时：客户端连前门的 wss://域名:443，wstunnel 只听本机，不再出现“公网 TCP 8444”那一套。"""
        frontdoor_command = COMMAND.replace("ws://203.0.113.10:8444/", "wss://www.example.net:443 ")
        response = self.page(config={"firewall_open": False, "listen_host": "127.0.0.1"},
                             frontdoor={"fqdn": "www.example.net", "port": 443, "exclusive": True},
                             public_host="203.0.113.10", firewall_in_sync=True,
                             instructions={**STATUS["instructions"], "client_command": frontdoor_command})
        self.assertContains(response, "已启用 · 经公网前门")
        self.assertContains(response, "<code>wss://www.example.net:443</code>")
        self.assertCheck(response, "监听", "127.0.0.1:8444", "success")
        self.assertCheck(response, "客户端连", "www.example.net:443", "success")
        self.assertCheck(response, "传输", "WSS（TLS 由公网前门做）", "neutral")
        self.assertContains(response, "www.example.net:443 → UDP 127.0.0.1:443")
        self.assertContains(response, "<h2 id=\"wstunnel-settings-title\">本机监听端口</h2>")
        # 公网放行那一套和 TLS 开关都不出现
        for stale in ("公网 :8444", "公网 TCP 8444", "公网放行 · 高风险", "放行公网端口", "未放行", "使用 TLS（wss）",
                      "WS（不加密）", "203.0.113.10:8444"):
            self.assertNotContains(response, stale)
        self.assertNotContains(response, reverse("security-transaction-preview", args=["wstunnel_firewall"]))

    def test_behind_the_frontdoor_a_leftover_public_port_is_offered_for_closing(self):
        response = self.page(frontdoor={"fqdn": "www.example.net", "port": 443, "exclusive": False})
        self.assertContains(response, "直连公网端口 · 经前门后用不上，建议关闭")
        self.assertContains(response, "生成“关闭公网放行”预览")

    def test_port_is_read_only_while_the_firewall_is_open(self):
        response = self.page()
        self.assertContains(response, 'value="8444" required readonly aria-readonly="true"')
        self.assertContains(response, "公网已放行时不能修改端口，先在上方关闭放行。")

    def test_read_failures_explain_that_nothing_changed(self):
        self.status.side_effect = AgentError("管理代理未响应", code="timeout")
        with self.assertLogs("dashboard.views", level="ERROR"):
            response = self.client.get(self.url)
        self.assertContains(response, "暂时无法读取 wstunnel 状态：管理代理未响应。下一步：")
        self.assertNotContains(response, "（timeout）")
        self.assertContains(response, "读取失败不会改变任何配置")
        self.status.side_effect = None
        self.status.return_value = {**copy.deepcopy(STATUS), "available": False, "error": "缺少 AWG 状态文件。"}
        response = self.client.get(self.url)
        self.assertContains(response, "缺少 AWG 状态文件。")
        self.assertContains(response, "公网隧道暂不可用")

    def test_firewall_read_failure_does_not_hide_the_page(self):
        self.firewall.side_effect = AgentError("旧版 root 不支持", code="invalid_params")
        with self.assertLogs("dashboard.views", level="ERROR"):
            response = self.page()
        self.assertContains(response, "暂时无法读取公网放行事务：旧版 root 不支持。")
        self.assertContains(response, "转发通道")


class WstunnelChangeTests(WstunnelTestCase):
    def post(self, **data):
        return self.client.post(self.preview_url, data)

    def test_toggling_a_channel_sends_the_whole_list_with_only_that_channel_changed(self):
        response = self.post(operation="channels", channel_operation="disable", channel_id="storage-https",
                             revision="e" * 64)
        self.assertContains(response, "<h1>停用通道「存储节点 HTTPS」</h1>")
        self.assertContains(response, "<dt>通道</dt><dd>存储节点 HTTPS · TCP 10.20.0.73:443</dd>")
        # 状态里没有 hot_reload：服务还在用旧的启动方式，这一次会重启。
        self.assertContains(response, "这一次会重启 wstunnel，之后改通道不再重启")
        self.assertContains(response, '<button class="action-button danger-button" type="submit">确认停用通道</button>')
        self.assertNotContains(response, 'name="confirm_text"')
        self.assertContains(response, f'href="{self.url}#wstunnel-channel-storage-https"')
        operation, port, tls, revision, actor, channels = self.preview.call_args.args
        self.assertEqual((operation, revision, actor), ("channels", "e" * 64, "ws-owner"))
        self.assertEqual([(item["id"], item["enabled"]) for item in channels],
                         [("awg", True), ("storage-ssh", True), ("storage-https", False)])

    def test_update_keeps_enabled_state_and_shows_what_changes(self):
        response = self.post(operation="channels", channel_operation="update", channel_id="storage-ssh",
                             revision="e" * 64, name="存储节点 SSH", protocol="tcp", target_host="10.20.0.73",
                             target_port="2200")
        self.assertContains(response, "<dt>修改前</dt><dd>存储节点 SSH · TCP 10.20.0.73:22</dd>")
        self.assertContains(response, "<dt>通道</dt><dd>存储节点 SSH · TCP 10.20.0.73:2200</dd>")
        self.assertEqual(self.sent_channels()[1], {**SSH, "name": "存储节点 SSH", "target_port": 2200})

    def test_add_and_delete_append_or_remove_one_channel(self):
        self.post(**ADD)
        self.assertEqual([item["id"] for item in self.sent_channels()], ["awg", "storage-ssh", "storage-https", "nas-ssh"])
        self.post(operation="channels", channel_operation="delete", channel_id="awg", revision="e" * 64)
        self.assertEqual([item["id"] for item in self.sent_channels()], ["storage-ssh", "storage-https"])

    def test_form_errors_keep_the_draft_and_mark_the_field_without_asking_root(self):
        response = self.post(**{**ADD, "target_port": "443", "target_host": "10.20.0.73", "protocol": "tcp"})
        self.assertRedirects(response, self.url, fetch_redirect_response=False)
        page = self.client.get(self.url)
        self.assertContains(page, '<details id="wstunnel-create" class="proxy-create-panel tcp-split-create" open>')
        self.assertContains(page, '<small class="form-error">通道目标重复（协议、主机与端口组合必须唯一）。</small>', count=1)
        self.assertContains(page, 'value="nas-ssh"')
        self.assertContains(page, "已填写的内容已保留。")
        self.preview.assert_not_called()

        self.post(**{**ADD, "channel_id": "Bad ID", "target_port": "0"})
        page = self.client.get(self.url)
        self.assertContains(page, "通道标识必须以小写字母开头")
        self.assertContains(page, "目标端口必须是 1–65535 的整数。")
        self.preview.assert_not_called()

        self.post(**{**ADD, "channel_id": "awg"})
        self.assertContains(self.client.get(self.url), "通道标识 awg 已存在。")

    def test_update_errors_reopen_the_editor_of_that_channel(self):
        self.post(operation="channels", channel_operation="update", channel_id="storage-ssh", revision="e" * 64,
                  name="存储节点 SSH", protocol="tcp", target_host="bad host!", target_port="22")
        page = self.client.get(self.url).content.decode()
        editor = page.split('id="wstunnel-channel-storage-ssh"', 1)[1].split("</article>", 1)[0]
        self.assertIn('<details class="airport-editor" open>', editor)
        self.assertIn('<small class="form-error">目标主机名格式无效。</small>', editor)
        self.assertIn('value="bad host!"', editor)
        self.assertIn("data-focus-preview", editor)

    def test_editor_shows_each_channels_local_port_and_blank_keeps_it(self):
        page = self.page().content.decode()
        for channel_id, port in (("awg", "51820"), ("storage-ssh", "10022")):
            with self.subTest(channel=channel_id):
                editor = page.split(f'id="wstunnel-channel-{channel_id}"', 1)[1].split("</article>", 1)[0]
                self.assertIn(f'name="local_port" min="1" max="65535" inputmode="numeric" value="{port}"', editor)
                self.assertIn("留空时沿用现在的", editor)
        create = page.split('id="wstunnel-create"', 1)[1]
        self.assertIn('name="local_port" min="1" max="65535" inputmode="numeric" value=""', create)
        self.assertIn("留空时自动分配", create)
        # 留空：新增时不带端口（由 root 分配），修改时沿用原来记下的
        self.post(**ADD)
        self.assertNotIn("local_port", self.sent_channels()[-1])
        status = copy.deepcopy(STATUS)
        status["config"]["channels"][1] = {**SSH, "local_port": 10022}
        self.status.return_value = status
        self.post(operation="channels", channel_operation="update", channel_id="storage-ssh", revision="e" * 64,
                  name="存储节点 SSH", protocol="tcp", target_host="10.20.0.73", target_port="22", local_port="")
        self.assertEqual(self.sent_channels()[1]["local_port"], 10022)

    def test_changing_only_the_local_port_explains_the_client_side(self):
        status = copy.deepcopy(STATUS)
        status["hot_reload"] = True
        status["config"]["channels"][0] = {**AWG, "local_port": 51820}
        self.status.return_value = status
        response = self.post(operation="channels", channel_operation="update", channel_id="awg", revision="e" * 64,
                             name="AWG 隧道", protocol="udp", target_choice="local", target_port="443",
                             local_port="40000")
        self.assertEqual(self.sent_channels()[0], {**AWG, "local_port": 40000})
        self.assertContains(response, "客户端那台设备要换成新命令（本地端口 51820 → 40000）")
        self.assertContains(response, "AWG 配置里的 Endpoint 也要改成 127.0.0.1:40000")
        self.assertContains(response, "wstunnel 不重启、现有连接都不断")
        self.assertContains(response, "<dt>客户端本地端口</dt><dd>127.0.0.1:51820 → 127.0.0.1:40000</dd>")
        self.assertContains(response, "换本地端口：AWG 隧道 在客户端那台设备上从 <code>127.0.0.1:51820</code> 换成 <code>127.0.0.1:40000</code>")
        self.assertContains(response, "<code>-L &#x27;udp://127.0.0.1:40000:127.0.0.1:443?timeout_sec=0&#x27;</code>")
        self.assertNotContains(response, "去掉：")
        self.assertNotContains(response, "被服务端拒绝")
        self.assertNotContains(response, "改错了经隧道接入的 VPN 就连不上")

    def test_privileged_local_port_like_the_boxs_443_can_be_recorded(self):
        # 客户端设备上 storage-https 实际用的是 127.0.0.1:443：1024 以下也要能照实登记
        status = copy.deepcopy(STATUS)
        status["hot_reload"] = True
        self.status.return_value = status
        response = self.post(operation="channels", channel_operation="update", channel_id="storage-https",
                             revision="e" * 64, name="存储节点 HTTPS", protocol="tcp", target_host="10.20.0.73",
                             target_port="443", local_port="443")
        self.assertEqual(self.sent_channels()[2], {**HTTPS, "local_port": 443})
        self.assertContains(response, "<code>-L tcp://127.0.0.1:443:10.20.0.73:443</code>")
        page = self.page().content.decode()
        self.assertIn('name="local_port" min="1" max="65535"', page)
        self.assertIn("1024 以下的端口要客户端有权限", page)

    def test_bad_or_duplicate_local_port_is_marked_on_the_field(self):
        base = {"operation": "channels", "channel_operation": "update", "channel_id": "storage-ssh",
                "revision": "e" * 64, "name": "存储节点 SSH", "protocol": "tcp", "target_host": "10.20.0.73",
                "target_port": "22"}
        for value, message in (("0", "客户端本地端口要填 1–65535 的整数，或者留空。"),
                               ("65536", "客户端本地端口要填 1–65535 的整数，或者留空。"),
                               ("abc", "客户端本地端口要填 1–65535 的整数，或者留空。")):
            with self.subTest(value=value):
                self.post(**base, local_port=value)
                editor = self.client.get(self.url).content.decode().split('id="wstunnel-channel-storage-ssh"', 1)[1]
                self.assertIn(f'<small class="form-error">{message}</small>', editor.split("</article>", 1)[0])
        status = copy.deepcopy(STATUS)
        status["config"]["channels"][2] = {**HTTPS, "local_port": 10443}
        self.status.return_value = status
        self.post(**base, local_port="10443")
        editor = self.client.get(self.url).content.decode().split('id="wstunnel-channel-storage-ssh"', 1)[1]
        self.assertIn('<small class="form-error">通道的客户端本地端口重复。</small>', editor.split("</article>", 1)[0])
        self.preview.assert_not_called()

    def test_stale_page_and_root_refusals_explain_the_next_step(self):
        response = self.client.post(self.preview_url, {"operation": "channels", "channel_operation": "disable",
                                                       "channel_id": "storage-ssh", "revision": "0" * 64}, follow=True)
        self.assertContains(response, "：配置已被其他会话修改，请刷新后重试。下一步：页面上的配置已过期")
        self.assertNotContains(response, "（wstunnel_stale）")
        self.preview.assert_not_called()

        self.preview.side_effect = AgentError("公网放行事务待确认，请先确认或回滚。", code="operation_forbidden")
        response = self.client.post(self.preview_url, {"operation": "configure", "listen_port": "8445",
                                                       "revision": "e" * 64}, follow=True)
        self.assertContains(response, "无法生成“调整 wstunnel”的变更预览，未执行任何变更：公网放行事务待确认")
        self.assertContains(response, "下一步：先到“安全事务”确认或回滚 wstunnel 公网放行")

        self.preview.side_effect = None
        response = self.client.post(self.preview_url, {"operation": "configure", "listen_port": "80",
                                                       "revision": "e" * 64}, follow=True)
        self.assertContains(response, "未执行任何变更：监听端口必须是 1024–65535 的整数。")

    def protected(self, text):
        """root 在预览里标出要手打的文字（lib.protected_confirm_text 算出）。"""
        task = copy.deepcopy(TASK)
        task["preview"]["protected_confirm"] = text
        self.preview.return_value = task

    def test_service_operations_send_listen_settings(self):
        self.protected("切换加密")
        response = self.client.post(self.preview_url, {"operation": "configure", "listen_port": "8444",
                                                       "tls_enabled": "on", "revision": "e" * 64})
        self.assertContains(response, "<h1>调整 wstunnel</h1>")
        self.assertContains(response, "客户端要换成新命令（ws ↔ wss），换之前一直连不上")
        self.assertContains(response, "确认请输入「切换加密」")
        self.assertEqual(self.preview.call_args.args[:5], ("configure", 8444, True, "e" * 64, "ws-owner"))
        self.protected("8445")
        response = self.client.post(self.preview_url, {"operation": "configure", "listen_port": "8445",
                                                       "revision": "e" * 64})
        self.assertContains(response, "客户端要换成新端口的命令，换之前一直连不上")
        self.assertContains(response, "确认请输入「8445」")
        self.protected("停用")
        response = self.client.post(self.preview_url, {"operation": "disable", "revision": "e" * 64})
        self.assertContains(response, "经隧道接入的 VPN 和所有经隧道的连接会一直断，直到重新启用")
        self.assertContains(response, "确认请输入「停用」")
        self.assertEqual(self.preview.call_args.args[:3], ("disable", 0, False))
        self.protected("")
        response = self.client.post(self.preview_url, {"operation": "configure", "listen_port": "8444",
                                                       "revision": "e" * 64})
        self.assertNotContains(response, 'name="confirm_text"')

    def test_channel_change_behind_the_frontdoor_offers_the_frontdoor_command(self):
        status = copy.deepcopy(STATUS)
        status["config"].update({"firewall_open": False, "listen_host": "127.0.0.1"})
        status["frontdoor"] = {"fqdn": "www.example.net", "port": 443, "exclusive": True}
        self.status.return_value = status
        response = self.post(**ADD)
        html = response.content.decode()
        self.assertIn("--http-upgrade-path-prefix ‹路径密钥› wss://www.example.net:443", html)
        self.assertNotIn(":8444", html)

    def test_tls_setting_is_carried_over_unchanged_behind_the_frontdoor(self):
        frontdoor = {"fqdn": "www.example.net", "port": 443, "exclusive": True}
        response = self.page(frontdoor=frontdoor)
        self.assertNotContains(response, 'name="tls_enabled"')
        response = self.page(frontdoor=frontdoor, config={"tls_enabled": True})
        self.assertContains(response, '<input type="hidden" name="tls_enabled" value="on">')

    def test_listening_locally_without_a_frontdoor_says_nobody_can_connect(self):
        response = self.page(config={"firewall_open": False, "listen_host": "127.0.0.1"}, frontdoor=None,
                             instructions={"client_command": ""})
        self.assertContains(response, "wstunnel 只听本机，但读不到公网前门，受限网络里的设备连不上。")
        self.assertContains(response, "又读不到公网前门，客户端现在连不上。")
        self.assertNotContains(response, "生成“放行公网端口”预览")

    def test_firewall_read_failure_stays_visible_behind_the_frontdoor(self):
        self.firewall.side_effect = AgentError("旧版 root 不支持", code="invalid_params")
        with self.assertLogs("dashboard.views", level="ERROR"):
            response = self.page(config={"firewall_open": False, "listen_host": "127.0.0.1"},
                                 frontdoor={"fqdn": "www.example.net", "port": 443, "exclusive": True})
        self.assertContains(response, "暂时无法读取公网放行事务：旧版 root 不支持。")

    def test_port_change_behind_the_frontdoor_says_the_frontdoor_must_follow(self):
        self.status.return_value = {**copy.deepcopy(STATUS), "frontdoor": {"fqdn": "www.example.net", "port": 443, "exclusive": True}}
        response = self.client.post(self.preview_url, {"operation": "configure", "listen_port": "8445",
                                                       "revision": "e" * 64})
        self.assertContains(response, "公网前门要跟着改，改之前经隧道的连接都断")
        self.assertContains(response, "echo &#x27;{&quot;actor&quot;:&quot;root&quot;}&#x27; | SERVER_KIT_NETWORK_WRITES=1 "
                                      "moonsage-server manager network frontdoor apply --json")
        self.assertNotContains(response, "客户端要换成新端口的命令")

    def test_preview_and_execute_require_a_superuser_post(self):
        self.assertEqual(self.client.get(self.preview_url).status_code, 405)
        self.client.force_login(self.operator)
        self.assertEqual(self.client.post(self.preview_url, ADD).status_code, 403)
        self.client.logout()
        self.assertEqual(self.client.post(self.preview_url, ADD).status_code, 302)
        self.preview.assert_not_called()

    def test_execute_confirms_and_reports_uncertain_outcomes(self):
        execute = reverse("network-wstunnel-execute")
        response = self.client.post(execute, {"task_id": TASK["id"]})
        self.assertRedirects(response, reverse("change-task-detail", args=[TASK["id"]]), fetch_redirect_response=False)
        self.assertEqual(self.client.post(execute, {"task_id": "nope"}).status_code, 400)
        self.confirm.side_effect = TimeoutError()
        response = self.client.post(execute, {"task_id": TASK["id"]}, follow=True)
        self.assertContains(response, "无法确定 wstunnel 任务是否已进入队列：管理代理响应超时")


class WstunnelProtectionTests(WstunnelTestCase):
    """AWG 通道是经隧道接入的 VPN：停用、删除、修改都要在确认页手打名称才执行。"""

    def preview_awg(self, operation="disable"):
        task = copy.deepcopy(TASK)
        task["preview"]["protected_confirm"] = "AWG 隧道"
        self.preview.return_value = task
        response = self.client.post(self.preview_url, {"operation": "channels", "channel_operation": operation,
                                                       "channel_id": "awg", "revision": "e" * 64})
        self.assertEqual(response.status_code, 200)
        return response

    def test_awg_card_has_no_one_click_disable(self):
        response = self.page()
        card = response.content.decode().split('id="wstunnel-channel-awg"', 1)[1].split("</article>", 1)[0]
        head = card.split('<details class="airport-editor"', 1)[0]
        self.assertNotIn('name="channel_operation" value="disable"', head)
        self.assertIn("停用这条通道", card)
        # 别的通道仍然一键预览停用。
        self.assertContains(response, 'aria-label="预览停用 存储节点 SSH"')

    def test_disabling_awg_requires_typing_its_name(self):
        response = self.preview_awg()
        self.assertContains(response, "这条是 AWG 通道")
        self.assertContains(response, "确认请输入「AWG 隧道」")
        self.assertContains(response, 'name="confirm_text"')
        # 停用 AWG 不提示“换新命令”：要做的是别停它。
        self.assertNotContains(response, "客户端那边要做的")
        # 手打的文字原样交给 services.confirm_change_task，由它按任务里 root 标的那一项核对（见 ConfirmHelperTests）。
        execute = reverse("network-wstunnel-execute")
        response = self.client.post(execute, {"task_id": TASK["id"], "confirm_text": " AWG 隧道 "})
        self.assertRedirects(response, reverse("change-task-detail", args=[TASK["id"]]), fetch_redirect_response=False)
        self.confirm.assert_called_once_with(TASK["id"], "ws-owner", " AWG 隧道 ")
        self.confirm.side_effect = AgentError("这一步会断开经隧道接入的 VPN，需要在确认框里输入「AWG 隧道」",
                                              code="confirm_text_required")
        response = self.client.post(execute, {"task_id": TASK["id"], "confirm_text": "awg"}, follow=True)
        self.assertContains(response, "需要在确认框里输入「AWG 隧道」")
        self.assertContains(response, "在确认页的确认框里输入要求的文字")

    def test_deleting_or_editing_awg_is_protected_too(self):
        self.assertContains(self.preview_awg("delete"), "确认请输入「AWG 隧道」")
        task = copy.deepcopy(TASK)
        task["preview"]["protected_confirm"] = "AWG 隧道"
        self.preview.return_value = task
        response = self.client.post(self.preview_url, {
            "operation": "channels", "channel_operation": "update", "channel_id": "awg", "revision": "e" * 64,
            "name": "AWG 隧道", "protocol": "udp", "target_choice": "local", "target_port": "51820",
        })
        self.assertContains(response, "改错了经隧道接入的 VPN 就连不上")
        self.assertContains(response, "确认请输入「AWG 隧道」")

    def test_ordinary_channel_needs_no_typing(self):
        self.client.post(self.preview_url, {"operation": "channels", "channel_operation": "disable",
                                            "channel_id": "storage-ssh", "revision": "e" * 64})
        response = self.client.post(reverse("network-wstunnel-execute"), {"task_id": TASK["id"]})
        self.assertRedirects(response, reverse("change-task-detail", args=[TASK["id"]]), fetch_redirect_response=False)
        self.confirm.assert_called_once()


class ConfirmHelperTests(TestCase):
    """services.confirm_change_task：所有确认入口共用，按任务预览里 root 标的 protected_confirm 核对手打文字。"""

    def run_confirm(self, preview, text):
        from dashboard import services

        task = {"id": TASK["id"], "preview": preview}
        with patch.object(services, "change_task", return_value=task), \
                patch.object(services, "AgentClient") as client:
            client.return_value.request.return_value = {"ok": True}
            try:
                services.confirm_change_task(TASK["id"], "ws-owner", text)
            except AgentError as error:
                return error, client.return_value.request
            return None, client.return_value.request

    def test_protected_task_needs_the_exact_text(self):
        for text in ("", "awg", "AWG"):
            with self.subTest(text=text):
                error, request = self.run_confirm({"protected_confirm": "AWG 隧道"}, text)
                self.assertEqual(error.code, "confirm_text_required")
                request.assert_not_called()
        error, request = self.run_confirm({"protected_confirm": "AWG 隧道"}, " AWG 隧道 ")
        self.assertIsNone(error)
        request.assert_called_once_with("task.confirm", {"task_id": TASK["id"], "actor": "ws-owner"})

    def test_unprotected_tasks_confirm_as_before(self):
        error, request = self.run_confirm({"protected_confirm": ""}, "")
        self.assertIsNone(error)
        error, request = self.run_confirm({"title": "别的任务"}, "")
        self.assertIsNone(error)

    def test_other_confirm_endpoints_cannot_skip_the_check(self):
        """把受保护的 wstunnel 任务交给托管端口的确认地址：同一个 helper 照样拦下。"""
        from dashboard import services

        owner = get_user_model().objects.create_superuser("helper-owner", password="test-password-only")
        self.client.force_login(owner)
        task = {"id": TASK["id"], "preview": {"protected_confirm": "AWG 隧道"}}
        with patch.object(services, "change_task", return_value=task), \
                patch.object(services, "AgentClient") as client:
            self.client.post(reverse("managed-port-execute"), {"task_id": TASK["id"], "service_id": "clash"})
            client.return_value.request.assert_not_called()


class WstunnelHotReloadCopyTests(WstunnelTestCase):
    def test_hot_reload_says_no_restart_and_shows_client_diff(self):
        self.status.return_value = {**copy.deepcopy(STATUS), "hot_reload": True, "active_connections": 2,
                                    "public_host": "203.0.113.10"}
        response = self.client.post(self.preview_url, {**ADD, "channel_id": "", "target_choice": "10.20.0.73",
                                                       "target_host": ""})
        self.assertContains(response, "不重启 wstunnel，现有连接都不断")
        self.assertContains(response, "wstunnel 自动重新加载（不重启）")
        self.assertContains(response, "<dt>现在</dt><dd>2 条隧道连接</dd>")
        self.assertContains(response, "客户端那边要做的")
        self.assertContains(response, "-L tcp://127.0.0.1:22200:10.20.0.73:2200")
        self.assertNotContains(response, "5" * 32)
        self.assertNotContains(response, 'class="action-button danger-button"')
        # 标识留空时按名称自动生成。
        self.assertEqual(self.sent_channels()[-1]["id"], "nas-ssh")

    def test_without_hot_reload_this_time_restarts(self):
        response = self.client.post(self.preview_url, ADD)
        self.assertContains(response, "这一次会重启 wstunnel，之后改通道不再重启")
        self.assertContains(response, "重启 wstunnel（换成自动重新加载）")

    def test_target_picker_offers_this_host_peers_and_other(self):
        self.status.return_value = {**copy.deepcopy(STATUS), "peers": [{"name": "home-nas", "address": "10.20.0.73"}]}
        response = self.client.get(self.url)
        self.assertContains(response, '<option value="local">本机（这台服务器上的服务）</option>')
        self.assertContains(response, '<option value="10.20.0.73">home-nas（10.20.0.73）</option>')
        self.assertContains(response, '<option value="other">其他地址…</option>')
        self.client.post(self.preview_url, {**ADD, "target_choice": "local", "target_host": "ignored"})
        self.assertEqual(self.sent_channels()[-1]["target_host"], "127.0.0.1")
        self.client.post(self.preview_url, {**ADD, "target_choice": "other", "target_host": "nas.lan"})
        self.assertEqual(self.sent_channels()[-1]["target_host"], "nas.lan")


class WstunnelClientCommandTests(WstunnelTestCase):
    def test_only_unlocked_superusers_get_the_full_command(self):
        url = reverse("network-wstunnel-client-command")
        self.assertEqual(self.client.get(url).status_code, 405)
        self.client.force_login(self.operator)
        self.assertEqual(self.client.post(url).status_code, 403)
        self.client.force_login(self.owner)
        locked = self.client.post(url)
        self.assertEqual(locked.status_code, 403)
        self.assertEqual(json.loads(locked.content)["code"], "sensitive_unlock_required")
        session = self.client.session
        session["sensitive_resource_unlocked_at"] = int(time.time())
        session.save()
        response = self.client.post(url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(json.loads(response.content)["value"], COMMAND)
        self.assertIn("no-store", response["Cache-Control"])
        self.status.return_value = {**copy.deepcopy(STATUS), "instructions": {"client_command": ""}}
        self.assertEqual(self.client.post(url).status_code, 409)

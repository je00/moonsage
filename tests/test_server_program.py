"""debian_file_manager.sh 内嵌的下载服务程序（server.py）：Clash 订阅服务跑的就是它。"""

from __future__ import annotations

import http.client
import importlib.util
import json
import re
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

from lib import server_kit_profile_tokens as tokens


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "debian_file_manager.sh"
TOKEN = "c" * 64
ONCE_TOKEN = "e" * 64


def load_server_module():
    source = SCRIPT.read_text(encoding="utf-8")
    match = re.search(r"^  cat > \"\$\{temp_server\}\" <<'PYTHON'\n(.*?)\nPYTHON$", source, re.S | re.M)
    assert match, "无法提取内嵌 Python 服务程序"
    directory = tempfile.mkdtemp()
    path = Path(directory) / "server.py"
    path.write_text(match.group(1) + "\n", encoding="utf-8")
    spec = importlib.util.spec_from_file_location("secure_file_server", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


server = load_server_module()


class PlainServer(ThreadingHTTPServer):
    """测试用明文服务，复用生产的请求处理逻辑。"""

    daemon_threads = True


class ServerProgramTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.payload = self.root / "clash-phone.yaml"
        self.payload.write_bytes(b"proxies: []\n")
        self.config = self.root / "clash-config.json"
        self.config.write_text(json.dumps({
            "mode": "clash", "port": 52541, "server_address": "vpn.example.com",
            "cert_path": "/unused/server.crt", "key_path": "/unused/server.key",
            "downloads": [{
                "peer_name": "phone", "token": TOKEN, "download_name": "clash-phone.yaml",
                "payload_path": str(self.payload), "content_type": "text/yaml; charset=utf-8",
            }],
        }), encoding="utf-8")

    def start(self):
        config = server.load_config(str(self.config))
        httpd = PlainServer(("127.0.0.1", 0), server.FileHandler)
        server.configure(httpd, config)
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.port = httpd.server_address[1]

    def request(self, method, path, headers=None):
        status, _headers, body = self.full_request(method, path, headers)
        return status, body

    def full_request(self, method, path, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request(method, path, headers=headers or {})
            response = connection.getresponse()
            return response.status, sorted(response.getheaders()), response.read()
        finally:
            connection.close()

    def test_clash_config_loads_and_downloads_are_served_by_token(self):
        self.start()
        path = f"/{TOKEN}/clash-phone.yaml"
        self.assertEqual(self.request("GET", path), (200, b"proxies: []\n"))
        self.assertEqual(self.request("GET", path, {"Range": "bytes=0-6"}), (206, b"proxies"))
        self.assertEqual(self.request("GET", f"/{'d' * 64}/clash-phone.yaml"), (404, b"Not Found\n"))
        # 普通文件服务下线后不再有任何 POST 入口（原来的短信验证码接收口也一起删了）
        self.assertEqual(self.request("POST", f"/{TOKEN}/sms"), (404, b"Not Found\n"))

    def with_profile(self, **profile):
        document = json.loads(self.config.read_text(encoding="utf-8"))
        document["downloads"][0]["profile"] = profile
        self.config.write_text(json.dumps(document), encoding="utf-8")

    def test_profile_only_route_reads_signed_content_from_one_file(self):
        config = json.loads(self.config.read_text())
        body = '{"schema": 1}\n'
        mac = "1" * 64
        envelope = self.root / "profile.json"
        envelope.write_text(json.dumps({"format": "moonsage-profile-file-v1", "profile": body, "mac": mac}))
        item = {"download_name": "moonsage-phone.json", "payload_path": str(envelope), "signed_profile": True}
        config["downloads"] = [{"peer_name": "phone", "token": TOKEN, "profile": item}]
        config["one_time"] = [{**item, "token": ONCE_TOKEN, "download_name": "moonsage-enroll.json",
                               "expires_epoch": int(time.time()) + 60}]
        config["one_time_state_dir"] = str(self.root)
        self.config.write_text(json.dumps(config))
        self.start()
        for token, name in ((TOKEN, "moonsage-phone.json"), (ONCE_TOKEN, "moonsage-enroll.json")):
            status, headers, payload = self.full_request("GET", f"/{token}/{name}")
            self.assertEqual((status, payload), (200, body.encode()))
            self.assertEqual(dict(headers)["X-MoonSage-Profile-MAC"], mac)
        self.assertEqual(self.request("GET", f"/{ONCE_TOKEN}/moonsage-enroll.json")[0], 404)

    def test_client_profile_rides_on_the_subscription_token(self):
        """客户端档案和订阅同一个令牌、换个文件名（docs/client/客户端设计.md 7.1）。"""
        body = b'{"schema": 1}\n'
        (self.root / "moonsage-phone.json").write_bytes(body)
        self.with_profile(download_name="moonsage-phone.json", payload_path=str(self.root / "moonsage-phone.json"),
                          content_type="application/json; charset=utf-8", sha256="e" * 64, file_size=len(body))
        self.start()
        status, headers, payload = self.full_request("GET", f"/{TOKEN}/moonsage-phone.json")
        self.assertEqual((status, payload), (200, body))
        self.assertIn(("Content-Type", "application/json; charset=utf-8"), headers)
        self.assertIn(("Cache-Control", "private, no-store"), headers)
        self.assertEqual(self.request("GET", f"/{TOKEN}/clash-phone.yaml"), (200, b"proxies: []\n"))

    def test_subscription_tells_clients_how_often_to_update(self):
        """X17：订阅（yaml）响应带 profile-update-interval（小时）：原版 Clash Verge 导入时没手填间隔就照它自动更新
        （不带就一直不更新），和 App 自动配置的 360 分钟一样是 6 小时。档案、一次性档案不带。"""
        body = b'{"schema": 1}\n'
        (self.root / "moonsage-phone.json").write_bytes(body)
        self.with_profile(download_name="moonsage-phone.json", payload_path=str(self.root / "moonsage-phone.json"),
                          content_type="application/json; charset=utf-8", sha256="e" * 64, file_size=len(body))
        self.start()
        status, headers, _body = self.full_request("GET", f"/{TOKEN}/clash-phone.yaml")
        self.assertEqual(status, 200)
        self.assertIn(("profile-update-interval", "6"), headers)
        status, headers, _body = self.full_request("HEAD", f"/{TOKEN}/clash-phone.yaml")
        self.assertIn(("profile-update-interval", "6"), headers)
        status, headers, _body = self.full_request("GET", f"/{TOKEN}/moonsage-phone.json")
        self.assertEqual(status, 200)
        self.assertNotIn("profile-update-interval", {name.lower() for name, _value in headers})

    def test_wrong_token_or_name_gets_the_same_404(self):
        """错令牌、对令牌错文件名、别人的文件名、带查询串：回包逐字一样，分不出哪样错了。"""
        (self.root / "moonsage-phone.json").write_bytes(b"{}\n")
        self.with_profile(download_name="moonsage-phone.json", payload_path=str(self.root / "moonsage-phone.json"))
        self.start()
        baseline = self.full_request("GET", f"/{'d' * 64}/moonsage-phone.json")
        self.assertEqual(baseline[0], 404)
        for path in (f"/{'d' * 64}/clash-phone.yaml", f"/{TOKEN}/moonsage-other.json", f"/{TOKEN}/moonsage.json",
                     f"/{TOKEN}/", f"/{TOKEN}/moonsage-phone.json?x=1", f"/{TOKEN.upper()}/moonsage-phone.json"):
            with self.subTest(path=path):
                self.assertEqual(self.full_request("GET", path), baseline)

    def test_profile_entry_must_be_complete(self):
        for profile in ({"download_name": "moonsage-phone.json"}, {"payload_path": "/x"}, "moonsage-phone.json",
                        {"download_name": "clash-phone.yaml", "payload_path": "/x"}):
            document = json.loads(self.config.read_text(encoding="utf-8"))
            document["downloads"][0]["profile"] = profile
            self.config.write_text(json.dumps(document), encoding="utf-8")
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "客户端档案项目格式无效"):
                server.load_config(str(self.config))

    def with_one_time(self, *, expires_in=tokens.TTL_SECONDS, token=ONCE_TOKEN):
        body = b'{"schema": 1, "node": "new-laptop"}\n'
        (self.root / "moonsage-enroll-new-laptop.json").write_bytes(body)
        self.state_dir = self.root / "once"
        self.state_dir.mkdir(exist_ok=True)
        document = json.loads(self.config.read_text(encoding="utf-8"))
        document["one_time"] = [{
            "token": token, "download_name": "moonsage-enroll.json",
            "payload_path": str(self.root / "moonsage-enroll-new-laptop.json"),
            "content_type": "application/json; charset=utf-8", "expires_epoch": int(time.time()) + expires_in,
        }]
        document["one_time_state_dir"] = str(self.state_dir)
        self.config.write_text(json.dumps(document), encoding="utf-8")
        return body

    def not_found_reply(self):
        return self.full_request("GET", f"/{'d' * 64}/moonsage-enroll.json")

    def test_one_time_token_serves_exactly_once_then_looks_like_any_wrong_token(self):
        """一次性取档案令牌（设计 7.4）：取过一次就作废，作废后和从来没有过一样回 404。"""
        body = self.with_one_time()
        self.start()
        path = f"/{ONCE_TOKEN}/moonsage-enroll.json"
        self.assertEqual(self.request("GET", path), (200, body))
        self.assertEqual(self.full_request("GET", path), self.not_found_reply())
        # 服务重启（每次刷新订阅都会）也认得已经取过
        self.start()
        self.assertEqual(self.full_request("GET", path), self.not_found_reply())

    def test_head_and_range_do_not_spend_or_split_the_one_time_token(self):
        body = self.with_one_time()
        self.start()
        path = f"/{ONCE_TOKEN}/moonsage-enroll.json"
        self.assertEqual(self.full_request("HEAD", path)[0], 404)
        self.assertEqual(list(self.state_dir.iterdir()), [])
        self.assertEqual(self.request("GET", path, {"Range": "bytes=0-3"}), (200, body))

    def test_expired_one_time_token_is_a_plain_404_and_not_marked(self):
        self.with_one_time(expires_in=-1)
        self.start()
        self.assertEqual(self.full_request("GET", f"/{ONCE_TOKEN}/moonsage-enroll.json"), self.not_found_reply())
        self.assertEqual(list(self.state_dir.iterdir()), [])

    def test_one_time_token_is_404_once_five_minutes_have_passed(self):
        """批准起 5 分钟作废（主会话 11-16 定，和首次握手窗口一样）：作废时刻由真的登记算出来，交给真的服务。"""
        # 两例各用各的令牌：同一个令牌第一例取过以后，第二例回 404 就说明不了到点
        for approved_ago, token, expected in ((5 * 60 - 30, "1" * 64, 200), (5 * 60, "2" * 64, 404)):
            with self.subTest(approved_ago=approved_ago):
                registry = self.root / f"tokens-{approved_ago}.json"
                markers = self.root / f"markers-{approved_ago}"
                markers.mkdir()
                expires = tokens.add(registry, "new-laptop", token, time.time() - approved_ago, markers)
                self.with_one_time(expires_in=expires - int(time.time()), token=token)
                self.start()
                self.assertEqual(self.full_request("GET", f"/{token}/moonsage-enroll.json")[0], expected)

    def test_second_approval_does_not_reopen_a_fetched_token(self):
        """审查第 3 条：取过以后、订阅服务重启之前又批准了一台，登记时的清理不能删掉「已取」记号，
        不然跑着的服务还挂着这条路由，取过的令牌能再取一次。"""
        markers = self.root / "once"
        markers.mkdir(exist_ok=True)
        registry = self.root / "client-profile-tokens.json"
        expires = tokens.add(registry, "new-laptop", ONCE_TOKEN, time.time(), markers)
        self.with_one_time(expires_in=expires - int(time.time()))
        self.start()
        path = f"/{ONCE_TOKEN}/moonsage-enroll.json"
        self.assertEqual(self.full_request("GET", path)[0], 200)
        tokens.add(registry, "second-laptop", "9" * 64, time.time(), markers)  # 第二台批准：会清理清单
        self.assertEqual(self.full_request("GET", path), self.not_found_reply())

    def test_concurrent_fetches_get_one_copy(self):
        body = self.with_one_time()
        self.start()
        path = f"/{ONCE_TOKEN}/moonsage-enroll.json"
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.request("GET", path), range(8)))
        self.assertEqual(sorted(status for status, _ in results), [200] + [404] * 7)
        self.assertIn((200, body), results)

    def test_unwritable_state_fails_closed(self):
        self.with_one_time()
        document = json.loads(self.config.read_text(encoding="utf-8"))
        document["one_time_state_dir"] = str(self.root / "missing-dir")
        self.config.write_text(json.dumps(document), encoding="utf-8")
        self.start()
        self.assertEqual(self.full_request("GET", f"/{ONCE_TOKEN}/moonsage-enroll.json"), self.not_found_reply())

    def test_one_time_entries_need_a_state_dir_and_complete_fields(self):
        self.with_one_time()
        document = json.loads(self.config.read_text(encoding="utf-8"))
        for broken in ({**document, "one_time_state_dir": "relative"}, {**document, "one_time": [{"token": ONCE_TOKEN}]},
                       {**document, "one_time": [{**document["one_time"][0], "expires_epoch": "600"}]}):
            self.config.write_text(json.dumps(broken), encoding="utf-8")
            with self.subTest(broken=str(broken)[-80:]), self.assertRaisesRegex(ValueError, "一次性下载"):
                server.load_config(str(self.config))

    def test_empty_download_list_starts_and_serves_nothing(self):
        """X16：删到一台不剩时发的空订阅（downloads、one_time 都空）订阅服务照样起来，删掉的那台的旧链接是 404。"""
        document = json.loads(self.config.read_text(encoding="utf-8"))
        self.config.write_text(json.dumps({**document, "downloads": [], "one_time": [],
                                           "one_time_state_dir": str(self.root / "once")}), encoding="utf-8")
        self.start()
        self.assertEqual(self.request("GET", f"/{TOKEN}/clash-phone.yaml"), (404, b"Not Found\n"))

    def test_config_without_download_list_is_rejected(self):
        self.config.write_text(json.dumps({
            "port": 8443, "cert_path": "a", "key_path": "b",
            "token": TOKEN, "download_name": "legacy.yaml", "payload_path": str(self.payload),
        }), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "下载项目格式无效"):
            server.load_config(str(self.config))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""客户端档案：不含私钥、字段按白名单、和订阅同一个令牌（docs/client/客户端设计.md 7.1）。"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from lib import server_kit_client_profile as profile_module
from lib import server_kit_wstunnel as wstunnel
from lib.server_kit_client_profile import ProfileError, build_profile, render, validate_profile


REPO = Path(__file__).resolve().parent.parent
HELPER = REPO / "lib" / "clash_bundle.py"


def new_key() -> str:
    """32 字节随机值的 base64：WireGuard 私钥、公钥、预共享密钥都是这个形状。测试里现生成，不写字面量。"""
    return base64.b64encode(os.urandom(32)).decode()


def context(server_public_key: str, **extra: object) -> dict:
    return {
        "schema_version": 1, "network": "10.20.0.0/24", "server_ip": "10.20.0.1",
        "suggested_address": "10.20.0.9", "prefix": 24, "server_public_key": server_public_key, "mtu": 1280,
        "endpoints": [{"profile": "main", "host": "www.example.net", "port": 443},
                      {"profile": "backup1", "host": "www.example.net", "port": 8443}],
        "obfuscation": {"Jc": 4, "Jmin": 40, "Jmax": 70, "S1": 0, "S2": 0, "S3": 0, "S4": 0,
                        "H1": "1", "H2": "2", "H3": "3", "H4": "4", "I1": "<b 0x01>"},
        **extra,
    }


TCP = {"url": "wss://www.example.net:443", "path_prefix": "0123456789abcdef0123456789abcdef",
       "remote": "127.0.0.1:443", "wstunnel": {"version": "11.0.0", "sha256": {"linux-amd64": "a" * 64}}}
SUBSCRIPTION = "https://www.example.net/" + "b" * 64 + "/clash-home-nas.yaml"
PROFILE_URL = "https://www.example.net/" + "b" * 64 + "/moonsage-home-nas.json"


def key_shaped(document: object) -> list[str]:
    """档案里所有「32 字节 base64」形状的值（私钥、公钥、预共享密钥都长这样）。"""
    found = []
    def walk(value: object) -> None:
        if isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
        elif isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9+/]{43}=", value):
            try:
                if len(base64.b64decode(value, validate=True)) == 32:
                    found.append(value)
            except (ValueError, binascii.Error):
                pass
    walk(document)
    return found


class ProfileContentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server_private, self.server_public, self.psk = new_key(), new_key(), new_key()

    def build(self, **overrides: object) -> dict:
        values = dict(node="home-nas", address="10.20.0.73", context=context(self.server_public), tcp=TCP,
                      subscription_url=SUBSCRIPTION, profile_url=PROFILE_URL, vps_ipv4="208.67.222.222")
        values.update(overrides)
        return build_profile(**values)

    def test_only_key_shaped_value_is_the_server_public_key(self) -> None:
        # 上下文里就算混进了私钥、预共享密钥（上游改坏了），档案只挑白名单里的几样
        leaky = context(self.server_public, server_private_key=self.server_private, preshared_key=self.psk)
        text = render(self.build(context=leaky)).decode()
        self.assertNotIn(self.server_private, text)
        self.assertNotIn(self.psk, text)
        self.assertEqual(key_shaped(json.loads(text)), [self.server_public])
        # 查的是字段名：随机公钥本身小写后可能碰巧带「psk」，先拿掉它再查
        self.assertNotRegex(text.replace(self.server_public, "").lower(), r"private|preshared|psk")

    def test_tun_excludes_this_vps_awg_network(self) -> None:
        """tun 段排除的 AWG 网段照登记上下文的 network（AWG_SUBNET_CIDR）走，不是写死的 10.20.0.0/24（Z14）。"""
        profile = self.build(address="10.88.0.103",
                             context=context(self.server_public, network="10.88.0.0/24", server_ip="10.88.0.1"))
        self.assertEqual(profile["awg"]["allowed_ips"], ["10.88.0.0/24"])
        self.assertEqual(profile["tun"]["route-exclude-address"],
                         ["192.168.0.0/16", "172.16.0.0/12", "10.88.0.0/24", "208.67.222.222/32"])

    def test_exact_fields(self) -> None:
        profile = self.build()
        self.assertEqual(profile, {
            "schema": 1, "node": "home-nas",
            "awg": {
                "address": "10.20.0.73/32", "server_public_key": self.server_public,
                "allowed_ips": ["10.20.0.0/24"], "mtu": 1280,
                "obfuscation": {"jc": 4, "jmin": 40, "jmax": 70, "s1": 0, "s2": 0, "s3": 0, "s4": 0,
                                "h1": "1", "h2": "2", "h3": "3", "h4": "4", "i1": "<b 0x01>"},
                "endpoints": [{"profile": "main", "host": "www.example.net", "port": 443},
                              {"profile": "backup1", "host": "www.example.net", "port": 8443}],
            },
            "tcp": TCP,
            "probe": {"target": "10.20.0.1", "mode": "auto"},
            "tun": {"enable": True, "stack": "mixed", "auto-route": True, "strict-route": True,
                    "auto-detect-interface": True, "dns-hijack": ["any:53"], "mtu": 1500,
                    "route-exclude-address": ["192.168.0.0/16", "172.16.0.0/12", "10.20.0.0/24", "208.67.222.222/32"]},
            "doh": ["https://223.5.5.5/resolve", "https://223.6.6.6/resolve"],
            "clash_subscription": SUBSCRIPTION,
            # 档案自己的正常地址（App 一律从这里刷新）和线路上报口（主会话 11-16 定 TCP 9081）
            "profile_url": PROFILE_URL,
            "report": "http://10.20.0.1:9081/client/v1/report",
            # 没有内网域名映射时也给空表：客户端照空表清掉 hosts 里自己那一段
            "hosts": {},
        })

    def test_tier_one_profile_and_configured_doh(self) -> None:
        profile = self.build(subscription_url=None, profile_url=None, panel_url="http://10.20.0.1:19080",
                             doh=["https://8.8.4.4:444/resolve"])
        self.assertNotIn("clash_subscription", profile)
        self.assertNotIn("profile_url", profile)
        self.assertEqual(profile["panel_url"], "http://10.20.0.1:19080")
        self.assertEqual(profile["doh"], ["https://8.8.4.4:444/resolve"])
        for changed in ({"panel_url": "http://192.168.4.1:19080"}, {"panel_url": "http://10.20.0.1/path"},
                        {"doh": ["https://dns.example.net/resolve"]}, {"doh": ["https://8.8.4.4/?x=y"]}):
            with self.subTest(changed=changed), self.assertRaises(ProfileError):
                validate_profile({**profile, **changed})
        del profile["doh"]
        with self.assertRaises(ProfileError):
            validate_profile(profile)
        # 没有 TCP 线路（wstunnel 没开）时照发，tcp 为空
        self.assertIsNone(self.build(tcp=None)["tcp"])

    def test_whitelist_rejects_any_extra_or_mistyped_field(self) -> None:
        good = self.build()
        mutations = (
            lambda p: p.update(private_key=self.server_private),
            lambda p: p["awg"].update(preshared_key=self.psk),
            lambda p: p["awg"]["endpoints"][0].update(note="x"),
            lambda p: p["awg"]["obfuscation"].update(extra=1),
            lambda p: p["tcp"].update(token="x"),
            lambda p: p["tcp"]["wstunnel"].update(url="https://example.com/wstunnel"),
            lambda p: p["tcp"]["wstunnel"]["sha256"].update({"linux-amd64": "SECRET"}),
            lambda p: p["tcp"].update(path_prefix="/" + "0" * 32),
            lambda p: p["probe"].update(secret="x"),
            lambda p: p["tun"].update(enable=False),
            lambda p: p.update(clash_subscription="http://www.example.net/x"),
            lambda p: p["awg"].update(server_public_key=self.server_public[:-1]),
            lambda p: p.update(schema=2),
            lambda p: p.pop("probe"),
            lambda p: p.update(profile_url="https://www.example.net/x/moonsage-other.json"),
            lambda p: p.update(profile_url="http://www.example.net/x/moonsage-home-nas.json"),
            lambda p: p.update(report="http://10.20.0.1:9999/client/v1/report"),
            lambda p: p.pop("report"),
            lambda p: p.pop("hosts"),
            lambda p: p.update(hosts=[]),
            lambda p: p["hosts"].update({"*.wild.example": "10.20.0.1"}),
            lambda p: p["hosts"].update({"+.wild.example": "10.20.0.1"}),
            lambda p: p["hosts"].update({"git.example": "10.20.0.300"}),
            lambda p: p["hosts"].update({"git.example": "010.20.0.1"}),
            lambda p: p["hosts"].update({"Git.Example": "10.20.0.1"}),
            lambda p: p["hosts"].update({"localhost": "10.20.0.1"}),
            lambda p: p.update(hosts={f"n{i}.example": "10.20.0.1" for i in range(513)}),
        )
        for index, mutate in enumerate(mutations):
            profile = copy.deepcopy(good)
            mutate(profile)
            with self.subTest(index=index), self.assertRaises(ProfileError):
                validate_profile(profile)

    def test_hosts_keep_only_exact_names(self) -> None:
        # 订阅注入的映射里有通配名字：hosts 文件表达不了，只有带 Clash 的设备解析得到，档案里不放
        mappings = {"git.example.net": "10.20.0.73", "*.lab.example": "10.20.0.150", "+.lab.example": "10.20.0.150",
                    "nas.example": "192.168.0.101", "v6.example": "fd00::1"}
        profile = self.build(hosts=mappings)
        self.assertEqual(profile["hosts"], {"git.example.net": "10.20.0.73", "nas.example": "192.168.0.101",
                                            "v6.example": "fd00::1"})
        self.assertEqual(list(profile["hosts"]), sorted(profile["hosts"]))
        validate_profile(profile)

    def test_bad_facts_are_refused_not_guessed(self) -> None:
        bad_contexts = (
            context(self.server_public, schema_version=2),
            context("not-a-key"),
            context(self.server_public, mtu=9000),
            context(self.server_public, endpoints=[]),
            context(self.server_public, endpoints=[{"profile": "backup1", "host": "h.example", "port": 1}]),
            context(self.server_public, endpoints=[{"profile": "main", "host": "h.example/evil", "port": 1}]),
            context(self.server_public, obfuscation={"Jc": 4}),
            context(self.server_public, server_ip="vps"),
        )
        for value in bad_contexts:
            with self.subTest(value=str(value)[:60]), self.assertRaises(ProfileError):
                self.build(context=value)
        for node, address in (("../x", "10.20.0.73"), ("home-nas", "10.30.0.5"), ("home-nas", "nope")):
            with self.subTest(node=node, address=address), self.assertRaises(ProfileError):
                self.build(node=node, address=address)

    def test_download_name(self) -> None:
        self.assertEqual(profile_module.download_name("home-nas"), "moonsage-home-nas.json")


def upstream(manifest: dict) -> dict:
    """清单里上游原样的三个值：macOS 换成我们签过名的那份以后，它们挪在 upstream_* 里。"""
    return {key: manifest.get(f"upstream_{key}", manifest[key]) for key in ("archive_url", "archive_sha256", "binary_sha256")}


class WstunnelLineTests(unittest.TestCase):
    """档案的 TCP 线路照面板给 wstunnel 客户端的连法：前门地址、路径密钥、AWG 通道的目标。"""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.paths = wstunnel.Paths(
            config=root / "wstunnel.json", path_secret=root / "wstunnel.path", awg_state=root / "manager.conf",
            frontdoor=root / "frontdoor.json",
        )
        (root / "manager.conf").write_text("AWG_PRIMARY_PORT=443\nAWG_SERVER_IP=10.20.0.1\n")
        self.paths.path_secret.write_text("/" + "c" * 32 + "\n")
        self.config = {"schema_version": 1, "enabled": True, "listen_port": 8443, "tls_enabled": False,
                       "firewall_open": False, "listen_host": "127.0.0.1",
                       "channels": [{"id": "awg", "name": "AWG 隧道", "protocol": "udp", "target_host": "127.0.0.1",
                                     "target_port": 443, "enabled": True, "local_port": 51820}]}
        self.paths.config.write_text(json.dumps(self.config))
        self.paths.frontdoor.write_text(json.dumps({"enabled": True, "fqdn": "www.example.net", "public_port": 443}))

    def test_line_through_the_frontdoor(self) -> None:
        line = wstunnel.client_profile_tcp(self.paths, "www.example.net")
        amd64 = json.loads((REPO / "management/binaries/wstunnel-linux-amd64.json").read_text())
        # ARM64 NAS 也要拿到所需架构的档案。
        arm64 = json.loads((REPO / "management/binaries/wstunnel-linux-arm64.json").read_text())
        # Apple 芯片和 Intel Mac 都在档案里取得各自的 wstunnel 摘要。
        darwin = json.loads((REPO / "management/binaries/wstunnel-darwin-arm64.json").read_text())
        intel = json.loads((REPO / "management/binaries/wstunnel-darwin-amd64.json").read_text())
        # 电脑版 Windows（Z9a）：arm64、amd64 两份，压缩包 sha256 和发布页 checksums.txt 一致（11-19 下的）
        win = {a: json.loads((REPO / f"management/binaries/wstunnel-windows-{a}.json").read_text()) for a in ("amd64", "arm64")}
        self.assertEqual({amd64["version"], arm64["version"], darwin["version"], intel["version"], win["amd64"]["version"], win["arm64"]["version"]},
                         {"11.0.0"})
        self.assertEqual(
            {a: (w["archive_url"], w["archive_sha256"], w["binary_name"]) for a, w in win.items()},
            {"amd64": ("https://github.com/erebe/wstunnel/releases/download/v11.0.0/wstunnel_11.0.0_windows_amd64.tar.gz",
                       "024323c9c2dd1ed1c6f38d417d9b2776e2f0083bba507e80d4a8124c8451b164", "wstunnel.exe"),
             "arm64": ("https://github.com/erebe/wstunnel/releases/download/v11.0.0/wstunnel_11.0.0_windows_arm64.tar.gz",
                       "b55f15f235567c2810caa951d23963c844aff8b079b018281d262fa2034e9641", "wstunnel.exe")})
        # 首版 Mac 带的就是这两份上游原样的二进制：清单换成签过的以后，档案里这两个值也不能变
        self.assertEqual(upstream(darwin), {
            "archive_url": "https://github.com/erebe/wstunnel/releases/download/v11.0.0/wstunnel_11.0.0_darwin_arm64.tar.gz",
            "archive_sha256": "150e439c8b94859154903d71313b4c0b313ac9ccf99437af42573134e5051dc4",
            "binary_sha256": "9ec28e4b382346acbdf4ed016fd6c73a101d9744fbfb1a0a0e2840a35865eacf"})
        self.assertEqual(upstream(intel), {
            "archive_url": "https://github.com/erebe/wstunnel/releases/download/v11.0.0/wstunnel_11.0.0_darwin_amd64.tar.gz",
            "archive_sha256": "4ad8542d373949abcbc8a159c3f97ae8836b11559de70c63fc2cb3ae7bf6241c",
            "binary_sha256": "07e96317436630be9c8d3aaea50ddc3097357ca775248d926ac5dc2a6d081bf4"})
        self.assertEqual(line, {
            "url": "wss://www.example.net:443", "path_prefix": "c" * 32, "remote": "127.0.0.1:443",
            "wstunnel": {"version": amd64["version"], "sha256": {"linux-amd64": amd64["binary_sha256"],
                                                                 "linux-arm64": arm64["binary_sha256"],
                                                                 "darwin-arm64": upstream(darwin)["binary_sha256"],
                                                                 "darwin-amd64": upstream(intel)["binary_sha256"],
                                                                 "windows-amd64": win["amd64"]["binary_sha256"],
                                                                 "windows-arm64": win["arm64"]["binary_sha256"]}},
        })

    def test_signed_macos_binary_keeps_the_upstream_digest(self) -> None:
        """清单换成签过名的 macOS wstunnel 以后，档案和换之前一字不差：首版 Mac 只认上游那个值，一变就停用 TCP 线路。"""
        before = wstunnel.client_profile_tcp(self.paths, "www.example.net")
        with tempfile.TemporaryDirectory() as name:
            for source in (REPO / "management/binaries").glob("wstunnel-*.json"):
                value = json.loads(source.read_text(encoding="utf-8"))
                if "-darwin-" in source.name:
                    # 照方案页第三节的换法；签过的值是测试值
                    value |= {f"upstream_{key}": digest for key, digest in upstream(value).items()}
                    value |= {"archive_url": "https://example.com/signed.tar.gz",
                              "archive_sha256": "d" * 64, "binary_sha256": "e" * 64}
                (Path(name) / source.name).write_text(json.dumps(value), encoding="utf-8")
            with mock.patch.object(wstunnel, "BINARY_MANIFEST_DIR", Path(name)):
                after = wstunnel.client_profile_tcp(self.paths, "www.example.net")
        self.assertIsNotNone(before)
        self.assertEqual(after, before)
        self.assertNotIn("e" * 64, json.dumps(after))

    def test_no_line_when_clients_cannot_use_it(self) -> None:
        cases = {
            "停用": lambda: self.paths.config.write_text(json.dumps({**self.config, "enabled": False})),
            "没有路径密钥": lambda: self.paths.path_secret.unlink(),
            "AWG 通道关着": lambda: self.paths.config.write_text(json.dumps({**self.config, "channels": [
                {**self.config["channels"][0], "enabled": False}]})),
            "不经前门也没对公网放行": lambda: self.paths.frontdoor.unlink(),
            "没有配置": lambda: self.paths.config.unlink(),
            # id 还叫 awg，目标却不是 AWG 在听的口：照发的话客户端经 TCP 连到的不是 AWG（测试机上碰到过）
            "AWG 通道指着别的口": lambda: self.paths.config.write_text(json.dumps({**self.config, "channels": [
                {**self.config["channels"][0], "target_port": 51820}]})),
            # 目标不是本机回环（比如写成主机名）：AWG 看到的对端不是回环，面板认不出经 TCP，档案也过不了白名单
            "AWG 通道目标不是本机": lambda: self.paths.config.write_text(json.dumps({**self.config, "channels": [
                {**self.config["channels"][0], "target_host": "vps.example.net"}]})),
        }
        for label, breaks in cases.items():
            with self.subTest(label=label):
                self.setUp()
                breaks()
                self.assertIsNone(wstunnel.client_profile_tcp(self.paths, "www.example.net"))


@unittest.skipUnless(sys.version_info >= (3, 10), "需要 3.10+")
class PublicationTests(unittest.TestCase):
    """订阅生成时一起发档案：同一个令牌、AWG 节点才有、停发布的不发。"""

    def run_bundle(self, root: Path, *, with_context: bool = True, tokens: dict | None = None,
                   peers: str = "home-nas\t10.20.0.73\noffice-pc\t10.20.0.101\nold-box\t10.20.0.150\n",
                   tokens_text: str | None = None, home_lan: str | None = None,
                   node_domains: str = '{"version":1,"nodes":{}}', vless_clients: dict | None = None,
                   extra: tuple[str, ...] = (), profiles_only: bool = False) -> subprocess.CompletedProcess:
        server_public = new_key()
        self.server_public = server_public
        (root / "base.yaml").write_text(
            "proxies:\n  - {name: ENDPOINT.MID.443, type: vless, server: 203.0.113.10, port: 443, uuid: generic}\n"
            "proxy-groups:\n  - {name: MID, type: select, proxies: [ENDPOINT.MID.443]}\n"
            "  - {name: PROXY, type: select, proxies: [MID]}\n"
            "dns:\n  enhanced-mode: fake-ip\n  respect-rules: true\n"
            "  nameserver: ['https://1.1.1.1/dns-query#PROXY']\n"
            "  proxy-server-nameserver: ['https://223.5.5.5/dns-query']\n"
            "  direct-nameserver: ['https://223.5.5.5/dns-query']\n"
            "tun:\n  enable: true\nrules:\n  - MATCH,PROXY\n", encoding="utf-8")
        files = {
            "awg.tsv": peers,
            "awg.conf": "AWG_SUBNET_CIDR=10.20.0.0/24\nAWG_PUBLIC_IP=203.0.113.10\nAWG_PRIMARY_PORT=443\n",
            "policy.json": json.dumps({"version": 1, "clients": {"phone": {
                "uuid": "22222222-2222-4222-8222-222222222222", "enabled": True, "allow": []}}
                if vless_clients is None else vless_clients}),
            "summary.json": '{"vless_template":{"name":"ENDPOINT.MID.443","type":"vless","server":"203.0.113.10","port":443,"uuid":"generic"}}',
            "publications.json": '{"version":1,"disabled":["old-box"]}',
            "node-domains.json": node_domains,
            "clash-inputs.json": '{"version":4,"airports":[],"exits":[],"default_exit_id":"","awg_exit_selections":{}}',
            "awg-context.json": json.dumps(context(server_public)),
            "wstunnel.path": "/" + "d" * 32 + "\n",
            "wstunnel.json": json.dumps({"schema_version": 1, "enabled": True, "listen_port": 8443,
                                         "tls_enabled": False, "firewall_open": False, "listen_host": "127.0.0.1",
                                         "channels": [{"id": "awg", "name": "AWG 隧道", "protocol": "udp",
                                                       "target_host": "127.0.0.1", "target_port": 443,
                                                       "enabled": True, "local_port": 51820}]}),
            "frontdoor.json": json.dumps({"enabled": True, "fqdn": "www.example.net", "public_port": 443}),
        }
        for name, content in files.items():
            (root / name).write_text(content, encoding="utf-8")
        env = {**os.environ, "SERVER_KIT_TESTING": "1", "SERVER_KIT_PUBLIC_IPV4": "208.67.222.222",
               "WSTUNNEL_CONFIG": str(root / "wstunnel.json"), "WSTUNNEL_PATH_SECRET": str(root / "wstunnel.path"),
               "FRONTDOOR_CONFIG": str(root / "frontdoor.json")}
        command = [
            sys.executable, str(HELPER), "--base", str(root / "base.yaml"),
            "--awg-peer-db", str(root / "awg.tsv"), "--awg-state", str(root / "awg.conf"),
            "--public-endpoint", str(root / "missing-endpoint.json"), "--vless-policy", str(root / "policy.json"),
            "--vless-summary", str(root / "summary.json"), "--staging-dir", str(root / "staging"),
            "--final-dir", "/srv/subscriptions", "--existing-config", str(root / "missing.json"),
            "--publication-state", str(root / "publications.json"),
            "--proxy-inputs", str(root / "clash-inputs.json"), "--node-domains", str(root / "node-domains.json"),
            "--server-relay", str(root / "missing-relay.json"), "--output-config", str(root / "service.json"),
            "--port", "8444", "--server-address", "203.0.113.10", "--cert", "/tmp/cert", "--key", "/tmp/key",
            "--profile-tokens", str(root / "client-profile-tokens.json"), "--one-time-state-dir", str(root / "once"),
            "--home-lan", str(root / "home-lan.json"),
        ]
        if home_lan is not None:
            (root / "home-lan.json").write_text(home_lan, encoding="utf-8")
        (root / "once").mkdir(exist_ok=True)
        if tokens is not None:
            (root / "client-profile-tokens.json").write_text(json.dumps({"schema_version": 1, "items": tokens}))
        if tokens_text is not None:
            (root / "client-profile-tokens.json").write_text(tokens_text)
        if with_context:
            command += ["--awg-context", str(root / "awg-context.json")]
        if profiles_only:
            command += ["--profiles-only"]
        command += list(extra)
        return subprocess.run(command, cwd=REPO, env=env, capture_output=True, text=True)

    def test_offline_publication_has_root_only_signed_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            psk = new_key()
            credentials = root / "credentials.tsv"
            credentials.write_text(f"home-nas\t{new_key()}\t{psk}\tclient\n")
            result = self.run_bundle(
                root, peers="home-nas\t10.20.0.73\n", profiles_only=True,
                extra=("--publication-mode", "offline", "--awg-credentials", str(credentials)),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            config = json.loads((root / "service.json").read_text())
            self.assertEqual(config["publication_mode"], "offline")
            self.assertEqual(config["one_time"], [])
            entry, = config["downloads"]
            self.assertNotIn("download_name", entry)
            path = root / "staging" / Path(entry["profile"]["payload_path"]).name
            envelope = json.loads(path.read_text())
            self.assertEqual(set(envelope), {"format", "profile", "mac"})
            self.assertEqual(envelope["format"], "moonsage-profile-file-v1")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            key = hmac.digest(base64.b64decode(psk), b"moonsage-profile-mac-v1", hashlib.sha256)
            self.assertEqual(hmac.new(key, envelope["profile"].encode(), hashlib.sha256).hexdigest(), envelope["mac"])
            self.assertTrue({"clash_subscription", "profile_url"}.isdisjoint(json.loads(envelope["profile"])))

    def test_adding_local_reality_keeps_the_existing_profile_url(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            credentials = root / "credentials.tsv"
            credentials.write_text(f"home-nas\t{new_key()}\t{new_key()}\tclient\n")
            rules = root / "rules.json"
            rules.write_text(json.dumps({"version": 1, "direct_rules": [], "dns_rules": [], "connection": {
                "preset": "international", "profile_doh": ["https://8.8.4.4/resolve"],
                "clash_doh": {"DIRECT": ["https://1.1.1.1/dns-query"], "MID": ["https://1.0.0.1/dns-query"]},
            }}))
            (root / "management.conf").write_text("MANAGEMENT_ENABLED=yes\nMANAGEMENT_AWG_IP=10.20.0.1\nMANAGEMENT_PORT=19080\n")
            common = ("--publication-mode", "domain", "--server-address", "vpn.example.com",
                      "--awg-credentials", str(credentials), "--subscription-rules", str(rules),
                      "--management", str(root / "management.conf"))
            args = {"peers": "home-nas\t10.20.0.73\n", "vless_clients": {}}
            first = self.run_bundle(root, profiles_only=True, extra=common, **args)
            self.assertEqual(first.returncode, 0, first.stderr)
            def load_profile():
                config = json.loads((root / "service.json").read_text())
                entry = next(item for item in config["downloads"] if item["peer_name"] == "home-nas")
                path = root / "staging" / Path(entry["profile"]["payload_path"]).name
                return json.loads(json.loads(path.read_text())["profile"])
            before = load_profile()
            self.assertNotIn("clash_subscription", before)
            self.assertEqual(before["panel_url"], "http://10.20.0.1:19080")
            self.assertEqual(before["doh"], ["https://8.8.4.4/resolve"])
            (root / "service.json").rename(root / "before.json")
            (root / "staging").rename(root / "previous")
            second = self.run_bundle(root, extra=(*common, "--existing-config", str(root / "before.json")), **args)
            self.assertEqual(second.returncode, 0, second.stderr)
            after = load_profile()
            self.assertEqual(after["profile_url"], before["profile_url"])
            self.assertTrue(after["clash_subscription"].endswith("/clash-home-nas.yaml"))
            from ruamel.yaml import YAML
            yaml = YAML(typ="safe").load((root / "staging/clash-home-nas.yaml").read_text())
            groups = {group["name"]: group for group in yaml["proxy-groups"]}
            self.assertEqual(groups["PROXY"]["proxies"], ["MID"])
            self.assertEqual(groups["MID"]["proxies"], ["ENDPOINT.MID.443"])
            self.assertEqual(yaml["dns"]["direct-nameserver"], ["https://1.1.1.1/dns-query"])
            self.assertIn("IP-CIDR,1.0.0.1/32,MID,no-resolve", yaml["rules"])

    def test_profiles_ride_on_the_subscription_token(self) -> None:
        # 内网域名：节点的一个精确名字、一个通配名字，一个不在登记里的节点，一个自定义目标
        domains = json.dumps({"version": 1, "nodes": {
            "home-nas": ["git.example.net", "*.lab.example.net"], "gone-node": ["gone.example.net"]},
            "addresses": {"192.168.0.105": ["hub.example.net"]}})
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            completed = self.run_bundle(root, node_domains=domains)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            service = json.loads((root / "service.json").read_text())
            entries = {item["peer_name"]: item for item in service["downloads"]}
            self.assertEqual(set(entries), {"home-nas", "office-pc", "phone"})  # 停发布的 old-box 不发
            self.assertNotIn("profile", entries["phone"])  # VLESS 没有档案
            self.assertFalse((root / "staging" / "moonsage-old-box.json").exists())
            self.assertFalse((root / "staging" / "moonsage-phone.json").exists())
            for name in ("home-nas", "office-pc"):
                entry = entries[name]
                profile_bytes = (root / "staging" / f"moonsage-{name}.json").read_bytes()
                self.assertEqual(entry["profile"], {
                    "download_name": f"moonsage-{name}.json",
                    "payload_path": f"/srv/subscriptions/moonsage-{name}.json",
                    "content_type": "application/json; charset=utf-8",
                    "sha256": __import__("hashlib").sha256(profile_bytes).hexdigest(),
                    "file_size": len(profile_bytes),
                })
                profile = json.loads(profile_bytes)
                validate_profile(profile)
                self.assertEqual(profile["node"], name)
                # 订阅地址经前门、带的就是这条条目的令牌
                self.assertEqual(profile["clash_subscription"],
                                 f"https://www.example.net/{entry['token']}/clash-{name}.yaml")
                self.assertEqual(profile["profile_url"],
                                 f"https://www.example.net/{entry['token']}/moonsage-{name}.json")
                self.assertEqual(profile["report"], "http://10.20.0.1:9081/client/v1/report")
                self.assertEqual(profile["tcp"]["url"], "wss://www.example.net:443")
                self.assertEqual(profile["tcp"]["path_prefix"], "d" * 32)
                self.assertEqual(profile["awg"]["server_public_key"], self.server_public)
                self.assertEqual(key_shaped(profile), [self.server_public])
                self.assertIn("208.67.222.222/32", profile["tun"]["route-exclude-address"])
                # 内网域名和这个节点订阅里注入的同源：订阅的 hosts 去掉通配名字，就是档案的 hosts
                subscription = (root / "staging" / f"clash-{name}.yaml").read_text(encoding="utf-8")
                hosts_block = re.search(r"^hosts:\n((?:  .*\n)+)", subscription, re.M).group(1)
                subscription_hosts = dict(
                    (key.strip().strip("'\""), value.strip().strip("'\""))
                    for key, value in (line.split(":", 1) for line in hosts_block.splitlines()))
                self.assertIn("*.lab.example.net", subscription_hosts)
                # tun 段依次排除局域网、AWG 网段（登记上下文的 network，即 AWG_SUBNET_CIDR）、VPS 公网地址（Z14）；
                # AWG 网段和这个节点订阅的 tun 段排除的是同一个
                self.assertEqual(profile["tun"]["route-exclude-address"],
                                 ["192.168.0.0/16", "172.16.0.0/12", "10.20.0.0/24", "208.67.222.222/32"])
                self.assertEqual(profile["awg"]["allowed_ips"], ["10.20.0.0/24"])
                excludes = re.search(r"^  route-exclude-address:\n((?: +- .*\n)+)", subscription, re.M).group(1)
                self.assertIn("10.20.0.0/24", [line.split("- ", 1)[1].strip() for line in excludes.splitlines()])
                self.assertEqual(profile["hosts"], {key: value for key, value in subscription_hosts.items()
                                                    if not key.startswith(("*.", "+."))})
                self.assertEqual(profile["hosts"], {"git.example.net": "10.20.0.73", "hub.example.net": "192.168.0.105"})

    def test_freshly_approved_device_gets_its_profile_under_a_one_time_token(self) -> None:
        """设计 7.4：批准后同一份档案再挂到那台设备自己的一次性令牌下；到点的、取过的、停发布的不挂。"""
        import time
        from lib.server_kit_profile_tokens import marker_name
        future = int(time.time()) + 600
        once, used, late, off = "1" * 64, "2" * 64, "3" * 64, "4" * 64
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "once").mkdir()
            (root / "once" / marker_name(used)).touch()
            completed = self.run_bundle(root, tokens={
                "home-nas": {"token": once, "expires_epoch": future},
                "office-pc": {"token": used, "expires_epoch": future},
                "old-box": {"token": off, "expires_epoch": future},
                "phone": {"token": late, "expires_epoch": future},
            })
            self.assertEqual(completed.returncode, 0, completed.stderr)
            service = json.loads((root / "service.json").read_text())
            self.assertEqual(service["one_time_state_dir"], str(root / "once"))
            self.assertEqual(service["one_time"], [{
                "peer_name": "home-nas", "token": once, "download_name": "moonsage-enroll.json",
                "payload_path": "/srv/subscriptions/moonsage-enroll+home-nas.json",
                "content_type": "application/json; charset=utf-8", "expires_epoch": future,
            }])
            self.assertEqual((root / "staging" / "moonsage-enroll+home-nas.json").read_bytes(),
                             (root / "staging" / "moonsage-home-nas.json").read_bytes())
            # 到点的不挂
            (root / "client-profile-tokens.json").write_text(json.dumps({"schema_version": 1, "items": {
                "home-nas": {"token": once, "expires_epoch": int(time.time()) - 1}}}))
            for item in (root / "staging").iterdir():
                item.unlink()
            self.assertEqual(self.run_bundle(root, tokens=None).returncode, 0)
            self.assertEqual(json.loads((root / "service.json").read_text())["one_time"], [])

    def test_removed_device_is_not_generated_even_with_its_old_token_and_one_time_token(self) -> None:
        """X16：删掉的设备（登记里没了）上一次的订阅令牌还在现有配置里、一次性令牌还没到点，照样一份都不生成：
        订阅、档案、enroll 文件、下载路由、一次性路由都没有它；还在的设备照旧沿用自己的令牌。"""
        import time
        future = int(time.time()) + 600
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "missing.json").write_text(json.dumps({"downloads": [
                {"peer_name": "gone", "token": "5" * 64}, {"peer_name": "home-nas", "token": "6" * 64}]}))
            completed = self.run_bundle(root, tokens={"gone": {"token": "7" * 64, "expires_epoch": future}})
            self.assertEqual(completed.returncode, 0, completed.stderr)
            service = json.loads((root / "service.json").read_text())
            self.assertNotIn("gone", {item["peer_name"] for item in service["downloads"]})
            self.assertEqual(service["one_time"], [])
            self.assertEqual([path.name for path in (root / "staging").iterdir() if "gone" in path.name], [])
            self.assertNotIn("5" * 64, json.dumps(service))
            self.assertEqual({item["peer_name"]: item["token"] for item in service["downloads"]}["home-nas"], "6" * 64)

    def test_empty_publish_only_when_asked(self) -> None:
        """X16：删到一台不剩时删设备收拾带 --allow-empty 发空的（删掉的那些撤下来）；平时一台都没有照旧拒绝，
        不拿空的盖掉现有订阅。"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            refused = self.run_bundle(root, peers="", vless_clients={})
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("没有可发布", refused.stderr)
            completed = self.run_bundle(root, peers="", vless_clients={}, extra=("--allow-empty",))
            self.assertEqual(completed.returncode, 0, completed.stderr)
            service = json.loads((root / "service.json").read_text())
            self.assertEqual((service["downloads"], service["one_time"]), ([], []))
            self.assertEqual(list((root / "staging").iterdir()), [])

    def test_one_time_copy_never_takes_the_name_of_another_nodes_profile(self) -> None:
        """审查第 1 条：节点 pc 的一次性那份和节点 enroll-pc 的常规档案不能同名，谁也不盖谁。"""
        import time
        once = "5" * 64
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            completed = self.run_bundle(root, peers="enroll-pc\t10.20.0.73\npc\t10.20.0.101\n", tokens={
                "pc": {"token": once, "expires_epoch": int(time.time()) + 300}})
            self.assertEqual(completed.returncode, 0, completed.stderr)
            staging = root / "staging"
            self.assertEqual(json.loads((staging / "moonsage-enroll-pc.json").read_bytes())["node"], "enroll-pc")
            self.assertEqual(json.loads((staging / "moonsage-pc.json").read_bytes())["node"], "pc")
            [one_time] = json.loads((root / "service.json").read_text())["one_time"]
            self.assertEqual(json.loads((staging / Path(one_time["payload_path"]).name).read_bytes())["node"], "pc")
            self.assertNotEqual(Path(one_time["payload_path"]).name, "moonsage-enroll-pc.json")

    def test_home_section_only_when_registered_and_trouble_only_drops_it(self) -> None:
        """在家直连（设计 6.7）：没登记时档案和以前一字不差；登记读不懂只记警告、档案不带 home，订阅照发。"""
        domains = '{"version":1,"nodes":{"home-nas":["git.example.net"]}}'
        registered = json.dumps({"version": 1, "network": {
            "name": "家里", "cidr": "192.168.0.0/24", "gateway": "192.168.0.1", "gateway_mac": "00:00:5e:00:53:01",
            "anchor": {"name": "git.example.net", "port": 443}},
            "addresses": {"home-nas": "192.168.0.101"}, "names": {}, "dismissed": {}})
        results = {}
        for label, home_lan in (("没登记", None), ("登记了", registered), ("读不懂", "{")):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                completed = self.run_bundle(root, home_lan=home_lan, node_domains=domains)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertTrue((root / "staging" / "clash-office-pc.yaml").is_file())
                results[label] = (json.loads((root / "staging" / "moonsage-office-pc.json").read_bytes()),
                                  completed.stderr)
        self.assertNotIn("home", results["没登记"][0])
        self.assertNotIn("在家直连", results["没登记"][1])
        home = results["登记了"][0]["home"]
        validate_profile(results["登记了"][0])
        self.assertEqual(home["register"], "http://10.20.0.1:9081/client/v1/home/gateway")
        self.assertEqual(home["networks"][0]["names"], {"git.example.net": "192.168.0.101"})
        self.assertEqual(home["networks"][0]["anchor"], {"host": "git.example.net", "address": "192.168.0.101", "port": 443})
        self.assertNotIn("home", results["读不懂"][0])
        self.assertIn("在家直连", results["读不懂"][1])

    def test_profile_trouble_skips_profiles_but_subscriptions_still_go_out(self) -> None:
        """审查第 5 条（Moonsage 会话 11-16 定）：档案哪一环出错都只跳过档案、记警告，订阅照发。"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            completed = self.run_bundle(root, with_context=False)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("缺少 AWG 登记上下文", completed.stderr)
            service = json.loads((root / "service.json").read_text())
            self.assertEqual({item["peer_name"] for item in service["downloads"]}, {"home-nas", "office-pc", "phone"})
            self.assertTrue(all("profile" not in item for item in service["downloads"]))
            self.assertTrue((root / "staging" / "clash-home-nas.yaml").is_file())
            self.assertEqual(sorted(path.name for path in (root / "staging").glob("moonsage-*")), [])
        with tempfile.TemporaryDirectory() as temporary:
            # 待取清单读不懂：一次性那份不发，常规档案照发
            root = Path(temporary)
            completed = self.run_bundle(root, tokens_text="{")
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("警告", completed.stderr)
            service = json.loads((root / "service.json").read_text())
            self.assertEqual(service["one_time"], [])
            self.assertTrue(all("profile" in item for item in service["downloads"] if item["peer_name"] != "phone"))
        with tempfile.TemporaryDirectory() as temporary:
            # 一个节点的档案过不了白名单（地址不在 AWG 网段）：只跳过它的档案
            root = Path(temporary)
            completed = self.run_bundle(root, peers="home-nas\t10.20.0.73\nstray\t10.30.0.5\n")
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("stray", completed.stderr)
            entries = {item["peer_name"]: item for item in json.loads((root / "service.json").read_text())["downloads"]}
            self.assertIn("profile", entries["home-nas"])
            self.assertNotIn("profile", entries["stray"])
            self.assertTrue((root / "staging" / "clash-stray.yaml").is_file())


if __name__ == "__main__":
    unittest.main()

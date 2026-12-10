#!/usr/bin/env python3
"""X20 拨号挡法的 load、status 和开关（enable、confirm、disable）。

进程内把 subprocess.run 换成 FakeHost：nft 照真 nft 的样子记住或删掉表，systemctl show 照真 systemd 的 Key=Value 回字段
（ExecStartPre 从 drop-in 文件里读，模拟合并视图），systemd-run 只记一笔。这样能在开启的每一步注入异常，不用真等超时。
独立审查第一轮（主线 11-19）点名的：enable 中途异常留半截、恢复备份带回开关文件、悄悄失效不响、capability 判法、
confirm 和自动退回的竞态。第二轮：enable 被 SIGHUP、SIGTERM 杀掉（先挂自动退回、信号也走退回）、status 每种问题一行、
退回结果和审计、load 和关共用一把锁、confirm 看退回服务的状态。
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import signal
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from lib import xray_dial_guard as guard
from lib.vless_access import render_config

REPOSITORY = Path(__file__).resolve().parent.parent
TABLE = "server_kit_xray_guard"
DELETE = f"table inet {TABLE}\ndelete table inet {TABLE}\n"
PHONE = {"uuid": "22222222-2222-4222-8222-222222222222", "email": "server-kit-vless:phone", "enabled": True,
         "allow": [{"target": "nas", "ip": "10.20.0.5", "network": "tcp", "ports": [22]}]}


def marked_config() -> dict:
    return render_config({
        "inbounds": [{"tag": "vless-public", "port": 443, "protocol": "vless",
                      "settings": {"clients": [{"id": "11111111-1111-4111-8111-111111111111"}]}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
        "routing": {"rules": []},
    }, {"version": 1, "clients": {"phone": PHONE}}, "vless-public", "10.20.0.0/24", self_addresses=["203.0.113.7/32"])


class FakeHost:
    """nft、systemctl、systemd-run 的替身；raise_at 是从 armed 起第几次调用抛 TimeoutExpired（0 起算）。"""

    def __init__(self, root: Path, dropin: Path) -> None:
        self.root, self.dropin = root, dropin
        self.table: str | None = None
        self.calls: list[list[str]] = []
        self.batches: list[str] = []
        self.unit = {"User": "nobody", "AmbientCapabilities": "cap_net_admin cap_net_bind_service",
                     "CapabilityBoundingSet": "cap_net_admin cap_net_bind_service", "LoadState": "loaded",
                     "NeedDaemonReload": "no"}
        self.clear_pre = False   # override.conf 写了 ExecStartPre= 清空
        self.fail_nft_new = False
        self.fail_nft_delete = False
        self.fail_systemd_run = False
        self.rollback_state = "inactive"   # 退回服务 x20-rollback.service 的 ActiveState
        self.raise_at: int | None = None
        self.armed_from: int | None = None
        self.on_stop_timer = None
        self.on_new_table = None   # 装新表那一刻（load 的 nft -f）
        self.on_systemd_run = None

    def arm(self, index: int) -> None:
        self.armed_from, self.raise_at = len(self.calls), index

    def __call__(self, command, **kwargs):
        command = [str(item) for item in command]
        self.calls.append(command)
        if self.armed_from is not None and len(self.calls) - 1 - self.armed_from == self.raise_at:
            raise subprocess.TimeoutExpired(command, kwargs.get("timeout", 0))
        if getattr(self, "raise_when", None) and self.raise_when(command):
            raise subprocess.TimeoutExpired(command, kwargs.get("timeout", 0))
        name = Path(command[0]).name
        if name == "nft" and command[1] == "-f":
            batch = kwargs["input"]
            self.batches.append(batch)
            if "{" in batch:
                if self.fail_nft_new:
                    return subprocess.CompletedProcess(command, 1, "", "Error: syntax error")
                self.table = batch[len(DELETE):]
                if self.on_new_table:
                    self.on_new_table()
            else:
                if self.fail_nft_delete:
                    return subprocess.CompletedProcess(command, 1, "", "Error: busy")
                self.table = None
            return subprocess.CompletedProcess(command, 0, "", "")
        if name == "nft" and command[1] == "list":
            return subprocess.CompletedProcess(command, 0 if self.table else 1, self.table or "", "")
        if name == "systemctl" and command[1:3] == ["show", "x20-rollback.service"]:
            return subprocess.CompletedProcess(command, 0, f"ActiveState={self.rollback_state}\n", "")
        if name == "systemctl" and command[1] == "show":
            hook, self.on_show = getattr(self, "on_show", None), None
            if hook:
                hook()
            lines = [f"{key}={value}" for key, value in self.unit.items()]
            if self.dropin.exists() and not self.clear_pre:
                for line in self.dropin.read_text().splitlines():
                    if line.startswith("ExecStartPre="):
                        argv = line.split("=", 1)[1].lstrip("-+")
                        lines.append(f"ExecStartPre={{ path={argv.split()[0]} ; argv[]={argv} ; ignore_errors=yes }}")
            return subprocess.CompletedProcess(command, 0, "\n".join(lines) + "\n", "")
        if name == "systemctl" and command[1:3] == ["stop", "x20-rollback.timer"] and self.on_stop_timer:
            self.on_stop_timer()
        if name == "systemd-run":
            if self.on_systemd_run:
                self.on_systemd_run()
            return subprocess.CompletedProcess(command, 1 if self.fail_systemd_run else 0, "", "")
        return subprocess.CompletedProcess(command, 0, "", "")


class GuardTestBase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps(marked_config()))
        self.state = self.root / "server-kit" / "xray-dial-guard.json"
        self.audit = self.root / "log" / "management-actions.jsonl"
        self.dropin = self.root / "xray.service.d" / "50-server-kit-dial-guard.conf"
        self.app = self.root / "app"
        (self.app / "lib").mkdir(parents=True)
        (self.app / "lib" / "xray_dial_guard.py").write_text("")
        self.host = FakeHost(self.root, self.dropin)
        patcher = mock.patch.object(guard.subprocess, "run", self.host)
        patcher.start()
        self.addCleanup(patcher.stop)

    def args(self) -> argparse.Namespace:
        return argparse.Namespace(
            config=self.config, state=self.state, audit=self.audit, nft="nft", systemctl="systemctl", service="xray",
            dropin=self.dropin, app_dir=self.app, systemd_run="systemd-run", rollback_seconds=600,
            rollback_unit="x20-rollback", manager=self.app / "debian_vless_manager.sh")

    def status(self) -> dict:
        return guard.status(self.config, self.state, "nft", "systemctl", "xray", self.dropin)

    def enabled(self) -> bool:
        return self.state.exists() and json.loads(self.state.read_text())["enabled"] is True

    def audits(self) -> list[tuple[str, str]]:
        if not self.audit.exists():
            return []
        return [(json.loads(line)["operation"], json.loads(line)["outcome"]) for line in self.audit.read_text().splitlines()]

    def enable(self) -> int:
        with mock.patch("sys.stderr"), mock.patch("sys.stdout"):
            return guard.Switch(self.args()).enable()

    def run_switch(self, method: str, *args) -> int:
        with mock.patch("sys.stderr"), mock.patch("sys.stdout"):
            return getattr(guard.Switch(self.args()), method)(*args)

    def assert_all_off(self) -> None:
        self.assertFalse(self.enabled())
        self.assertFalse(self.dropin.exists())
        self.assertIsNone(self.host.table)


class EnableTests(GuardTestBase):
    def test_enable_installs_everything_without_restarting_xray(self) -> None:
        self.assertEqual(self.enable(), 0)
        self.assertTrue(self.enabled())
        self.assertIn(f"--service xray", self.dropin.read_text())
        self.assertIn("config sha256:", self.host.table)
        run = next(call for call in self.host.calls if call[0] == "systemd-run")
        self.assertEqual(run[-5:], ["/bin/bash", str(self.app / "debian_vless_manager.sh"), "dial-guard", "disable",
                                    "--automatic"])
        self.assertFalse([call for call in self.host.calls if call[:2] == ["systemctl", "restart"]])
        self.assertEqual(self.audits(), [("enable", "success")])
        self.assertTrue(self.status()["ok"], self.status())

    def test_the_rollback_timer_is_armed_before_anything_is_switched_on(self) -> None:
        """第二轮中 1：原来定时器最后才挂，被 SIGHUP、SIGTERM 杀掉就留下开着、没有退回的半截。现在先停旧的、挂好新的，
        再写开关；开着再开（确认过的也一样）照样成，旧定时器和退回服务先停掉（M40）。"""
        seen: list[bool] = []
        self.host.on_systemd_run = lambda: seen.append(self.enabled() or self.dropin.exists())
        self.assertEqual(self.enable(), 0)
        self.assertEqual(self.run_switch("confirm"), 0)
        self.host.calls.clear()
        self.assertEqual(self.enable(), 0, "开着再开一次照样成，重挂自动退回")
        self.assertEqual(seen, [False, True])   # 第一次挂定时器时还什么都没开
        stop = self.host.calls.index(["systemctl", "stop", "x20-rollback.timer", "x20-rollback.service"])
        run = next(i for i, call in enumerate(self.host.calls) if call[0] == "systemd-run")
        self.assertLess(stop, run)

    def test_a_signal_during_enable_rolls_back(self) -> None:
        """SSH 断线就是 SIGHUP。开启期间收到 SIGHUP、SIGTERM 都走退回；退回以后信号处理照原样还回去。"""
        for number in (signal.SIGHUP, signal.SIGTERM):
            with self.subTest(signal=number.name):
                self.setUp()
                received: list[int] = []
                previous = signal.signal(number, lambda signum, frame: received.append(signum))
                self.addCleanup(signal.signal, number, previous)
                self.host.on_new_table = lambda: os.kill(os.getpid(), number)
                self.assertEqual(self.enable(), 1)
                self.assert_all_off()
                self.assertIn(("enable", "failed"), self.audits())
                self.assertEqual(received, [], "enable 期间的信号该由它接住")
                os.kill(os.getpid(), number)
                self.assertEqual(received, [number], "退回以后原来的处理还回来了")

    def test_enable_must_see_itself_switched_on(self) -> None:
        """第二轮低 2：装完表、看 status 之前，自动退回或手动 disable 跑完了：status 是 ok 但关着，不能报开成。"""
        # 挂在装完表以后、enable 看 status 之前（load 收尾查单元那一步，锁已经放了；真机上退回是另一个进程）
        self.host.on_new_table = lambda: setattr(self.host, "on_show", lambda: self.run_switch("disable", True))
        self.assertEqual(self.enable(), 1)
        self.assertNotIn(("enable", "success"), self.audits())

    def test_a_failed_re_enable_ends_off_and_says_so(self) -> None:
        """第二轮低 1：确认过的挡法再开，挂定时器失败：退回到全关，审计里要看得出（不是只剩 enable、confirm 成功）。
        退回本身失败时给手工命令。"""
        self.assertEqual(self.enable(), 0)
        self.assertEqual(self.run_switch("confirm"), 0)
        self.host.fail_nft_new = True
        self.assertEqual(self.enable(), 1)
        self.assert_all_off()
        self.assertEqual(self.audits()[-2:], [("enable", "failed"), ("enable_rollback", "success")])
        self.setUp()
        self.host.fail_nft_new = self.host.fail_nft_delete = True
        with mock.patch("sys.stderr") as stderr, mock.patch("sys.stdout"):
            self.assertEqual(guard.Switch(self.args()).enable(), 1)
        said = "".join(call.args[0] for call in stderr.write.call_args_list)
        self.assertIn("nft delete table inet server_kit_xray_guard", said)
        self.assertEqual(self.audits()[-2:], [("enable", "failed"), ("enable_rollback", "failed")])

    def test_an_exception_at_any_step_never_leaves_it_half_on(self) -> None:
        """审查中 1（本机复现）：装表后的 nft list 或 systemd-run 超时，原来留下开着、没挂退回、没记审计的半截。
        每一步各注入一次超时：要么完整开着（开关、drop-in、表、自动退回、审计都有），要么全关。被安全接住的
        （停旧定时器失败、开之前的检查读不出）照样开成没问题；审查复现的那两处必须退回。"""
        self.assertEqual(self.enable(), 0)
        calls = self.host.calls
        must_roll_back = {
            next(i for i, call in enumerate(calls) if call[0] == "systemd-run"),
            next(i for i, call in enumerate(calls)
                 if call[:2] == ["nft", "list"] and any(c[:2] == ["nft", "-f"] for c in calls[:i])),
        }
        for index in range(len(calls)):
            with self.subTest(step=" ".join(calls[index][:3])):
                self.host = FakeHost(self.root, self.dropin)
                self.dropin.unlink(missing_ok=True)
                self.state.unlink(missing_ok=True)
                self.audit.unlink(missing_ok=True)
                with mock.patch.object(guard.subprocess, "run", self.host):
                    self.host.arm(index)
                    code = self.enable()
                armed = any(call[0] == "systemd-run" for call in self.host.calls)
                if code == 0:
                    self.assertNotIn(index, must_roll_back)
                    self.assertTrue(self.enabled() and self.dropin.exists() and self.host.table and armed)
                    self.assertIn(("enable", "success"), self.audits())
                else:
                    self.assertFalse(self.enabled())
                    self.assertFalse(self.dropin.exists())
                    self.assertIsNone(self.host.table)
                    self.assertNotIn(("enable", "success"), self.audits())

    def test_refusals_leave_nothing_behind(self) -> None:
        cases = {
            "no_capability": lambda: self.host.unit.update(AmbientCapabilities="cap_net_bind_service"),
            "unit_not_loaded": lambda: self.host.unit.update(LoadState="not-found", User=""),
            "helper_missing": lambda: (self.app / "lib" / "xray_dial_guard.py").unlink(),
            "unmarked": lambda: self.config.write_text(json.dumps({"outbounds": [{"tag": "direct", "protocol": "freedom"}]})),
            "table_rejected": lambda: setattr(self.host, "fail_nft_new", True),
        }
        for name, breaks in cases.items():
            with self.subTest(name):
                self.setUp()
                breaks()
                self.assertEqual(self.enable(), 1)
                self.assert_all_off()


class ConfirmAndDisableTests(GuardTestBase):
    def test_confirm_refuses_when_off_or_when_the_rollback_won_the_race(self) -> None:
        self.assertEqual(self.run_switch("confirm"), 1)
        self.assertEqual(self.enable(), 0)

        def rollback_fires() -> None:   # 定时器恰好在 confirm 核完、停定时器之前跑了 disable
            self.host.on_stop_timer = None
            self.run_switch("disable", True)
        self.host.on_stop_timer = rollback_fires
        self.assertEqual(self.run_switch("confirm"), 1)
        self.assertNotIn(("confirm", "success"), self.audits())
        # 第二轮低 4：停定时器停不了已经触发的退回服务；它还在跑（还没写开关）也拒
        self.setUp()
        self.assertEqual(self.enable(), 0)
        for state in ("activating", "active"):
            with self.subTest(rollback_service=state):
                self.host.rollback_state = state
                self.assertEqual(self.run_switch("confirm"), 1)
        self.host.rollback_state = "inactive"
        self.assertEqual(self.run_switch("confirm"), 0)

    def test_manual_disable_stops_timer_and_service_automatic_does_not_stop_itself(self) -> None:
        self.assertEqual(self.enable(), 0)
        self.host.calls.clear()
        self.assertEqual(self.run_switch("disable", False), 0)
        self.assertIn(["systemctl", "stop", "x20-rollback.timer", "x20-rollback.service"], self.host.calls)
        self.assert_all_off()
        self.assertEqual(self.run_switch("disable", False), 0, "关着再关照样成")
        self.assertEqual(self.enable(), 0)
        self.host.calls.clear()
        self.assertEqual(self.run_switch("disable", True), 0)
        self.assertFalse([call for call in self.host.calls if call[:2] == ["systemctl", "stop"]])

    def test_off_keeps_going_and_exits_non_zero_when_a_step_fails(self) -> None:
        """自动退回失败退出非 0，好让 systemd 重试；删表失败或超时，照样关开关、删 drop-in、daemon-reload。
        删表放在最后：drop-in 没了、reload 过，再没有 load 会把表装回来。"""
        cases = {
            "删表失败": lambda: setattr(self.host, "fail_nft_delete", True),
            "删表超时": lambda: setattr(self.host, "raise_when", lambda call: call[:2] == ["nft", "-f"]),
        }
        for name, breaks in cases.items():
            with self.subTest(name):
                self.setUp()
                self.assertEqual(self.enable(), 0)
                breaks()
                self.host.calls.clear()
                self.assertEqual(self.run_switch("disable", True), 1)
                self.assertIn(("auto_rollback", "failed"), self.audits())
                self.assertFalse(self.dropin.exists())
                self.assertFalse(self.enabled())
                reload = self.host.calls.index(["systemctl", "daemon-reload"])
                self.assertLess(reload, next(i for i, call in enumerate(self.host.calls) if call[:2] == ["nft", "-f"]))


class StatusTests(GuardTestBase):
    def test_every_problem_is_reported(self) -> None:
        """第二轮中 2：status 是操作员唯一看得到的地方，confirm 也靠它。每种问题一行：怎么造、期望哪个名。"""
        def config(change) -> None:
            data = json.loads(self.config.read_text())
            change(data)
            self.config.write_text(json.dumps(data))

        def allow_port(data, port) -> None:
            for rule in data["routing"]["rules"]:
                if rule.get("outboundTag") == "server-kit-vless-allow:phone":
                    rule["port"] = port

        switched_on = {
            "config_unreadable": lambda: self.config.write_text("{"),
            "config_unreadable ": lambda: self.config.write_text("[]"),   # 合法 JSON 但不是对象，不抛
            "table_missing": lambda: setattr(self.host, "table", None),
            "table_stale": lambda: config(lambda data: data["outbounds"].append({"tag": "x", "protocol": "blackhole"})),
            "unit_not_loaded": lambda: self.host.unit.update(LoadState="not-found"),
            "no_capability": lambda: self.host.unit.update(AmbientCapabilities=""),
            "unit_needs_reload": lambda: self.host.unit.update(NeedDaemonReload="yes"),
            "dropin_missing": lambda: self.dropin.unlink(),
            "dropin_helper_missing": lambda: (self.app / "lib" / "xray_dial_guard.py").unlink(),
            "dropin_not_effective": lambda: setattr(self.host, "clear_pre", True),
            "unmarked_freedom": lambda: config(lambda data: data["outbounds"][0].pop("streamSettings")),
            "unguarded_outbound": lambda: config(lambda data: data["outbounds"].append({"tag": "r", "protocol": "dns"})),
            "allow_rule_skipped": lambda: config(lambda data: allow_port(data, "ssh")),
        }
        switched_off = {   # 恢复备份带回了「关」：开关关着，drop-in 和表还在
            "table_left_over": lambda: self.state.write_text(json.dumps({"schema_version": 1, "enabled": False})),
            "dropin_left_over": lambda: self.state.write_text(json.dumps({"schema_version": 1, "enabled": False})),
        }
        for problem, breaks in {**switched_on, **switched_off}.items():
            with self.subTest(problem.strip()):
                self.setUp()
                self.assertEqual(self.enable(), 0)
                self.assertEqual(self.status()["problems"], [])
                breaks()
                report = self.status()
                self.assertIn(problem.strip(), report["problems"])
                self.assertFalse(report["ok"])

    def test_capability_reads_bounding_set_and_root_forms(self) -> None:
        cases = [
            ({"User": "nobody"}, True),
            ({"User": "xray"}, True),
            ({"User": "nobody", "CapabilityBoundingSet": "cap_net_bind_service"}, False),
            ({"User": "nobody", "AmbientCapabilities": ""}, False),
            ({"User": "", "AmbientCapabilities": ""}, True),
            ({"User": "root", "AmbientCapabilities": ""}, True),
            ({"User": "0", "AmbientCapabilities": ""}, True),
            ({"User": "", "AmbientCapabilities": "", "CapabilityBoundingSet": "cap_chown"}, False),
            ({"User": "", "LoadState": "not-found"}, None),
        ]
        for unit, capable in cases:
            with self.subTest(unit=unit):
                self.host.unit.update({"User": "nobody", "AmbientCapabilities": "cap_net_admin cap_net_bind_service",
                                       "CapabilityBoundingSet": "cap_net_admin cap_net_bind_service",
                                       "LoadState": "loaded"})
                self.host.unit.update(unit)
                report = self.status()
                self.assertEqual(report["capability"], capable)
                expected_user = None if capable is None else {"": "root", "0": "root"}.get(unit["User"], unit["User"])
                self.assertEqual(report["unit_user"], expected_user)

    def test_unguarded_outbounds_and_unreadable_tools_are_reported(self) -> None:
        config = marked_config()
        config["outbounds"] += [{"tag": "resolver", "protocol": "dns"}, {"tag": "wg", "protocol": "wireguard"}]
        self.config.write_text(json.dumps(config))
        self.assertEqual(self.status()["unguarded_outbounds"], ["resolver", "wg"])
        self.host.arm(0)   # nft list 超时：报出来，不抛
        report = self.status()
        self.assertFalse(report["table_present"])


class LoadTests(GuardTestBase):
    def test_load_and_off_share_a_lock(self) -> None:
        """第二轮低 3：load 读到开关开着、关整个跑完、load 的 nft 才落下，表就留着没人删。两边共用一把锁。"""
        self.switch_on()
        lock = os.open(self.state.parent / ".xray-dial-guard.lock", os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, lock)
        fcntl.flock(lock, fcntl.LOCK_EX)
        worker = threading.Thread(target=self.load)
        worker.start()
        time.sleep(0.3)   # wait: 等 load 走到拿锁那一步；它拿不到锁，这段时间里不该装表
        self.assertEqual(self.host.batches, [])
        fcntl.flock(lock, fcntl.LOCK_UN)
        worker.join(5)
        self.assertEqual(len(self.host.batches), 1)

    def load(self) -> int:
        with mock.patch("sys.stderr") as stderr:
            code = guard.load(self.config, self.state, self.audit, "nft", "systemctl", "xray")
            self.stderr = "".join(call.args[0] for call in stderr.write.call_args_list)
        return code

    def switch_on(self) -> None:
        self.state.parent.mkdir(parents=True, exist_ok=True)
        self.state.write_text(json.dumps({"schema_version": 1, "enabled": True}))

    def test_switched_off_or_missing_switch_deletes_the_table(self) -> None:
        self.assertEqual(self.load(), 0)
        self.assertEqual(self.host.batches, [DELETE])
        self.state.parent.mkdir(parents=True)
        self.state.write_text(json.dumps({"schema_version": 1, "enabled": False}))
        self.assertEqual(self.load(), 0)
        self.assertEqual(self.host.batches, [DELETE, DELETE])
        self.assertEqual(self.audits(), [])

    def test_switched_on_replaces_the_table_in_one_batch(self) -> None:
        self.switch_on()
        self.assertEqual(self.load(), 0)
        [batch] = self.host.batches
        self.assertTrue(batch.startswith(DELETE + f"table inet {TABLE} {{\n"))
        digest = hashlib.sha256(self.config.read_bytes()).hexdigest()
        self.assertIn(f'comment "config sha256:{digest}"', batch)
        self.assertEqual(self.audits(), [])

    def test_a_failed_load_opens_up_loudly_and_never_blocks_xray(self) -> None:
        self.switch_on()
        self.host.fail_nft_new = True
        self.assertEqual(self.load(), 0)
        self.assertIn("拨号挡法", self.stderr)
        self.assertEqual(self.host.batches[-1], DELETE)
        self.assertEqual(self.audits(), [("load", "failed")])
        self.config.write_text("{")   # 配置读不出来也一样放开
        self.assertEqual(self.load(), 0)
        self.assertEqual(self.audits(), [("load", "failed")] * 2)
        self.host.fail_nft_new = False
        self.host.arm(0)   # nft 超时也放开
        self.assertEqual(self.load(), 0)
        self.assertEqual(len(self.audits()), 3)

    def test_silent_weakening_is_loud_too(self) -> None:
        """审查中 3：表装上了但有出站没打 mark、单元打不上 mark、有会按目标拨号却不打 mark 的出站，也记审计、写 journal。"""
        self.switch_on()
        config = marked_config()
        config["outbounds"][0].pop("streamSettings")
        config["outbounds"].append({"tag": "resolver", "protocol": "dns"})
        self.config.write_text(json.dumps(config))
        self.host.unit["AmbientCapabilities"] = ""
        self.assertEqual(self.load(), 0)
        self.assertIsNotNone(self.host.table)
        [(operation, outcome)] = self.audits()
        self.assertEqual(operation, "load_degraded")
        for problem in ("unmarked_freedom", "no_capability", "unguarded_outbound"):
            self.assertIn(problem, outcome)
            self.assertIn(problem, self.stderr)

    def test_an_unrenderable_allow_rule_keeps_the_guard_and_is_reported(self) -> None:
        self.switch_on()
        config = marked_config()
        for rule in config["routing"]["rules"]:
            if rule.get("outboundTag") == "server-kit-vless-allow:phone":
                rule["port"] = "ssh"
        self.config.write_text(json.dumps(config))
        self.assertEqual(self.load(), 0)
        self.assertIn("chain guard", self.host.table)
        self.assertIn("\tchain allow_0 {\n\t\tgoto deny\n\t}", self.host.table)
        self.assertEqual(self.audits(), [("load_degraded", "allow_rule_skipped")])


if __name__ == "__main__":
    unittest.main()

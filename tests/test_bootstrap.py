#!/usr/bin/env python3
"""验证通用 AWG 节点登记信息不会携带客户端私钥。"""

from __future__ import annotations

import base64
import json
import unittest

from lib.server_kit_bootstrap import BootstrapError, decode_enrollment_token


def key(byte: int) -> str:
    return base64.b64encode(bytes([byte]) * 32).decode("ascii")


def token(value: object) -> str:
    raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


class BootstrapEnrollmentTests(unittest.TestCase):
    def test_valid_client_held_enrollment_token_is_decoded(self) -> None:
        value = {
            "format": "server-kit-awg-enrollment-v1",
            "name": "admin-home",
            "address": "10.20.0.2",
            "public_key": key(1),
            "preshared_key": key(2),
        }
        enrollment = decode_enrollment_token(token(value), "admin-home")
        self.assertEqual(enrollment.address, "10.20.0.2")
        self.assertEqual(enrollment.public_key, key(1))

    def test_web_import_can_decode_without_an_expected_name(self) -> None:
        value = {
            "format": "server-kit-awg-enrollment-v1",
            "name": "home-laptop",
            "address": "10.20.0.88",
            "public_key": key(1),
            "preshared_key": key(2),
        }
        enrollment = decode_enrollment_token(token(value))
        self.assertEqual(enrollment.name, "home-laptop")

    def test_legacy_bootstrap_token_remains_accepted(self) -> None:
        value = {
            "format": "server-kit-awg-bootstrap-v1",
            "name": "admin-home",
            "address": "10.20.0.2",
            "public_key": key(1),
            "preshared_key": key(2),
        }
        self.assertEqual(decode_enrollment_token(token(value), "admin-home").name, "admin-home")

    def test_private_key_extra_field_and_name_mismatch_are_rejected(self) -> None:
        value = {
            "format": "server-kit-awg-enrollment-v1",
            "name": "admin-home",
            "address": "10.20.0.2",
            "public_key": key(1),
            "preshared_key": key(2),
            "private_key": key(3),
        }
        with self.assertRaisesRegex(BootstrapError, "字段"):
            decode_enrollment_token(token(value), "admin-home")
        del value["private_key"]
        with self.assertRaisesRegex(BootstrapError, "名称"):
            decode_enrollment_token(token(value), "other-admin")

    def test_invalid_key_length_is_rejected(self) -> None:
        value = {
            "format": "server-kit-awg-enrollment-v1",
            "name": "admin-home",
            "address": "10.20.0.2",
            "public_key": base64.b64encode(b"short").decode("ascii"),
            "preshared_key": key(2),
        }
        with self.assertRaisesRegex(BootstrapError, "公钥"):
            decode_enrollment_token(token(value), "admin-home")


class DeviceCodeFromClientTests(unittest.TestCase):
    """Z8e：moonsage enroll（Go，client/internal/enroll）编的登记码，服务端这边解得开；指纹两边算法一样。样本只用测试值。"""

    def test_go_sample_decodes(self) -> None:
        import hashlib
        from pathlib import Path
        from lib.server_kit_bootstrap import decode_device_code
        sample = json.loads((Path(__file__).resolve().parents[1] / "client/internal/enroll/testdata/device-code.json")
                            .read_text(encoding="utf-8"))
        device = decode_device_code(sample["Code"])
        self.assertEqual((device.name, device.public_key, device.preshared_key, device.profile_token),
                         (sample["Name"], sample["PublicKey"], sample["PresharedKey"], sample["ProfileToken"]))
        self.assertEqual(sample["URL"], sample["Panel"] + "/network/devices/approve/#" + sample["Code"])
        # 指纹同 control_plane/core.py：公钥 32 字节的 sha256 取前 16 位十六进制
        self.assertEqual(sample["Fingerprint"], hashlib.sha256(base64.b64decode(sample["PublicKey"])).hexdigest()[:16])


if __name__ == "__main__":
    unittest.main()


class DeviceCodeTests(unittest.TestCase):
    """新设备登记码（设计 7.4）：新设备自己生成钥匙，私钥不在里面，字段一个不多一个不少。"""

    def value(self, **changes: object) -> dict:
        return {"format": "moonsage-device-v1", "name": "new-laptop", "public_key": key(1),
                "preshared_key": key(2), "profile_token": "c" * 64, **changes}

    def test_valid_code(self) -> None:
        from lib.server_kit_bootstrap import decode_device_code
        device = decode_device_code(token(self.value()))
        self.assertEqual((device.name, device.public_key, device.preshared_key, device.profile_token),
                         ("new-laptop", key(1), key(2), "c" * 64))

    def test_anything_off_is_refused(self) -> None:
        from lib.server_kit_bootstrap import decode_device_code
        bad = (
            self.value(format="server-kit-awg-enrollment-v1"),
            self.value(private_key=key(3)),  # 多一个字段（尤其是私钥）整段不认
            self.value(name="../x"), self.value(name=""),
            self.value(public_key="x" * 44), self.value(preshared_key=key(2)[:-2] + "=="),
            self.value(profile_token="C" * 64), self.value(profile_token="c" * 63),
            {key: value for key, value in self.value().items() if key != "preshared_key"},
        )
        for value in bad:
            with self.subTest(value=str(value)[:80]), self.assertRaises(BootstrapError):
                decode_device_code(token(value))
        for code in ("", "a" * 79, "!" * 100, "a" * 1025, token(["x"] * 40)):
            with self.subTest(code=code[:20]), self.assertRaises(BootstrapError):
                decode_device_code(code)

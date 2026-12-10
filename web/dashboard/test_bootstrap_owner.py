"""第四节验收 13 的面板一半：bootstrap_owner --password-stdin（方案 3.3）。

server-kit 以 root 读 root 600 的密码文件（或在终端上生成随机密码），经标准输入交给 bootstrap_owner；
bootstrap_owner 以 server-kit-web 身份跑，读不了那个文件，也不该从参数或环境拿密码。
带 --password-stdin 时只读标准输入的第一行（去掉行尾换行），不问 getpass、不要再输一次，走同一套密码校验；
不带时照旧用 getpass 问两次。管理员已存在时不读、不改密码。输出里不出现密码。
"""

import io
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase

STRONG = "Moon-Sage-Owner-Passw0rd-2026"
GETPASS = "dashboard.management.commands.bootstrap_owner.getpass.getpass"


def run(*args, stdin_text=""):
    out = io.StringIO()
    with mock.patch("sys.stdin", io.StringIO(stdin_text)):
        call_command("bootstrap_owner", *args, stdout=out)
    return out.getvalue()


class BootstrapOwnerPasswordStdinTests(TestCase):
    def test_password_stdin_creates_superuser_without_prompting(self):
        with mock.patch(GETPASS, side_effect=AssertionError("带 --password-stdin 时不该问 getpass")):
            output = run("--username", "admin", "--password-stdin", stdin_text=STRONG + "\n")
        user = get_user_model().objects.get(username="admin")
        self.assertTrue(user.is_superuser)
        self.assertTrue(user.check_password(STRONG))
        self.assertIn("首个超级管理员已创建", output)
        self.assertNotIn(STRONG, output)

    def test_password_stdin_reads_only_first_line(self):
        with mock.patch(GETPASS, side_effect=AssertionError("不该问 getpass")):
            run("--username", "admin", "--password-stdin", stdin_text=STRONG + "\n第二行不算\n")
        user = get_user_model().objects.get(username="admin")
        self.assertTrue(user.check_password(STRONG))

    def test_password_stdin_without_trailing_newline(self):
        with mock.patch(GETPASS, side_effect=AssertionError("不该问 getpass")):
            run("--username", "admin", "--password-stdin", stdin_text=STRONG)
        self.assertTrue(get_user_model().objects.get(username="admin").check_password(STRONG))

    def test_password_stdin_rejects_empty_input(self):
        for text in ("", "\n"):
            with self.subTest(text=repr(text)), mock.patch(GETPASS, side_effect=AssertionError("不该问 getpass")):
                with self.assertRaises(CommandError) as raised:
                    run("--username", "admin", "--password-stdin", stdin_text=text)
                self.assertIn("密码", str(raised.exception))
        self.assertFalse(get_user_model().objects.filter(username="admin").exists())

    def test_password_stdin_uses_the_same_password_validation(self):
        with mock.patch(GETPASS, side_effect=AssertionError("不该问 getpass")):
            with self.assertRaises(CommandError) as raised:
                run("--username", "admin", "--password-stdin", stdin_text="Zq9-tiny\n")
        self.assertIn("管理密码不符合安全要求", str(raised.exception))
        self.assertNotIn("Zq9-tiny", str(raised.exception))
        self.assertFalse(get_user_model().objects.filter(username="admin").exists())

    def test_existing_superuser_is_left_alone(self):
        get_user_model().objects.create_superuser(username="admin", password=STRONG)
        stdin = io.StringIO("Another-Strong-Passw0rd-2026\n")
        out = io.StringIO()
        with mock.patch("sys.stdin", stdin), mock.patch(GETPASS, side_effect=AssertionError("不该问 getpass")):
            call_command("bootstrap_owner", "--username", "admin", "--password-stdin", stdout=out)
        self.assertIn("超级管理员已存在，未修改密码", out.getvalue())
        self.assertTrue(get_user_model().objects.get(username="admin").check_password(STRONG))

    def test_without_password_stdin_still_prompts_twice(self):
        with mock.patch(GETPASS, side_effect=[STRONG, STRONG]) as prompt:
            run("--username", "admin", stdin_text="不该被读\n")
        self.assertEqual(prompt.call_count, 2)
        self.assertTrue(get_user_model().objects.get(username="admin").check_password(STRONG))

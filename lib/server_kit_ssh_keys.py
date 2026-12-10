#!/usr/bin/env python3
"""安全列出、暂存并管理 SSH 管理用户的公钥。"""

from __future__ import annotations

import base64
import binascii
import json
import hashlib
import fcntl
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from pathlib import Path


KEY_TYPES = {
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
}
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{20,80}\Z")
KEY_ID_PATTERN = re.compile(r"key-[0-9a-f]{64}\Z")
MAX_KEY_BYTES = 16 * 1024
PENDING_TTL = 300


def fail(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def validation_error(message: str, quiet: bool) -> None:
    if quiet:
        raise ValueError(message)
    fail(message)


def normalize_key(value: object, *, quiet: bool = False) -> tuple[str, str, str, str]:
    if not isinstance(value, str) or not 1 <= len(value.encode("utf-8")) <= MAX_KEY_BYTES:
        validation_error("SSH 公钥长度无效。", quiet)
    if "\x00" in value or "\r" in value or "\n" in value:
        validation_error("SSH 公钥必须是完整的一行。", quiet)
    parts = value.strip().split(maxsplit=2)
    if len(parts) < 2 or parts[0] not in KEY_TYPES:
        validation_error("SSH 公钥类型不受支持。", quiet)
    key_type, encoded = parts[:2]
    comment = parts[2].strip()[:128] if len(parts) == 3 else ""
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        validation_error("SSH 公钥编码无效。", quiet)
    if not decoded:
        validation_error("SSH 公钥内容为空。", quiet)
    normalized = f"{key_type} {encoded}" + (f" {comment}" if comment else "")
    return key_type, encoded, comment, normalized


def fingerprint(normalized: str, pending_dir: Path, *, quiet: bool = False) -> str:
    pending_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(pending_dir, 0o700)
    descriptor, name = tempfile.mkstemp(prefix=".fingerprint.", dir=pending_dir)
    try:
        os.write(descriptor, (normalized + "\n").encode("utf-8"))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    try:
        completed = subprocess.run(
            ["ssh-keygen", "-lf", name, "-E", "sha256"],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
    finally:
        os.unlink(name)
    if completed.returncode != 0:
        validation_error("SSH 公钥校验失败。", quiet)
    fields = completed.stdout.strip().split()
    if len(fields) < 2 or not fields[1].startswith("SHA256:"):
        validation_error("无法读取 SSH 公钥指纹。", quiet)
    return fields[1]


def key_identifier(encoded: str) -> str:
    decoded = base64.b64decode(encoded, validate=True)
    return "key-" + hashlib.sha256(decoded).hexdigest()


def validate_name(value: object) -> str:
    if not isinstance(value, str):
        fail("SSH 客户端名称无效。")
    name = value.strip()
    if not 1 <= len(name) <= 64 or any(unicodedata.category(char).startswith("C") for char in name):
        fail("SSH 客户端名称必须为 1–64 个可见字符。")
    return name


def key_from_authorized_line(raw: str, pending_dir: Path) -> dict[str, str] | None:
    words = raw.strip().split()
    index = next((i for i, word in enumerate(words) if word in KEY_TYPES), None)
    if index is None or len(words) <= index + 1:
        return None
    candidate = " ".join(words[index:])
    try:
        key_type, encoded, comment, normalized = normalize_key(candidate, quiet=True)
        key_fingerprint = fingerprint(normalized, pending_dir, quiet=True)
    except ValueError:
        return None
    return {
        "type": key_type,
        "fingerprint": key_fingerprint,
        "name": comment or "未命名客户端",
        "key_id": key_identifier(encoded),
    }


def cleanup_pending(pending_dir: Path) -> None:
    now = int(time.time())
    try:
        entries = list(pending_dir.iterdir())
    except FileNotFoundError:
        return
    for path in entries:
        if path.is_symlink() or not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            issued_at = data.get("issued_at") if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError):
            issued_at = None
        if not isinstance(issued_at, int) or not 0 <= now - issued_at <= PENDING_TTL:
            try:
                path.unlink()
            except OSError:
                pass


class AuthorizedKeys:
    def __init__(self, path: Path, directory_fd: int, owner: tuple[int, int] | None = None) -> None:
        self.path = path
        self.directory_fd = directory_fd
        self.owner = owner

    def read_text(self, *, encoding: str) -> str:
        fd = os.open(self.path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.directory_fd)
        with os.fdopen(fd, encoding=encoding) as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError("SSH 公钥文件必须是普通文件。")
            if self.owner and info.st_uid not in {0, self.owner[0]}:
                raise OSError("SSH 公钥文件属主无效。")
            text = source.read(4 * 1024 * 1024 + 1)
            if len(text) > 4 * 1024 * 1024:
                raise OSError("SSH 公钥文件过大。")
            return text

    def write(self, content: str) -> None:
        # 绑定目录描述符后写入并替换，即使用户同时移动 .ssh 也不会跟到其他目录。
        directory_fd = self.directory_fd
        temporary = f".authorized-keys.{secrets.token_hex(12)}"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory_fd)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as output:
                output.write(content)
                output.flush()
                if self.owner is not None:
                    os.fchown(output.fileno(), *self.owner)
                os.fchmod(output.fileno(), 0o600)
                os.fsync(output.fileno())
            os.replace(temporary, self.path.name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
            os.fsync(directory_fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=directory_fd)
            except FileNotFoundError:
                pass


def open_key_directory(directory: Path) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory_fd = os.open("/", flags)
    try:
        for part in directory.absolute().parts[1:]:
            if part == "..":
                raise OSError("SSH 目录不能包含上级路径。")
            child = os.open(part, flags, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = child
        return directory_fd
    except OSError:
        os.close(directory_fd)
        raise


def existing_keys(authorized_path: Path | AuthorizedKeys, pending_dir: Path) -> list[dict[str, object]]:
    try:
        lines = authorized_path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        lines = []
    except (OSError, UnicodeError):
        fail("无法读取 SSH 管理用户的 authorized_keys。")
    items: list[dict[str, object]] = []
    seen: set[str] = set()
    for raw in lines:
        item = key_from_authorized_line(raw, pending_dir)
        if item is None or item["key_id"] in seen:
            continue
        seen.add(item["key_id"])
        items.append(item)
    deletable = len(items) > 1
    for item in items:
        item["deletable"] = deletable
    return items


def write_authorized_keys(authorized_path: Path | AuthorizedKeys, content: str) -> None:
    if isinstance(authorized_path, AuthorizedKeys):
        authorized_path.write(content)
        return
    if authorized_path.is_symlink():
        fail("SSH 管理用户的 authorized_keys 不能是符号链接。")
    authorized_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory_fd = os.open(authorized_path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchmod(directory_fd, 0o700)
        AuthorizedKeys(authorized_path, directory_fd).write(content)
    finally:
        os.close(directory_fd)


def list_keys(authorized_path: Path | AuthorizedKeys, pending_dir: Path) -> None:
    cleanup_pending(pending_dir)
    items = existing_keys(authorized_path, pending_dir)
    print(json.dumps({"schema_version": 1, "items": items}, ensure_ascii=False, separators=(",", ":")))


def preview(authorized_path: Path | AuthorizedKeys, pending_dir: Path) -> None:
    try:
        request = json.load(sys.stdin)
    except (json.JSONDecodeError, UnicodeDecodeError):
        fail("SSH 公钥请求格式无效。")
    if not isinstance(request, dict) or set(request) != {"public_key"}:
        fail("SSH 公钥请求字段无效。")
    key_type, encoded, comment, normalized = normalize_key(request["public_key"])
    key_fingerprint = fingerprint(normalized, pending_dir)
    duplicate = any(item["fingerprint"] == key_fingerprint for item in existing_keys(authorized_path, pending_dir))
    cleanup_pending(pending_dir)
    token = secrets.token_urlsafe(24)
    pending_path = pending_dir / f"{token}.json"
    payload = {
        "version": 1,
        "issued_at": int(time.time()),
        "public_key": normalized,
        "fingerprint": key_fingerprint,
        "target": str(authorized_path.path if isinstance(authorized_path, AuthorizedKeys) else authorized_path),
    }
    descriptor = os.open(pending_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as output:
        json.dump(payload, output, ensure_ascii=False, separators=(",", ":"))
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    print(json.dumps({
        "schema_version": 1,
        "pending_token": token,
        "type": key_type,
        "fingerprint": key_fingerprint,
        "name": comment or "未命名客户端",
        "duplicate": duplicate,
        "expires_in": PENDING_TTL,
    }, ensure_ascii=False, separators=(",", ":")))


def add_key(authorized_path: Path | AuthorizedKeys, pending_dir: Path, token: str) -> None:
    if not TOKEN_PATTERN.fullmatch(token):
        fail("SSH 公钥暂存标识无效。")
    pending_path = pending_dir / f"{token}.json"
    if pending_path.is_symlink() or not pending_path.is_file():
        fail("SSH 公钥确认已过期或不存在。")
    try:
        data = json.loads(pending_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        fail("SSH 公钥暂存内容无效。")
    pending_path.unlink(missing_ok=True)
    if (
        not isinstance(data, dict)
        or data.get("version") != 1
        or not isinstance(data.get("issued_at"), int)
        or not 0 <= int(time.time()) - data["issued_at"] <= PENDING_TTL
    ):
        fail("SSH 公钥确认已过期。")
    target = authorized_path.path if isinstance(authorized_path, AuthorizedKeys) else authorized_path
    if data.get("target") != str(target):
        fail("SSH 管理用户的公钥路径已变化，请重新预览。")
    key_type, encoded, comment, normalized = normalize_key(data.get("public_key"))
    key_fingerprint = fingerprint(normalized, pending_dir)
    if key_fingerprint != data.get("fingerprint"):
        fail("SSH 公钥暂存内容校验失败。")
    current = existing_keys(authorized_path, pending_dir)
    duplicate = any(item["fingerprint"] == key_fingerprint for item in current)
    if not duplicate:
        try:
            original = authorized_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            original = ""
        except OSError:
            fail("无法读取 SSH 管理用户的 authorized_keys。")
        content = original.rstrip("\n")
        content = (content + "\n" if content else "") + normalized + "\n"
        write_authorized_keys(authorized_path, content)
    print(json.dumps({
        "schema_version": 1,
        "added": not duplicate,
        "type": key_type,
        "fingerprint": key_fingerprint,
        "name": comment or "未命名客户端",
        "key_id": key_identifier(encoded),
    }, ensure_ascii=False, separators=(",", ":")))


def delete_key(authorized_path: Path | AuthorizedKeys, pending_dir: Path, key_id: str) -> None:
    if not KEY_ID_PATTERN.fullmatch(key_id):
        fail("SSH 公钥标识无效。")
    try:
        lines = authorized_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        fail("无法读取 SSH 管理用户的 authorized_keys。")
    items = existing_keys(authorized_path, pending_dir)
    if len(items) <= 1:
        fail("至少必须保留一把有效的 SSH 管理公钥。")
    target = next((item for item in items if item["key_id"] == key_id), None)
    if target is None:
        fail("SSH 公钥不存在。")
    remaining: list[str] = []
    removed = False
    for raw in lines:
        parsed = key_from_authorized_line(raw, pending_dir)
        if parsed is not None and parsed["key_id"] == key_id:
            removed = True
            continue
        remaining.append(raw)
    if not removed:
        fail("SSH 公钥不存在。")
    content = "\n".join(remaining).rstrip("\n")
    write_authorized_keys(authorized_path, content + ("\n" if content else ""))
    print(json.dumps({
        "schema_version": 1,
        "deleted": True,
        "key_id": key_id,
        "type": target["type"],
        "fingerprint": target["fingerprint"],
        "name": target["name"],
    }, ensure_ascii=False, separators=(",", ":")))


def rename_key(authorized_path: Path | AuthorizedKeys, pending_dir: Path, key_id: str) -> None:
    if not KEY_ID_PATTERN.fullmatch(key_id):
        fail("SSH 公钥标识无效。")
    try:
        request = json.load(sys.stdin)
    except (json.JSONDecodeError, UnicodeDecodeError):
        fail("SSH 客户端改名请求无效。")
    if not isinstance(request, dict) or set(request) != {"name"}:
        fail("SSH 客户端改名字段无效。")
    name = validate_name(request["name"])
    try:
        lines = authorized_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        fail("无法读取 SSH 管理用户的 authorized_keys。")
    target = next((item for item in existing_keys(authorized_path, pending_dir) if item["key_id"] == key_id), None)
    if target is None:
        fail("SSH 公钥不存在。")
    changed = False
    rewritten: list[str] = []
    for raw in lines:
        parsed = key_from_authorized_line(raw, pending_dir)
        if parsed is None or parsed["key_id"] != key_id:
            rewritten.append(raw)
            continue
        words = raw.strip().split()
        index = next(i for i, word in enumerate(words) if word in KEY_TYPES)
        marker = f"{words[index]} {words[index + 1]}"
        marker_index = raw.find(marker)
        prefix = raw[:marker_index] if marker_index >= 0 else ""
        rewritten.append(f"{prefix}{marker} {name}")
        changed = True
    if not changed:
        fail("SSH 公钥不存在。")
    write_authorized_keys(authorized_path, "\n".join(rewritten).rstrip("\n") + "\n")
    print(json.dumps({
        "schema_version": 1,
        "renamed": True,
        "key_id": key_id,
        "type": target["type"],
        "fingerprint": target["fingerprint"],
        "name": name,
    }, ensure_ascii=False, separators=(",", ":")))


def main() -> None:
    if len(sys.argv) < 4:
        fail("用法：server_kit_ssh_keys.py <list|preview|add|delete|rename> <authorized_keys> <pending_dir> [标识]")
    command, authorized_text, pending_text, *arguments = sys.argv[1:]
    path = Path(authorized_text)
    pending_dir = Path(pending_text)
    owner = None
    owner_text = os.environ.get("SERVER_KIT_SSH_KEY_OWNER", "")
    if owner_text:
        uid, gid = owner_text.split(":", 1)
        owner = int(uid), int(gid)
    try:
        directory_fd = open_key_directory(path.parent)
        try:
            info = os.fstat(directory_fd)
            if owner and (info.st_uid not in {0, owner[0]} or stat.S_IMODE(info.st_mode) & 0o022):
                fail("SSH 管理用户的 .ssh 目录属主或权限无效。")
            fcntl.flock(directory_fd, fcntl.LOCK_EX)
            authorized = AuthorizedKeys(path, directory_fd, owner)
            if command == "list" and not arguments:
                list_keys(authorized, pending_dir)
            elif command == "preview" and not arguments:
                preview(authorized, pending_dir)
            elif command == "add" and len(arguments) == 1:
                add_key(authorized, pending_dir, arguments[0])
            elif command == "delete" and len(arguments) == 1:
                delete_key(authorized, pending_dir, arguments[0])
            elif command == "rename" and len(arguments) == 1:
                rename_key(authorized, pending_dir, arguments[0])
            else:
                fail("SSH 公钥动作无效。")
        finally:
            os.close(directory_fd)
    except (OSError, UnicodeError):
        fail("无法访问 SSH 管理用户的 .ssh 目录或公钥文件。")


if __name__ == "__main__":
    main()

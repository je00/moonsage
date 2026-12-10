#!/usr/bin/env python3
"""安全保存动态 DNS 凭据，并用本机默认路由 IPv4 更新稳定公网入口。

文件名和 CLI 路径保留 ``duckdns`` 是为了兼容已部署的定时器；配置格式 v2
支持 DuckDNS、腾讯云 DNSPod 和 Cloudflare。
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lib.server_kit_public_endpoint import PublicIPv4Error, normalize_fqdn, resolve_ipv4s, resolve_public_ipv4
from lib.server_kit_node_domains import (
    NodeDomainError, load_address_state, load_state as load_node_domain_state,
    validate_wildcard_conflicts,
)


TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{20,128}\Z")
SECRET_ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{16,128}\Z")
SECRET_KEY_PATTERN = re.compile(r"[^\x00\r\n]{16,256}\Z")
DUCKDNS_SUFFIX = ".duckdns.org"
DEFAULT_DUCKDNS_API = "https://www.duckdns.org/update"
DNSPOD_HOST = "dnspod.tencentcloudapi.com"
DNSPOD_VERSION = "2021-03-23"
DNSPOD_SERVICE = "dnspod"
CLOUDFLARE_HOST = "api.cloudflare.com"
CLOUDFLARE_ID_PATTERN = re.compile(r"[a-f0-9]{32}\Z")
PROVIDER_LABELS = {"duckdns": "DuckDNS", "dnspod": "腾讯云 DNSPod", "cloudflare": "Cloudflare"}


class DuckDnsError(ValueError):
    """可安全展示给管理员的动态 DNS 配置错误。"""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def atomic_json(path: Path, value: dict[str, object], mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as target:
            json.dump(value, target, ensure_ascii=False, separators=(",", ":"))
            target.write("\n")
            target.flush()
            os.fsync(target.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def duckdns_domain(fqdn: str) -> str:
    normalized = normalize_fqdn(fqdn)
    if not normalized.endswith(DUCKDNS_SUFFIX):
        raise DuckDnsError("稳定公网入口不是 duckdns.org 域名，不能启用 DuckDNS 自动更新。")
    domain = normalized[: -len(DUCKDNS_SUFFIX)]
    if not domain or "." in domain:
        raise DuckDnsError("当前只支持单个 DuckDNS 子域名。")
    return domain


def validate_token(token: object) -> str:
    if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token.strip()):
        raise DuckDnsError("DuckDNS Token 格式无效。")
    return token.strip()


def validate_secret_id(secret_id: object) -> str:
    if not isinstance(secret_id, str) or not SECRET_ID_PATTERN.fullmatch(secret_id.strip()):
        raise DuckDnsError("DNSPod SecretId 格式无效。")
    return secret_id.strip()


def validate_secret_key(secret_key: object) -> str:
    if not isinstance(secret_key, str) or not SECRET_KEY_PATTERN.fullmatch(secret_key.strip()):
        raise DuckDnsError("DNSPod SecretKey 格式无效。")
    return secret_key.strip()


def cloudflare_credentials(zone_id: object, token: object) -> tuple[str, str]:
    if not isinstance(zone_id, str) or not CLOUDFLARE_ID_PATTERN.fullmatch(zone_id.strip().lower()):
        raise DuckDnsError("Cloudflare Zone ID 格式无效。")
    if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token.strip()):
        raise DuckDnsError("Cloudflare API Token 格式无效。")
    return zone_id.strip().lower(), token.strip()


def dnspod_record(fqdn: str, zone: object) -> tuple[str, str]:
    normalized = normalize_fqdn(fqdn)
    if not isinstance(zone, str):
        raise DuckDnsError("DNSPod 主域名格式无效。")
    normalized_zone = normalize_fqdn(zone)
    if normalized == normalized_zone:
        return normalized_zone, "@"
    suffix = "." + normalized_zone
    if not normalized.endswith(suffix):
        raise DuckDnsError("稳定公网入口不属于填写的 DNSPod 主域名。")
    record = normalized[: -len(suffix)]
    if not record or len(record) > 253:
        raise DuckDnsError("DNSPod 主机记录格式无效。")
    return normalized_zone, record


def read_json(path: Path) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as error:
        raise DuckDnsError("动态 DNS 配置文件无法读取。") from error
    if not isinstance(value, dict):
        raise DuckDnsError("动态 DNS 配置文件版本无效。")
    return value


def load_config(path: Path) -> dict[str, object]:
    value = read_json(path)
    if not value:
        return {}
    # v1 是已经部署的 DuckDNS 格式，读取时无损兼容。
    if value.get("schema_version") == 1:
        if not isinstance(value.get("enabled"), bool) or not isinstance(value.get("fqdn"), str):
            raise DuckDnsError("动态 DNS 配置文件版本无效。")
        fqdn = normalize_fqdn(value["fqdn"])
        duckdns_domain(fqdn)
        return {
            "schema_version": 2, "provider": "duckdns", "enabled": value["enabled"],
            "fqdn": fqdn, "token": validate_token(value.get("token")),
        }
    provider = value.get("provider")
    if (
        value.get("schema_version") != 2
        or not isinstance(provider, str) or provider not in PROVIDER_LABELS
        or not isinstance(value.get("enabled"), bool)
        or not isinstance(value.get("fqdn"), str)
    ):
        raise DuckDnsError("动态 DNS 配置文件版本无效。")
    fqdn = normalize_fqdn(value["fqdn"])
    if provider == "duckdns":
        duckdns_domain(fqdn)
        return {
            "schema_version": 2, "provider": "duckdns", "enabled": value["enabled"],
            "fqdn": fqdn, "token": validate_token(value.get("token")),
        }
    if provider == "cloudflare":
        zone_id, token = cloudflare_credentials(value.get("zone_id"), value.get("token"))
        return {
            "schema_version": 2, "provider": provider, "enabled": value["enabled"],
            "fqdn": fqdn, "zone_id": zone_id, "token": token,
        }
    zone, record = dnspod_record(fqdn, value.get("zone"))
    record_id = value.get("record_id")
    record_line = value.get("record_line")
    if not isinstance(record_id, int) or record_id <= 0 or not isinstance(record_line, str) or not record_line:
        raise DuckDnsError("DNSPod 记录信息无效，请重新配置。")
    return {
        "schema_version": 2, "provider": "dnspod", "enabled": value["enabled"],
        "fqdn": fqdn, "zone": zone, "record": record,
        "record_id": record_id, "record_line": record_line,
        "secret_id": validate_secret_id(value.get("secret_id")),
        "secret_key": validate_secret_key(value.get("secret_key")),
    }


def duckdns_api_update(fqdn: str, token: str, ipv4: str) -> None:
    domain = duckdns_domain(fqdn)
    testing_response = os.environ.get("SERVER_KIT_DUCKDNS_API_RESPONSE")
    if os.environ.get("SERVER_KIT_TESTING") == "1" and testing_response is not None:
        response_text = testing_response
    else:
        query = urllib.parse.urlencode({"domains": domain, "token": token, "ip": ipv4, "verbose": "true"})
        request = urllib.request.Request(
            f"{os.environ.get('SERVER_KIT_DUCKDNS_API', DEFAULT_DUCKDNS_API)}?{query}",
            headers={"User-Agent": "server-kit-dynamic-dns/2"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=10) as response:
                response_text = response.read(4096).decode("utf-8", "replace")
        except Exception as error:
            # urllib 的异常可能包含完整 URL；绝不能让 Token 进入日志或控制面响应。
            raise DuckDnsError("无法连接 DuckDNS 更新接口。") from error
    first_line = response_text.strip().splitlines()[0].strip().upper() if response_text.strip() else ""
    if first_line != "OK":
        raise DuckDnsError("DuckDNS 拒绝了更新请求，请检查域名归属和 Token。")


def _hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def dnspod_api_request(action: str, payload: dict[str, object], secret_id: str, secret_key: str) -> dict[str, object]:
    test_responses = os.environ.get("SERVER_KIT_DNSPOD_API_RESPONSES")
    if os.environ.get("SERVER_KIT_TESTING") == "1" and test_responses is not None:
        try:
            result = json.loads(test_responses)[action]
        except (KeyError, TypeError, json.JSONDecodeError) as error:
            raise DuckDnsError("DNSPod 测试响应无效。") from error
    else:
        timestamp = int(time.time())
        date = datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d")
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        canonical_headers = "content-type:application/json; charset=utf-8\nhost:" + DNSPOD_HOST + "\n"
        signed_headers = "content-type;host"
        canonical_request = "\n".join((
            "POST", "/", "", canonical_headers, signed_headers,
            hashlib.sha256(body.encode("utf-8")).hexdigest(),
        ))
        credential_scope = f"{date}/{DNSPOD_SERVICE}/tc3_request"
        string_to_sign = "\n".join((
            "TC3-HMAC-SHA256", str(timestamp), credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ))
        secret_date = _hmac_sha256(("TC3" + secret_key).encode("utf-8"), date)
        secret_service = _hmac_sha256(secret_date, DNSPOD_SERVICE)
        secret_signing = _hmac_sha256(secret_service, "tc3_request")
        signature = hmac.new(secret_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        authorization = (
            f"TC3-HMAC-SHA256 Credential={secret_id}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        request = urllib.request.Request(
            "https://" + DNSPOD_HOST,
            data=body.encode("utf-8"), method="POST",
            headers={
                "Authorization": authorization, "Content-Type": "application/json; charset=utf-8",
                "Host": DNSPOD_HOST, "X-TC-Action": action,
                "X-TC-Timestamp": str(timestamp), "X-TC-Version": DNSPOD_VERSION,
                "User-Agent": "server-kit-dynamic-dns/2",
            },
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=12) as response:
                result = json.loads(response.read(65536).decode("utf-8", "replace"))
        except Exception as error:
            # Authorization 含 SecretId；不传播 urllib 的原始异常文本。
            raise DuckDnsError("无法连接腾讯云 DNSPod API。") from error
    if not isinstance(result, dict) or not isinstance(result.get("Response"), dict):
        raise DuckDnsError("腾讯云 DNSPod API 返回了无效响应。")
    response = result["Response"]
    api_error = response.get("Error")
    if isinstance(api_error, dict):
        code = str(api_error.get("Code", ""))
        if "AuthFailure" in code or "Unauthorized" in code:
            raise DuckDnsError("DNSPod 拒绝了凭据，请检查 SecretId、SecretKey 和最小权限策略。")
        if "DomainRecordExist" in code:
            raise DuckDnsError("DNSPod 已存在冲突记录，无法自动创建 A 记录。")
        if "DomainNot" in code or "DomainInvalid" in code:
            raise DuckDnsError("DNSPod 找不到填写的主域名。")
        raise DuckDnsError("DNSPod API 拒绝了请求，请检查凭据权限和记录状态。")
    return response


def dnspod_find_record(
    fqdn: str, zone: str, secret_id: str, secret_key: str,
) -> tuple[str, int, str] | None:
    normalized_zone, record = dnspod_record(fqdn, zone)
    response = dnspod_api_request(
        "DescribeRecordList",
        {"Domain": normalized_zone, "SubDomain": record, "Limit": 100, "ErrorOnEmpty": "no"},
        secret_id, secret_key,
    )
    records = response.get("RecordList")
    if not isinstance(records, list):
        raise DuckDnsError("DNSPod 返回的记录列表无效。")
    matches = [item for item in records if isinstance(item, dict) and item.get("Name") == record]
    if not matches:
        return None
    if len(matches) != 1:
        raise DuckDnsError("DNSPod 存在多条同名记录，拒绝自动选择或覆盖。")
    selected = matches[0]
    if selected.get("Type") != "A" or selected.get("Line") != "默认":
        raise DuckDnsError("DNSPod 已有同名的非默认线路 A 记录或其他类型记录。")
    record_id = selected.get("RecordId")
    record_line = selected.get("Line")
    if not isinstance(record_id, int) or record_id <= 0 or not isinstance(record_line, str) or not record_line:
        raise DuckDnsError("DNSPod 返回的 A 记录信息无效。")
    return record, record_id, record_line


def dnspod_create_record(
    fqdn: str, zone: str, secret_id: str, secret_key: str, ipv4: str,
) -> tuple[str, int, str]:
    normalized_zone, record = dnspod_record(fqdn, zone)
    response = dnspod_api_request(
        "CreateRecord",
        {
            "Domain": normalized_zone, "SubDomain": record, "RecordType": "A",
            "RecordLine": "默认", "Value": ipv4,
        },
        secret_id, secret_key,
    )
    record_id = response.get("RecordId")
    if not isinstance(record_id, int) or record_id <= 0:
        raise DuckDnsError("DNSPod 创建 A 记录后没有返回有效 RecordId。")
    return record, record_id, "默认"


def dnspod_api_update(config: dict[str, object], ipv4: str) -> None:
    dnspod_api_request(
        "ModifyDynamicDNS",
        {
            "Domain": config["zone"], "SubDomain": config["record"],
            "RecordId": config["record_id"], "RecordLine": config["record_line"], "Value": ipv4,
        },
        str(config["secret_id"]), str(config["secret_key"]),
    )


def cloudflare_request(
    method: str, path: str, token: str, payload: dict[str, object] | None = None,
) -> object:
    # 固定 TLS 主机，不经代理或重定向转发 API Token。
    connection = http.client.HTTPSConnection(CLOUDFLARE_HOST, timeout=8)
    limit = 256 * 1024
    try:
        connection.request(
            method, "/client/v4" + path,
            body=json.dumps(payload).encode("utf-8") if payload is not None else None,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        if response.status in {401, 403}:
            raise DuckDnsError("Cloudflare 拒绝了请求，请检查 API Token 的区域范围和 DNS 写入权限。")
        if response.status != 200:
            raise DuckDnsError("Cloudflare 未接受记录更新，请检查 Zone ID 和记录状态。")
        content = response.read(limit + 1)
    except (OSError, http.client.HTTPException):
        raise DuckDnsError("无法连接 Cloudflare DNS API。") from None
    finally:
        connection.close()
    try:
        result = json.loads(content) if len(content) <= limit else None
    except (ValueError, UnicodeError):
        result = None
    if isinstance(result, dict) and result.get("success") is False:
        raise DuckDnsError("Cloudflare 未接受记录更新，请检查 Zone ID 和记录状态。")
    if not isinstance(result, dict) or result.get("success") is not True or "result" not in result:
        raise DuckDnsError("Cloudflare DNS API 返回了无效响应。")
    if method == "GET":
        info = result.get("result_info")
        records = result["result"]
        if (
            not isinstance(records, list) or not isinstance(info, dict)
            or info.get("page") != 1 or info.get("total_count") != len(records)
        ):
            raise DuckDnsError("Cloudflare 返回的同名记录列表不完整。")
    return result["result"]


def cloudflare_api_update(config: dict[str, object], ipv4: str, *, verify_write: bool = False) -> None:
    zone_id, token = cloudflare_credentials(config.get("zone_id"), config.get("token"))
    fqdn = normalize_fqdn(str(config["fqdn"]))
    path = f"/zones/{zone_id}/dns_records"
    query = urllib.parse.urlencode({"name.exact": fqdn, "per_page": 100})
    records = cloudflare_request("GET", f"{path}?{query}", token)
    if not isinstance(records, list) or any(
        not isinstance(record, dict) or not isinstance(record.get("name"), str)
        or not isinstance(record.get("type"), str) for record in records
    ):
        raise DuckDnsError("Cloudflare DNS API 返回了无效响应。")
    matches = [record for record in records if record["name"].lower().rstrip(".") == fqdn]
    addresses = [record for record in matches if record["type"] == "A"]
    if len(addresses) > 1 or any(
        record["type"] in {"CNAME", "NS"} or record.get("proxied") is True for record in matches
    ):
        raise DuckDnsError("Cloudflare 存在冲突记录，请为该域名保留唯一一条仅 DNS 的 A 记录。")
    if not addresses:
        raise DuckDnsError("Cloudflare 找不到目标 A 记录，请先创建一条仅 DNS 的 A 记录。")
    record = addresses[0]
    record_id = record.get("id", "")
    if not isinstance(record_id, str) or not CLOUDFLARE_ID_PATTERN.fullmatch(record_id) or record.get("proxied") is not False:
        raise DuckDnsError("Cloudflare DNS API 返回了无效响应。")
    if record.get("content") == ipv4 and not verify_write:
        return
    updated = cloudflare_request("PATCH", f"{path}/{record_id}", token, {"content": ipv4})
    if (
        not isinstance(updated, dict) or updated.get("id") != record_id or updated.get("name") != record["name"]
        or updated.get("type") != "A" or updated.get("proxied") is not False or updated.get("content") != ipv4
    ):
        raise DuckDnsError("Cloudflare 更新后的 A 记录与预期不符，请核对记录状态。")


def route_public_ipv4() -> str:
    try:
        detected = resolve_public_ipv4()
    except PublicIPv4Error as error:
        raise DuckDnsError(str(error)) from error
    if detected.warning:
        print(detected.warning, file=sys.stderr)
    return detected.address


def perform_update(config: dict[str, object], state_path: Path, *, verify_write: bool = False) -> dict[str, object]:
    if not config or config.get("enabled") is not True:
        raise DuckDnsError("动态 DNS 自动更新尚未启用。")
    ipv4 = route_public_ipv4()
    if config.get("provider") == "duckdns":
        duckdns_api_update(str(config["fqdn"]), str(config["token"]), ipv4)
    elif config.get("provider") == "dnspod":
        dnspod_api_update(config, ipv4)
    elif config.get("provider") == "cloudflare":
        cloudflare_api_update(config, ipv4, verify_write=verify_write)
    else:
        raise DuckDnsError("动态 DNS 提供商不受支持。")
    state = {
        "schema_version": 2, "provider": config["provider"], "last_result": "success",
        "last_update_at": utc_now(), "last_ipv4": ipv4, "last_error": "",
    }
    atomic_json(state_path, state)
    return state


# ---- 订阅跟着公网 IP 走 ----
# 订阅里按 IP 写死了 VPS 公网 IP 直连（lib/clash_bundle.py 的 vps_public_ipv4）。IP 变了、或者线上订阅里的 IP 不是当前 IP
# （稳定入口回滚、恢复备份把旧订阅放回来，停用期间换了 IP 再启用……）时记下“待刷新”，由管理脚本交给临时 unit 重新生成订阅。
# 刷新失败按次数拉长间隔再试（1、2、4……分钟，最长 1 小时），免得每分钟整套重跑、一直占着管理锁；状态里给出一条说明。
REFRESH_BACKOFF_MAX_S = 3600


def _read_pending(path: Path) -> dict[str, object] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8") or "{}")
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        value = {}
    if not isinstance(value, dict):
        value = {}
    number = lambda key: value.get(key) if isinstance(value.get(key), (int, float)) and not isinstance(value.get(key), bool) else 0
    return {"since": number("since"), "attempts": int(number("attempts")), "next_at": number("next_at")}


def refresh_mark(path: Path, now: float) -> dict[str, object]:
    """记下待刷新；已经记着的不重置（重试次数和下次时间照旧）。"""
    current = _read_pending(path)
    if current is None:
        current = {"since": now, "attempts": 0, "next_at": 0}
        atomic_json(path, current)
    return current


def refresh_due(path: Path, now: float) -> bool:
    current = _read_pending(path)
    return current is not None and now >= float(current["next_at"])


def refresh_failed(path: Path, now: float) -> dict[str, object]:
    current = _read_pending(path) or {"since": now, "attempts": 0, "next_at": 0}
    attempts = int(current["attempts"]) + 1
    current.update(attempts=attempts, next_at=now + min(60 * 2 ** (attempts - 1), REFRESH_BACKOFF_MAX_S))
    atomic_json(path, current)
    return current


def refresh_clear(path: Path) -> None:
    path.unlink(missing_ok=True)


def subscriptions_missing_ipv4(directory: Path, ipv4: str) -> bool:
    """线上订阅里有没有一份缺了当前公网 IP 的直连规则。没有订阅、IP 不是可路由公网地址（生成器本来就不写）时不算缺。"""
    try:
        if not ipaddress.ip_address(ipv4).is_global:
            return False
    except ValueError:
        return False
    rule = f"IP-CIDR,{ipv4}/32,DIRECT,no-resolve"
    try:
        files = sorted(directory.glob("*.yaml"))
    except OSError:
        return False
    for path in files:
        try:
            if rule not in path.read_text(encoding="utf-8"):
                return True
        except OSError:
            continue
    return False


def refresh_diagnostic(path: Path | None) -> str:
    current = _read_pending(path) if path else None
    if current is None:
        return ""
    since = datetime.fromtimestamp(float(current["since"]) or time.time(), timezone.utc).isoformat(timespec="minutes")
    text = f"订阅还没按当前公网 IP 重新生成（{since} 起待刷新）"
    if current["attempts"]:
        retry = datetime.fromtimestamp(float(current["next_at"]), timezone.utc).isoformat(timespec="minutes")
        text += f"，已失败 {current['attempts']} 次，下次 {retry} 再试；在主机上看 journalctl -u server-kit-ip-change-refresh"
    return text + "。"


def public_status(config_path: Path, state_path: Path) -> dict[str, object]:
    diagnostics: list[str] = []
    try:
        config = load_config(config_path)
    except DuckDnsError as error:
        config = {}
        diagnostics.append(str(error))
    try:
        state = read_json(state_path)
    except DuckDnsError as error:
        state = {}
        diagnostics.append(str(error))
    pending = os.environ.get("SERVER_KIT_SUBSCRIPTION_REFRESH_PENDING", "")
    pending_text = refresh_diagnostic(Path(pending)) if pending else ""
    if pending_text:
        diagnostics.append(pending_text)
    fqdn = str(config.get("fqdn", ""))
    resolved, resolve_error = resolve_ipv4s(fqdn)
    if resolve_error:
        diagnostics.append(resolve_error)
    last_ipv4 = str(state.get("last_ipv4", ""))
    provider = str(config.get("provider", ""))
    return {
        "schema_version": 2, "configured": bool(config), "enabled": config.get("enabled") is True,
        "provider": provider, "provider_label": PROVIDER_LABELS.get(provider, "未配置"),
        "fqdn": fqdn, "zone": str(config.get("zone", "")), "record": str(config.get("record", "")),
        "credentials_present": bool(config), "token_present": provider in {"duckdns", "cloudflare"},
        "last_result": str(state.get("last_result", "")), "last_update_at": str(state.get("last_update_at", "")),
        "last_ipv4": last_ipv4, "dns_ipv4s": resolved,
        "dns_matches_last_ipv4": last_ipv4 in resolved if last_ipv4 and resolved else None,
        "timer_state": os.environ.get("SERVER_KIT_DUCKDNS_TIMER_STATE", "unknown"),
        "next_run": os.environ.get("SERVER_KIT_DUCKDNS_NEXT_RUN", ""), "diagnostics": diagnostics,
    }


def validate_subscription_wildcards(
    node_domains_path: Path | None, fqdn: str,
) -> None:
    if node_domains_path is None or not node_domains_path.is_file():
        return
    try:
        nodes = load_node_domain_state(node_domains_path)
        addresses = load_address_state(node_domains_path)
        validate_wildcard_conflicts(
            [
                domain
                for groups in (nodes, addresses)
                for domains in groups.values()
                for domain in domains
            ],
            [fqdn],
        )
    except NodeDomainError as error:
        raise DuckDnsError(str(error)) from error


def configure(
    config_path: Path, state_path: Path, fqdn: str, request: object,
    node_domains_path: Path | None = None,
) -> dict[str, object]:
    required = {"provider", "token", "secret_id", "secret_key", "zone", "fqdn"}
    if not isinstance(request, dict) or set(request) != required:
        raise DuckDnsError("动态 DNS 配置请求字段无效。")
    provider = request.get("provider")
    if not isinstance(provider, str) or provider not in PROVIDER_LABELS:
        raise DuckDnsError("动态 DNS 提供商不受支持。")
    requested_fqdn = fqdn if provider == "duckdns" else request.get("fqdn")
    if not isinstance(requested_fqdn, str) or not requested_fqdn.strip():
        if provider == "duckdns":
            raise DuckDnsError("稳定公网入口不是 duckdns.org 域名，不能启用 DuckDNS 自动更新。")
        label = "DNSPod" if provider == "dnspod" else "Cloudflare"
        raise DuckDnsError(f"请输入 {label} 目标完整域名。")
    try:
        normalized = normalize_fqdn(requested_fqdn)
    except ValueError as error:
        raise DuckDnsError(str(error)) from None
    validate_subscription_wildcards(node_domains_path, normalized)
    record_created = False
    candidate: dict[str, object] = {"schema_version": 2, "provider": provider, "enabled": True, "fqdn": normalized}
    if provider == "duckdns":
        duckdns_domain(normalized)
        candidate["token"] = validate_token(request.get("token"))
    elif provider == "cloudflare":
        zone_id, token = cloudflare_credentials(request.get("zone"), request.get("token"))
        candidate.update(zone_id=zone_id, token=token)
    else:
        secret_id = validate_secret_id(request.get("secret_id"))
        secret_key = validate_secret_key(request.get("secret_key"))
        zone, _record = dnspod_record(normalized, request.get("zone"))
        found = dnspod_find_record(normalized, zone, secret_id, secret_key)
        if found is None:
            found = dnspod_create_record(
                normalized, zone, secret_id, secret_key, route_public_ipv4(),
            )
            record_created = True
        record, record_id, record_line = found
        candidate.update(
            zone=zone, record=record, record_id=record_id,
            record_line=record_line, secret_id=secret_id, secret_key=secret_key,
        )
    # 先用候选凭据真实更新；成功后才原子替换已有配置。
    result = perform_update(candidate, state_path, verify_write=True)
    atomic_json(config_path, candidate)
    return {
        "schema_version": 2, "operation": "configure", "configured": True,
        "enabled": True, "provider": provider, "fqdn": normalized, "last_ipv4": result["last_ipv4"],
        "record_created": record_created,
    }


def set_disabled(config_path: Path) -> dict[str, object]:
    config = load_config(config_path)
    provider = str(config.get("provider", ""))
    if config:
        config["enabled"] = False
        atomic_json(config_path, config)
    return {"schema_version": 2, "operation": "disable", "configured": bool(config), "enabled": False, "provider": provider}


def delete(config_path: Path, state_path: Path) -> dict[str, object]:
    provider = ""
    try:
        provider = str(load_config(config_path).get("provider", ""))
    except DuckDnsError:
        pass
    for path in (config_path, state_path):
        try:
            path.unlink()
        except FileNotFoundError:
            continue
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    return {"schema_version": 2, "operation": "delete", "configured": False, "enabled": False, "provider": provider}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("status", "configure", "update", "disable", "delete",
                                              "refresh-mark", "refresh-due", "refresh-failed", "refresh-clear",
                                              "refresh-check", "refresh-verify"))
    parser.add_argument("--config", type=Path)
    parser.add_argument("--state", type=Path)
    parser.add_argument("--fqdn", default="")
    parser.add_argument("--node-domains-config", type=Path)
    parser.add_argument("--pending", type=Path, help="待刷新订阅的记录文件（refresh-* 用）")
    parser.add_argument("--subscriptions", type=Path, help="线上订阅目录（refresh-check 用）")
    parser.add_argument("--ipv4", default="", help="当前公网 IPv4（refresh-check 用）")
    args = parser.parse_args()
    if args.operation.startswith("refresh-"):
        if args.pending is None:
            parser.error("refresh-* 需要 --pending")
        now = time.time()
        if args.operation == "refresh-due":
            return 0 if refresh_due(args.pending, now) else 1
        if args.operation == "refresh-mark":
            refresh_mark(args.pending, now)
        elif args.operation == "refresh-failed":
            refresh_failed(args.pending, now)
        elif args.operation == "refresh-clear":
            refresh_clear(args.pending)
        elif args.operation == "refresh-verify":
            # 刷新报成功，但订阅里还是没有当前 IP：算一次失败、按退避再试，不然下一分钟又补记、每分钟无退避地重跑
            if args.subscriptions is not None and subscriptions_missing_ipv4(args.subscriptions, args.ipv4):
                refresh_failed(args.pending, now)
                return 1
            refresh_clear(args.pending)
        elif args.subscriptions is not None and subscriptions_missing_ipv4(args.subscriptions, args.ipv4):
            refresh_mark(args.pending, now)
        return 0
    if args.config is None or args.state is None:
        parser.error("需要 --config 和 --state")
    if args.operation == "status":
        result = public_status(args.config, args.state)
    elif args.operation == "configure":
        try:
            request = json.load(sys.stdin)
        except (OSError, ValueError):
            raise DuckDnsError("动态 DNS 配置请求不是有效 JSON。") from None
        result = configure(args.config, args.state, args.fqdn, request, args.node_domains_config)
    elif args.operation == "update":
        config = load_config(args.config)
        state = perform_update(config, args.state)
        result = {
            "schema_version": 2, "operation": "update", "configured": True,
            "enabled": True, "provider": config["provider"], "last_ipv4": state["last_ipv4"],
            "last_update_at": state["last_update_at"],
        }
    elif args.operation == "disable":
        result = set_disabled(args.config)
    else:
        result = delete(args.config, args.state)
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except DuckDnsError as error:
        print(str(error), file=os.sys.stderr)
        raise SystemExit(1) from error

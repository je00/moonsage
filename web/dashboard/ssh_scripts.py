"""统一定义 SSH 综合管理脚本契约，平台文件只实现操作系统 adapter。"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


SSH_ACTIONS = (
    "status", "enable", "disable", "keygen", "key-list", "key-add", "key-remove",
)
SSH_AUTH_ACTIONS = ("auth-status", "auth-harden", "auth-confirm", "auth-rollback")
SSH_NETWORK_ACTIONS = ("network-list", "network-add", "network-remove")
LINUX_NODE_ACTIONS = (
    "awg-install", "awg-status", "awg-enable", "awg-use", "awg-autostart",
    "awg-disable", "awg-remove", "ssh-menu",
)


@dataclass(frozen=True)
class SshPlatformAdapter:
    """一个平台 adapter 的发布信息与特有能力。"""

    platform: str
    template: str
    filename: str
    content_type: str
    service_backend: str
    firewall_backend: str
    launcher: str = ""
    auth_hardening: bool = False


WINDOWS_LAUNCHER = r"""@echo off
setlocal
set "SERVER_KIT_SELF=%~f0"
set "SERVER_KIT_ACTION=%~1"
set "SERVER_KIT_VALUE=%~2"
if not defined SERVER_KIT_CALLER_PROFILE set "SERVER_KIT_CALLER_PROFILE=%USERPROFILE%"
if not defined SERVER_KIT_CALLER_ACCOUNT set "SERVER_KIT_CALLER_ACCOUNT=%USERDOMAIN%\%USERNAME%"
fltmc >nul 2>&1
if errorlevel 1 (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "if ([string]::IsNullOrWhiteSpace($env:SERVER_KIT_ACTION)) { Start-Process -FilePath $env:SERVER_KIT_SELF -Verb RunAs } elseif ([string]::IsNullOrWhiteSpace($env:SERVER_KIT_VALUE)) { Start-Process -FilePath $env:SERVER_KIT_SELF -Verb RunAs -ArgumentList $env:SERVER_KIT_ACTION } else { Start-Process -FilePath $env:SERVER_KIT_SELF -Verb RunAs -ArgumentList @($env:SERVER_KIT_ACTION,$env:SERVER_KIT_VALUE) }"
  exit /b
)
chcp 65001 >nul
set "SERVER_KIT_TEMP_PS=%TEMP%\moonsage-ssh-%RANDOM%-%RANDOM%.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$raw=[IO.File]::ReadAllText($env:SERVER_KIT_SELF,[Text.Encoding]::UTF8); $marker='###SERVER_'+'KIT_POWERSHELL###'; $index=$raw.IndexOf($marker); if($index -lt 0){throw 'missing payload'}; $code=$raw.Substring($index+$marker.Length).TrimStart([char]13,[char]10); [IO.File]::WriteAllText($env:SERVER_KIT_TEMP_PS,$code,(New-Object Text.UTF8Encoding($true)))"
if errorlevel 1 (
  echo Failed to prepare the SSH manager.
  pause
  exit /b 1
)
if "%SERVER_KIT_ACTION%"=="" (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SERVER_KIT_TEMP_PS%" menu
) else if "%SERVER_KIT_VALUE%"=="" (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SERVER_KIT_TEMP_PS%" "%SERVER_KIT_ACTION%"
) else (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SERVER_KIT_TEMP_PS%" "%SERVER_KIT_ACTION%" "%SERVER_KIT_VALUE%"
)
set "SERVER_KIT_EXIT=%ERRORLEVEL%"
del /q "%SERVER_KIT_TEMP_PS%" >nul 2>&1
if "%SERVER_KIT_ACTION%"=="" pause
exit /b %SERVER_KIT_EXIT%
###SERVER_KIT_POWERSHELL###
"""


LINUX_NODE_LAUNCHER = r'''#!/usr/bin/env bash
# MoonSage Linux 节点综合管理器
set -euo pipefail

SELF="$(readlink -f "${BASH_SOURCE[0]}")"
ACTION="${1:-menu}"
VALUE="${2:-}"
AWG_START='###SERVER_''KIT_AWG_PAYLOAD###'
AWG_END='###SERVER_''KIT_AWG_PAYLOAD_END###'
SSH_START='###SERVER_''KIT_SSH_PAYLOAD###'
SSH_END='###SERVER_''KIT_SSH_PAYLOAD_END###'

run_payload() {
  local start_marker="$1" end_marker="$2"
  shift 2
  local payload_file payload_status
  payload_file="$(mktemp)"
  awk -v start="$start_marker" -v end="$end_marker" '
    $0 == start {copy=1; next}
    $0 == end {copy=0}
    copy {print}
  ' "$SELF" >"$payload_file"
  chmod 0700 "$payload_file"
  set +e
  bash "$payload_file" "$@"
  payload_status=$?
  set -e
  rm -f "$payload_file"
  return "$payload_status"
}

run_awg() { run_payload "$AWG_START" "$AWG_END" "$@"; }
run_ssh() { run_payload "$SSH_START" "$SSH_END" "$@"; }

show_menu() {
  local choice value
  while true; do
    clear 2>/dev/null || true
    echo "MoonSage · Linux 节点综合管理"
    echo
    echo "  1. 安装或更新 AWG，并导入双入口配置"
    echo "  2. 查看 AWG 状态"
    echo "  3. 启动 AWG"
    echo "  4. 切换 AWG 入口"
    echo "  5. 设置 AWG 开机自启"
    echo "  6. 停用 AWG"
    echo "  7. 移除 AWG 托管配置"
    echo "  8. SSH 服务、公钥和允许网段管理"
    echo "  0. 退出"
    echo
    read -r -p ">: " choice || return 0
    case "$choice" in
      1) run_awg install || true ;;
      2) run_awg status || true ;;
      3) read -r -p "启动入口（main / backup1，回车默认 main）：" value; run_awg enable "${value:-main}" || true ;;
      4) read -r -p "输入 main 或 backup1：" value; run_awg use "$value" || true ;;
      5) read -r -p "输入 on 或 off：" value; run_awg autostart "$value" || true ;;
      6) read -r -p "停用后内网会断开，输入 yes：" value; [[ "$value" == "yes" ]] && run_awg disable || true ;;
      7) read -r -p "将删除托管配置，输入 yes：" value; [[ "$value" == "yes" ]] && run_awg remove --yes || true ;;
      8) run_ssh menu || true ;;
      0) return 0 ;;
      *) echo "无效选项。" ;;
    esac
    [[ "$choice" == "8" ]] || { echo; read -r -p "按回车继续..." _ || true; }
  done
}

case "$ACTION" in
  menu) show_menu ;;
  awg-install) run_awg install "$VALUE" ;;
  awg-status) run_awg status ;;
  awg-enable) run_awg enable "${VALUE:-main}" ;;
  awg-use) run_awg use "$VALUE" ;;
  awg-autostart) run_awg autostart "$VALUE" ;;
  awg-disable) run_awg disable ;;
  awg-remove) run_awg remove "$VALUE" ;;
  ssh-menu) run_ssh menu ;;
  ssh-network-list) run_ssh network-list ;;
  ssh-network-add) run_ssh network-add "$VALUE" ;;
  ssh-network-remove) run_ssh network-remove "$VALUE" ;;
  ssh-*) run_ssh "${ACTION#ssh-}" "$VALUE" ;;
  *) run_ssh "$ACTION" "$VALUE" ;;
esac
exit $?
'''


ADAPTERS = {
    adapter.platform: adapter
    for adapter in (
        SshPlatformAdapter(
            "windows", "moonsage-ssh-windows.ps1", "moonsage-ssh.cmd",
            "text/plain; charset=utf-8", "Windows OpenSSH", "Windows Defender 防火墙",
            WINDOWS_LAUNCHER, True,
        ),
        SshPlatformAdapter(
            "linux", "moonsage-ssh-linux.sh", "moonsage-node-linux.sh",
            "text/x-shellscript; charset=utf-8", "systemd OpenSSH", "UFW / firewalld",
            auth_hardening=True,
        ),
        SshPlatformAdapter(
            "macos", "moonsage-ssh-macos.sh", "moonsage-ssh.sh",
            "text/x-shellscript; charset=utf-8", "launchd sshd", "应用防火墙",
            auth_hardening=True,
        ),
        SshPlatformAdapter(
            "android", "moonsage-ssh-termux.sh", "moonsage-ssh.sh",
            "text/x-shellscript; charset=utf-8", "Termux sshd", "仅监听 AWG 地址",
        ),
    )
}


@dataclass(frozen=True)
class SshScriptDownload:
    payload: bytes
    filename: str
    content_type: str


class SshScriptBundle:
    """校验共同契约并把平台 adapter 组装成可直接运行的下载物。"""

    def __init__(self, template_dir: Path) -> None:
        self._template_dir = template_dir

    def download(self, platform: str) -> SshScriptDownload:
        try:
            adapter = ADAPTERS[platform]
        except KeyError as error:
            raise ValueError("不支持该系统") from error
        payload = (self._template_dir / adapter.template).read_bytes()
        script = payload.decode("utf-8-sig")
        if platform == "linux":
            awg_script = (
                self._template_dir / "moonsage-awg-linux.sh"
            ).read_text(encoding="utf-8-sig")
            script = (
                f"{LINUX_NODE_LAUNCHER.rstrip()}\n"
                "###SERVER_KIT_AWG_PAYLOAD###\n"
                f"{awg_script.rstrip()}\n"
                "###SERVER_KIT_AWG_PAYLOAD_END###\n"
                "###SERVER_KIT_SSH_PAYLOAD###\n"
                f"{script.rstrip()}\n"
                "###SERVER_KIT_SSH_PAYLOAD_END###\n"
            )
            payload = script.encode("utf-8")
        self._validate_contract(adapter, script)
        if adapter.launcher:
            payload = (
                adapter.launcher.replace("\n", "\r\n").encode("utf-8")
                + script.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
            )
        return SshScriptDownload(payload, adapter.filename, adapter.content_type)

    @staticmethod
    def _validate_contract(adapter: SshPlatformAdapter, script: str) -> None:
        missing = [action for action in SSH_ACTIONS if action not in script]
        if adapter.auth_hardening:
            missing.extend(action for action in SSH_AUTH_ACTIONS if action not in script)
        if adapter.platform in {"windows", "linux", "macos"}:
            missing.extend(action for action in SSH_NETWORK_ACTIONS if action not in script)
        if adapter.platform == "linux":
            missing.extend(action for action in LINUX_NODE_ACTIONS if action not in script)
        if missing:
            raise RuntimeError(f"{adapter.platform} SSH adapter 缺少动作：{', '.join(missing)}")
        address_boundary = "VPN 接口" if adapter.platform == "android" else "允许网段"
        for marker in (address_boundary, "id_ed25519", "公钥", "端口"):
            if marker not in script:
                raise RuntimeError(f"{adapter.platform} SSH adapter 缺少契约能力：{marker}")

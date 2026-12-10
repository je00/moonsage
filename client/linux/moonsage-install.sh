#!/bin/sh
# MoonSage 客户端 Linux 安装脚本（设计 8.1，Z4）。一条命令装，在安装包所在的目录里跑面板「下载客户端」页给的那条：
#
#   echo '<面板上的 sha256>  <安装包>' | sha256sum -c - && tar -xzf <安装包> && sudo sh <目录>/moonsage-install.sh
#
# 防掉包靠第一段：用面板上显示的 sha256（仓库清单里的）核下载的文件，核过了才解包、才以 root 跑这个脚本。
# 这个脚本自己防不了掉包：整包连同包里的 SHA256SUMS 被换掉，换掉的也是这个脚本。包里的 SHA256SUMS 只查文件坏没坏。
# 订阅链接带令牌，不放在命令行上：moonsage import 会在终端里问（不在终端里跑时从标准输入读一行）。
#
# 做的事：查包里的文件全不全、坏没坏 → 装依赖（iproute2、ca-certificates）→ 放二进制 →
# 交给 moonsage import：把旧的主、备两张网卡（面板 Linux 节点脚本装的 sk-awg-*，或安装包旁边、下载目录里面板下载的
# *-main.conf、*-backup1.conf）合成一张，装 systemd 单元、开机自启，等连上；没连上自动退回原样。
# 找不到旧配置（新设备）时转 moonsage enroll：本机生成钥匙、终端里出二维码，在已连内网的设备上批准（设计 7.4，Z8e）。
# 已经装过的再跑一遍：只换二进制、重启服务（升级）。卸载：sudo moonsage uninstall。
# 第一个参数是 --no-setup 时只放程序（依赖、二进制），不 import、不登记。
#
# 只用 POSIX sh 和 coreutils 的命令。别的参数原样交给 moonsage import（--from <旧配置目录> 这类）。
set -eu
umask 022
NO_SETUP=0
if [ "${1:-}" = --no-setup ]; then NO_SETUP=1; shift; fi

PKG_DIR=$(cd "$(dirname "$0")" && pwd -P)
BIN=/usr/local/bin/moonsage
SBIN=/usr/local/sbin/moonsaged
LIB=/usr/local/lib/moonsage

say() { printf '%s\n' "$*"; }
die() { printf 'moonsage-install：%s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "要 root：sudo sh $0"
[ "$(uname -s)" = Linux ] || die "只支持 Linux"
command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] || die "要 systemd（容器装法见 client/nas/README.md）"

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "不支持的 CPU：$(uname -m)" ;;
esac
[ -f "$PKG_DIR/ARCH" ] || die "安装包不完整：没有 ARCH"
PKG_ARCH=$(cat "$PKG_DIR/ARCH")
[ "$PKG_ARCH" = "$ARCH" ] || die "安装包是 $PKG_ARCH 的，这台机器是 $ARCH"

say "[1/4] 查包里的文件全不全、坏没坏（防掉包靠装之前用面板上的 sha256 核整个包）"
command -v sha256sum >/dev/null 2>&1 || die "缺 sha256sum（coreutils）"
(cd "$PKG_DIR" && sha256sum -c --quiet SHA256SUMS) || die "包里的文件和 SHA256SUMS 对不上（坏了或不全），重新下载，用面板上的 sha256 核过再装"

# ---------------------------------------------------------------- 依赖
awg_ready() {
  command -v awg >/dev/null 2>&1 && command -v awg-quick >/dev/null 2>&1 &&
    { [ -d /sys/module/amneziawg ] || modinfo amneziawg >/dev/null 2>&1; }
}

has_awg_module() { find "/lib/modules/$1" -name 'amneziawg.ko*' 2>/dev/null | grep -q .; }

kernels_have_awg() {
  for img in /boot/vmlinuz-*; do
    [ -e "$img" ] || continue
    v=${img#/boot/vmlinuz-}
    if ! has_awg_module "$v"; then
      say "  内核 $v 没有 AWG 模块，启动后使用内嵌驱动"
    fi
  done
}

say "[2/4] 依赖"
missing=""
[ -s /etc/ssl/certs/ca-certificates.crt ] || missing="$missing ca-certificates"
command -v ip >/dev/null 2>&1 || missing="$missing iproute2"
if [ -n "$missing" ]; then
  say "要装：$missing"
  command -v apt-get >/dev/null 2>&1 && [ -r /etc/os-release ] ||
    die "自动装依赖只支持 Debian、Ubuntu；先自己装好：$missing（wstunnel 验前门证书要系统根证书库）"
  . /etc/os-release
  case "${ID:-}" in debian|ubuntu) ;; *) die "自动装依赖只支持 Debian、Ubuntu；先自己装好：$missing" ;; esac
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y ca-certificates iproute2
fi
say "  ca-certificates、iproute2 已就绪"
if awg_ready; then
  say "  检测到内核 AmneziaWG，moonsaged 启动时优先探测它"
else
  say "  使用内嵌 amneziawg-go"
fi
kernels_have_awg

say "[3/4] 放二进制"
put() { # put <源> <目标>：先拷成临时文件再改名（正在跑的 moonsaged 不受影响）
  cp "$PKG_DIR/$1" "$2.new" && chmod 0755 "$2.new" && mv -f "$2.new" "$2"
}
mkdir -p "$(dirname "$BIN")" "$(dirname "$SBIN")" "$LIB"
put moonsaged "$SBIN"
put moonsage "$BIN"
put wstunnel "$LIB/wstunnel"
say "  $SBIN、$BIN、$LIB/wstunnel（$(cat "$PKG_DIR/VERSION")）"

if [ -f /var/lib/moonsage/install.json ]; then
  say "[4/4] 已经装过：更新单元、重启服务（升级）"
  "$BIN" refresh
  say "看现状 sudo moonsage status；诊断 sudo moonsage doctor"
  exit 0
fi
if [ "$NO_SETUP" = 1 ]; then
  say "[4/4] 只放了程序（--no-setup）。接着：sudo moonsage enroll（新设备登记）或 sudo moonsage import（接过面板下载的配置）"
  exit 0
fi
say "[4/4] 合成网卡、装服务（moonsage import；找不到旧配置就当新设备登记，moonsage enroll）"
exec "$BIN" import --pkg-dir "$PKG_DIR" --or-enroll "$@"

#!/bin/sh
# MoonSage 客户端 macOS 安装脚本（电脑版命令行版，Z8a）。在安装包所在的目录里跑：
#
#   echo '<sha256>  <安装包>' | shasum -a 256 -c - && tar -xzf <安装包> && sudo sh <目录>/moonsage-install.sh
#
# 防掉包靠第一段：用发安装包时给的 sha256 核下载的文件，核过了才解包、才以 root 跑这个脚本。包里的 SHA256SUMS 只查文件坏没坏。
# 订阅链接带令牌，不放在命令行上：moonsage import 会在终端里问（不在终端里跑时从标准输入读一行）。
#
# 做的事：核包 → 把程序装进 /usr/local/libexec/moonsage，给命令放一个 /usr/local/bin/moonsage 链接 → 交给 moonsage import：把面板下载的 *-main.conf、*-backup1.conf（安装包旁边、下载目录里）
# 合成一份，装 launchd 服务 io.github.je00.moonsaged、开机自启，等连上；没连上自动退回原样。
# moonsaged 自己建网卡（内嵌 amneziawg-go），不用装 AmneziaWG App；AmneziaWG App 里同一个节点的隧道开着时不装。
# 找不到面板下载的两份配置（新设备）时转 moonsage enroll：本机生成钥匙、终端里出二维码，在已连内网的设备上批准（设计 7.4，Z8e）。
# 第一个参数是 --no-setup 时只放程序，不 import、不登记（App 的向导自己登记；Z8g 把包打进 App 以后由它调）。
# 已经装过的再跑一遍：先在暂存目录预检，由 launchd 独立切换并在失败时换回旧版。卸载：sudo /usr/local/libexec/moonsage/moonsage uninstall。
set -eu
umask 022
NO_SETUP=0
if [ "${1:-}" = --no-setup ]; then NO_SETUP=1; shift; fi
# 只用系统目录里的命令：sudo 带过来的 PATH 里可能有用户自己放的 route、launchctl 同名程序（审查低 9）
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

PKG_DIR=$(cd "$(dirname "$0")" && pwd -P)
BIN_DIR=/usr/local/bin
BIN=$BIN_DIR/moonsage
LIB=/usr/local/libexec/moonsage
SBIN=$LIB/moonsaged
CLI=$LIB/moonsage

say() { printf '%s\n' "$*"; }
die() { printf 'moonsage-install：%s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "要 root：sudo sh $0"
[ "$(uname -s)" = Darwin ] || die "这是 macOS 的安装包"
if [ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" = 1 ]; then
  ARCH=arm64
else
  case "$(uname -m)" in arm64) ARCH=arm64 ;; x86_64) ARCH=amd64 ;; *) die "不支持的 CPU：$(uname -m)" ;; esac
fi
[ -f "$PKG_DIR/ARCH" ] && [ "$(cat "$PKG_DIR/ARCH")" = "darwin-$ARCH" ] || die "安装包不完整，或 ARCH 与这台 Mac（darwin-$ARCH）不一致"

# root_dir <目录>：要放 root 跑的程序的目录，得是 root 的、别人写不了，不能是链接；没有就建。上一级目录也逐级这样核

root_dir() {
  if [ -L "$1" ]; then
    die "$1 是符号链接：root 要往里放程序，不跟着链接走。确认没用了就 sudo rm $1 再装"
  fi
  if [ ! -e "$1" ]; then
    mkdir -m 0755 "$1"
    chown root:wheel "$1"
    return 0
  fi
  [ -d "$1" ] || die "$1 不是目录"
  owner=$(stat -f %u "$1")
  mode=$(stat -f %Lp "$1")
  acl=$(/bin/ls -lde "$1") || die "核不了 $1 的访问权限"
  case "$acl" in *'
'*) die "$1 带有额外访问控制规则，不能用来安装 root 执行的程序" ;; esac
  case "$mode" in *[2367]?|*[2367]) bad=1 ;; *) bad=0 ;; esac
  if [ "$owner" != 0 ] || [ "$bad" = 1 ]; then
    die "$1 归 $(stat -f %Su "$1")、权限 $mode：别的程序能往里放东西、换掉 root 要跑的 moonsage，不装。
  改成 root 的、别人写不了再装：sudo chown root:wheel $1 && sudo chmod 755 $1
  核对这一层是否还有其他程序依赖后再修改。"
  fi
}

say "[1/3] 查放程序的目录，把包里的文件拷进只有 root 能动的地方再核（防掉包靠装之前用发包时给的 sha256 核整个包）"
for d in / /usr /usr/local /usr/local/libexec "$LIB"; do root_dir "$d"; done
[ ! -L "$BIN_DIR" ] || die "$BIN_DIR 是符号链接，不能在这里放命令链接"
mkdir -p "$BIN_DIR"
if [ -d "$BIN" ] && [ ! -L "$BIN" ]; then
  die "$BIN 是目录，请先移走它"
fi
# 包在用户的下载目录里，核完到拷走之间用户的程序还能换掉它：先拷进 root 的临时目录，在那儿核
STAGE=$(mktemp -d "$LIB/.install.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
for f in SHA256SUMS moonsaged moonsage wstunnel ARCH VERSION; do
  [ -f "$PKG_DIR/$f" ] && [ ! -L "$PKG_DIR/$f" ] || die "安装包不完整：没有 $f"
  cat "$PKG_DIR/$f" >"$STAGE/$f"
done
(cd "$STAGE" && for f in moonsaged moonsage wstunnel ARCH VERSION; do
  expected=$(awk -v name="$f" '$2 == name {print $1}' SHA256SUMS)
  [ "$expected" = "$(shasum -a 256 "$f" | cut -d' ' -f1)" ] || exit 1
done) ||
  die "包里的文件和 SHA256SUMS 对不上（坏了或不全），重新下载，核过 sha256 再装"

say "[2/3] 放程序"
# put <文件> <目标>：在目标目录里用 mktemp 新建一个临时文件（不会跟着别人预先放好的链接写），写进去再改名盖过去。
#   - 直接盖在正在跑的程序上，Apple 芯片上新进程会被内核按旧签名缓存杀掉（Killed: 9）；改名不会。
#   - 浏览器下载的包解开后每个文件都带 com.apple.quarantine，没签名的程序带着它一跑就被系统杀掉（Killed: 9，
#     11-17 在 macOS 15.6.1 虚拟机里实测过；cp 加 -X 也会带过去）。这里用 cat 写，不带扩展属性，最后再核一遍。
put() {
  if [ ! -L "$2" ] && [ -f "$2" ] && [ "$(stat -f '%u:%g:%Lp:%l' "$2")" = 0:0:755:1 ] &&
    [ "$(/bin/ls -lde "$2" | wc -l)" -eq 1 ] && ! xattr -p com.apple.quarantine "$2" >/dev/null 2>&1 &&
    cmp -s "$STAGE/$1" "$2"; then
    return 0
  fi
  tmp=$(mktemp "$(dirname "$2")/.moonsage.XXXXXX")
  cat "$STAGE/$1" >"$tmp"
  xattr -d com.apple.quarantine "$tmp" 2>/dev/null || true
  if xattr -p com.apple.quarantine "$tmp" >/dev/null 2>&1; then rm -f "$tmp"; die "去不掉 $2 的隔离标记"; fi
  chown root:wheel "$tmp" && chmod 0755 "$tmp" && mv -f "$tmp" "$2"
}
if [ -f /var/db/moonsage/install.json ]; then
  # 不能先盖掉旧版。只运行已经核过摘要、签名的私有副本，等 launchd 返回切换结果。
  chmod 0755 "$STAGE/moonsage"
  codesign --verify --strict "$STAGE/moonsage" || die "moonsage 签名校验失败"
  "$STAGE/moonsage" mac-update install
else
  put moonsaged "$SBIN"
  put wstunnel "$LIB/wstunnel"
  put moonsage "$CLI"
fi
ln -sfh "$CLI" "$BIN"
bin_mode=$(stat -f %Lp "$BIN_DIR")
case "$(stat -f %u "$BIN_DIR"):$bin_mode" in
  0:*[2367]?|0:*[2367]) warn_bin=1 ;;
  0:*) warn_bin=0 ;;
  *) warn_bin=1 ;;
esac
if [ "$warn_bin" = 1 ]; then
  say "  $BIN_DIR 的链接可由本机用户更换。提权请运行 sudo $CLI。"
fi
say "  $SBIN、$LIB/wstunnel、$BIN（$(cat "$STAGE/VERSION")）"

if [ -f /var/db/moonsage/install.json ]; then
  say "[3/3] 已核对运行中的 moonsaged 和 launchd 配置"
  say "看现状 moonsage status；诊断 sudo $CLI doctor"
  exit 0
fi
if [ "$NO_SETUP" = 1 ]; then
  say "[3/3] 只放了程序（--no-setup）。接着：打开 MoonSage App 照向导登记，或 sudo $CLI enroll"
  exit 0
fi
say "[3/3] 合成配置、装服务（moonsage import；找不到面板下载的配置就当新设备登记，moonsage enroll）"
# $CLI 所在的目录上面核过只有 root 能动；exec 前删掉临时目录（exec 以后 trap 不跑）
rm -rf "$STAGE"
trap - EXIT
exec "$CLI" import --pkg-dir "$PKG_DIR" --or-enroll "$@"

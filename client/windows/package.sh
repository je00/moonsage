#!/bin/sh
# 打 Windows 命令行版安装包（电脑版 Z9a）：在有 Go、zip 和 Python 3 的机器上跑（mini 上交叉编译），出
# moonsage-windows-<架构>-<版本>.zip 和它的 sha256。
#
#   sh client/windows/package.sh <版本> <arm64|amd64> <wstunnel.exe> <wintun-0.14.1.zip> <vcruntime140.dll> [输出目录]
#
# 包里：moonsage-install.ps1、moonsaged.exe、moonsage.exe、wstunnel.exe、wintun.dll、vcruntime140.dll、ARCH、VERSION、SHA256SUMS、LICENSES/。
# 不带任何秘密。不签名（主线 11-19：照 Mac）。
# - wstunnel.exe 是 GitHub erebe/wstunnel 发布页 11.0.0 的 windows_<架构>，sha256 要对得上服务端清单
#   management/binaries/wstunnel-windows-<架构>.json 的 binary_sha256（同 macOS、Linux 的包）；
# - wintun.dll 照官方原样带（许可只许原样随产品分发，不许改、不许自己签，Z9 方案 D4）：从 wintun.net 的 0.14.1 zip 里取，
#   zip 和 dll 的 sha256 都要对得上 client/windows/wintun.json（zip 的数和 wintun.net 首页登的一致）。
#   版本钉成和 App 带的 mihomo 内嵌的一样，以后两边一起换。
# - vcruntime140.dll：wstunnel 官方包动态链接的 VC++ 运行库（干净的 Windows 没有，起来就退出 0xc0000135），原样放在
#   wstunnel.exe 旁边（主线 11-19 定）；sha256 要在 client/windows/vcruntime.json 认可的那几个里（这份清单也编进 moonsage.exe）。
# 三样第三方文件都用 tools/fetch_binary.py 取（wstunnel windows-<架构>、wintun、vcruntime <架构>），它照清单下载并核对；
# wstunnel 的许可证 LICENSE 它放在 wstunnel.exe 同一目录，打进 LICENSES/。
set -eu
[ $# -ge 5 ] || { echo "用法：sh $0 <版本> <arm64|amd64> <wstunnel.exe> <wintun-0.14.1.zip> <vcruntime140.dll> [输出目录]" >&2; exit 2; }
VERSION=$1 ARCH=$2 WST=$3 WINTUN=$4 VCRT=$5 OUT=${6:-.}
# 后面会进临时目录解 zip：三个输入先换成绝对路径
# cd -P：路径里有符号链接加 .. 时照文件系统解析（同 open），不照字面去掉一节；CDPATH 不能把 cd 带到别处
abspath() { (CDPATH='' cd -P -- "$(dirname -- "$1")" && printf '%s/%s\n' "$(pwd -P)" "$(basename -- "$1")"); }
WST=$(abspath "$WST") WINTUN=$(abspath "$WINTUN") VCRT=$(abspath "$VCRT")
case "$VERSION" in *[!A-Za-z0-9._-]*|'') echo "版本只能有字母、数字、点、下划线、减号" >&2; exit 2 ;; esac
# wstunnel 是 BSD-3-Clause：再分发要带许可证原文，tools/fetch_binary.py 把它放在二进制旁边
[ -f "$(dirname "$WST")/LICENSE" ] || { echo "$(dirname "$WST")/LICENSE 不在：wstunnel 的许可证原文要打进包里，用 tools/fetch_binary.py 取 wstunnel（LICENSE 放在同一目录）" >&2; exit 2; }
case "$ARCH" in arm64|amd64) ;; *) echo "架构只能是 arm64 或 amd64" >&2; exit 2 ;; esac
HERE=$(cd "$(dirname "$0")" && pwd -P)
CLIENT=$(dirname "$HERE")
REPO=$(dirname "$CLIENT")
sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
# 从一行一个键的 JSON 里取值（这几份清单是手写的固定格式）
field() { sed -n "s/.*\"$2\": *\"\([0-9a-f]*\)\".*/\1/p" "$1" | head -1; }

# The installer embeds these same manifests. New DLL versions need an approved digest here.
manifest_has() {
  python3 -c 'import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    manifest = json.load(f)
hashes = manifest["binary_sha256"][sys.argv[2]]
sys.exit(0 if manifest["schema_version"] == 1 and isinstance(hashes, list) and sys.argv[3] in hashes else 1)' "$1" "$ARCH" "$(sum "$2")"
}

manifest="$REPO/management/binaries/wstunnel-windows-$ARCH.json"
WST_SHA=$(field "$manifest" binary_sha256)
[ -n "$WST_SHA" ] || { echo "读不出 $manifest 里的 binary_sha256" >&2; exit 1; }
[ "$(sum "$WST")" = "$WST_SHA" ] || { echo "wstunnel.exe 的 sha256 和 $manifest 对不上" >&2; exit 1; }
[ "$(sum "$WINTUN")" = "$(field "$HERE/wintun.json" archive_sha256)" ] || { echo "Wintun 的 zip 和 client/windows/wintun.json 对不上" >&2; exit 1; }
manifest_has "$HERE/vcruntime.json" "$VCRT" || { echo "vcruntime140.dll 和 client/windows/vcruntime.json 的 $ARCH 对不上" >&2; exit 1; }

name="moonsage-windows-$ARCH-$VERSION"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
dir="$work/$name"
mkdir -p "$dir/LICENSES" "$work/wintun"
(cd "$work/wintun" && unzip -q "$WINTUN" wintun/bin/$ARCH/wintun.dll wintun/LICENSE.txt)
cp "$work/wintun/wintun/bin/$ARCH/wintun.dll" "$dir/wintun.dll"
manifest_has "$HERE/wintun.json" "$dir/wintun.dll" || { echo "zip 里的 $ARCH/wintun.dll 和 wintun.json 对不上" >&2; exit 1; }
cp "$work/wintun/wintun/LICENSE.txt" "$dir/LICENSES/wintun.LICENSE.txt"
(cd "$CLIENT" &&
  CGO_ENABLED=0 GOOS=windows GOARCH=$ARCH go build -trimpath -buildvcs=false -ldflags "-s -w -X moonsage/client/internal/daemon.Version=$VERSION" -o "$dir/moonsaged.exe" ./cmd/moonsaged &&
  CGO_ENABLED=0 GOOS=windows GOARCH=$ARCH go build -trimpath -buildvcs=false -ldflags "-s -w -X moonsage/client/internal/daemon.Version=$VERSION" -o "$dir/moonsage.exe" ./cmd/moonsage)
cp "$HERE/moonsage-install.ps1" "$dir/"
cp "$WST" "$dir/wstunnel.exe"
cp "$VCRT" "$dir/vcruntime140.dll"
echo "vcruntime140.dll：Microsoft Visual C++ 运行库（VS 2022 生成工具自带的可随应用分发的那份，见 client/windows/vcruntime.json），版权 Microsoft，只给包里的 wstunnel.exe 用" >"$dir/LICENSES/vcruntime.txt"
# 第三方许可证：编进去的 amneziawg-go（MIT）、golang.org/x 的库（BSD-3）、拷来的 winipcfg 和 WFP 绑定（MIT，见源码文件头）；
# 包里带 wstunnel（BSD-3）、wintun（上面那份）
modcache=$(cd "$CLIENT" && go env GOMODCACHE)
for m in $(cd "$CLIENT" && GOOS=windows GOARCH=$ARCH go list -deps -f '{{with .Module}}{{.Path}}@{{.Version}}{{end}}' ./cmd/moonsaged 2>/dev/null | sort -u); do
  case "$m" in moonsage/*|@*|*@) continue ;; esac
  src="$modcache/$(echo "$m" | sed 's/[A-Z]/!&/g' | tr 'A-Z' 'a-z')/LICENSE"
  [ -f "$src" ] && cp "$src" "$dir/LICENSES/$(echo "${m%@*}" | tr '/' '_').LICENSE"
done
echo "client/internal/winipcfg、client/internal/wfp 的 fwp_*_windows.go 拷自 wireguard-windows（MIT，Copyright WireGuard LLC）" >"$dir/LICENSES/wireguard-windows.txt"
goroot=$(cd "$CLIENT" && go env GOROOT)
for f in "$goroot/LICENSE" "$goroot/../LICENSE"; do [ -f "$f" ] && { cp "$f" "$dir/LICENSES/go.LICENSE"; break; }; done
cp "$(dirname "$WST")/LICENSE" "$dir/LICENSES/wstunnel.LICENSE"
echo "windows-$ARCH" >"$dir/ARCH"
echo "$VERSION" >"$dir/VERSION"
(cd "$dir" && for f in moonsage-install.ps1 moonsaged.exe moonsage.exe wstunnel.exe wintun.dll vcruntime140.dll ARCH VERSION; do echo "$(sum "$f")  $f"; done >SHA256SUMS)
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd -P)
rm -f "$OUT/$name.zip"
(cd "$work" && zip -q -X -r "$OUT/$name.zip" "$name")
echo "$(sum "$OUT/$name.zip")  $name.zip" | tee "$OUT/$name.zip.sha256"

#!/bin/sh
# 打 Linux 安装包（设计 8.1、8.3）：在有 Go 的机器上跑，出 moonsage-linux-<CPU>-<版本>.tar.gz 和它的 sha256。
#
#   sh client/linux/package.sh <amd64|arm64> <版本> <wstunnel 二进制> [输出目录]
#
# 包里：moonsage-install.sh、moonsaged、moonsage、wstunnel、ARCH、VERSION、SHA256SUMS、LICENSES/。
# Linux 安装包不包含密钥（设计 8.3）。
# wstunnel 要和服务端清单 management/binaries/wstunnel-linux-<CPU>.json 的 binary_sha256 对得上（有清单的 CPU 才核）。
# 取 wstunnel：python3 tools/fetch_binary.py wstunnel linux-<CPU> <目录>（下载并核清单，许可证 LICENSE 放在同一目录，打进 LICENSES/）。
set -eu
[ $# -ge 3 ] || { echo "用法：sh $0 <amd64|arm64> <版本> <wstunnel 二进制> [输出目录]" >&2; exit 2; }
ARCH=$1 VERSION=$2 WST=$3 OUT=${4:-.}
case "$ARCH" in amd64|arm64) ;; *) echo "CPU 只能是 amd64 或 arm64" >&2; exit 2 ;; esac
case "$VERSION" in *[!A-Za-z0-9._-]*|'') echo "版本只能有字母、数字、点、下划线、减号" >&2; exit 2 ;; esac
# wstunnel 是 BSD-3-Clause：再分发要带许可证原文，tools/fetch_binary.py 把它放在二进制旁边
[ -f "$(dirname "$WST")/LICENSE" ] || { echo "$(dirname "$WST")/LICENSE 不在：wstunnel 的许可证原文要打进包里，用 tools/fetch_binary.py 取 wstunnel（LICENSE 放在同一目录）" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd -P)
CLIENT=$(dirname "$HERE")
REPO=$(dirname "$CLIENT")
sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

manifest="$REPO/management/binaries/wstunnel-linux-$ARCH.json"
if [ -f "$manifest" ]; then
  want=$(sed -n 's/.*"binary_sha256": *"\([0-9a-f]*\)".*/\1/p' "$manifest")
  got=$(sum "$WST")
  [ "$got" = "$want" ] || { echo "wstunnel 的 sha256 和 $manifest 对不上" >&2; exit 1; }
else
  echo "没有 $manifest：wstunnel 没核（只给测试用）" >&2
fi

name="moonsage-linux-$ARCH-$VERSION"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
dir="$work/$name"
mkdir -p "$dir/LICENSES"
(cd "$CLIENT" &&
  CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath -buildvcs=false -ldflags "-s -w -X moonsage/client/internal/daemon.Version=$VERSION" -o "$dir/moonsaged" ./cmd/moonsaged &&
  CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath -buildvcs=false -ldflags "-s -w -X moonsage/client/internal/daemon.Version=$VERSION" -o "$dir/moonsage" ./cmd/moonsage)
cp "$HERE/moonsage-install.sh" "$dir/"
cp "$WST" "$dir/wstunnel"
chmod 0755 "$dir/moonsaged" "$dir/moonsage" "$dir/wstunnel" "$dir/moonsage-install.sh"
# 第三方许可证（同 macOS、Windows 的包）：moonsaged 里编进了 amneziawg-go（MIT）和 golang.org/x 的库（BSD-3），包里带 wstunnel（BSD-3）
modcache=$(cd "$CLIENT" && go env GOMODCACHE)
for m in $(cd "$CLIENT" && GOOS=linux GOARCH=$ARCH go list -deps -f '{{with .Module}}{{.Path}}@{{.Version}}{{end}}' ./cmd/moonsaged 2>/dev/null | sort -u); do
  case "$m" in moonsage/*|@*|*@) continue ;; esac
  src="$modcache/$(echo "$m" | sed 's/[A-Z]/!&/g' | tr 'A-Z' 'a-z')/LICENSE"
  [ -f "$src" ] && cp "$src" "$dir/LICENSES/$(echo "${m%@*}" | tr '/' '_').LICENSE"
done
goroot=$(cd "$CLIENT" && go env GOROOT)
for f in "$goroot/LICENSE" "$goroot/../LICENSE"; do [ -f "$f" ] && { cp "$f" "$dir/LICENSES/go.LICENSE"; break; }; done
cp "$(dirname "$WST")/LICENSE" "$dir/LICENSES/wstunnel.LICENSE"
# 模块缓存里的文件是只读的（0444），解包后删不掉的人会卡住：统一 0644
chmod 0644 "$dir"/LICENSES/*
echo "$ARCH" >"$dir/ARCH"
echo "$VERSION" >"$dir/VERSION"
(cd "$dir" && for f in moonsage-install.sh moonsaged moonsage wstunnel ARCH VERSION; do echo "$(sum "$f")  $f"; done >SHA256SUMS)
mkdir -p "$OUT"
# macOS 的 tar 默认把扩展属性也打进去（Linux 上解开时报一堆警告）：关掉
if tar --version 2>/dev/null | grep -q bsdtar; then
  COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -C "$work" -czf "$OUT/$name.tar.gz" "$name"
else
  tar -C "$work" -czf "$OUT/$name.tar.gz" "$name"
fi
echo "$(sum "$OUT/$name.tar.gz")  $name.tar.gz" | tee "$OUT/$name.tar.gz.sha256"

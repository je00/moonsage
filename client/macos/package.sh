#!/bin/sh
# 打 macOS 命令行版安装包（电脑版 Z8a）：在有 Go 的机器上跑，出 moonsage-macos-<架构>-<版本>.tar.gz 和它的 sha256。
#
#   sh client/macos/package.sh <版本> <arm64|amd64> <wstunnel 二进制> [输出目录]
#
# 包里：moonsage-install.sh、moonsaged、moonsage、wstunnel、ARCH、VERSION、SHA256SUMS、LICENSES/。不带任何秘密。
# wstunnel 是 GitHub erebe/wstunnel 发布页的 对应架构的 11.0.0，二进制的 sha256 要对得上服务端清单
# management/binaries/wstunnel-darwin-$ARCH.json 的 binary_sha256（Z8g 起数只放在清单里，同 client/linux/package.sh）。
# 取 wstunnel：python3 tools/fetch_binary.py wstunnel darwin-$ARCH <目录>（下载并核清单，许可证 LICENSE 放在同一目录，打进 LICENSES/）。
# MOONSAGE_CODESIGN_IDENTITY 不为空（发布流水线配了 Developer ID 证书时设）就在算 SHA256SUMS 之前给 moonsaged、moonsage
# 签名（强化运行时、安全时间戳），App 钉的包内摘要就是签过的这份；为空保留 Go 签名，Intel 版补 ad-hoc 签名（fork、本地；docs/oss-ci-release-方案.md 第三节）。
set -eu
[ $# -ge 3 ] || { echo "用法：sh $0 <版本> <arm64|amd64> <wstunnel 二进制> [输出目录]" >&2; exit 2; }
VERSION=$1 ARCH=$2 WST=$3 OUT=${4:-.}
case "$ARCH" in arm64|amd64) ;; *) echo "架构只能是 arm64 或 amd64" >&2; exit 2 ;; esac
case "$VERSION" in *[!A-Za-z0-9._-]*|'') echo "版本只能有字母、数字、点、下划线、减号" >&2; exit 2 ;; esac
# wstunnel 是 BSD-3-Clause：再分发要带许可证原文，tools/fetch_binary.py 把它放在二进制旁边
[ -f "$(dirname "$WST")/LICENSE" ] || { echo "$(dirname "$WST")/LICENSE 不在：wstunnel 的许可证原文要打进包里，用 tools/fetch_binary.py 取 wstunnel（LICENSE 放在同一目录）" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd -P)
CLIENT=$(dirname "$HERE")
REPO=$(dirname "$CLIENT")
sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

manifest="$REPO/management/binaries/wstunnel-darwin-$ARCH.json"
WST_SHA=$(sed -n 's/.*"binary_sha256": *"\([0-9a-f]*\)".*/\1/p' "$manifest")
[ -n "$WST_SHA" ] || { echo "读不出 $manifest 里的 binary_sha256" >&2; exit 1; }
[ "$(sum "$WST")" = "$WST_SHA" ] || { echo "wstunnel 的 sha256 和 $manifest 对不上" >&2; exit 1; }

name="moonsage-macos-$ARCH-$VERSION"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
dir="$work/$name"
mkdir -p "$dir/LICENSES"
(cd "$CLIENT" &&
  CGO_ENABLED=0 GOOS=darwin GOARCH="$ARCH" go build -trimpath -buildvcs=false -ldflags "-s -w -X moonsage/client/internal/daemon.Version=$VERSION" -o "$dir/moonsaged" ./cmd/moonsaged &&
  CGO_ENABLED=0 GOOS=darwin GOARCH="$ARCH" go build -trimpath -buildvcs=false -ldflags "-s -w -X moonsage/client/internal/daemon.Version=$VERSION" -o "$dir/moonsage" ./cmd/moonsage)
cp "$HERE/moonsage-install.sh" "$dir/"
cp "$WST" "$dir/wstunnel"
chmod 0755 "$dir/moonsaged" "$dir/moonsage" "$dir/wstunnel" "$dir/moonsage-install.sh"
# 第三方许可证：moonsaged 里编进了 amneziawg-go（MIT）和 golang.org/x 的库（BSD-3），包里带 wstunnel（BSD-3）
modcache=$(cd "$CLIENT" && go env GOMODCACHE)
for m in $(cd "$CLIENT" && GOOS=darwin GOARCH="$ARCH" go list -deps -f '{{with .Module}}{{.Path}}@{{.Version}}{{end}}' ./cmd/moonsaged ./cmd/moonsage 2>/dev/null | sort -u); do
  case "$m" in moonsage/*|@*|*@) continue ;; esac
  src="$modcache/$(echo "$m" | sed 's/[A-Z]/!&/g' | tr 'A-Z' 'a-z')/LICENSE"
  [ -f "$src" ] && cp "$src" "$dir/LICENSES/$(echo "${m%@*}" | tr '/' '_').LICENSE"
done
goroot=$(cd "$CLIENT" && go env GOROOT)
for f in "$goroot/LICENSE" "$goroot/../LICENSE"; do [ -f "$f" ] && { cp "$f" "$dir/LICENSES/go.LICENSE"; break; }; done
cp "$(dirname "$WST")/LICENSE" "$dir/LICENSES/wstunnel.LICENSE"
if [ -n "${MOONSAGE_CODESIGN_IDENTITY:-}" ]; then
  codesign --force --options runtime --timestamp --sign "$MOONSAGE_CODESIGN_IDENTITY" "$dir/moonsaged" "$dir/moonsage"
elif [ "$ARCH" = amd64 ] && command -v codesign >/dev/null; then
  # Go only adds the platform ad-hoc signature automatically on arm64.
  codesign --sign - "$dir/moonsaged" "$dir/moonsage"
fi
echo "darwin-$ARCH" >"$dir/ARCH"
echo "$VERSION" >"$dir/VERSION"
(cd "$dir" && for f in moonsage-install.sh moonsaged moonsage wstunnel ARCH VERSION; do echo "$(sum "$f")  $f"; done >SHA256SUMS)
mkdir -p "$OUT"
COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -C "$work" -czf "$OUT/$name.tar.gz" "$name"
echo "$(sum "$OUT/$name.tar.gz")  $name.tar.gz" | tee "$OUT/$name.tar.gz.sha256"

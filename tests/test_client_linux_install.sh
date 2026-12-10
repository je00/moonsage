#!/usr/bin/env bash
# Install the real package layout with neither AWG tools nor a package manager on PATH.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/systemd" "$T/pkg"
printf 'test CA\n' >"$T/ca.crt"

for cmd in awk cat chmod cp cut dirname find grep mkdir mv sha256sum uname; do
  ln -s "$(command -v "$cmd")" "$T/bin/$cmd"
done
printf '#!/bin/sh\necho 0\n' >"$T/bin/id"
printf '#!/bin/sh\nexit 99\n' | tee "$T/bin/ip" "$T/bin/systemctl" "$T/bin/apt-get" >/dev/null
chmod +x "$T/bin/id" "$T/bin/ip" "$T/bin/systemctl" "$T/bin/apt-get"

sed -e "s|/usr/local|$T/usr/local|g" \
  -e "s|/run/systemd/system|$T/systemd|g" \
  -e "s|/etc/ssl/certs/ca-certificates.crt|$T/ca.crt|g" \
  -e "s|/var/lib/moonsage|$T/state|g" \
  "$ROOT/client/linux/moonsage-install.sh" >"$T/pkg/moonsage-install.sh"
case "$(uname -m)" in
  x86_64) echo amd64 ;;
  aarch64) echo arm64 ;;
  *) exit 1 ;;
esac >"$T/pkg/ARCH"
printf 'verify\n' >"$T/pkg/VERSION"
for f in moonsage moonsaged wstunnel; do
  printf 'package fixture for %s\n' "$f" >"$T/pkg/$f"
done
(cd "$T/pkg" && sha256sum ARCH VERSION moonsage moonsaged wstunnel moonsage-install.sh > SHA256SUMS)

PATH="$T/bin" /bin/sh "$T/pkg/moonsage-install.sh" --no-setup >"$T/result"
grep -q '使用内嵌 amneziawg-go' "$T/result"
test -x "$T/usr/local/bin/moonsage"
test -x "$T/usr/local/sbin/moonsaged"
test -x "$T/usr/local/lib/moonsage/wstunnel"

#!/usr/bin/env bash
# 验证 wstunnel 独立表 priority -10 的 accept 在 server_kit_filter drop 之前生效（仅 nft 规则结构）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NFT="${NFT:-$(command -v nft || true)}"
[[ -n "${NFT}" ]] || { echo "跳过：无 nft"; exit 0; }

TMP="$(mktemp -d)"
cleanup() { "${NFT}" delete table inet server_kit_filter 2>/dev/null || true; "${NFT}" delete table inet server_kit_wstunnel 2>/dev/null || true; rm -rf "${TMP}"; }
trap cleanup EXIT

PUBLIC_IF="${PUBLIC_INTERFACE:-lo}"

python3 - "${PUBLIC_IF}" <<'PYTHON' | "${NFT}" -f -
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from lib.server_kit_wstunnel import render_wstunnel_table
print(render_wstunnel_table(sys.argv[1], {8443}, {}))
PYTHON

"${NFT}" -f - <<'EOF'
table inet server_kit_filter {
  chain input {
    type filter hook input priority 10; policy drop;
  }
}
EOF

# nft 1.0 起按名字打印优先级：priority -10 显示成 priority filter - 10。
grep -Eq 'priority (filter )?- ?10;' <<< "$("${NFT}" list table inet server_kit_wstunnel)"
grep -Fq 'policy accept' <<< "$("${NFT}" list chain inet server_kit_wstunnel input)"
grep -Fq 'tcp dport @wstunnel_public_tcp_ports' <<< "$("${NFT}" list chain inet server_kit_wstunnel input)"
echo "通过：wstunnel 表结构与 hook priority 符合预期（accept 先于 server_kit_filter 的 drop 链执行）。"

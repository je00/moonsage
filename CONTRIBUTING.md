# 贡献指南 / Contributing to MoonSage

感谢你关注并参与 **MoonSage**！本仓库采用 **GNU General Public License v3.0 (GPL-3.0)** 协议，所有提交的代码与文档将按相同许可证分发。

Thank you for your interest in contributing to **MoonSage**! This repository is licensed under **GPL-3.0**; all contributions are accepted under the same license.

## 开发与本地测试 / Local Testing

公开仓库的所有自动化检查统一通过 `tools/ci.sh` 运行（与 `.github/workflows/ci.yml` 一致），不依赖任何私有工具或内网环境：

All public CI checks run through `tools/ci.sh` (the same entrypoint used by `.github/workflows/ci.yml`), with no private tools required:

```bash
# 可用段 / Available segments:
#   py-compile | node | go | secrets | unit | web | shell
tools/ci.sh <segment>
```

### 1. Python 检查与单测（`py-compile`、`unit`、`web`）

建议使用 **Python 3.13** 创建虚拟环境，并按锁文件安装依赖：

```bash
python3.13 -m venv .venv
.venv/bin/pip install --only-binary=:all: --require-hashes \
  -r web/requirements.lock -r tools/ci-requirements.lock

MOONSAGE_PY="$PWD/.venv/bin/python" tools/ci.sh py-compile
MOONSAGE_PY="$PWD/.venv/bin/python" tools/ci.sh unit
MOONSAGE_PY="$PWD/.venv/bin/python" tools/ci.sh web
```

### 2. Node 语法与 Go 客户端测试（`node`、`go`、`secrets`）

Go 版本请参考 `client/go.mod` 中的 `toolchain` 行：

```bash
tools/ci.sh node
tools/ci.sh go
tools/ci.sh secrets
```

### 3. Shell 集成测试（`shell`，仅限 Linux root）

`tests/test_*.sh` 使用独立网络/挂载命名空间（`unshare`）与 `nftables`，需在 Linux（如 Debian 12/13 或 Ubuntu 24.04）下以 `root` 运行：

```bash
sudo apt-get update
sudo apt-get install -y nftables iproute2 util-linux openssl openssh-client \
  bsdextrautils qrencode socat jq bc curl procps psmisc kmod iptables \
  python3 python3-yaml python3-ruamel.yaml python3-cryptography

sudo tools/ci.sh shell
```

## 提交 Pull Request / Submitting a PR

- 请先针对较大改动提交 Issue 说明问题与思路，保持单个 PR 聚焦一件事。
- 在提交前运行与改动范围对应的 `tools/ci.sh` 检查段，并确保不提交任何真实服务器地址、密钥、Token 或订阅链接。
- 涉及桌面端 UI、Tauri 或特权服务的改动，请提交至桌面端仓库 [je00/moonsage-app](https://github.com/je00/moonsage-app)。
- 详细术语与架构背景可参考 [GLOSSARY.md](GLOSSARY.md) 与 `docs/adr/`。

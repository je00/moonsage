# MoonSage 客户端核心（moonsaged）

设计在 `docs/client/客户端设计.md`（第四、五、八节），计划在 `规划.md` 的 Z 块。守护进程和它的命令（Z3），Linux 上的装、导入、卸载、诊断（Z4），在家直连（Z11b），只用 Go 标准库。

- `moonsaged`：守护进程。管 AWG 隧道走哪条线路：平时走 UDP，UDP 被丢时经 wstunnel 走 TCP，UDP 恢复后再切回来。要 root。
- `moonsage`：命令。经本机控制口和守护进程说话：`status [--json]`、`path [auto|udp|tcp]`、`logs [-n 50] [-f]`；
  装、诊断：`import`、`uninstall`、`doctor`（设计 8.1）；在家直连：`home [yes|no]`；和本机有关的设备：`devices [名称]`（设计 6.6、7.5，Z10）。

NAS 见 [Docker Compose 安装](nas/README.md)，电脑版归 Z8。线路上报（Z6）：起来 5 秒后、每次切换后、平时每 60 秒，把现状 POST 到档案里的 `report`（设计 7.2）。

在家直连（Z11b，设计 6.7、8.1）：档案有 `home` 段时，moonsaged 按默认网关、网关 MAC、锚点证书判在不在家，在家时把
`git.moonsage.test` 这类名字在 hosts 那一段换成家里地址，出门撤回；AWG、路由、线路都不动。第一次在家（网关 MAC 没登记）时
`moonsage status` 会提示，用 `sudo moonsage home yes` 把网关 MAC 报给面板、`no` 记下不是家里。

## 在 Linux 上装（设计 8.1）

```bash
python3 tools/fetch_binary.py wstunnel linux-amd64 wst && sh client/linux/package.sh amd64 <版本> wst/wstunnel   # 人手打包（有 Go 的机器上）；正式包由 release-client.yml 按标签出（docs/testing.md「发布」）
# 拷到 Linux 上，在安装包所在的目录里跑面板「下载客户端」页给的那条（先核 sha256，再解包、装）：
echo '<面板上的 sha256>  moonsage-linux-amd64-<版本>.tar.gz' | sha256sum -c - && tar -xzf moonsage-linux-amd64-<版本>.tar.gz && sudo sh moonsage-linux-amd64-<版本>/moonsage-install.sh
```

防掉包靠第一段：面板上的 sha256 来自仓库清单，核过了才解包、才以 root 跑里面的脚本。包里自带的 `SHA256SUMS` 只查文件坏没坏，
整包被换时它也跟着换，防不了。装的时候会在终端里问订阅链接（不在终端里跑时从标准输入读一行）；别把它写在命令行上，
令牌会进 shell 历史和 `/proc/*/cmdline`。手工配过的机器（已有 `/etc/moonsage/moonsaged.json`、moonsage 的单元或 `/var/lib/moonsage/`，
又不是 `moonsage import` 装的）拒装，先挪走。

安装脚本查包里的文件、装依赖（ca-certificates、iproute2）、放二进制，再交给 `moonsage import`：把旧的主、备两张网卡
（面板 Linux 节点脚本装的 `sk-awg-*`，或下载目录里面板下载的 `*-main.conf`、`*-backup1.conf`）合成一张 `moonsage`，
装 `moonsage-guard.service`（开机先加黑洞路由）和 `moonsage.service`，等连上，没连上自动退回。`sudo moonsage uninstall` 退回原样，
最后逐个核对旧配置一字不差。

启动时优先使用能建网卡的内核 AmneziaWG。没有可用模块或工具时，moonsaged 自己用内嵌 amneziawg-go 建同名网卡。内嵌网卡随进程退出而消失，重启或升级守护进程时内网短暂中断。需要内核驱动的用户可先安装发行版支持的 AmneziaWG，再重启 moonsaged。

桌面安装后，控制口优先给 `sudo` 组读取。没有 `sudo` 时使用 `wheel`；两组都没有时只有 root 能读。`sudo moonsage doctor` 出脱敏诊断报告。

新设备安装脚本转到 `moonsage enroll`。本机会生成钥匙，终端显示二维码、登记码和公钥指纹。
`--front` 填服务器配对地址（域名或公网 IPv4，可带端口）。可用 `--panel` 传管理面板地址，生成打开批准页的二维码。
登记码和二维码是长期秘密。只当面扫码，或直接贴进自己的管理面板、SSH 会话。批准后客户端自动取带认证码的档案。

服务器使用离线发布时，先用安装脚本的 `--no-setup` 放好程序，再运行 `sudo moonsage enroll --offline`。
批准后，从自己的面板或 SSH 会话取档案文件，在新设备上运行 `sudo moonsage enroll --profile <文件>`。
已有设备用 `sudo moonsage profile import <文件>` 导入更新。档案文件含内网布局和可能存在的 TCP 备用线路密钥，通过自己的通道传输，导入后删除。

`--new` 作废登记并生成新钥匙，`sudo moonsage enroll cancel` 撤销待登记。在线登记时按 Ctrl-C 后，moonsaged 会在后台继续等待。

| 装到哪 | 是什么 |
|---|---|
| `/usr/local/sbin/moonsaged`、`/usr/local/bin/moonsage`、`/usr/local/lib/moonsage/wstunnel` | 二进制 |
| `/etc/amnezia/amneziawg/moonsage.conf` | 合成的 AWG 配置（0600，Endpoint 是中转口） |
| `/etc/moonsage/moonsaged.json`、`/etc/moonsage/hooks.d/<事件>/` | 配置、钩子 |
| `/var/lib/moonsage/` | 档案缓存、`install.json`（装之前是什么样，卸载照它退回）、状态、日志 |
| `/etc/systemd/system/moonsage.service`、`moonsage-guard.service` | 单元 |

## 构建、测试

```bash
cd client
go test ./...
GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X moonsage/client/internal/daemon.Version=<版本>" -o moonsaged ./cmd/moonsaged
GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o moonsage ./cmd/moonsage
```

`go test ./...` 不要 root、awg、wstunnel，Mac 上就能跑。推 main 前的检查按仓库里每个 go.mod 跑 gofmt、`go vet ./...`（本机和 linux/amd64）、`go test ./...`。

## 跑起来要什么

- 主隧道有一个 peer（VPS），由内核或内嵌 AWG 驱动管理。用本地中转（默认）时它的 Endpoint 写成中转口 `127.0.0.1:51900`；不是的话守护进程会改过来，但 `awg-quick down/up` 后又会读回配置文件里的，所以配置文件里也要写中转口。
- 客户端档案（设计 7.1）放在 `<状态目录>/profile.json`，0600。守护进程从档案里的 `profile_url` 每 6 小时、每次切换线路后刷新一次。
- 档案里 `tcp` 不是 null 时要有 wstunnel 二进制（版本、sha256 照档案）。
- 配置 `/etc/moonsage/moonsaged.json`，没有就全用默认：

| 键 | 默认 | 说明 |
|---|---|---|
| `interface` | `awg0` | AWG 网卡名 |
| `awg_quick` | 同 `interface` | `awg-quick up/down` 的参数（网卡名或配置文件路径） |
| `awg_conf` | 无 | 电脑版（macOS）：AWG 配置文件；设了就用内嵌驱动，moonsaged 自己跑 amneziawg-go 建 utun（`interface` 写成 `utunN`），不用 awg、awg-quick |
| `mode` | `relay` | `relay` 本地中转；`endpoint` 改对端地址 |
| `relay_listen` | `127.0.0.1:51900` | 中转口 |
| `wstunnel_listen` | `127.0.0.1:51821` | wstunnel 的本地口 |
| `wstunnel` | `/usr/lib/moonsage/wstunnel` | wstunnel 二进制 |
| `state_dir` | `/var/lib/moonsage` | 档案缓存、`state.json`（钉住、锁定）、`moonsaged.log`、wstunnel 的进程号和输出 |
| `socket` | `/run/moonsage/moonsaged.sock` | 本机控制口；`moonsage` 命令用 `MOONSAGE_SOCKET` 或 `-socket` 改 |
| `timers` | 无 | 改状态机参数，只给测试机实测用（键是 `internal/machine.Config` 的字段名） |
| `test_ca_file` | 无 | 只给测试机用：前门是自签证书时，wstunnel 和刷档案都只信这个 CA（设计 4.4） |
| `blackhole` | `true` | 给档案里的内网网段加黑洞路由（只在 Linux 上，设计 8.1「内网不外泄」） |
| `hosts_file` | `/etc/hosts` | 档案里的内网域名写进这个文件里 moonsaged 那一段；空字符串不碰 |
| `hooks_dir` | `/etc/moonsage/hooks.d` | 钩子目录；空字符串不跑钩子 |
| `home_lan` | `true` | 在家直连（设计 6.7）；`false` 总走 AWG，不判在家、不问。`hosts_file` 为空时也不判 |

## 在 macOS 上装（电脑版命令行版，Z8a）

选择 Apple 芯片（arm64）或 Intel（amd64）的包。安装步骤见 `docs/client/电脑版命令行安装.md`。

```bash
python3 tools/fetch_binary.py wstunnel darwin-arm64 wst && sh client/macos/package.sh <版本> arm64 wst/wstunnel   # 打包（核 wstunnel 的 sha256）
echo '<sha256>  moonsage-macos-arm64-<版本>.tar.gz' | shasum -a 256 -c - && tar -xzf moonsage-macos-arm64-<版本>.tar.gz && sudo sh moonsage-macos-arm64-<版本>/moonsage-install.sh
```

和 Linux 的不同：
- 不用 awg、awg-quick：moonsaged 自己跑 amneziawg-go 让系统选择空闲的 `utun`（配置 `awg_conf`），实际网卡名见 `moonsage status --json`。
- 内网路由拆成两条 /25 指向 utun，另常驻一条整段 /24 黑洞。moonsaged 不在、utun 没了时，黑洞接住发往内网的包。
- launchd `io.github.je00.moonsaged` 管它，开机就起、挂了 2 秒内拉。
- 控制口组是 admin，管理员用户不用 sudo 就能 `moonsage status`、`logs`；改状态的 `path udp|tcp|auto`、`home yes|no` 要 sudo（控制口按对端 uid 核）。
- AmneziaWG App 里同一个节点的隧道开着时拒装。
- hosts 改完刷 DNS 缓存。

| 装到哪 | 是什么 |
|---|---|
| `/usr/local/libexec/moonsage/` | 仅 root 可写，存放 `moonsage`、`moonsaged`、`wstunnel`。普通用户从 `/usr/local/bin/moonsage` 链接运行命令 |
| `/etc/moonsage/awg/moonsage.conf` | 合成的 AWG 配置（0600，目录 0700，Endpoint 是中转口） |
| `/etc/moonsage/moonsaged.json`、`/etc/moonsage/hooks.d/<事件>/` | 配置、钩子 |
| `/var/db/moonsage/` | 档案缓存、`install.json`、状态、日志、`stderr.log` |
| `/Library/LaunchDaemons/io.github.je00.moonsaged.plist` | launchd 配置 |
| `/var/run/moonsage/moonsaged.sock` | 控制口（root:admin 0660；改状态的命令只认 root） |

## 代码

| 包 | 做什么 |
|---|---|
| `internal/machine` | 线路状态机，纯函数 `Step(配置, 状态, 事件)`，假时钟表格测试 |
| `internal/daemon` | 主循环、真的 AWG/中转/wstunnel/ping、配置、日志、控制口；v9 场景用例（`v9_test.go`） |
| `internal/relay` | 本地中转（设计 4.5） |
| `internal/awgext` | 外挂驱动：系统的 awg、awg-quick |
| `internal/awgemb` | 内嵌驱动：进程里跑 amneziawg-go v0.2.19，UAPI 配置、读握手。macOS、Windows 以及没有可用 AWG 内核驱动的 Linux 主隧道用它；三个平台的直连网卡 awg1 也用它（`Peers`，Z13） |
| `internal/direct` | 打洞直连（Z13）：名单和租期、协调口和 hello、awg1 的建和拆、过滤层 |
| `internal/macnet` | macOS 上 utun 的地址、内网路由（两半）和整段黑洞 |
| `internal/wst` | wstunnel 管家：只在走 TCP 时起，残留的只杀自己记下的 |
| `internal/ping` | 进程里发 ICMP echo，记最近一次往返时间 |
| `internal/report` | 线路上报（设计 7.2）：时间表、429 照 Retry-After 等、不走代理 |
| `internal/profile` | 档案：核对、0600 缓存、刷新 |
| `internal/ctl` | 控制口协议（`moonsage status --json` 的字段） |
| `internal/blackhole` | 内网网段的黑洞路由（metric 32004 是记号） |
| `internal/hostsfile` | hosts 里 moonsaged 那一段：段外不动，拿掉是加上的严格逆操作；几层合成（在家时加一层） |
| `internal/homelan` | 在家直连：读默认网关和网关 MAC（`NormalizeMAC` 认 macOS 省前导零的写法）、核锚点证书、判在家、第一次在家时报网关 |
| `internal/hooks` | 钩子目录：按事件跑可执行文件，照 run-parts 的规矩 |
| `internal/awgconf` | 面板下载的 AWG 配置：核对、主备合成一份；照面板的写法由档案拼一份（登记用） |
| `internal/enroll` | 新设备登记（设计 7.4）：钥匙、登记码、字符画二维码、登记状态，moonsaged 的登记模式（问前门、取到档案落盘拼配置） |
| `internal/setup` | `moonsage import`、`enroll`（装成待登记）、`uninstall`、`refresh`：先记清单再动手，卸载照清单退回；Linux 是 systemd，macOS 是 launchd（`mac.go`） |
| `internal/doctor` | `moonsage doctor`：白名单拼报告，最后再抹一遍秘密 |
| `internal/devices` | `moonsage devices`（设计 6.6、7.5）：取 VPS 的设备视图，按规矩少量实测端口，列表和三段路径 |

测试机上的实测驱动是 `docs/client/实测/z3.py`（线路切换）、`z4.sh`（装、重启、卸载）、`z11b.sh`（在家直连，一次性虚拟机里）、`z8a/`（macOS 版在 mini 上两台虚拟机里的验收）、`z8e/`（设备登记：虚拟机演练、GCP 测试机实测，二维码用 CoreImage 解）。

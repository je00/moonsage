# 运维指南

[返回快速部署](../README.md)

首次安装见 README。下文的服务端命令默认在 root 终端执行，以普通用户登录的管理员可在命令前加 `sudo`。

本仓库包含 AmneziaWG、文件订阅、VLESS、Git、Mosh、安全和防火墙管理脚本。

## 安装全局命令

支持运行 systemd 的 Debian 12/13 和 Ubuntu 22.04/24.04，架构为 amd64 或 arm64。主机需要可用的 IPv4 路由，支持 1:1 NAT。IPv6 可用于主机公网入口，AWG 隧道内使用 IPv4。Secure Boot 已启用时，预检会拒绝安装。已配置 MOK 并为 DKMS 模块签名的主机可用 `--allow-secure-boot`。

在服务器源码目录安装命令并初始化管理平面。

```bash
sudo bash install-server-kit.sh install
sudo moonsage-server preflight
sudo moonsage-server init
```

发布包提供 `install.sh` 后，可把 `RELEASE_INSTALL_URL` 设为该文件的 HTTPS 下载地址。脚本校验随版本固定的 SHA-256，把源码解到 `/opt/server-kit/src/<版本>` 并安装全局命令。以下命令把初始化也放在同一次运行中。

```bash
curl -fsSL "$RELEASE_INSTALL_URL" | sudo bash -s -- --yes --owner admin --password-file /root/moonsage-admin.pass
```

只安装命令时用 `curl -fsSL "$RELEASE_INSTALL_URL" | sudo bash`，随后可交互运行 `sudo moonsage-server init`。使用 cloud-init 或其他无终端的环境时，同时传 `--yes` 和 `--password-file`。密码文件须为 root 所有的普通文件，权限为 `600`。有终端时，`--yes` 可自动生成密码，只向控制终端显示一次。`init` 还接受 `--web-port`、`--public-ip`、`--awg-port`、`--awg-backup-port`、`--ssh-user` 和 `--no-high-risk-writes`。

初始化建立 AWG 管理入口和内网面板，配置 AWG 所需的转发和网络规则。SSH 和主机入口规则各有独立的事务。详细安全模型见 [管理平面设计](management-plane-design.md)。

从新版本的源码目录更新管理网站。

```bash
sudo bash ./moonsage-server update
```

更新在新目录准备可执行命令，再原子切换 `/opt/server-kit/current`。系统会检查 HTTP 健康状态和 Unix Socket 管理接口，失败时尝试退回旧版本。服务设置仍读取 `/etc/server-kit`。

当前网页可查看全部托管服务的运行事实，并提供可中断继续的首次部署向导。向导可安装
VLESS、Clash 订阅和 Mosh；SSH 与防火墙始终使用自动回滚事务。
节点页统一管理 AWG 普通节点、VLESS 单向节点及其目标/协议/端口权限。AWG 普通节点默认允许
访问全部内网节点和端口；目标与端口可以独立选择“全部”或具体值。撤销默认授权后，才仅应用
其余逐项授权。VLESS 节点使用同一套模型，但新建时默认没有任何内网授权。新的 AWG 节点由
管理网站在当前浏览器生成私钥、主/备双入口配置与二维码，VPS 只接收公钥和预共享密钥，也不提供完整配置领取入口。新增 AWG 或 VLESS 节点会在同一任务中自动发布订阅；节点卡片可直接复制链接、显示二维码、停用、恢复和轮换令牌，
停用发布不会禁用节点。机场资源支持多个机场、按机场和国家/地区启用，以及最多 16 个命名出口节点，并可做脱敏可达性检查。出口目录始终有一个默认出口；AWG 与 VLESS 节点未单独保存选择时跟随默认，也可勾选多个出口发布到自己的订阅。发布的 EXIT 和 VLESS 中转节点会使用出口资源的英文名称，不暴露内部资源 ID；每个出口拥有独立的 `SERVER.RELAY.VLESS.<出口名>` 双端口组，并逐组加入 PROXY。删除默认出口前必须有替代出口，系统会自动提升剩余出口并清理节点引用。

敏感配置和完整订阅链接只向超级管理员开放，而且领取前必须用当前密码重新认证，解锁时间为 5 分钟。
管理员可以管理服务、节点、权限、机场资源和发布状态，但不能读取密钥或完整链接；只读账号只能查看
脱敏事实和审计。账号维护、敏感资源领取和所有 root 变更都进入同一条哈希审计链。
SSH 和防火墙安全事务页提供候选差异、验证清单、自动回滚倒计时与确认流程。新装默认允许提交这些事务、备份恢复和 wstunnel 防火墙事务。带 `--no-high-risk-writes` 初始化可让这些操作只开放预览。已有安装升级时，缺失的 `HIGH_RISK_WRITES` 会设为 `0`。以后可编辑 `/etc/server-kit/management.conf`，把 `HIGH_RISK_WRITES` 设为 `0` 或 `1`，再运行 `moonsage-server update` 使配置生效。
“配置备份”页面可用独立恢复口令创建 AES-256-GCM 加密备份、下载密文、校验完整性并只读预览恢复范围。
备份包含 AWG、VLESS、SSH、订阅、访问策略和管理网站一致性快照，不包含 Git 仓库；恢复口令不保存，
也不会进入命令行、环境变量或管理审计。覆盖恢复会先保存 root 专属短期回滚包，写入磁盘后进入 5 分钟确认窗口；
期间不主动重启 AWG、SSH 或 VLESS，未确认自动恢复原文件。例外是 AWG 的节点和访问权限：恢复或回滚改到节点登记、AWG 配置或访问策略时，马上照恢复后的登记和策略重配 AWG（`awg syncconf` 加防火墙规则，不重启）、清掉不再放行的连接，确认之前就生效（见「收权限后清连接」）。`moonsage-server recovery` 也可以从 SSH 或云控制台立即回滚。
为避免正在操作的网页会话出现“操作已执行但响应失败”，管理网站 SQLite 数据库和网站签名密钥不参与在线覆盖，
只保存在加密备份中并标记为需要控制台离线恢复。
AWG/VLESS 节点与订阅写操作使用独立开关和全局变更锁；初始化管理节点不能从网页禁用或删除。所有写操作记录到
`/var/log/server-kit/management-actions.jsonl`，日志不包含密钥、UUID、密码、机场链接或访问令牌。

安装后可在任意目录使用 `/usr/local/bin/moonsage-server` 管理服务。

```bash
moonsage-server manager
moonsage-server awg list
```

统一查看服务、节点数、订阅数、监听端口和当前防火墙策略：

```bash
moonsage-server manager status
moonsage-server manager audit
moonsage-server manager logs vless
moonsage-server manager restart clash
```

查看和管理开机自启：

```bash
moonsage-server manager autostart
moonsage-server manager enable-autostart vless
moonsage-server manager disable-autostart clash --yes
```

自启命令只影响下次开机，不会立即启停当前服务。Git 和 Mosh 依附系统 SSH 按需启动，
没有独立常驻服务；SSH 和防火墙是保护项，总管只显示状态，不允许禁用。禁用 AWG
可能造成重启后失去内网入口，因此还必须显式添加 `--force`。

总管会根据终端宽度自动排版：宽度达到 96 列时，状态、自启、端口和帮助使用
Tab 数据配合 `column` 对齐；如果服务器缺少该命令，总管会自动安装 `bsdextrautils`。
手机等窄终端使用分组短列表。需要预览时可以临时设置
`COLUMNS=140` 或 `COLUMNS=40`，不会改变服务配置。

`moonsage-server manager stop all --yes` 会停止除 SSH 外的套件服务，并把 AWG
隧道放在最后。当前 SSH 依赖待操作隧道时会拒绝执行，只有确认存在其他入口后才能加
`--force`。系统 SSH 始终是只读保护项，监听变更仍由 `debian_security_manager.sh` 完成。

### 服务登记表

网页“主机总览”列哪些服务，只看 `lib/server_kit_services.py` 里的 `SERVICES`。新增一个会在主机上装
systemd unit 的组件时，在这里加一条：名称、总览看状态的 unit（模板写 `name@.service`，按实例数算）、
同一组件的其它 unit（`related`）、不存在就算“未安装”的配置文件（`config`）、网页上管它的页面（`page`）。
`managed=True` 的才有服务详情页、能在网页上启停，管理脚本的 `SERVICE_IDS` 和管理代理都按这一组；
其余的按 systemd 状态通用采集，不用改管理脚本。

漏登记会被拦下：`tests/test_service_registry.py` 扫脚本、`lib/`、管理代理里出现的每个
`server-kit-*`/`secure-*` unit 名，没登记就失败；主机上装着却没登记的 unit 文件，总览顶上会列出来。
下线组件时把它的 unit 挪进 `RETIRED_UNITS`，主机上还留着它的 unit 文件时总览会提示可以删。

## SSH 与防火墙加固

`SSH_ADMIN_USER` 保存在 `/etc/server-kit/management.conf`。初始化优先选 `--ssh-user`，其次选非 root 的 `SUDO_USER`，最后选 root。非 root 管理用户须有登录 shell，且可通过 sudo 执行 `/usr/local/bin/moonsage-server`。已有安装缺少该配置时使用 root。

加固前，在该用户有效的 `AuthorizedKeysFile` 放一把可用公钥。面板可管理其 `.ssh` 目录内的公钥文件。GCP OS Login 用户也须预先放一把本地公钥并试登。非 root 管理用户的公钥文件需单独备份。

用 `moonsage-server ssh ssh-plan` 查看拟用的公网端口。有唯一现用的非 22 公网端口时会选用它，否则默认 `62222`。在云防火墙放行新端口并保留旧会话，再运行 `moonsage-server ssh install-ssh`。试用阶段保留原有监听，加上 `0.0.0.0:<端口>` 和系统启用 IPv6 时的 `[::]:<端口>`。Ubuntu 24.04 上由 `ssh.socket` 接管监听时，事务通过 systemd 重读配置并重启 socket 生效。

独立终端能分别连上新公网端口和 AWG 的 22 后，运行 `moonsage-server ssh confirm-ssh --yes`。确认后，22 只绑定 AWG IPv4。超时会自动回滚。

认证加固是另一项可回滚事务。应用后，同样先从独立终端验证两条新连接，再确认。已有的 `PermitRootLogin no` 会继续有效。

```bash
moonsage-server ssh ssh-auth-plan
moonsage-server ssh harden-ssh-auth
moonsage-server ssh confirm-ssh-auth --yes
```

防火墙用 `/etc/server-kit/ports.json` 生成候选规则。`plan` 和 `check` 可以在 SSH 迁移前运行。
`apply` 要求 SSH 已在 AWG 服务器 IPv4 的 22 端口监听。缺少该监听时，命令会在启动回滚计时前退出，现有规则保持不变。

```bash
moonsage-server firewall plan
moonsage-server firewall check
moonsage-server firewall apply --yes
moonsage-server firewall confirm --yes
```

主机防火墙使用独立的 `inet server_kit_filter` 规则表。公网 IPv4 和 IPv6 使用同一份服务端口清单，并允许维持 IPv6 所需的 ICMPv6、DHCPv6 和 MLD 流量。审计会识别云镜像的 DNS、DHCP 和系统临时监听，公网放行仍由已登记的服务端口决定。恢复单元可以读旧式 IPv4 规则和双栈规则。用 `nft list table inet server_kit_filter` 查看内核规则。

`moonsage-server manager audit` 还会核对 systemd 防火墙状态与内核规则表，避免服务显示
运行但规则已被外部命令清空。若公网 IPv4 发生变化，HTTPS 发布服务会在开机后两分钟及
每日证书检查时运行 `moonsage-server files reconcile-public-ip --yes`。直接使用公网 IP
发布时，地址变化会更新证书、轮换全部下载令牌并保留现有端口。请通过管理台给设备分发新的
档案和订阅链接。使用稳定域名时沿用原链接。也可手工运行该命令对账，或用
`moonsage-server files audit-public-ip` 查看状态。

`apply` 会先安排自动回滚。确认前，从独立连接验证公网 SSH、AWG SSH 和 AWG 的两个 UDP
入口，再检查已启用的 HTTPS 档案、Clash 订阅和 VLESS。防火墙使用独立的
`server-kit-firewall.service`。Certbot 仅在实际续期时临时开放 TCP 80。

### NAT 云机的公网 IPv4

SSH 的连接提示、DDNS、AWG 和 HTTPS 档案使用同一套公网 IPv4 解析。解析顺序为 `/etc/server-kit/management.conf` 的 `PUBLIC_IPV4`、默认路由上的公网源地址、近 5 分钟内的缓存、至少两家 HTTPS 回显的一致结果。回显失败时，已有的过期缓存可带告警继续使用。首次解析失败时，用 `moonsage-server init --public-ip <IPv4>` 指定地址。公网 SSH、AWG 和文件服务通过本机监听接收云平台转发的流量。

## AmneziaWG 与受限 VLESS

普通节点使用系统级 `awg0` 获得双向内网能力，默认完全互通，也可按来源节点收紧为目标、协议和端口允许列表；手机等 VLESS 节点使用独立 UUID，只能访问服务端策略明确放行的目标和端口。普通节点策略保存在 `/etc/server-kit/awg-access.json`。

```bash
moonsage-server awg install
printf '<客户端生成的预共享密钥>\n' | moonsage-server awg import-public workstation '<客户端公钥>' 10.20.0.101
moonsage-server awg endpoints

moonsage-server xray client-add home-iphone
moonsage-server xray allow home-iphone vps 22
moonsage-server xray plan
```

AWG 默认提供 `443/UDP` 主入口和一个首次安装时固定生成的随机低位备用入口。

安装前准备当前内核 `uname -r` 对应的 `linux-headers`，供 DKMS 编译并加载模块。Ubuntu 上的 AmneziaWG 软件源选系统代号 `jammy` 或 `noble`，Debian 选 `focal`。可用 `AWG_PPA_SERIES` 覆盖。自定义内核需要自行提供与当前运行版本配套的头文件。

**VLESS 管理脚本的代码在哪（X19 拆开）**：`debian_vless_manager.sh` source `lib/vless_server_relay.sh`（服务端转发的整个生命周期：`relay-enable`、`relay-refresh`、`relay-dns`、`relay-vless-enable`、`relay-shadowsocks-disable`、`mid-legacy-retire`）。命令、参数照旧。旧安装一次性公网监听迁移（`listener-*`、安全事务 `vless_listener`）101 删了：生产 11-20 已迁完，公网 VLESS 入站监听 0.0.0.0。`apply` 拿管理变更锁（同上，manager 拿着锁调它时不再拿）；提交以后删掉的客户端记进待收拾清单（见下面「删设备收拾」）。`apply` 开头把候选拷成快照，算删了谁、渲染 xray、提交都用这份；写候选的命令（`client-*`、`allow`、`deny`）不拿锁，这几秒里候选被改了的话，后来的改动留在候选里，apply 提示再跑一次。**现行策略 `/etc/server-kit/vless-access.json` 读不懂时 apply 拒绝**（不知道删了谁就不提交，免得漏记清单），先把它修好（或从备份拿回）再 apply；以前可以拿一份好的候选 apply 盖掉坏的现行策略，X19 起不行了。命令行停用、启用的客户端，MID 和转发身份等下一次 `relay-refresh`（apply 会提示）；面板停用、启用当场跑一次 `relay-refresh`。

**AWG 访问策略的代码在哪（80 拆开）**：`amneziawg-setup.sh` source 两份——`lib/awg_node_change.sh`（节点操作的事务，见下）和 `lib/awg_access.sh`（改访问策略、生成和装规则、`apply-rules`、清连接、`restore-sync`、`interface-diff`、`peer-ports-status`）。它们调的 Python 命令行是 `lib/awg_access.py`（子命令、参数照旧），判法在 `lib/awg_rules.py`（forward 链的规则、直连名单、清连接都照它的 `forward_rules`，和生成的 nft 文件），策略文件的读写在 `lib/awg_policy.py`。别的模块不导入 `awg_access.py`（`tests/test_awg_layout.py` 钉着）。

**节点操作半路失败（66）**：导入（`import-public`）、首次握手入网（`enroll`，面板「批准新设备」走它）、换钥匙、删除、停用、启用、入网对账的确认，这些代码在 `lib/awg_node_change.sh`（`amneziawg-setup.sh` source 它）。
- 拍底：动手前把节点登记（启用、停用两份）、凭据、访问策略（含待应用的）、awg0.conf 和规则文件拍一份底（AWG 目录下的 `.node-change.*`，0700，有私钥和 PSK）。
- 装的顺序：先把 awg0 里有、新配置里没有的节点逐个 `awg set awg0 peer <公钥> remove`，再装规则，再 `awg syncconf` 加新节点，最后清连接（X10）。哪一刻 awg0 里都没有规则没管到的节点；规则装不上就停住，不加新节点。
- 失败：生成配置、写盘、检查、拿掉节点、装规则、`syncconf` 哪一步失败，这次操作都报失败（退出码非 0，面板显示失败）。拍底的文件整份拷回（先写临时文件再换上）；动过运行态、awg0 又在跑的，照拷回的按上面的顺序重装；没走到动运行态那步的只拷文件；awg0 没在跑不启动它。报「已退回操作前的节点登记、awg0 和规则」，不清连接。
- 退回也没做完（拷不回、`nft`、`syncconf` 一直坏着）：报「退回操作前的样子也没做完」，拍底目录留着，写审计 `node-change-rollback-failed`（带拍底目录），发 `SERVER_KIT_DIAGNOSTIC:permission_recovery_required`，面板显示要人工恢复。这次要加的节点还在 awg0 里的会点名，带上拿掉它的命令。它不会没受限：先装规则再加节点，装着的是新规则就按它的权限管；装着的是退回的旧规则，它不在旧登记里，被兜底（下面「没登记的来源一律丢」）整个丢掉。**拍底只用来对照**：照审计（`moonsage-server awg audit`，或直接看 `/etc/server-kit/amneziawg-audit.log`）和拍底核 `awg show awg0`、`nft list ruleset` 和那几份文件哪里没退回，手工改好以后删掉拍底目录。要整份拷回的话，先看审计里拍底之后有没有别的改动，有就不能整份拷（会把它们退回去）。**拍底删掉之前，命令行和面板的节点操作一律拒绝（同样发 `permission_recovery_required`），入网对账也跳过节点改动、这一轮报 failed**；改访问策略照样放行，不跟着拒：收权限是救急用的，不能被挡住（主线 11-19）。被 SIGKILL、超时杀掉留下的拍底也一样处理：它没走到写审计那步，头一次拒绝时补写一条审计 `node-change-orphaned`（带拍底目录），之后的拒绝不再写（拍底里落了标记 `audited`；入网对账每 15 秒拒绝一次）。
- 锁：命令行的节点改动、改访问策略、改备用端口、`restore-sync` 和对账，都拿 `/run/server-kit/management-change.lock`，和面板（经 `server-kit-manager.sh`）互斥；manager 拿着锁再调脚本时设 `SERVER_KIT_CHANGE_LOCK_HELD=1`，脚本就不再拿。
- IPv4 转发：每次应用先看 `net.ipv4.ip_forward` 的生效值，已经是 1 就什么都不碰；不是 1 时 `sysctl -w` 打开，再补 `/etc/sysctl.d/90-server-kit-amneziawg.conf`。这个文件内容一样就不写，写不进只警告（对账服务开着 `ProtectSystem=strict`，`/etc/sysctl.d` 只读）。重启后的持久化由 `install` 写，那里写不进就失败。
- 写审计失败只警告，操作照样算成功（清连接照做）。
- 面板「批准新设备」、导入以后订阅发布失败，manager 会把刚加的节点删掉（撤销）；撤销的退回也没做完时，同样转出 `permission_recovery_required`。
- 同名节点：删除时节点已经从登记、awg0、规则里拿掉以后，再清它留在访问策略里的条目，这一步失败只警告、不退回（不在登记里的不生成规则）。以后同名的新节点导入、入网时，在同一个事务里先清掉这个名字的遗留策略（它自己的条目和别人指向它的授权），清不掉就整个导入失败、退回，所以新节点不继承旧节点的访问策略和别人给旧节点开的授权：导入的照新节点的缺省（完全互通；开着节点互访临时端口拦截时照它拦），入网的先受限、首次握手后放开。节点域名、在家直连不在这一条里（候选）。
- 入网对账（`server-kit-awg-enrollment.timer`）：一台确认或过期删除失败不挡别的，照实报、退回、不标记，下次对账再试，这一轮退出码非 0，服务显示 failed。服务健康页看到「AWG 入网对账」failed 时，`journalctl -u server-kit-awg-enrollment.service -n 50` 看是哪台、哪一步：「入网确认 <名字> 失败」「首次握手超时的 <名字> 没删掉」后面跟着退回成没成和原因；「有没处理的拍底」是上一次退回没做完，照上面收拾。退回成了的不用动，修好底下的原因以后等下一轮，或者手动 `systemctl start server-kit-awg-enrollment.service`，变回 success 就好了。

**没登记的来源一律丢（X13）**：awg0 进来、来源地址不在启用登记（`/etc/amneziawg/peers.tsv`）里的包，`input`、`forward` 两条链的第一条就丢（排在已建立的放行之前，已经建立的连接也断；只看 `iifname awg0`，从 awg0 进来去哪儿都挡）。挡的是登记和运行态对不上：恢复、节点操作半截失败时 awg0 里多出一台，以前它不在任何规则里，走到最后的全通。VPS 自己发出去的包走 output，不经这两条链；回给它的包来源是登记里的节点，照常。
- 规则长这样，两条排在一起：`iifname "awg0" meta nfproto ipv6 counter drop comment "server-kit awg0 不收 IPv6"`（`ip saddr` 只配 IPv4，IPv6 另丢；节点的 AllowedIPs 只有 IPv4 /32，本来就收不进 IPv6），`iifname "awg0" ip saddr != { <登记里的全部地址> } counter drop comment "server-kit 没登记的来源一律丢"`；`pickup` 链头两条是它们反过来（`meta nfproto ipv6 counter drop`、`ip daddr != { … } counter drop`）。计数器就是被丢的包数：`nft list chain inet server_kit_amneziawg_filter input`、`… forward` 看头两条。平时应该一直是 0；不是 0 说明 awg0 里有登记外的节点，`awg show awg0 allowed-ips` 和登记对一下。计数器每次重装规则（改权限、节点操作、`apply-rules`、AWG 重启）都从 0 重新数，看的是上次重装以来的。握手不经这两条（外层 UDP 走公网入口），看谁被丢要看计数器，不看 `latest-handshakes`。
- 登记读不出可信的名单就不重写规则：读不到、不是 UTF-8、有一行看不懂（不是「名字<TAB>地址」两列）、名字或地址重复、地址不是 AWG 网段里的节点地址、一台都没有，生成规则那步报错，盘上的规则文件不动，也不装（`lib/awg_registry.py`；一行的判法和 `validate_peer_db` 一样，连着的 tab 更严，详见模块说明）。改访问策略、改备用端口动手之前先查一遍，查不过什么都不动；节点操作照上面的事务退回；`apply-rules` 报错不动；清连接记一次失败、一条不删。收权限也一样被拒：名单读不出，规则就没法安全地重新生成（主线 11-19 认的）。
- 救急（登记坏了，又必须马上撤掉一台）：不经登记，直接从 awg0 运行态拿掉它。`awg show awg0 allowed-ips` 找到它地址对应的公钥，`awg set awg0 peer <公钥> remove`。拿掉以后它发不进来、发给它的也出不去，经 VPS 的旧连接自然断；X10 的清连接这时跑不了（读不到登记，记一次失败、一条不删），也不用等它。这只改运行态：awg0.conf 里它还在，AWG 重启或下一次节点操作的 `syncconf` 会把它加回来。所以接着修好登记，再照常停用或删除它，让登记、awg0.conf、规则对上。
- 只有 `install` 允许空登记（首次安装 awg0 里本来没有节点），那时兜底写成 `iifname "awg0" counter drop`。所以命令行删掉、停用最后一台节点会失败退回（面板删不了管理入口，生产上碰不到）；新装的 VPS 在加第一台节点之前，也改不了备用入口和节点互访端口开关（主线 11-19 认的）。下面几种也是因为操作完登记会变空，代码不改，照实失败：
  - 只剩一台、它又在等首次握手时，超时删不掉：入网对账每轮报 failed，「首次握手超时的 <名字> 没删掉」；
  - 只有这一台的 VPS 上批准、导入以后订阅发布失败，撤销（删掉它）不掉：删除那次照事务退回成了，刚加的节点留在登记和 awg0 里，面板报「回滚状态无法确认」（不显示要人工恢复），修好订阅发布以后再发布一次订阅（删它同样会因为登记变空被拒）；
  - 节点全停用时换钥匙失败（换钥匙要重新生成规则，登记是空的）。
- 面板和设备视图照同一份规则显示（`forward_rules`，兜底是第一条）：图上只有登记过的节点，兜底挡不到它们；停用的节点照旧标「节点已禁用」、范围只作保留配置，不说它能访问谁。

**换密钥（设备重装、配置丢了、怀疑泄露）**：VPS 不保存客户端私钥，丢了的配置找不回来，只能换一份新的。在管理网站「内网节点」展开那个节点，点「换密钥」→「生成新配置」，浏览器用原来的名称和虚拟 IP 生成新密钥和主/备配置；先下载或扫码导入到设备，再预览、确认。服务端只替换这个节点的公钥和预共享密钥（`awg syncconf`，不重启），名称、虚拟 IP、访问权限、订阅链接、出口和域名都不变；确认后旧配置立即失效，失败时恢复原密钥。MID 身份、服务端转发身份和订阅令牌都不换（X17 定）：只换身份不换令牌没用，拿着旧配置的人用旧令牌再取一次就拿到新身份。怀疑订阅链接也泄露了，就删了这台重新加：删设备收拾把令牌、盐、身份一起撤掉，新加的全是新的。已禁用的节点也能换。不能换的：等待首次握手的节点、当前管理入口（换坏了会把自己锁在外面，先把管理入口转给别的节点，或在 VPS 上用命令行）。命令行：

```bash
printf '<客户端新预共享密钥>\n' | moonsage-server awg rekey workstation '<客户端新公钥>'
```

**节点互访临时端口拦截（远控软件不经 VPS 绕路）**：UU 远程这类远控软件会把对方的 AWG 地址当成局域网直连，流量绕到 VPS 再回来，延时翻倍。它们直连用的是系统临时分配的高位端口，所以 AWG 访问策略有一个全局开关 `peer_ephemeral_block`（缺省关）：开启后，VPS 的 forward 链拒绝 AWG 设备之间新建到 49152–65535 的连接（TCP 回 RST，UDP 回 ICMP 被管理员禁止，每分钟最多记 6 条内核日志），远控软件就改走国内线路。打开时已经建立的这类连接也一起清掉（见下面「收权限后清连接」）；连 VPS 自己的服务、走 VLESS 的手机、受限节点明确授权的端口都不受影响；设备之间的 mosh（UDP 60000–61000）、FTP 被动模式、Windows 远程管理的动态端口、开在 49152 以上的自建服务会连不上。开关在管理网站「内网访问 → 节点互访端口」：页面显示开关、VPS 防火墙里规则在不在、拦截次数（规则上次加载以来，按包计）和最近 24 小时被拦的连接（谁连谁的哪个端口）；开启时「内网节点」页顶上有提示条，「内网访问」概况里也有一行。某个端口在设备之间连不上时先看这页。命令行：

```bash
moonsage-server awg peer-ports on      # 或 off；走访问策略同一套“生成→检查→加载→提交”，失败恢复原策略
moonsage-server awg peer-ports-status  # JSON：enabled、active、blocked、recent
```

**收权限后清连接（X10）**：forward 链第一条放行已建立的连接，所以只改规则的话，收了权限的连接经 VPS 照样通。改访问策略（每一次都清，主线 11-19）、停用、删除、换钥匙、备份恢复和回滚，在新规则装上以后，`amneziawg-setup.sh` 再清 conntrack：
- 只清经 VPS 转发、新规则下原始方向不再放行的连接（源和目的都在 AWG 网段、都不是 VPS 地址）；停用、删除、换钥匙的那台，凡是以它为源或目的的转发连接都清。新规则下还放行的不动；VPS 自己的连接（SSH、上报口、面板、xray、wstunnel）一条不动。改访问策略不分收窄、放宽，一律清一次：看着是放宽的也可能收窄（受限节点有一条临时端口段的授权、拦截开着，改成不受限以后那条反而被拦）；真放宽时一条不清，只空跑一遍列表。启用、导入不清。
- 半路接上的 TCP 条目（内核给两个方向都打了 `BE_LIBERAL`）的原始方向是「谁先发了包」，不一定是谁先连的，所以两个方向都放行才留，和下面 `pickup` 链接它时一个判法。代价：这条每次收窄都对全网生效，不只是被收的那台。回应方够不到发起方临时端口的这类条目（开着临时端口拦截时，包括不受限的一对里发起方源端口在 49152 以上的合法连接）每次收窄都会被清，应用重连一次就成了握手建的普通条目，下次不再碰。主线 11-19 定的：收窄少有，误清重连一次就好；漏清才是这一步要堵的洞。全局 `nf_conntrack_tcp_be_liberal=1` 不影响这个认法：内核只给半路接上的条目打这个标记，全局开关在判窗口时单独看（Lima 6.12 实测：=0、=1 时握手建的都是 0x23，半路接上的都是 0x2a）。
- 备份恢复、回滚（手动的和定时器自动的）改到 `/etc/amneziawg` 下的文件或 `/etc/server-kit/awg-access.json` 时，`server-kit-manager.sh` 在同一把管理变更锁里调 `moonsage-server awg restore-sync`：走节点操作那条完整的路（`render_configuration`、`apply_configuration`），用现在的代码照恢复后的登记和策略重新生成 awg0 配置和规则，`awg syncconf` 让 awg0 里在跑的节点和恢复后的登记一致（登记里没了的那台从 awg0 拿掉，不然它照样能发包，规则里却没了它的 drop），装上规则（恢复 X10 之前的备份会写回没有 `pickup` 链的旧规则文件，这一步补上），再清连接。所以恢复的 AWG 节点和访问权限在确认之前就生效，不等重启；宽 → 窄的回滚也照样清，恢复成宽的、窄 → 宽的回滚按同一个判法一条不清。重配失败就不清（照旧的运行态和规则清没意义），记一次失败、提示确认恢复以后再重启 AWG、再 `clear-connections`（重启前同样别改权限、别 `apply-rules`、别改备用端口），恢复本身照常往下走。管理员自己经 AWG 连着面板时，恢复前确认自己那台在备份里，不然恢复一应用自己那台就被 syncconf 拿掉、连不上，要靠 5 分钟的自动回滚接回来（主线 11-19 接受）。恢复后生成的 awg0 配置的 `[Interface]` 和正在跑的（`awg showconf`）不一样时——私钥、端口、混淆参数（Jc、Jmin、Jmax、S1–S4、H1–H4、I1）有一样不同，或者现装 nat 规则里的备用口对不上——`awg syncconf` 会把它们当场换掉，所有节点立刻断（端口变了时 nat 里的备用入口也对不上），所以不重配、不装、不清，记一次失败，原因里只写哪个字段不同、不带值（私钥不进日志和状态文件），配置和规则照恢复后的写到盘上（AWG 重启时用上，规则带 `pickup`）；确认恢复以后再重启 AWG，再 `clear-connections`（确认之前重启的话，5 分钟没确认就回滚，回滚后又会比出不一致）。**这时在重启 AWG 之前，不要改访问权限、不要 `apply-rules`、不要改或删备用端口**：它们只装规则、不 `syncconf`，会按恢复后的登记装规则，恢复后登记里没了、awg0 里还在的节点被兜底整个丢掉（X13 以前是走到全通），一直到重启。读不出正在跑的配置（AWG 没在跑）也算不一致。这时恢复删掉了登记的那台还在 awg0 里，到重启前都能重连。登记外的来源由兜底挡（X13，上面「没登记的来源一律丢」；登记读不出可信的名单时不重写规则，不会断全网）。
- 判法和 `render_nft` 读同一份结构（`lib/awg_rules.py` 的 `forward_rules`），清走 netlink（`lib/awg_conntrack.py`，不用 conntrack 命令，要内核模块 `nf_conntrack_netlink`）。
- 条目删了以后，半路的 TCP 包本来会被当成新连接接上（`nf_conntrack_tcp_loose`），仍能访问对方的那头一发包，收掉的连接就接回来了。所以 forward 链里没有 SYN 的新 TCP 包先过 `pickup` 链：同一份规则反过来判，两个方向都放行才接。两头全通的一对照常半路接续（直连回落 VPS 靠它）；回应方够不到发起方临时端口的连接（受限的一对；开着临时端口拦截时，不受限的一对里发起方用 49152 以上源端口的，macOS、Windows 都是），条目丢了（VPS 重启、闲置 5 天过期）以后接不回来，要应用自己重连。UDP、ICMP 没有握手，分不出谁先发：清掉以后，仍有权限的那头再往被收那头的老端口发包会新建条目，被收那头的回包就照放，这是有状态防火墙本来的样子（主线 11-19 接受）。
- 内核模块 `nf_conntrack_netlink` 由安装那一步显式加载（`moonsage-server awg conntrack-module`：`modprobe`，并写 `/etc/modules-load.d/server-kit-conntrack.conf` 开机自动载；`install` 时也跑）。清连接的进程自己不加载：模块不在就一个 netlink 请求都不发，记一次失败，规则照样生效。
- 发布了新的规则写法（比如加了 `pickup` 链）以后，`moonsage-server awg apply-rules` 照当前策略重新生成、检查、装上规则，不改策略、不清连接；不跑的话要等下次改权限或 AWG 重启才装上。它拿 `server-kit-manager.sh` 改权限用的那把管理变更锁（被占着就拒绝），有待应用的策略（`awg-access.pending.json`，一次改权限没做完）时也拒绝。
- 清的那一步失败只打警告、不回滚规则（规则是对的，最坏旧连接多活一会儿）。没清成的都记一次失败：缺内核模块、节点登记读不到、看不懂或是空的（不当成「谁都不在登记里」去清全网）、策略读坏、netlink 出错（含列到一半出错、回的消息看不懂）、被 30 秒的 timeout 杀掉；列条目时内核说中途表变了（`NLM_F_DUMP_INTR`）就从头重列，3 次都被打断也算一次失败，一条不删。上次结果和累计失败次数在 `/etc/amneziawg/conntrack-clear.json`（`examined` 看了几条、`revoked` 不放行几条、`cleared` 删掉几条、`vanished` 删的时候已经没了、`error`、`failures_total`）。`moonsage-server awg clear-connections` 按当前策略手动清一遍并打印这一次的结果；有错退非 0，这一次没写出结果（被杀、没跑起来）也退非 0，不打印上一次的旧文件。
- 第一次上线（已经装好的 VPS）：先 `moonsage-server awg conntrack-module`；再留一份旧规则 `cp /etc/amneziawg/server-kit-amneziawg.nft /root/x10-rules-before.nft`，然后 `moonsage-server awg apply-rules`。核：`moonsage-server awg interface-diff`（只读，比正在跑的 awg0 和盘上的配置，只打印字段名）退出码 0、打印「一致」，不一致说明 `awg showconf` 的格式和代码想的不一样，恢复时会一直判成不一致、不重配；`nft list chain inet server_kit_amneziawg_filter forward` 第二条是 `jump pickup`，`pickup` 链里是正向规则的镜像；`clear-connections` 退出码 0、打印的 `at` 是这一刻、`error` 为空、`examined` 大于 0。退（三步）：① 用发布封装（`deploy.py`）把代码退回上一版；② 用退回后的旧代码照当前策略生成规则、写盘、装上：`bash -c 'source "$(realpath /usr/local/bin/amneziawg-setup.sh)"; load_state; render_nft_rules; nft -f "${NFT_RULES_PATH}"'`（source 软链时脚本不解析软链，要 `realpath` 到仓库检出里的那份，`lib/` 才找得到）（旧代码没有 `apply-rules`；盘上的规则文件也换成旧写法，AWG 重启时 PostUp 装回的才不带 `pickup`）；③ `nft delete chain inet server_kit_amneziawg_filter pickup` 删掉剩下的空链。要全退再删 `/etc/modules-load.d/server-kit-conntrack.conf`、`modprobe -r nf_conntrack_netlink`。上线那一刻留的 `/root/x10-rules-before.nft` 快照只在上线后没改过权限、节点时能用：改过一次以后装回它会装回旧授权，可能把已经收掉的权限又打开，而且盘上的规则文件还是新写法，AWG 一重启 `pickup` 又回来了。退回三步在 Lima 的独立网络命名空间里用旧代码真跑过（11-19）。恢复这条路不在生产上试：以后第一次真做恢复或回滚时，看 `conntrack-clear.json` 的 `at` 是那一刻、`error` 为空，`nft list chain inet server_kit_amneziawg_filter pickup` 照恢复后的策略。

为降低 VPS 公网 IPv4 变化的恢复影响，可在管理网站“域名管理 → 稳定公网入口”通过回滚级任务配置专用 FQDN。应用后进入 5 分钟回滚窗口，必须从另一条独立登录连接确认；应用会联动迁移 AWG/VLESS 节点入口、HTTPS 证书、Clash 发布地址和订阅内容，超时、手动回滚或任一步失败都会恢复旧入口、旧证书和旧链接。未配置时继续使用当前 IP。新安装的 VLESS、SSH 高位公网入口和 server-kit 防火墙不再绑定单个易变公网 IPv4；既有节点需按 runbook 完成一次性迁移。

管理网站通过服务商选择器支持腾讯云 DNSPod 和 DuckDNS，两者都是同级可选的动态 DNS 服务商；只有明确选中后才显示相应配置字段，后续服务商可沿同一结构扩展。DNSPod 模式填写目标完整域名、主域名、SecretId 与 SecretKey：若目标名称不存在，server-kit 会使用当前默认路由公网 IPv4 自动创建唯一的默认线路 `A` 记录；若存在唯一的默认线路 `A` 记录则更新；同名多记录、CNAME 或非默认线路会被拒绝，不会选择或覆盖其他记录。真实更新成功后才原子保存凭据；定时器启用或系统开机后约 1 秒开始上报，网络尚未就绪或服务商暂时失败时每 5 秒重试，成功后继续每分钟对账。DuckDNS v1 配置继续兼容。凭据只保存在 VPS 的 root-only `/etc/server-kit/duckdns.json`，任务数据库仅保存加密候选载荷，网页、状态接口和审计日志均不回显。腾讯云 API 子账号应仅授予目标 DNSPod 域名的查询、创建及动态更新权限。

**换名（比如 root → www）：旧名字留作别名。** 把稳定公网入口改成另一个名字时，原来的名字（和原来的别名）只要还解析到新名字的同一个地址，就记进 `public-endpoint.json` 的 `aliases`。新证书用新名字作主名（lineage 也是新名字），别名也写进证书；之后定时续期按新名字续，别名一直带着。还没换地址的客户端（订阅链接、盒子的 wss、救援节点）用旧名字照常能连，证书也对得上。已经不指向这里的旧名字不留，不然签发和以后每次续期都会失败（比如原来的域名丢了才换新域名）。没有别名时文件和以前一字不差，旧版代码只认 `fqdn`。
- 要去掉别名：客户端都换完以后，先撤掉旧名字的 DNS（或让它指到别处），再用同一个名字走一次稳定公网入口事务，别名就不会再带上，证书也跟着重签。只要别名还在，它的 DNS 就不能撤：续期要验证证书里的每一个名字，旧名字解析不到，整张证书都续不上。
- 前门和 Reality 要单独跟上：`network frontdoor configure` 把前门的 fqdn 改成新名字（证书默认读 `/etc/letsencrypt/live/<新名字>/`，正好是上面签的那张），再执行 `moonsage-server xray set-public-frontdoor`。serverNames 会变成 `[新名字, 旧名字]`，新订阅的 servername 是新名字。
- 旧名字原来那张证书（旧 lineage）留在 `/etc/letsencrypt` 里没人续，过期了也不影响；别名去掉以后可以用 `certbot delete --cert-name <旧名字>` 清掉。

“全局订阅强制解析”集中维护 FQDN 到 AWG 内网节点地址的映射，并把同一份记录写入所有 Clash/Stash 发布订阅；VLESS 订阅还会同步 `proxy-hosts`，Xray 服务端同步对应 DNS hosts。允许使用开头的 `*.` 通配符，但若通配符会覆盖 VPS 的稳定公网入口或当前动态 DNS 域名，预览和实际写入都会拒绝。

Clash 订阅的 HTTPS 下载站点使用稳定入口证书，保留自己的端口和访问令牌。不同主机名仍可在不同设备独立签发证书；已导入客户端的节点可随 DNS 恢复，但 DNS 缓存意味着该方案不能承诺零中断。完整事前准备、旧配置本地迁移和灾后步骤见 [公网 IP 变更 runbook](public-ip-change-runbook.md)。

## Mosh 内网终端

Mosh 使用 `10.20.0.1:60001-60010/UDP`，防火墙同时限制 `awg0` 接口和
`10.20.0.0/24` 来源，公网不会开放这些端口。Mosh 按需启动，没有常驻服务；每个活动窗口占用范围内一个端口，断开后可重新连接原会话。

```bash
moonsage-server mosh install
moonsage-server mosh status
moonsage-server mosh stop
moonsage-server mosh uninstall --yes
```

客户端也需要安装 Mosh。先连入 AWG，再把 `SSH_USER` 换成有密钥的 SSH 管理用户。

```bash
mosh -p 60001:60010 --bind-server=10.20.0.1 SSH_USER@10.20.0.1 -- tmux new -As main
```

`stop` 和 `uninstall` 都会终止活动会话并从防火墙撤销 UDP 60001-60010。Windows 没有原生客户端时可通过 WSL 使用；SSH、Git、SCP 和端口转发仍使用原来的 SSH。

查看或卸载软连接：

```bash
install-server-kit.sh status
install-server-kit.sh uninstall
```

卸载只删除软连接，不删除仓库和服务配置。

## TCP 拆分中转（tcp-split，已下线）

2026-10-24 起 TCP 中转下线，由公网隧道（下一节）替代，原因见 [ADR 0005](adr/0005-tcp-split-relay.md) 顶部的修订说明。网页上的「TCP 中转」页面、`server-kit-manager.sh network tcp-split` 命令和 `network.tcp_split.*` 动作都已删除；旧地址 `/network/tcp-split/` 转到「内网访问」页。任务与审计里留着的历史中转任务照常可看，标题显示为“TCP 中转规则”，“返回”指向「内网访问」。防火墙的 `awg_tcp_ports` 和带归属（owner）的自定义端口机制保留。

线上怎么撤（root，在 VPS 上）：

1. **最好在上线删代码的版本之前**，用旧版命令逐条删掉规则，它会按顺序关闭 AWG 放行、停服务、删派生文件：

   ```bash
   server-kit-manager.sh network tcp-split status --json   # 看还有哪些规则
   printf '%s' '{"rule":{"id":"<规则标识>"},"actor":"root"}' | SERVER_KIT_NETWORK_WRITES=1 server-kit-manager.sh network tcp-split delete --json
   systemctl reset-failed 'server-kit-tcp-split@*'   # socat 收到停止信号以 143 退出，单元会留在 failed，清掉
   ```

2. 已经上线了新版本、旧命令没了时，手工清理：

   ```bash
   systemctl stop 'server-kit-tcp-split@*.service'
   systemctl disable server-kit-tcp-split@<规则标识>.service   # 每条规则一次
   # 每条规则的 AWG TCP 放行带着 tcp-split:<规则标识> 的归属，要用同一个归属才关得掉
   CUSTOM_PORT_OWNER=tcp-split:<规则标识> moonsage-server firewall close-port <监听端口> awg tcp --yes
   rm -rf /etc/server-kit/tcp-split.d /etc/systemd/system/server-kit-tcp-split@*.service.d
   rm -f /etc/systemd/system/server-kit-tcp-split@.service /etc/systemd/system/server-kit-tcp-split-nat.service
   systemctl daemon-reload
   systemctl reset-failed 'server-kit-tcp-split@*'
   ```

   `/etc/server-kit/tcp-split.json` 可以留作记录，新版本不再读它。

3. 核对：`systemctl list-units 'server-kit-tcp-split@*'` 没有输出；服务详情「主机防火墙」的自定义端口里不再有“由 tcp-split:… 托管”的端口；`ss -ltn` 在 `10.20.0.1` 上不再有中转的监听端口。原来经中转访问的设备改用公网隧道通道，AWG 设备之间按 AWG 权限直连。

## 公网隧道（wstunnel）

给连不上 AWG 的设备（出站 UDP 被封）用：经公网 TCP 连到本机，再按通道转到 AWG 或内网服务。设计见 [ADR 0006](adr/0006-wstunnel-awg-udp-relay.md)，部署与限制文件、防火墙细节见 [wstunnel-deploy.md](wstunnel-deploy.md)。

- 改通道（新增、修改、启停、删除）只换限制文件，wstunnel 自动重新加载、不重启，现有连接不断；去掉的通道上已连着的不会被立刻切断，新连接被拒。改公网端口、TLS、启停服务会重启。升级到这一版后的**第一次**改通道会重启一次。
- 变更失败时照变更前的快照逐字节恢复原来的配置并重启回原样（升级后第一次切换失败时也回到原来的启动参数）；恢复也失败时报错里写着现在的状态和人工恢复命令 `python3 /opt/server-kit/current/lib/server_kit_wstunnel.py restore-backup`，详见 [wstunnel-deploy.md](wstunnel-deploy.md)「回滚」。热加载时等不到 wstunnel 的“已重新加载”日志，不重启，报“未确认已生效”。
- `/etc/server-kit/wstunnel.path` 缺失或和正在用的路径密钥不一致时，改隧道会被拒、什么都不改（以前会悄悄换一个新密钥，盒子就连不上了）。
- AWG 通道（UDP 指向本机 AWG 端口）是经隧道接入的设备的 VPN：网页上停用、修改、删除它，以及停用整个服务、改公网端口，确认页都要手打名称（或“停用”、新端口号）。
- 客户端命令里的路径密钥等同于隧道钥匙：页面上打码，只有超级管理员验证密码后能复制完整命令。服务器地址优先用 `WSTUNNEL_PUBLIC_HOST`，其次用统一解析的公网 IPv4。安装时按宿主架构选 amd64 或 arm64 清单，校验归档和二进制的哈希。
- 公网放行事务两张表一起动（试运行期间主防火墙临时放行，确认后持久化进 `firewall.nft`）；300 秒没确认由计时器自动回滚。
- 启用了公网前门时，可以让 wstunnel 只听本机（`configure` 传 `"listen_host": "127.0.0.1"`），客户端命令随之改成 `wss://<域名>:443`。见下一节。

## 公网前门

公网只留 Reality 的 443：Reality 认不出的连接转给本机只听 `127.0.0.1:9443` 的 nginx，它按路径分给 wstunnel 和订阅下载，其余一律回同一个 404。设计见 [ADR 0009](adr/0009-public-frontdoor.md)。

「按域名直通」需要 nginx stream 的 realip 模块。Ubuntu 22.04 自带的模块缺这项能力，可使用按路径转发的网站、订阅和 wstunnel 功能。

切换顺序（每一步失败都会自己退回，前一步不受影响）：

1. 准备本机域名的证书（默认读 `/etc/letsencrypt/live/<域名>/`）。
2. 启用前门：

   ```bash
   echo '{"actor":"root","config":{"fqdn":"<域名>"}}' | SERVER_KIT_NETWORK_WRITES=1 moonsage-server manager network frontdoor configure --json
   ```

   第一次会用 apt 装 nginx，去掉 Debian 自带的默认站点（它占着公网 80，会挡住 certbot 续期），给 nginx 加上挂了自动拉起的 drop-in；证书在 `/etc/letsencrypt` 下时装续期钩子（续期后 reload nginx）。第一次启用失败时会把这次装上的 nginx 停掉、取消自启。别的服务启停、**换端口**之后要用 `network frontdoor apply` 让分流跟上，不会自动跟。按来源限并发：网页和订阅每个来源 16 条，wstunnel 隧道另算、每个来源 32 条；超了前门也回统一的 404。家里某台设备的隧道客户端堆了一堆隧道时，挤不掉同一出口的订阅下载；反过来订阅链接在某个出口突然全是 404、别处正常，先在 VPS 上数 wstunnel 监听端口（`wstunnel.json` 的 `listen_port`，现在是 8444）上的连接：`ss -Htn state established '( sport = :8444 )' | wc -l`（所有来源合计），再看 wstunnel 日志里 `forwarded_for=` 是哪个出口地址开的。
   启用之后面板上的订阅链接、wstunnel 命令就已经改成走 443，但 443 背后要等下一步才是前门：**第 2、3 步连着做，中间不要复制链接。**
3. Reality 改指前门：`moonsage-server xray set-public-frontdoor`。会重启 xray，现有代理连接会断一下。原来的伪装域名默认留着，没换订阅的客户端（包括经 AWG 用 `10.20.0.1:443` 的救援节点）照常能连；新订阅的 `servername` 是本机域名。改完立刻用一个真的 Reality 客户端（例如救援节点）确认能出网；不行就从 AWG 登 SSH 执行 `set-public-sni <原伪装站>` 改回去（会把 xver 归零）。客户端都换完以后，执行 `set-public-frontdoor --only-frontdoor-name` 去掉旧名字——**先把救援节点等手工配置的 servername 也改成本机域名**，不然它们会断。
4. 客户端改走 443：盒子换成面板给的 `wss://<域名>:443` 命令；订阅链接去掉端口号。
5. 都切过来以后，wstunnel 改为只听本机（`network wstunnel configure` 传 `"listen_host": "127.0.0.1"`）。它自己的公网放行一并撤掉；主防火墙里的 8444 要到下一步重新生成时才去掉，这期间 wstunnel 页会提示“防火墙不一致”，下一步后消失（8444 上已经没有对公网的监听）。
6. 只走前门：

   ```bash
   echo '{"actor":"root","config":{"fqdn":"<域名>","exclusive":true}}' | SERVER_KIT_NETWORK_WRITES=1 moonsage-server manager network frontdoor configure --json
   ```

   先检查 Reality 已经指着前门、wstunnel 已经只听本机，否则拒绝。然后按端口清单重新生成并确认主防火墙，订阅的端口（52541）、wstunnel 的公网端口都不再放行。面板上的订阅链接都改成 `https://<域名>/…`。之后公网 TCP 只剩 443 和公网 SSH。

前门网站默认发布 `management/frontdoor-site/`。可用 `moonsage-server manager network frontdoor configure --json` 从标准输入提交 `config.site_root` 或 `config.site_upstream`，分别指定静态目录和 HTTP(S) 上游。切换时把另一项设为空字符串。升级后重新加载网站和文件服务路由。

```bash
printf '%s\n' '{"actor":"root"}' | SERVER_KIT_NETWORK_WRITES=1 moonsage-server manager network frontdoor apply --json
```

退回：先 `configure` 传 `"exclusive": false`（各端口按原样放行回来），再 `set-public-sni <外部站点>` 把 Reality 改回去，wstunnel 改回 `"listen_host": "0.0.0.0"`，最后 `network frontdoor disable`。顺序反了会被拒绝：只走前门时不让改伪装站、不让 wstunnel 对公网监听、不让停前门；Reality 或 wstunnel 还靠着前门时也不让停。2053 救援口没有退回：`set-public-frontdoor`（和 `set-public-sni`）会把它删掉，订阅里也不再有它。

## Clash 个性化订阅

`install-clash` 默认读取同目录的 `clash_skeleton.yaml`。机场订阅和 Mihomo 独立出口都可留空，此时代理使用本机 VLESS REALITY。脚本从 Xray 配置读取 VLESS 入口。

```bash
moonsage-server files install-clash
```

机场目录和出口参数保存在 `/etc/server-kit/clash-inputs.json`，权限为 `600`，不进入 Git。安装完成后在管理网站“机场资源”页添加、修改、停用或删除机场，并勾选需要加入 `PROXY` 的国家/地区。旧版单机场事实会在首次写操作时自动迁移；指定直连、拦截与 DNS 使用下述私有配置，不再把个人规则写进仓库模板。

订阅服务的配置 `/etc/secure-file-service/clash-config.json`（root:secure-file 640）不管哪条路换（`install-clash`、`refresh-clash`、改端口、它们的失败回滚、公网前门回滚），都走 `lib/atomic_file_replace.sh` 的 `replace_file_atomically`：同目录临时文件 `.clash-config.json.replace.*` 设好属主权限、fsync、rename、再 fsync 目录（98）。同时读的人只会读到整份旧的或新的；以前用 `install` 是先删再建，读的人会读到「不在」或半份（Lima 对照见 `docs/实测/98-lima-结果.txt`）。规则发布那条本来就是 `os.replace`。目录里留着 `.clash-config.json.replace.*` 只会是换到一半被杀，删掉即可。新加写这份配置的路也调这个函数。

### MoonSage 客户端档案和一次性令牌

每个 AWG 节点除了订阅 `clash-<节点>.yaml`，同一个令牌下还有一份不含私钥的客户端档案 `moonsage-<节点>.json`（设计 [7.1](client/客户端设计.md)）；面板「批准新设备」批准的设备，档案另挂在它自带的一次性令牌下，对外文件名一律 `moonsage-enroll.json`，取一次或批准后 5 分钟作废（和首次握手窗口一样）（设计 7.4）。

- 待取清单：`/etc/server-kit/client-profile-tokens.json`（root 600）；订阅服务记「已取」的目录：`/var/lib/secure-clash-once`（systemd 的 `StateDirectory`，归 `secure-file`，700）。
- `server.py` 和订阅服务的 systemd 单元都在发布目录之外。升级后跑 `moonsage-server files upgrade-runtime`：它连单元一起重写并 `daemon-reload`、重启订阅服务；再刷新一次订阅（面板「同步订阅」或 `refresh-clash`），档案才会生成。
- 换订阅令牌（面板「轮换」、`rotate-clash-node`、`rotate-clash`）现在走一次完整的订阅刷新：订阅和档案按新令牌一起重写，刷新失败旧链接照旧能用。
- 发布时读取 AWG 登记上下文（`moonsage-server awg enrollment-context`），并用每台设备的 AWG 预共享密钥签署档案。登记上下文、待取清单或档案校验出错时，整次刷新失败并保留原发布。修复后运行 `refresh-profiles`。
- 离线发布模式可在管理台下载带认证码的档案，也可用 `moonsage-server approve --yes` 从标准输入批准登记码并取得档案。设备须在批准后 30 分钟内发起首次 AWG 握手。
- 「已取」记号（`/var/lib/secure-clash-once` 里以令牌 sha256 命名的文件）建了满 5 分钟才删：跑着的订阅服务要等下次刷新重启才撤掉那条路由，记号先删了，取过的令牌能再取一次。
- 档案里 `tcp` 是 `null`、客户端没有 TCP 线路时，先看 `python3 lib/server_kit_wstunnel.py status`：awg 通道的 `target_port` 要等于 `awg_udp_port`（AWG 的监听口）。两者对不上时档案不给 TCP 线路，免得客户端经 TCP 连到的不是 AWG。

### 面板「下载客户端」的安装包

面板这一页列的客户端包和 App 安装包都来自包目录 `/var/lib/server-kit-client-packages`（root 755、文件 644；网站只读、不出网）。出了新版本，在 VPS 上跑：

```bash
sudo moonsage-server client-packages sync                      # 默认从 GitHub 发布页取
sudo SERVER_KIT_CLIENT_PACKAGE_SOURCE=mirror SERVER_KIT_CLIENT_PACKAGE_MIRROR=https://<镜像>/<路径> moonsage-server client-packages sync
sudo SERVER_KIT_CLIENT_PACKAGE_SOURCE=offline moonsage-server client-packages sync   # 只核手放的文件
```

- 客户端：取 `je00/moonsage` 最新发布的 `client-packages.json`，逐个下包、核大小和 sha256，对上了才换进目录；有一个没下好，清单就不换，面板照旧列旧版本，再跑一次即可（已下好的不重下）。旧版本的包在清单换掉后删。
- App：取 `je00/moonsage-app` 的 `app-packages.json`，只存清单，安装包不缓存；面板给的下载链接指向 GitHub，`mirror` 下指向镜像，sha256 都是 GitHub 清单里的。
- `mirror`：清单仍从 GitHub 取，只有包从镜像下，所以管镜像的人换不了设备上核文件用的 sha256。连 GitHub 下载域名都不通的机器用 `offline`：从发布页手动下 `client-packages.json`（和 `app-packages.json`）、安装包，放进包目录再跑，命令逐个报「齐了」或「缺或不对」。
- 新取的清单版本比目录里现有的低就拒绝（`-rc.N` 比同号正式版低），确实要退回加 `--allow-downgrade`。fork 的发布页用 `SERVER_KIT_CLIENT_PACKAGE_REPO`、`SERVER_KIT_APP_PACKAGE_REPO`（`owner/name`）换。
- 环境变量要像上面那样写在 `sudo` 后面；写在 `sudo` 前面会被 sudo 清掉，按默认的 `github` 跑。目录里的 `package-source.json` 记着现有那两份清单各自是从哪个仓库、哪种来源取的（只在对应清单换成功时一起改），面板据此拼 App 链接。

### 删设备以后（X16）

删掉一台设备（AWG 设备或 VLESS 客户端，VLESS 的从 X19 起），它留下的东西一起收拾：
- VLESS 客户端自己的 UUID、放行出站、公网出站和挡法规则：`moonsage-server xray apply` 当场撤掉（重启 Xray，拨号挡法的号按剩下的重排）。它的 MID 身份和每个出口的转发身份：整份刷新里的 relay-refresh 撤掉。
- 订阅 `clash-<节点>.yaml`、档案 `moonsage-<节点>.json`、一次性那份 `moonsage-enroll+<节点>.json` 和它们的下载路由：整份刷新订阅时整个目录换掉。
- 服务端转发（VLESS relay）的身份：刷新里的 relay-refresh 把它从 Xray 撤掉；它的盐（见下）删掉。
- 待取清单里它的取档案令牌；`/etc/amneziawg/enrollments.json` 里它的「已生效」记成 `removed`（面板不显示；「已超时」照旧）。
- 按名字存的设置：节点域名、在家直连、上报口记的待确认网关和线路上报（`/var/lib/server-kit-client-report/` 下的 `home-gateways.json`、`reports.json`，照原属主写回）、订阅停发和纯净模式（`clash-publications.json`）、出口选择（`clash-inputs.json` 的 `awg_exit_selections`）。名字又成了 VLESS 客户端的，这些和转发身份的盐都不动（VLESS 客户端也认）；只清 AWG 独有的取档案令牌和首次握手记录。

怎么收拾：
- `moonsage-server awg remove` 删成一台、`moonsage-server xray apply` 提交以后删掉的每个 VLESS 客户端（命令行、面板都走它；apply 没成的不记）就记进待收拾清单 `/etc/amneziawg/node-cleanup.json`（root 600，不进备份）。`moonsage-server manager network node cleanup [<节点>] --json`（要 `SERVER_KIT_NETWORK_WRITES=1`）把它排空：逐台、逐份清按名字存的，再整份刷新订阅，都成了才销。哪份读不懂只算那一台没清成，照样刷新订阅。manager 这头的代码在 `lib/server_kit_node_cleanup.sh`（manager source 它），按名字清的在 `lib/server_kit_node_cleanup.py`。
- 在家直连 `home-lan.json` 读不懂时，收拾和新建都只警告、跳过这一份（和生成档案时当它不在一样）。之后有人手修好这个文件、把删掉的设备的条目带回来，算手工操作，要自己删掉那条。
- 删到一台不剩时发空的订阅（`refresh-clash --allow-empty`），但只有现在发着的（`clash-config.json` 的 downloads）全在待收拾清单里、是刚删掉可清单写不进没记上的那台、或者是停用的设备（停用不刷新订阅，条目留到下一次整份刷新）才发。别的情况护栏拦下：不调 refresh-clash（它先跑 relay-refresh，`peers.tsv` 坏成空的时会把 Xray 里所有设备的转发身份撤光），订阅照旧，算要人工处理，address 是 `empty-guard+<挡着的几台>`：
  - 是 X19 以前删的 VLESS 客户端（那时删 VLESS 不收拾，下载条目一直发着）：逐个 `network node cleanup <名字> --json` 补记、排空。
  - 是启用着的 AWG 设备：`/etc/amneziawg/peers.tsv` 坏了，核它。
  - 不跟名字（只有 `empty-guard`）：订阅配置、停用登记、VLESS 策略或待收拾清单读不懂，核这几份。
  - 名字太长、审计 200 个字符放不下全部的，记到放得下为止，后面记一个 `...`：没列全的那几台去 `/etc/secure-file-service/clash-config.json` 的 downloads 里找（不在清单里、也没停用的），一样逐个补记。
- 面板、命令行删设备当场排空；入网对账（沙箱里写不了订阅目录）见清单到点就交给临时 unit `server-kit-node-cleanup` 在沙箱外排空。没成的名字留着，按 15 秒起翻倍、最长 1 小时重试，原因记在清单里。
- 删设备时收拾不成，删设备照旧成功：
  - 一般情况：stderr 有「已删除，但它的订阅、取档案令牌等没收拾完」和 `SERVER_KIT_DIAGNOSTIC:node_cleanup_pending:<节点>`，面板任务详情提示「残留还在收拾，系统会自动重试」。审计（`/etc/server-kit/amneziawg-audit.log`）记 `node-cleanup-pending`，address 是原因（`refresh_failed`、`settings_failed`、`finish_failed`、`run_failed`）。
  - 要人工处理的几种，自动重试不会自己好。诊断行是 `node_cleanup_manual`，面板说要人工处理；审计 `node-cleanup-manual` 的 address 记是哪种。同一次里这台按名字的也没清成时，以要人工处理为准。处理完再跑上面那条。
    - 订阅刷新在挪目录的半路失败、原订阅没挪回去（refresh-clash 说「原订阅留在…请挪回」或「缺少现有订阅目录」）：address 是要挪回的目录（或 `payload-missing`）。把 `/var/lib/secure-file-service/.clash-subscriptions.rollback.*` 挪回 `/var/lib/secure-file-service/clash-subscriptions`。
    - 刷新里的 relay-refresh 退回没做完（Xray 或出口 DNS 没恢复）：manager 转出 `SERVER_KIT_DIAGNOSTIC:relay_recovery_required`（不是 AWG 退回没做完的 permission_recovery_required）和「Xray 恢复未完成；保留备份：…」「出口 DNS 恢复未完成；保留事务：…」，address 是 `relay-recovery+<备份、事务路径>`（面板发起的看不到命令行输出，路径从审计看）。照这些备份、事务核 Xray 和出口 DNS。
    - 待收拾清单写不进（坏了、满了、连建都建不出来）：照样整份刷新（它的订阅撤得掉），但它的令牌这些没人再收拾。address 是 `cleanup-list-unwritable`；修好或排空清单，再用 `network node cleanup <节点> --json` 补记这台。这次强制刷新自己也要人工处理的，address 后面跟着那一样（例 `cleanup-list-unwritable+/var/lib/secure-file-service/.clash-subscriptions.rollback.…`），照那样一起办。
    - 删到一台不剩时护栏拦下（`empty-guard`，见上）。
  - 头一次没成、或者原因变了才记审计；之后重试成了记 `node-cleanup-done`。提示只看这台：别的名字卡着、这台清干净了，不警告；同名导入也只看这个名字收拾完没有。
  - 配了服务端转发时，每删一台都会跑一次 relay-refresh（Xray 里撤掉它的转发身份），重启一次 xray。
  - 配了服务端转发时也撤掉它的 MID 身份（X17 第二段，同一次 relay-refresh）。
  - 上报口的 `reports.json`、`home-gateways.json`：上报口写、收拾撤，两头都在状态目录 `/var/lib/server-kit-client-report` 的 flock 里读—改—写（X17；锁目录本身；收拾那头用 `O_DIRECTORY|O_NOFOLLOW` 打开，目录是符号链接就不跟，上报口锁自己的目录跟链接）。上报口每次从盘上重读，不在内存里留一份，收拾撤掉的不会被写回。上报口等锁最多 5 秒（等不到回 503 storage，客户端下次再报）；读 reports.json 出错（不是「不在」）时也回 503、不写回（审查一低 7：不然只写回这一台、别台的丢了）——文件要是长期读不了（属主、权限被改坏），以前第一次上报就整份重写自己好，现在一直 503、journal 里一直有「存不进」，照「属主 server-kit-client-report、0600」改回来就好；收拾等 10 秒，等不到算这台这份没清成，留在清单里下次再清。
- 同名的旧设备还在清单里时不新建（它的订阅令牌还挂在订阅配置里，旧链接会取到新设备的订阅）：manager 新建 AWG、VLESS 前都先排空，排不空就拒绝；直接跑 `amneziawg-setup.sh`、`moonsage-server xray client-add` 的见名字在清单里也拒绝。清单读不出来时一律不新建，说的是「待收拾清单读不出来」：修好它；挪走的话，里面那几台要用 `network node cleanup <节点> --json` 补记。新建时按名字存的设置先清掉（在家直连读不懂只警告），订阅分新令牌。
- 已知限制（X19 审查）：
  - 备份恢复（`server_kit_backup.py`）整份换掉 `/etc/server-kit/vless-access.json`、`/etc/amneziawg/peers.tsv`，不经 apply、remove，恢复掉的设备不记待收拾清单（清单本身不进备份）：订阅条目和 MID 靠下一次整份刷新、relay-refresh 掉，按名字的设置和盐留着。要清的话照恢复前后的名字差，逐个 `network node cleanup <名字> --json`。AWG 从 X16 起就是这样。
  - apply 和兼容开关提交候选快照以后，「候选和快照比、删候选」之间还有一瞬：这一瞬里写候选的改动会跟着候选被删掉。写候选的命令不拿锁（原来就这样）；要根治得给它们也加锁，留到以后。

服务端转发身份：UUID 是 HMAC(身份密钥, 名字:出口)，同名会算出同一个。所以新建设备（AWG 导入、批准，VLESS 新建客户端）时在 `/etc/server-kit/server-relay.json` 的 `identity_salts` 里给这个名字一份新的随机盐，HMAC 带上它，同名删掉的旧设备留着的订阅里那个 UUID 就不再有效。写不进去就整个新建失败。没有盐的名字（X16 以前的设备）照旧只按名字算，UUID 不变。没配服务端转发时不写。和现有设备（AWG 或 VLESS）同名的新建一律先被拒，不会换掉在用设备的盐。`debian_vless_manager.sh` 的 client-add、relay-enable、relay-vless-enable、relay-dns、relay-shadowsocks-disable 拿管理变更锁（和 server-kit-manager.sh 同一把）：它们读改写 server-relay.json，和面板新建同时写会冲掉盐。别人拿着锁时这几条直接拒绝，等做完再跑。`relay-refresh` 不拿锁（原来就这样）：它只读配置、改 Xray，不丢盐；可和拿着锁的改动同时跑时，Xray 里可能是改之前的，等下一次刷新才跟上。

### 每台一个 MID 身份（X17 第二段）
订阅里的 MID 节点（`ENDPOINT.MID.443`，链式出口、规则和资源下载、`1.1.1.1#MID` 都经它）原来全体设备共用一个身份：vless-public 入站里没 email 的通用客户端（`install` 建的那个）。删掉的设备拿着它照样能经 VPS 用代理。现在每个订阅名字（启用的 AWG 设备、启用的 VLESS 客户端）一个：
- UUID：HMAC-SHA256(`server-relay.json` 的 `identity_secret`, `server-kit-mid:<名字>[#<盐>]`) 取前 16 字节。和服务端转发身份同一把密钥、同一份盐（`identity_salts`），前缀不同，不会相等；不带出口，换出口不变。新建设备换盐（同名删掉过的旧设备那个失效），删设备收拾删盐。
- 只由 `relay-refresh`（`server_kit_relay.render_xray`）写进 xray：email `server-kit-mid:<名字>`，和通用客户端一样带 flow、排在它后面，走第一个出站 `direct`（X20 的拨号挡法管得到）。挡法单独一条、只放 MID 身份、送去自己的黑洞出站 `server-kit-mid-block`，挡的目的地和共用的一样（下面那份，含 VPS 自己的地址）。旧代码的 relay-refresh 按出站标签（`server-kit-relay-exit*`、`server-kit-relay-block`）和用户（转发身份、通用身份）删规则，这条和这个出站都不沾：退回旧代码以后照挡（拿 origin/main 的模块真渲染核过）。转发关着（`enabled`、`vless_enabled` 是 false）也写，只看有没有身份密钥。
- 没有 `server-relay.json` 或没有身份密钥（只开过 Shadowsocks 中转）：xray 不写每台的，订阅照旧用共用的，刷新输出打一行「MID 用共用身份」的警告。订阅生成和 relay-refresh 都只经 `mid_identity_secret` 判断，两边一致。
- 订阅生成（`clash_bundle`）把每份的 MID 节点换成这台自己的；发布前（整份刷新、只发规则、install-clash 三条路）`verify_mid_identity_bundle` 核每份的 MID 在 xray 现配置里、xray 有这台自己的就得是它，不对就不发，旧发布原样。只发规则那条路不先跑 relay-refresh，靠这道核对拦住。
- 停用、启用（面板、`network node awg|vless disable|enable`；VLESS 的从 X19 起）以后 manager 跑一次 `relay-refresh`：停用当场撤它的 MID 和转发身份，启用加回，盐没动还是同一个 UUID，设备手里的订阅照用。代价是 xray 重启一次。刷新失败不退回停用、启用，打警告，等下一次刷新；只有 xray 换了配置起不来、拷回备份也没起来时（relay-refresh 打 permission_recovery_required），manager 转出 `relay_recovery_required`、照实报失败（面板提示别重复提交、核 xray 备份），这时经 VPS 的代理可能断着。直接跑 `moonsage-server awg disable`、命令行 `moonsage-server xray client-disable` 加 `apply` 不刷，等下一次刷新（VLESS 的 apply 会提示）。
- 统计：`server-kit-mid:<名字>`、`server-kit-mid-legacy` 都按用户计流量（`xray api statsquery --server=unix:/run/xray/server-kit-stats.sock -pattern server-kit-mid`）。
- 订阅响应带 `profile-update-interval: 6`（小时）：原版 Clash Verge 导入时没手填间隔就照它自动更新（以前不带，不手动更新就一直不更新）。只在导入时读，已经导入的不变；App 自己写 360 分钟，不看它。`server.py` 换了要 `moonsage-server files upgrade-runtime`。

**退役共用身份（第二步，`moonsage-server xray mid-legacy-retire`）**：过渡期 xray 同时认共用的和每台的；没换上新订阅的设备还拿着共用的，所以第二步前删掉的设备照样能用 MID。确认 `server-kit-mid-legacy` 连续 24 小时没流量，且所有使用原版 Clash Verge、Stash 等外部客户端的设备都已手动更新过订阅，再跑：
- 先整份刷新订阅（里面先 relay-refresh），核现发布的每份订阅都不用共用的，有一份还用就不退；
- 再把通用客户端的 UUID 换成身份密钥算出的、哪都不发的值（固定输入：跑两次第二次不换；恢复了退役前的备份再跑一次就又换回来），email、flow、排第一都不动，重启 xray；
- `/etc/default/vless-manager-public` 的 `VLESS_PUBLIC_UUID`、`/etc/server-kit/public-vless-clash.yaml` 跟着换（改伪装域名、前门都从状态文件读 UUID 再写回），再刷新一次订阅。新值不往终端打；`moonsage-server xray clash` 手配导出的就是它。
- 退役时还没换上新订阅的设备 MID 会断：订阅下载走直连、不经 MID，更新一次订阅就好。
- 前提核不全的两种（审查一低 5），靠「24 小时没流量」那条兜着，跑前想一下：
  - 停发的设备、整个过渡期一直停用的 AWG 设备，手里是共用 UUID 的旧订阅，不在发布目录里，退役前的核对看不到它们；
  - AWG 启用只刷 xray、不重新发它的订阅：退役后再启用的设备，要等下一次整份刷新（或手动刷一次）才有能用的订阅。
- 退役后 `public-vless-clash.yaml`、`moonsage-server xray clash` 导出的是退役值（还是一个能用的客户端）：手配只给自己用，别交给设备，交出去等于把共用身份又发了一份（审查一低 4）。
- 退役会在 `/etc/default/vless-manager-public` 记一行 `VLESS_PUBLIC_MID_LEGACY_RETIRED="1"`；订阅骨架带进摘要，以后要是没了身份密钥（server-relay.json 删了、密钥清空），整份刷新直接失败、一份不发，不拿退役值当共用身份发出去。这时只有两条路（审查二低 6）：一是从备份把原来的 server-relay.json 整份拷回（原密钥、原盐，每台的 MID 一个不变，设备不用动），再整份刷新；二是用命令重建：`relay-enable` 先建出没密钥的配置、再 refresh-clash，会被这道拦住整个回滚，所以先删掉 `/etc/default/vless-manager-public` 里 `VLESS_PUBLIC_MID_LEGACY_RETIRED` 那一行，再 `relay-enable`、`relay-vless-enable`、整份刷新（新密钥，每台的 MID 全换，设备都要更新订阅），最后再跑一次 mid-legacy-retire。`install` 重建入站（新的通用 UUID）时删掉这一行。
- 状态文件 `save_public_state` 只换那 6 个键、别的行（手加的 `VLESS_PUBLIC_CLIENT_ADDRESS`、上面那行标记）原样留着；X17 以前的代码整份重写会冲掉它们，退役前 `grep CLIENT_ADDRESS` 记一下。
- 退役的退法：把跑前备份的 xray 配置、`vless-manager-public`、`public-vless-clash.yaml` 三样拷回，`systemctl restart xray`。
- 怎么退回旧代码：换回旧运行文件以后，xray 里 `server-kit-mid:` 的客户端、它们那条挡法和 `server-kit-mid-block` 出站旧代码当别人的、原样留着（照挡），删设备也撤不掉它们；要清就先整份刷新订阅（订阅换回共用 UUID），等设备都取到以后再手工删掉这些客户端、那条规则和那个出站，重启 xray。退役过的，订阅里是退役后的值，照样能用。退回期间删的设备，它的 MID 一直留在 xray 里（审查一低 6），要清就跑上线说明里那条 jq。

**名字只差大小写的不建**（审查一低 8）：xray 按小写给 VLESS 客户端的 email 判重，`server-kit-mid:Phone` 和 `server-kit-mid:phone` 同在一个入站时入站起不来（转发身份 `server-kit-relay-vless:` 早就一样）。AWG 导入、VLESS 新建时 new-identity 核登记，只差大小写就拒；relay-refresh 渲染时也查出来，报清楚是哪几个名字。

### 经 VPS 出去不许去哪（X17）
共用 MID 身份（通用客户端）和受限 VLESS 客户端原来经 VPS 能连到 VPS 本机 127.0.0.1 上的服务、VPS 自己地址上的面板和 SSH、AWG 网段任何设备（xray 发出去的连接不经 awg0 的转发规则）。现在：
- 通用客户端打上 email `server-kit-mid-legacy`（UUID 不变，订阅不用改；多个没 email 的依次 `-2`、`-3`），统计里能看它还有没有人用：`xray api statsquery --server=unix:/run/xray/server-kit-stats.sock -pattern server-kit-mid-legacy`。
- 挡的目的地（`lib/server_kit_mid_identity.py`）：`geoip:private`，再写死私网各段（10/8、172.16/12、192.168/16、100.64/10、169.254/16、fc00::/7、fe80::/10）和回环几段（0.0.0.0/8、127/8、::、::1），加 VPS 自己的地址：网卡上 scope global、非临时的（含 10.20.0.1），加 `AWG_PUBLIC_IP` 和 `VLESS_PUBLIC_CLIENT_ADDRESS`。
- 共用 MID 身份、服务端转发身份各一条挡法，排在它们别的规则前面。受限 VLESS 客户端四段：先挡回环和 VPS 在 AWG 网段外的地址 → 它的放行 → 挡 AWG 网段加上面整份 → 其余（带 ip `0.0.0.0/0`、`::/0`，按名字连的解析成 IP 再比）走它自己的直连出站。
- vless-public 不开嗅探：routeOnly 下 Host、SNI 写别的域名能让路由按它比、拨号按原名连，绕过挡法；规则也不按域名、协议匹配。
- 以后有 `dialer-proxy: MID`、服务器在私网的链式节点，要在这些挡法前单独放行（拨号那一层也要单开放行出站和号，见 X20）。
- 谁写：`moonsage-server xray install` 写通用入口的路由挡法；`relay-refresh` 写共用 MID、每台的 MID 和转发身份，关闭嗅探；VLESS 的 `apply` 和 `refresh-domains` 更新受限 VLESS。公网 IP 变了的订阅刷新、恢复和回滚备份以后，manager 自动运行 `relay-refresh` 和 `refresh-domains`。
- 路由层挡不住的三种，交给下面「拨号那一刻挡（X20）」：
  - 同一个域名，路由那次和拨号那次解析不一样（DNS 来回换答案）；
  - UDP 一个会话按第一个包定路由，先发公网、后发本机和私网的包过得去；
  - 路由时解析失败的名字一条规则都不中，落到第一个出站 `direct`。
- IPv6 临时地址（会轮换）不收进路由层 VPS 自己的地址；生产没开（`use_tempaddr` 是 0，主线 11-19 核）。拨号那一层用 `fib daddr type local` 挡网卡上的任何地址（含临时地址）；不在网卡上的公网地址（NAT 后、`AWG_PUBLIC_IP`）照路由层挡法里列的收进拒绝集合，公网 IP 换了以后跟着 relay-refresh 换（见下）。

### 拨号那一刻挡（X20）
xray 的 freedom 出站拨号时，内核按 sockopt mark 用主机 nft 再挡一遍。实现在 `lib/xray_dial_guard.py`，方案和实测见 `docs/实测/x20e-gcp-结果.txt`、`docs/实测/x20-gcp-结果.txt`。
- **打 mark**：
  - 每个 freedom 出站都打「挡私网」的 `0x5a200001`，包括 `direct`、受限 VLESS 的公网出站 `server-kit-vless-<名字>`、手写的；
  - 受限 VLESS 的放行出站 `server-kit-vless-allow:<名字>` 各打一个号，从 `0x5a201000` 起按 tag 排序编；
  - socks（转发出口、出口 DNS worker）、blackhole、统计口不打，它们要连私网里的出口；
  - VLESS 安装、`relay-refresh`、`apply` 和 `refresh-domains` 都在写配置前打 mark。恢复备份时 manager 会重新渲染。
- **nft 表** `inet server_kit_xray_guard`，挂 output，全从 `/usr/local/etc/xray/config.json` 推出来（`python3 lib/xray_dial_guard.py render` 能打印）：
  - 挡私网的号：挡网卡上的任何地址（`fib daddr type local`）；私网、回环、组播、保留、NAT64 各段（补齐到 geoip:private 那份，合并去重）；加配置里挡法规则已经列出的 VPS 自己的地址（指向黑洞、带 `geoip:private` 的规则，也就是路由层那份，含不在网卡上的公网地址）。其余放；
  - 放行出站的号：只放它的路由规则点名的（地址、协议、端口），其余拒；某条写不成 nft（端口写错）就跳过那一条、记审计，整张表照装；
  - TCP 用 reset 拒绝，别的协议丢弃；不认 ct state，装表当场管已经建立的连接。
- **谁装**：用下面的 `dial-guard enable` 启用独立拨号挡法。xray 单元的 drop-in `/etc/systemd/system/xray.service.d/50-server-kit-dial-guard.conf` 在服务启动前按现有配置重装表，表注释记录配置的 sha256。
  - 开关在 `/etc/server-kit/xray-dial-guard.json`，关着时 `load` 删表。开关不进备份：恢复备份带不回它，开关和 drop-in 不会被恢复弄得对不上。
  - `load` 和关（含自动退回）共用开关旁边的一把锁 `.xray-dial-guard.lock`：不然 load 读到开着、关整个跑完、load 的 nft 才落下，表就留着。等 20 秒拿不到就照做，不挡 xray 启动。
  - 装表失败一律放开：删表、写进面板审计（`xray-dial-guard` / `load` / `failed`）、xray 的日志（journalctl -u xray）里也有，xray 照起，只剩路由层那道。
  - 表装上了但挡法不全的也一样响：有 freedom 没打 mark、单元打不上 mark、有 dns / loopback / wireguard 这种按目标拨号却不打 mark 的出站、有放行规则跳过了，记审计 `xray-dial-guard` / `load_degraded` / `<问题名>`，写进 xray 的日志。
  - `systemctl edit xray` 生成的 `override.conf` 排在 `50-` 后面，里面要是写了 `ExecStartPre=`（清空），会把我们那条也清掉：`status` 报 `dropin_not_effective`。
- **命令**（`moonsage-server xray dial-guard …`）：
  - `enable`：单元打不上 mark（非 root 要 ambient 和 bounding set 都有 `CAP_NET_ADMIN`，root 要 bounding set 里有）、读不出单元、配置里有没打 mark 的 freedom（先跑 `relay-refresh` 和 `refresh-domains`）、current 里没这个文件，都不开。开的顺序：先停旧的定时器和退回服务、挂好 600 秒自动退回（`server-kit-xray-dial-guard-rollback.timer`，跑的是 `/opt/server-kit/current/debian_vless_manager.sh dial-guard disable --automatic`，失败 10 秒后重试），再写开关、装 drop-in 和表，不重启 xray。写开关以后任何一步出错（含超时、SSH 断线的 SIGHUP、SIGTERM）都退回到关着，审计记 `enable` / `failed` 和 `enable_rollback` / `success|failed`，退回没做完时给手工命令；被 SIGKILL 杀掉也有已经挂好的定时器兜底。开着再开照样成、重挂自动退回（真 systemd 上没跑过，生产要重开就先 `disable`）。在会断的 SSH 里别裸跑：用 tmux 或 `systemd-run --wait --pipe`，开完用 `systemctl list-timers` 看定时器挂上了；断线后先跑 `status`。
  - `confirm`：撤自动退回。挡法关着、退回服务正在跑（activating、active）、或者自动退回恰好先跑完了，都拒绝、不记成功。
  - `disable`：停定时器和退回服务，关开关、删 drop-in、daemon-reload、最后删表（drop-in 没了、reload 过，再没有 load 会把表装回来）。不重启 xray，连接不断、当场生效。
  - 脚本用不了时手工，顺序照代码：`systemctl stop server-kit-xray-dial-guard-rollback.timer server-kit-xray-dial-guard-rollback.service`；开关写成 `{"schema_version": 1, "enabled": false}`；`rm /etc/systemd/system/xray.service.d/50-server-kit-dial-guard.conf && systemctl daemon-reload`；`nft delete table inet server_kit_xray_guard`。
  - `status [--json]`：开关、表在不在、是不是照现配置装的；xray 单元的用户、capability（mark 打不打得上）、加载了没有、要不要 daemon-reload；drop-in 在不在、指的帮手在不在、合并视图里有没有我们那条；没打 mark 的 freedom、不打 mark 的拨号出站、跳过的放行规则。开着时缺 drop-in、关着时 drop-in 或表还在，也报。有问题时退出码 1。
- **打不上 mark**（单元没有 `CAP_NET_ADMIN`）时，xray 只记一条 Info「failed to set SO_MARK」，照样不带 mark 拨出去：挡法悄悄失效，但不断代理。装配置时会警告，`status` 报 `no_capability`。`Xray-install` 升级会重写 `xray.service`，新版单元是 `User=xray`，仍带 `CAP_NET_ADMIN`；它只删自己的 `10-donot_touch_*` drop-in。**升级 xray 以后跑一次 `moonsage-server xray dial-guard status`**：看单元的用户、capability（mark 打不打得上），以及表是不是照现配置装的。
- **退回旧代码**：先 `dial-guard disable`。旧渲染器留着 `direct` 上的 mark，没有表时 mark 不起作用，不用清。
- **开着挡法以后的发布**：xray 每带新配置重启一次，nft 规则集就跟着变（表注释记配置的 sha256）。所以凡是让 xray 换配置重启的步骤（relay-refresh、refresh-domains、apply 等），都放在发布封装 confirm 以后。封装回滚恢复规则集快照后，表会退到旧配置那份，`status` 报 `table_stale`，`systemctl restart xray` 对齐。
- 运行文件清单（ops 的 ALLOWED_RUNTIME）要有 `xray_dial_guard.py`、`server_kit_audit.py`、`server_kit_mid_identity.py`：缺一个，load 在 import 时就退出，drop-in 的 `-` 前缀把错误吞掉，xray 照起，不删旧表、也不记审计。
- UDP 会话里有包被挡时，xray 会用新源端口重建会话，并把发往私网的那份载荷改发到会话第一个目的地（公网）。被挡的包一个也没出去，正常流量碰不到这件事。
- 仍然有的缝（不改）：freedom 上别人写的 mark 会被盖成我们的；受限 VLESS 一个 UDP 会话里混着发公网和放行目标时，第一个包定了进哪个出站，后发的另一类会被挡（以前过得去）。

### 指定直连、拦截与 DNS

`直连、拦截与 DNS → 添加 / 编辑 / 移除 → 预览并保存`

- 直连：选择 **域名**（可勾选“包含子域名”）或 **IP / 网段**。单个 IP 自动按单地址匹配；DNS 可另行指定。
- 拦截：同样按 **域名** 或 **IP / 网段** 填，订阅里生成 `REJECT` 规则，排在模板的广告拦截段之后、指定直连之前，所以拦截优先于直连；同一目标不能既直连又拦截。用来拦某个程序的遥测、上报地址，不写进仓库模板。和节点入口、资源下载、强制解析域名重叠，或网段盖住内网通道、保留 DNS 的，一律拒收，免得设备把自己拦断。只按域名、地址拦，拦不了同一域名下的某条路径。
- DNS 路径：**走出口**（跟随 PROXY） / **走 VPS（MID）**（VPS 直出） / **本机直连**（不走代理）。只改变 DNS，不改变网站流量；后两项是统一出口的例外。
- 出口 / VPS 仅支持公网 IP 的 HTTPS DoH；直连也支持数字 IP。禁止解析自身、共用 DNS IP 却指定不同路径，以及覆盖入口、资源下载和内网保护规则。
- 保存成功后刷新客户端订阅。仅作用于生成的 Clash/Stash 订阅，不修改 Xray 服务端强制 DNS，也不接管浏览器自带 DoH。

规则以 `600` 权限保存在 `/etc/server-kit/subscription-rules.json`。没有拦截规则时文件里不写 `reject_rules` 键，加拦截规则之前的旧版本照样读得了；存过拦截规则再退回旧版本，旧版本会拒绝发布，先在面板删光拦截规则再退。同机重新克隆、升级或换版本目录都保留它；文件损坏时拒绝发布，不会降级为空规则。配置备份会加密包含此文件，换机需恢复备份，单独克隆 Git 不能恢复私有规则。

没有私有文件时，默认不预置站点分流规则；在面板保存自定义规则或应用预设后写入私有文件并生效，显式清空后不会重新注入旧规则。两人同时编辑时，旧页面保存会被拒绝，防止覆盖较新的配置。

规则更新会重新发布订阅并短暂重启订阅下载服务，不重启 AWG、SSH、Xray 或出口 DNS；发布失败恢复原规则和订阅。兼容投影遵循 [Stash 官方 DNS 规则说明](https://stash.wiki/features/dns-server)。

若提示“恢复未完成”，请先核验 `/var/lib/secure-file-service/.clash-rules-recovery-*/transaction.json` 及其中的快照；不要直接删除恢复目录或重复发布。断电、强制终止等未确认状态会阻止继续覆盖。

每个 AWG/VLESS 节点可在“内网节点 → 配置”独立启用订阅纯净模式。普通订阅把 `MID` 分组排在所有机场分组之前；纯净订阅会完整移除机场 Provider 和机场分组，并从 `PROXY` 隐藏 `MID` 及其链式出口，但保留 `MID` 分组用于查看 443 入口的延迟。该开关只刷新订阅，不重启 AWG 或 Xray，也不改变节点权限；默认关闭以兼容已有节点。

客户端支持 VLESS REALITY、但不支持 `dialer-proxy` 时，可在现有 443 入站启用服务端 VLESS 转发。每个“订阅 × 出口”组合拥有独立 UUID，并生成 ASCII 节点名 `SERVER.RELAY.VLESS.<出口名标识>.443`，由该出口自己的策略组引用；AWG 和 VLESS 订阅均按节点的出口选择发布，未指定时使用默认出口。`PROXY` 优先列出这些出口组，不再生成额外的 DNS 中转组。VPS 按身份把流量固定路由到对应 SOCKS5 出口，私网目标会在 VPS 上拒绝。普通境外 DNS 跟随当前 `PROXY`，国内和直连 DNS 使用国内 IP DoH；节点启动解析及机场分组的客户端兼容策略见 [Stash 3.4.1 说明](stash-3.4.md)，不要将业务 DNS 与节点入口解析混为一谈。现代 Stash VLESS 订阅的空机场组使用 `REJECT`，不会静默回退直连；AWG 与旧兼容投影按各自策略生成。所有订阅均把 `PROXY` 放在策略组第一项，降低误选内部组的概率。该模式不增加公网端口：

```bash
moonsage-server xray relay-vless-enable
```

若曾启用旧版 Shadowsocks 救援入口，可用 `moonsage-server xray relay-shadowsocks-disable` 同时删除 Xray 入站、订阅节点及其 TCP/UDP 防火墙规则。

订阅和规则资源固定经 `MID` 从 VPS 下载，不再依赖首选出口；`MID` 只有 443 一个入口（2026-10 起没有 2053 救援口，见 [ADR 0009](adr/0009-public-frontdoor.md)）。资源域名的 DNS 同经 VPS（`1.1.1.1#MID`），普通业务 DNS 仍跟随 `PROXY`，国内直连不变。旧 Stash 使用域名/IP 路由实现同一路径；无受管出口及纯净订阅也适用。规则按资源域名生效，不仅限于下载动作。资源域名已有不同的自定义 DNS/路由时会拒绝发布，不覆盖用户配置。VPS 若被资源供应商拒绝，仍可能下载失败，不会自动绕到其他出口。

## 出口一致 DNS

启用 VLESS 服务端转发后，所有受管 SOCKS5 出口自动强制使用出口一致 DNS：新增自动创建进程，删除只停用并清理对应进程。机场订阅内的节点不是这里的受管出口。需要支持出站 `targetStrategy: ForceIPv4` 的 Xray（已验证 26.3.27）。

```bash
# 已启用 VLESS 转发时，可手动同步全部出口；不再按 ID 开关。
moonsage-server xray relay-dns
moonsage-server files refresh-clash
```

以 root-only `/etc/server-kit/clash-inputs.json` 的当前出口目录为准；`server-relay.json` 的旧字段 `dns_consistent_exit_ids` 不再决定哪些出口开启。每个出口运行独立 Xray 实例，使用独立 DNS 缓存和固定上游。

```text
客户端 → VPS 主 Xray → 对应出口的本机 worker → 同一个 SOCKS5 出口
                            ├─ DoH 查询域名 → 获得 IPv4
                            └─ 用 IPv4 访问网站
```

worker 仅监听 `127.0.0.1`，使用独立认证。DoH 分支只允许 `1.0.0.1` / `8.8.8.8` 的 TCP 443，使用不解析目标域名的原始 SOCKS 出站；只把解析出的 IPv4 交给供应商。网关域名由系统 DNS 启动解析，不指向主 Xray、worker 自身或本机 DNS。DoH 失败即失败，不回退到供应商 DNS 或 VPS 直连；私网目标被拒绝。

代码：worker 的端点和配置在 `lib/server_kit_relay_dns.py`（读 `server-relay.json` 和出口目录走 `lib/server_kit_relay_config.py`），主 Xray 把出站指到 worker 在 `lib/server_kit_relay.py` 的 `render_xray`，worker 的起停事务在 `lib/server_kit_exit_dns.py`。

同步先校验并启动 worker，再切换主 Xray；失败恢复旧配置。worker 使用 `server-kit-exit-dns@<ID>.service`，配置在 `/etc/server-kit/exit-dns/`，随开机启动并自动重启；主路由切换成功后才清理已删除出口。不会修改 AWG、SSH、国内直连域名策略或默认路由；主 Xray 切换可能短暂重建公网代理连接。

刷新订阅后，所有受管 `EXIT.*` 都改用对应 VLESS 服务端入口；旧 Stash 和纯净订阅使用服务端转发组，不再发布供应商 SOCKS 凭据。客户端须更新订阅：已导入的旧直连 SOCKS 节点不会自动受保护。国内直连 DNS、代理入口直连解析和内网规则保持不变；DNS 服务商的 GeoIP 标注及供应商的目标网站限制不受本模式控制。


## 选择服务端部署层级

- **纯内网**。安装 AWG 后运行 `moonsage-server files install-profile`。有稳定域名时使用 HTTPS，无域名时创建离线档案发布配置。部署完用防火墙候选规则检查现有 SSH 和 AWG 入口。
- **单机代理**。启用 VLESS REALITY 后安装 Clash 订阅，机场链接和独立出口可留空。发布方式沿用可信 HTTPS。域名方式沿用原档案令牌和端口，加代理后设备刷新档案即可获得订阅。
- **多跳进阶**。在代理资源页按需添加机场或独立出口。通用规则页可选择国内跨境或国际通用预设，并自定义档案 DoH、Clash DNS、站点分流和 P2P STUN。Cloudflare DDNS 使用目标域名、Zone ID 和限定区域的 DNS 编辑令牌，更新唯一同名的仅 DNS A 记录。

HTTPS 文件服务默认 TCP 8444，端口避开 80、443 和 32117。域名和公网 IP 发布在签发及实际续期时都需要外部 TCP 80 可达。公网 IP 证书使用 Let's Encrypt 的 `shortlived` 档，有效期约 160 小时。用 `moonsage-server files info-clash` 查看证书到期时间和上次续期结果。公网 IP 发布的机器退机或换地址前，应先在各设备的 Clash 客户端删除这条订阅。

离线配对时，在新设备运行 `moonsage enroll --offline`。在管理面板批准，或从自己的服务器 SSH 会话运行 `moonsage-server approve --yes` 并从标准输入交登记码。把管理员下载的档案交给新设备，在 30 分钟内运行 `moonsage enroll --profile <档案文件>` 并完成首次握手。导入成功后删除中转档案。设备收到档案更新提示时重新下载并导入。

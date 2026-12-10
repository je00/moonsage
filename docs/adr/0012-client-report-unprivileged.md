# 上报口降权：投影服务写文件，上报口以专用用户只读

2026-11-17，X7。合进 main 是 503e865，同一天 12:36 UTC 上线生产。

## 背景

线路上报口（9081，设计 7.2、7.5、7.6）对全部 AWG 设备开着。Z10 独立审查（主线 11-17）发现它以 root 跑，连得上管理代理的套接字 `/run/server-kit/manager.sock`。管理代理只按 uid 授权，uid 0 能做全部动作，所以上报口一旦被攻破，就能：
- 走变更任务改权限、加节点、开端口；
- 读订阅链接；
- 读 root 600 的任务密钥。

Z10 自己只用了 `host.read`、`network.telemetry` 两个只读动作，但这只是上报口自己守着。

## 决策

（方案页里定的，主线 11-17；方案页合并后删了，决定记在这里。）

- **投影服务** `server-kit-client-facts.service`（`lib/server_kit_client_peers.py publish`）：
  - 它是 root，为的是读 root 600 的 `peers.tsv`、`home-lan.json`，和连管理代理的套接字。
  - 除此之外：零能力、`PrivateNetwork`、只许 AF_UNIX、文件系统只读、看不见上报口的状态目录。
  - 它只写 `/run/server-kit-client-facts/`：目录 root:server-kit-client-report 0750，文件 0640。属组跟着目录走，不靠写的人，也不靠 umask。
  - 不放进管理代理：代理是 socket 激活的，重启后没人开面板就没有文件；代理又是单线程。
  - 不用定时器：每几秒起一次 python，每次 0.4 秒。
- **投影文件只放三样**：登记（地址 → 节点名）、家里网络三项（名字、网关、MAC）、每台登记节点的 7.5 设备视图。不放公钥、PSK、端点，单测钉住。格式、原子写、过期规则都在 `lib/server_kit_client_facts.py`。
  - Z13a（11-18）加了第四样：直连名单（设计 7.7），带名单里对端的 AWG 公钥。公钥只许在这一节，别的几节照旧不放；PSK、端点哪都不放。单测改成照这个钉。
- **上报口**以专用系统用户 `server-kit-client-report` 跑，只读投影文件：
  - 不读 `/etc`，不 import `control_plane`、`dashboard`、投影服务。
  - 单元收紧：
    - `InaccessiblePaths` 盖住 `/run/server-kit`、`/var/lib/server-kit-agent`、`/etc/amneziawg`、`/etc/amnezia`、`/etc/server-kit`、`/etc/server-kit-web`；
    - 只给 AF_INET、AF_INET6；
    - `ProtectProc=invisible`、`ProcSubset=pid`。
  - 原文是给专用用户读 `/etc` 下那两份文件。没这么做，原因有三：两个目录都是 0700，每次更新都会压回去；`/etc/amneziawg` 里有私钥；改写者多，10-23 就在这上面吃过亏。
- **节奏和过期**：
  - 登记、家里网络每 2 秒读一次，在线每 3 秒取一次，概览每 10 秒取一次。
  - 取失败时沿用上次的：概览最多 60 秒，在线最多 15 秒。
  - 登记 30 秒没刷新，上报口三条路由都回 `503 registry`。
  - 视图 90 秒没重算回 `503 agent`。这条线放宽到 90 秒，是因为代理卡住时，投影服务一轮要等满概览 20 秒、在线 5 秒两次超时。
  - 认身份和取概览分两条线：管理代理挂了，上报照收。
- **root 读上报口写的文件**（`reports.json`、`home-gateways.json`）一律经 `read_report_state`：
  - 不跟符号链接，不等 FIFO，只读普通文件；
  - 硬链接数要是 1，属主要是专用用户。
  - 降权后那个目录归专用用户。不防的话，放一个 FIFO 就能卡死单线程的代理。
- **7.5 的对外合同一字不改**。改了两处行为：面板改了权限，设备视图约 10 秒后更新（原来 5 秒）；VLESS 冷采样等 2.2 秒那段删了。
- **`server-kit update` 失败退回旧代码时**，unit 也一起换回更新前的。上报口按旧 unit 起不来要报出来。

## 取舍

- 投影文件里有整张授权图：名字、地址、端口、域名、在线。上报口被攻破的话看得到这些。比起原来 root 能做的，少得多。
- 管理代理是单线程：它卡住时，投影服务的请求排在后面，视图在沿用期内照给。
- 回滚时代码和单元必须一起还原：
  - 只还原单元：旧单元的 `--peers` 让新代码起不来，每 3 秒重启一次。
  - 只回代码：两个服务的 `ConditionPathExists` 不满足，不起。
- `server-kit` 因为回滚要连 unit 一起换回，到了 809 行，登进了架构基线。把 unit 的渲染、备份、换回、起上报口这块拆成单独文件，记作「看走向」的候选（规划「不排进块的」）。

## 验过的、没验的

- 虚拟机实测：一次性 Lima Debian 13（systemd 257、arm64），最后一遍 45 项全过。脚本没留在树里，取的命令是 `git show 7d898d6:docs/方案/x7-vm实测.sh`。
  - 走了升级路径和升级失败回滚。
  - 边界：nsenter 进上报口的命名空间、用它的 uid 去够，每条否定都配了一条对照。
  - 停住、卡住管理代理，停掉投影服务，两种启动先后，回滚到旧代码。
  - 写这类脚本的几个坑记在项目记忆 moonsage-local-testing。
- 生产（主线 11-17 核）：
  - 上报口由专用用户跑，CapEff 全 0；投影目录 750、文件 640。
  - 从上报口的命名空间和身份去够 manager.sock、`/etc/amneziawg`、`/etc/server-kit`、`/etc/amnezia`、`/var/lib/server-kit-agent`，全都 PermissionError。
  - 客户端设备取设备视图回 200；订阅、nft、监听、审计、面板遥测正常。
- 没验的：
  - 测试机没上。`docs/client/实测/z10.py` 改了没跑，测试机要先照 7d898d6 的仓库外动作装好用户和两份单元。
  - `docs/client/实测/z11b.sh` 改了没重跑。
  - 在线状态、VLESS 没在真 AWG 上过，虚拟机里用的是网桥；虚拟机是 arm64，生产是 amd64。

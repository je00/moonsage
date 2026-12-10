# 删掉普通文件下载服务

2026-11-16，Y1。

## 背景

moonsage 只管内网连接。普通文件下载服务（`secure-file-service`，TCP 8443，配置 `/etc/secure-file-service/config.json`，载荷 `/var/lib/secure-file-service/shared-file.yaml`）和面板上的「文件资源」页是早期顺手做的，线上只挂过一张测试截图，没人用。它挂在这里的代价不小：一条从网页到 root 的上传链（网页暂存目录、root 暂存目录、任务引擎的暂存清理）、前门里“先问订阅、再问文件服务”的兜底、稳定公网入口事务里多备份一份配置、证书续期钩子多重启一个服务，还有在它上面长出来、已被收发器（ADR 0007）取代的短信验证码接收口 `sms-hook`。

## 决策

整块删掉，不留兼容、不留旧入口：

- **面板**：「文件资源」页（`/files/`）、导航入口、部署向导里的“普通文件发布”、端口维护的“普通文件端口”、服务列表里的“普通文件”；网页没有任何文件上传了，`SERVER_KIT_UPLOAD_DIR`、`SERVER_KIT_MAX_UPLOAD_BYTES` 和 `uploads.js` 一起删，请求体上限改成固定 2 MiB。
- **管理代理和管理脚本**：`file.*` 动作、`deployment.file.install`、`service.reveal` 的文件链接和二维码、`server-kit-manager.sh file …`、`deploy file`、`reveal file`、上传暂存（`/var/lib/server-kit-web/uploads`、`/var/lib/server-kit-staging`）、服务登记里的 `file`。`secure-file-service.service` 挪进 `RETIRED_UNITS`，主机上还留着它的 unit 文件时总览会提示可以删。
- **`debian_file_manager.sh`**：不带 `-clash` 的 `install/start/stop/restart/status/info/link/rotate`、`qr`（改名 `qr-clash`，只出 Clash 订阅二维码）、`sms-hook`；内嵌 `server.py` 里的短信钩子和没有 `downloads` 列表的单文件旧配置格式。
- **前门**：订阅那条 location 后端说没有这个令牌就直接回统一的 404，不再转问文件服务（`@server_kit_frontdoor_files_*` 删掉）。
- **端口事实**：不再登记 `file-service` 监听；8443 上要是还有旧进程在听，只算未登记的监听，按清单重建主防火墙时不放行。

## 保留什么，为什么

- **Clash 订阅服务**（`secure-clash-service`）和它的全部命令：内网连接靠它分发订阅。
- **两个服务共用的东西都留**：内嵌 `server.py`（Clash 服务跑的就是它，下载、Range、令牌逻辑不动）、证书签发与续期（`secure-file-cert-renew` 定时器、续期钩子）、`secure-file` 用户和组、`/etc/secure-file-service` 目录（Clash 配置、`server.crt`、`server.key`、`certificate-ip` 都在里面）、备份里的 `/etc/secure-file-service` 源。
- **名字不改**：`debian_file_manager.sh`（线上续期单元的 ExecStart 写死了这个路径）、`/etc/secure-file-service` 等目录、续期钩子文件 `/etc/letsencrypt/renewal-hooks/deploy/secure-file-service`（改名会多出一个没人管的旧钩子）。钩子现在只重启 `secure-clash-service`。
- **消息收发器**：推送地址的主机名改从 Clash 配置（`clash-config.json`）读同名字段 `server_address`；证书照旧只读复用 `/etc/secure-file-service` 里那张，systemd 单元的 `ReadOnlyPaths` 不变。

历史任务（`file.add`、`file.delete`、`deployment.file.install`）留在任务库里照常可看，只是不再给“返回来源页”的入口。

## 线上要做的清理

代码上线后手工做一次（root）：

0. 先确认 `/etc/secure-file-service/config.json` 里没有 `sms_hook`（线上 2026-11-16 核过：没开，盒子也已退役）：停掉文件服务，这个口就一起没了。
1. `systemctl disable --now secure-file-service.service`，删 `/etc/systemd/system/secure-file-service.service`，`systemctl daemon-reload`、`systemctl reset-failed secure-file-service.service`。
2. 删 `/etc/secure-file-service/config.json`、`/var/lib/secure-file-service/shared-file.yaml`；有的话一并删 `/etc/secure-file-service/sms-hook-urls.txt` 和 root 暂存 `/var/lib/server-kit-staging`。网页上传暂存 `/var/lib/server-kit-web/uploads` 要等新版的管理代理单元装上以后再删：先 `systemctl cat server-kit-agent.service` 看 `ReadWritePaths` 里已经没有这条路径（旧单元列着它，目录没了代理就起不来）。**别删** `/etc/secure-file-service` 目录本身和里面的 Clash 配置、证书。
3. 重新生成前门 nginx 配置（前门启用了才需要）：`echo '{"actor":"root"}' | SERVER_KIT_NETWORK_WRITES=1 server-kit-manager.sh network frontdoor apply --json`。
4. 端口集合：`debian_security_manager.sh refresh-ports --quiet` 刷新端口清单（`/etc/server-kit/ports.json`），再按清单重建主防火墙：`debian_firewall_manager.sh apply --yes`，从另一条独立连接确认 SSH、AWG 正常后 `debian_firewall_manager.sh confirm --yes`（不行就 `rollback`）。之后 `public_tcp_ports` 里不应再有 8443（已开“只走前门”的主机上它本来就不放行）。`debian_firewall_manager.sh list-ports` 里若有手工开过的 TCP 8443 自定义端口，一并关掉。注意 8443 也可能是别的东西（AWG 备用入口的 UDP 8443、wstunnel 的默认端口），只关属于文件服务的那条 TCP。
5. `server.py` 不重装：线上那份带着短信钩子的旧版本只服务 Clash，照样能跑；等下次 `install-clash`（或 `upgrade-runtime`）时自然换成新版本。

部署时别赶上稳定公网入口事务的 5 分钟回滚窗口：旧事务的备份清单里记着文件服务配置，新代码核对不上。

## 回滚

代码回到上一版不用改配置，但旧版收发器的推送地址主机名读的是已删的 `config.json`：回滚前先把备份的 `config.json` 放回 `/etc/secure-file-service/`（640 root:secure-file），否则面板复制出的入口地址主机名是空的。要连文件服务一起恢复，再放回单元和载荷，`systemctl enable --now secure-file-service` 后 `network frontdoor apply`。

# 节点实时状态 / Live node telemetry

在 **内网节点 → 列表 / 节点连接** 查看。无需配置。

| 显示 | 含义 |
|---|---|
| ↑ / ↓ | 节点发往 VPS / 从 VPS 接收，不区分内外网用途 |
| B/s | 每秒字节；K、M、G 按 1024 进位，不是 bit/s |
| 有流量 | 两次采样间计数增加，不等于在线探测 |
| 近期握手 | 最近 180 秒有 AWG 握手，不保证此刻连通 |
| 采样中 / 重新采样 | 尚无有效速率；不以 0 代替缺失数据 |
| 数据已过期 | 超过 8 秒没有新样本，隐藏旧速率 |
| 未开启统计 / 未知 | 未启用统计或读取失败，显示 —，不伪装成 0 |
| 经 TCP | AWG 节点：VPS 看到它的对端是本机回环地址，即经 443 前门的 wstunnel（TCP）连进来，没直接走 UDP。只在节点在线、数据新鲜时显示；VPS 看不出来时，用 MoonSage 客户端 3 分钟内报的线路 |
| 客户端 … · N 秒前上报 | 装了 MoonSage 客户端的 AWG 节点：它自己报的版本、24 小时切换次数、上次切换的时间和原因（原样显示），平台和探测往返在提示里。客户端每分钟、每次切换后报一次；超过 3 分钟没新的，这一行变灰、标「已停」 |

- 可见页面每 2 秒刷新；后台页面暂停，失败时逐步退避。
- 数据新旧按 VPS 提供的样本年龄和浏览器经过时间判断，不受手机或电脑时钟偏差影响。
- AWG 由管理代理共享采样，只读计数，不执行连通性探测。「经 TCP」由对端地址推出，地址本身不离开采样模块。
- VLESS 汇总该节点的内网身份与专属出口身份，只读 VPS 本地 Unix socket；不开放统计端口，不公开 UUID、凭据或原始计数。
- AWG 显示隧道字节；VLESS 显示有效数据字节，不含全部协议开销。AWG 隧道外另开的代理连接不计入 AWG；两者不盲目相加，避免嵌套代理重复计算。
- 节点图的权限配置每 30 秒刷新；切换已查看节点复用短期缓存，手动刷新立即重读。
- 首次采样、计数回退、接口或节点身份变化、超过 10 秒断档，先重建基线。
- Xray 重启或参与统计的出口身份变化也会重新采样。首次启用 VLESS 统计需要重启 Xray，日常刷新只读、不重启服务。
- VPS 中心不显示不完整的合计；权限线与节点状态独立，状态不改变授权。

## English

Open **内网节点** (Nodes), in list or graph view. No setup is needed.

- **↑ upload / ↓ download:** node → VPS / VPS → node; bytes/s, not bits/s, for both private and Internet traffic.
- Visible pages refresh every **2 seconds**. Hidden pages pause. Samples older than **8 seconds** show no rate.
- Freshness uses server-reported sample age and elapsed time, not your device's clock.
- AWG uses shared, read-only counter samples. A recent handshake is not a live connectivity check.
- **经 TCP (via TCP)** marks an online AWG node whose endpoint, as seen by the VPS, is loopback: it comes in through wstunnel behind the 443 front door instead of plain UDP. Endpoint addresses never leave the sampler. When the VPS cannot tell, the path from a MoonSage client report less than 3 minutes old is used.
- **客户端 … (client line):** AWG nodes running the MoonSage client show its own report: version, switches in the last 24 hours, and the last switch time and reason (shown as sent). Platform and probe round trip are in the tooltip. Clients report every minute and right after each switch; after 3 minutes without a new report the line dims and says 已停 (stopped). Report age uses the VPS clock.
- VLESS combines the node's private-access and dedicated-exit identities through a local Unix socket, with no statistics TCP port. UUIDs and raw counters never reach the browser.
- AWG counts tunnel bytes; VLESS counts payload bytes. Separate proxy connections outside AWG are not part of its tunnel rate. The two are not blindly added, avoiding nested-proxy double counting.
- Missing or reset samples show **—**, not a false zero. Xray restarts and changed counter identities rebuild the baseline. Initial statistics setup restarts Xray; polling never does.
- Graph permissions refresh every **30 seconds**. Manual refresh bypasses the browser cache. Status never changes access rules.

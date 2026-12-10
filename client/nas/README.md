# MoonSage Docker Compose NAS

在有 Docker Engine、Compose 和 `/dev/net/tun` 的 Linux NAS（amd64 或 arm64）上，用仓库里的 Compose 文件从零配对。镜像在容器内运行 MoonSage 的内嵌 AWG 驱动，所需能力为 `NET_ADMIN`、`NET_RAW`，设备为 `/dev/net/tun`。

## 构建并配对

从仓库进入 `client/nas`，在本目录新建 `.env`，填写设备名和面板给出的配对地址。可用域名或公网 IPv4，端口非 443 时附上端口。

```dotenv
MOONSAGE_NAME=my-nas
MOONSAGE_FRONT=front.example.com:443
```

```sh
docker compose up -d --build
docker compose exec moonsage moonsage enroll
```

把终端上的登记码贴到自己的管理面板批准。批准后检查线路与直连。

```sh
docker compose exec moonsage moonsage status
docker compose exec moonsage moonsage doctor
```

配置、设备钥匙和配对状态保存在 `./data/etc`、`./data/awg`、`./data/state`。让 Docker 创建这三个目录，或预先在宿主机建好并设为 `root:root`（`chown 0:0`）。重建容器时保留这三个目录即可继续使用同一设备。容器默认用 UTC，可在 Compose 的 `environment` 下设 `TZ`。

## 网络

默认的 host 网络让 MoonSage 使用 NAS 的网卡和路由。一个网络空间运行一个 MoonSage 实例。其他已配对的设备可通过内网地址访问 NAS 提供的服务。内网域名只写进容器自己的 `/etc/hosts`，宿主机上的程序使用内网地址。

如果日志报告 `rp_filter` 生效值为 1，host 网络部署请在 NAS 上将 `net.ipv4.conf.all.rp_filter` 设为 2，再重启服务。

仅让其他容器接入时，可以去掉 MoonSage 的 `network_mode: host`。要共享隧道的服务使用 `network_mode: "service:moonsage"`。需要调整反向路径过滤时，在 MoonSage 服务的 `sysctls` 下设置 `net.ipv4.conf.all.rp_filter: "2"`。桥接网络下的跨 NAT 打洞尚未实测。没有直连路径时，经 VPS 互通。

## 卸载

停容器后，host 网络上的黑洞路由和 TUN 旁路规则仍会保留。停用 Compose 部署时按顺序清理。

```sh
docker compose stop
docker compose run --rm --entrypoint moonsage moonsage uninstall --yes
docker compose down
```

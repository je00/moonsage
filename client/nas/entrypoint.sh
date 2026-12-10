#!/bin/sh
set -eu

for dir in /etc/moonsage /var/lib/moonsage /etc/amnezia/amneziawg; do
  if [ ! -d "$dir" ] || [ -L "$dir" ] || [ "$(stat -c %u:%g "$dir")" != 0:0 ]; then
    printf '%s\n' "$dir 必须是 root:root 的目录。让 Docker 创建它，或先在宿主机上 chown 0:0。" >&2
    exit 1
  fi
  chmod 0700 "$dir"
done

if ip link show dev moonsage >/dev/null 2>&1; then
  printf '%s\n' '当前网络里已有 moonsage 网卡。请停掉同一网络里的其他 MoonSage 实例。' >&2
  exit 1
fi

if [ ! -f /var/lib/moonsage/install.json ]; then
  : "${MOONSAGE_NAME:?请设置 MOONSAGE_NAME（设备名）}" "${MOONSAGE_FRONT:?请设置 MOONSAGE_FRONT（配对地址）}"
  moonsage enroll --container --name "$MOONSAGE_NAME" --front "$MOONSAGE_FRONT" --no-wait
  printf '%s\n' '待登记：运行 docker compose exec moonsage moonsage enroll 查看登记码，在面板批准。'
fi
if [ ! -f /etc/moonsage/moonsaged.json ] ||
   { [ ! -f /var/lib/moonsage/enroll.json ] && [ ! -f /var/lib/moonsage/profile.json ]; }; then
  printf '%s\n' '容器登记的配置不完整。执行 docker compose run --rm --entrypoint moonsage moonsage uninstall --yes 后重新启动。' >&2
  exit 1
fi
exec moonsaged -config /etc/moonsage/moonsaged.json

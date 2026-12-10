# shellcheck shell=bash
# 换文件一律原子（98）：同目录临时文件写好、设好属主和权限、fsync，再 rename 盖上去，再 fsync 目录。
# 同时读的人只会读到整份旧的或整份新的，不会读到「不在」或半份（install 是先删再建，96 在 Lima 上测出过）。
# debian_file_manager.sh、server-kit-manager.sh 都 source 本文件；新的写配置的路也调它，别各写一份。
#
# replace_file_atomically <源> <目标> [<权限> <属主> <组>]
#   给了权限、属主、组：用 install 把源装成临时文件（和以前直接 install 到目标设的属性一样）；
#   没给：cp -a 照源文件的属主、权限（回滚拿 cp -a 存的备份时用）。
#   源文件不动，调用方原来的清理照旧。失败时目标不动、临时文件删掉，返回非零。
#   调用点常在 if ! … || 里（set -e 不起作用），所以每一步都显式查返回值；不挂 trap，免得盖掉调用方的 RETURN 清理。
replace_file_atomically() {
  local source="$1" target="$2" mode="${3:-}" owner="${4:-}" group="${5:-}"
  local directory="" temporary=""
  directory="$(dirname -- "${target}")"
  temporary="$(mktemp "${directory}/.$(basename -- "${target}").replace.XXXXXX")" || return 1
  if [[ -n "${mode}" ]]; then
    install -m "${mode}" -o "${owner}" -g "${group}" "${source}" "${temporary}" || { rm -f -- "${temporary}"; return 1; }
  else
    cp -a -- "${source}" "${temporary}" || { rm -f -- "${temporary}"; return 1; }
  fi
  sync -- "${temporary}" || { rm -f -- "${temporary}"; return 1; }
  mv -f -- "${temporary}" "${target}" || { rm -f -- "${temporary}"; return 1; }
  sync -- "${directory}" || true  # 已经换上了；目录没刷下去只差掉电那一下，不算换失败
}

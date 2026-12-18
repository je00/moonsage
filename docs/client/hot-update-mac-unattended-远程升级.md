# macOS 远程升级 MoonSage

适用于已装好 `/Applications/MoonSage.app`、内网服务和特权服务的 Mac。首次装上支持交接的 App、服务和命令行时会短断一次，要有人在现场。**mac mini 的安装限制仍按 [项目规矩](../../CLAUDE.md) 执行。**

## 执行

通过 SSH 登录后，在目标 Mac 上执行下面一条命令。用安装目录的完整路径，避免把用户可改的链接当作管理员命令运行。

```sh
sudo /usr/local/libexec/moonsage/moonsage upgrade
```

默认读取 GitHub 最新正式版的 `latest.json`。也可以二选一。

- 先尝试镜像，取不到可用的新版再试 GitHub。镜像参数填 HTTPS 基地址，不含 `latest.json`、账号或查询参数。

  ```sh
  sudo /usr/local/libexec/moonsage/moonsage upgrade --mirror https://example.com/moonsage
  ```

- 使用目标 Mac 上的本地更新包。把同一次发布、对应 CPU 的 `.app.tar.gz` 和 `.app.tar.gz.sig` 放在一起。不要解包，也不要传安装用的 DMG。以下示例假设两个文件分别叫 `MoonSage.app.tar.gz` 和 `MoonSage.app.tar.gz.sig`。

  ```sh
  sudo /usr/local/libexec/moonsage/moonsage upgrade --file /var/tmp/MoonSage.app.tar.gz
  ```

命令打印「已交由 launchd 独立执行」后，SSH 断线也能继续。等结果出来再移走本地包。升级只执行这一次。

## 看结果

升级任务用内置公钥核对 minisign 文件签名和版本签名。包内版本必须和签名一致，在线下载还要和清单一致。只有高于已装版本的包才会进入切换。任务会检查隔离标记、App 签名、架构和内网组件的 `SHA256SUMS`。

任务依次检查内网服务和隧道、特权服务和代理内核，最后换 App。未变的后台组件跳过重启。后台组件切换时可能短断，失败时只换回出错的那一层。升级期间不要手动退出 App、切换登录用户、关闭断网保护或另跑安装器。

有人登录图形界面时，任务请求 App 保留内核并退出。交接超时只结束 App。换包后以该用户身份打开新版，核对续接的内核进程号。接管期间沿用内核当前配置。新版生成的配置有变化时，等升级完成后再从 App 应用，避免交接过程中重启内核。若原来没开内核，则等服务会话建立。

没人登录时只换包，特权服务照原来的运行意图管理内核，下一次登录后再打开 App。

| 退出码 | 结果 | 接下来怎么做 |
| --- | --- | --- |
| `0` | 全部成功 | 查看各层的切换或跳过记录。 |
| `1` | 升级中止 | 按日志排除权限、签名、版本或安装状态问题。前面成功的层可能已经更新。 |
| `2` | 失败层已自动换回 | 保持旧版运行。保存日志，等修复版再试。 |
| `3` | 无法确认恢复或任务结果 | 保留暂存目录和开机恢复任务。先查服务、内核和网络，安排人工处理。 |

断线重连后，用命令先前打印的目录查看 `upgrade.log` 和 `result`。忘记目录时用下面的命令找最近一次任务。

```sh
sudo ls -lt /private/var/db/io.github.je00.moonsage.upgrade/
sudo launchctl print system/io.github.je00.moonsage.upgrade
```

例如，把 `run-123` 换成本次目录名。

```sh
sudo cat /private/var/db/io.github.je00.moonsage.upgrade/run-123/upgrade.log
sudo cat /private/var/db/io.github.je00.moonsage.upgrade/run-123/result
```

## 排查

- **验签失败、版本不符或带 `com.apple.quarantine`**。重新从可信发布源获取整套更新，优先用默认命令直接下载。不要强行打开、移除标记或跳过验签。
- **提示旧 App 不适合换回**。先核对安装位置、签名和隔离标记。旧 App 不完整时安排现场修复。
- **后台组件切换失败**。查看升级日志里该组件指向的 `update.log`。内网服务的日志会写明跳过了重启、切换后健康检查通过，还是切换失败。检查两个服务是否运行，确认内网状态和断网保护。不要删除 `io.github.je00.moonsage.rollback.plist`。
- **App 没接管**。核对控制台用户有没有改变、旧 App 是否恢复、服务是否还托管原内核。不要为排查重启内核。

```sh
sudo tail -n 20 /usr/local/libexec/moonsage/.update/update.log
sudo launchctl print system/io.github.je00.moonsaged
sudo launchctl print system/io.github.je00.moonsage.service
/usr/local/libexec/moonsage/moonsage status
sudo /usr/local/libexec/moonsage/moonsage killswitch --json
```

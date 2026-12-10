# Windows 命令行版（电脑版 Z9a）

打包：`sh client/windows/package.sh <版本> <arm64|amd64> <wstunnel.exe> <wintun-0.14.1.zip> <vcruntime140.dll> [输出目录]`，在有 Go 的机器上交叉编译；
三样第三方文件用 `tools/fetch_binary.py`（`wstunnel windows-<架构>`、`wintun`、`vcruntime <架构>`）照清单下载并核对。正式包由 `release-client.yml` 按标签出。
wstunnel 从 GitHub erebe/wstunnel 11.0.0 的 `windows_<架构>` 包里取（sha256 对 `management/binaries/wstunnel-windows-<架构>.json`），
Wintun 是 wintun.net 的 0.14.1 zip（sha256 对 `wintun.json`，zip 的数和 wintun.net 首页登的一致），dll 原样带、不改不签。
vcruntime140.dll 是 wstunnel 官方包动态链接的 VC++ 运行库（干净的 Windows 没有），从 VS 2022 安装源里固定版本的运行库包取，和 VS 2022 生成工具装出来的是同一个文件
（下载地址、版本、sha256 见 `vcruntime.json`），原样放在 wstunnel.exe 旁边，不装系统组件，卸载一起删。

装：解开 zip，「以管理员身份运行」的 PowerShell 里 `powershell -ExecutionPolicy Bypass -File .\moonsage-install.ps1`。
它先 `moonsage install`（核 SHA256SUMS、放程序、两个目录设受保护的 DACL），再 `moonsage import --or-enroll`
（注册服务 MoonSage、加 WFP 规则、起服务）。装过的再跑一遍只换程序、重起服务。

卸：管理员终端里 `"%ProgramFiles%\MoonSage\service\moonsage.exe" uninstall`。跑着的程序删不掉自己：它先把自己改名挪进
`%SystemRoot%\Temp`、标成重启后删，再接着卸（跑着的程序能不能改名【待测】）。Wintun 驱动不删（别人也在用）。

位置、权限、服务配置、WFP 规则见 `docs/client/z9-client-windows-方案.md` 的 D1–D7；在虚拟机上跑过什么、没跑过什么见
`docs/client/结果.md` 的 Z9a 节。

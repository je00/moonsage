# MoonSage Windows 命令行版的安装（电脑版 Z9a）。在「以管理员身份运行」的 PowerShell 里，解开的包目录下：
#
#   powershell -ExecutionPolicy Bypass -File .\moonsage-install.ps1 [-NoSetup] [moonsage import 的参数…]
#
# 1. moonsage install：核 SHA256SUMS，把程序放进 %ProgramFiles%\MoonSage\service，数据目录 %ProgramData%\MoonSage
#    和程序目录设成只有 SYSTEM、管理员改得了（以 SYSTEM 跑的程序不放在用户可写的地方，Z9 方案 D1）；
# 2. 已经装过：只换程序、重起服务（升级），到此为止；还待登记、又找得到面板下载的那两份，就改用它们 import（接管待登记）；
# 3. 没装过：交给放好的那个 moonsage.exe import —— 把面板下载的 *-main.conf、*-backup1.conf（包旁边、下载目录里）
#    合成一份、注册服务 MoonSage、加 WFP 规则、起服务，等连上；找不到这两份配置就当新设备登记（moonsage enroll）。
#    -NoSetup 只放程序，不 import、不登记；已经装过时也不接管待登记，只换程序、重起服务。
# 订阅链接带令牌，不放在命令行上：moonsage import 会在终端里问。卸载：管理员终端里 moonsage uninstall。
# 不改 PATH（卸载要一字不差）：命令在 %ProgramFiles%\MoonSage\service\moonsage.exe。
# 文件带 UTF-8 BOM：Windows PowerShell 5.1 读没有 BOM 的脚本按本机代码页，中文会乱。
param(
    [switch]$NoSetup,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest
)
$ErrorActionPreference = 'Stop'

function Say($s) { Write-Host $s }

$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '要管理员：在「以管理员身份运行」的 PowerShell 里跑' -ForegroundColor Red
    exit 1
}
$pkg = $PSScriptRoot
$arch = (Get-Content -LiteralPath (Join-Path $pkg 'ARCH') -Raw).Trim()
$want = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'windows-arm64' } else { 'windows-amd64' }
if ($arch -ne $want) {
    Write-Host "这个包是 $arch 的，本机要 $want 的包" -ForegroundColor Red
    exit 1
}
# 位置从系统取，不读环境变量（同 moonsage.exe）
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$programData = [Environment]::GetFolderPath('CommonApplicationData')
$bin = Join-Path $programFiles 'MoonSage\service\moonsage.exe'
$manifest = Join-Path $programData 'MoonSage\state\install.json'
$installed = Test-Path -LiteralPath $manifest

Say '[1/2] 核对、放程序（moonsage install）'
& (Join-Path $pkg 'moonsage.exe') install --pkg-dir $pkg
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($installed) {
    # 待登记、包旁边或下载目录里有面板下载的那两份：改用它们（接管待登记，Z9c）；别的、带了 -NoSetup 的照旧 refresh
    if (-not $NoSetup) {
        & $bin import --pkg-dir $pkg --pending-only @Rest
        # 3：不是待登记，或没找到那两份；2：import 不认 @Rest 里的参数。都照旧 refresh（已装过时原来就不看 @Rest）
        if ($LASTEXITCODE -ne 3 -and $LASTEXITCODE -ne 2) { exit $LASTEXITCODE }
    }
    Say '[2/2] 已经装过：换了程序，重起服务（moonsage refresh）'
    & $bin refresh
    if ($LASTEXITCODE -eq 0) { Say "看现状 `"$bin`" status；诊断（管理员终端里）`"$bin`" doctor" }
    exit $LASTEXITCODE
}
if ($NoSetup) {
    Say "[2/2] 只放了程序（-NoSetup）。接着：管理员终端里 `"$bin`" enroll，或 import"
    exit 0
}
Say '[2/2] 合成配置、装服务（moonsage import；找不到面板下载的配置就当新设备登记，moonsage enroll）'
& $bin import --pkg-dir $pkg --or-enroll @Rest
exit $LASTEXITCODE

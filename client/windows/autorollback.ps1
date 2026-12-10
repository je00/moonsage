# MoonSage Windows 换装时的自动退回（Z9e 方案 E4 第 4 条第 6 步，审查 M4、第二轮中 2；独立审查第一轮中 1、中 2、低 1–3、低 5）。
# 运维在「以管理员身份运行」的 PowerShell 里用：
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File autorollback.ps1 arm -Conf <AmneziaWG 加密配置> [-Minutes 60]
#       挂一个一次性计划任务「MoonSage-AutoRollback」：以 SYSTEM 跑，Minutes 分钟以后触发，错过了（中间关机、重启）就尽快补跑。
#       Conf 只认 AmneziaWG 自己的配置目录里的 *.conf.dpapi（换密钥以后验过的那份），例
#       C:\Program Files\AmneziaWG\Data\Configurations\test-desktop-main.conf.dpapi。这条隧道要连着：隧道地址从它的网卡上取，
#       到点装回之前核这个地址不在任何网卡上。再跑一次 arm 就是从现在重新算时间（覆盖原任务）。
#       脚本拷进 Program Files\MoonSage-rollback（受保护的 DACL：只有 SYSTEM、管理员改得了），任务跑那一份。
#   powershell -NoProfile -ExecutionPolicy Bypass -File autorollback.ps1 disarm
#       撤掉任务和脚本目录，核过都没了才说「撤了」，否则退出码 1。日志留在 Program Files\MoonSage-rollback-log\rollback.log。
#   autorollback.ps1 run -Conf <...> -Addr <隧道地址>    任务到点跑的：
#     1. 约 2 分钟里每 15 秒问一次 moonsage status --json（共 8 次），任何一次「已连接」就不退回、撤掉任务。
#        已连接 = 没断、没手动断开、网卡起着（不忙）、不在登记、awg_ok、握手在 3 分钟内、moonsaged 起来超过 60 秒。每次的原始字段都进日志。
#     2. 全程都不是已连接才往下：先核配置和 amneziawg.exe 在，不在就只记日志、什么都不拆。AmneziaWG 那条已经连着、有握手
#        （第 9 步连回的、手动退回过的、它先占了地址的）：不装回、不撤，MoonSage 在的话只禁用、停掉，撤任务（复看 N1）。
#     3. 断网保护关掉；MoonSage 服务清掉恢复动作、改成禁用（恢复动作对「手动」的服务照拉，上机核过），停；30 秒没停按进程杀。
#     4. wfp-clear（失败重试 3 次），核我们 provider 下的规则是 0。
#     5. 核隧道地址不在任何网卡上；从 Conf 装回 AmneziaWG 的隧道服务；60 秒内要 Running 并且有握手，不成重装一次；
#        还不成就回到退回前的样子（只撤这一次自己装上的 AmneziaWG，MoonSage 恢复成自动启动、恢复动作、起来；MoonSage 服务不在
#        就什么都不撤）。地址还在网卡上、占着的正是连着的那条 AmneziaWG：当成退回成功。
#     6. 每一步、sc.exe 的输出都进日志；做完撤任务。MoonSage App 还开着时，按名字开内网要退出 App 才通（日志里提醒）。
#
# 文件要存成带 BOM 的 UTF-8（PowerShell 5.1 不然按本地代码页读中文）。
param(
    [Parameter(Position = 0, Mandatory = $true)][ValidateSet('arm', 'disarm', 'run')][string]$Cmd,
    [string]$Conf = '',
    [string]$Addr = '',
    [int]$Minutes = 60
)
$ErrorActionPreference = 'Stop'
# 读 moonsage 的输出按 UTF-8：以 SYSTEM 跑时 PowerShell 5.1 默认按本地代码页解码，中文乱码会吃掉 JSON 的引号，
# status --json 解析失败就被当成「没连上」真退回了（Z9e 上机撞到）
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8

# 路径走已知文件夹，不读环境变量（独立审查低 3）
$PF = [Environment]::GetFolderPath('ProgramFiles')
$Task = 'MoonSage-AutoRollback'
$Dir = Join-Path $PF 'MoonSage-rollback'
$LogDir = Join-Path $PF 'MoonSage-rollback-log'
$Log = Join-Path $LogDir 'rollback.log'
$Ms = Join-Path $PF 'MoonSage\service\moonsage.exe'
$AwgDir = Join-Path $PF 'AmneziaWG'
$Awg = Join-Path $AwgDir 'amneziawg.exe'
$AwgCli = Join-Path $AwgDir 'awg.exe'
$CfgDir = Join-Path $AwgDir 'Data\Configurations'
$Sddl = 'O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)' # 同 winsec.ServiceDirSDDL
$Provider = '{49ef5948-5f49-416c-a825-4bdc72139fd6}' # wfp.ProviderKey

# 函数里读脚本级变量一律写成 $script:X（复看二的加固）：以后谁再加一个同名的参数、局部变量，也引不歪
function Say([string]$s) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $s
    Write-Host $line # 不用 Write-Output：函数里说的话会混进函数的返回值（Check-Conf 回的就不是 $null 了，上机撞到）
    if (Test-Path -LiteralPath $script:LogDir -PathType Container) { Add-Content -Encoding UTF8 -LiteralPath $script:Log -Value $line }
}
function Run-Sc([string[]]$a) { $o = & sc.exe @a 2>&1; Say ("sc {0}：{1}（退出码 {2}）" -f ($a -join ' '), (($o | ? { "$_".Trim() }) -join ' / '), $LASTEXITCODE) }
function Drop-Task { Unregister-ScheduledTask -TaskName $script:Task -Confirm:$false -ErrorAction SilentlyContinue }
function Need-Admin {
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw '要在「以管理员身份运行」的 PowerShell 里跑'
    }
}
function Same([string]$a, [string]$b) { [string]::Equals(($a.TrimEnd('\')), ($b.TrimEnd('\')), [StringComparison]::OrdinalIgnoreCase) }

# 核 Conf：存在的普通文件、绝对路径、*.conf.dpapi、就在 AmneziaWG 的配置目录里（独立审查低 1）。回绝对路径，不对回 $null 并说原因。
function Check-Conf([string]$c) {
    if (-not $c) { Say '没给 -Conf'; return $null }
    try { $p = (Resolve-Path -LiteralPath $c -ErrorAction Stop).ProviderPath } catch { Say "没有这份配置：$c"; return $null }
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { Say "不是文件：$p"; return $null }
    if (-not $p.EndsWith('.conf.dpapi', [StringComparison]::OrdinalIgnoreCase)) { Say "只认 AmneziaWG 加密过的 .conf.dpapi：$p"; return $null }
    if (-not (Same (Split-Path -Parent $p) $script:CfgDir)) { Say "只认 $script:CfgDir 里的：$p"; return $null }
    return $p
}
function Tunnel-Name([string]$p) { [IO.Path]::GetFileName($p) -replace '\.conf\.dpapi$', '' }

# 给目录设受保护的 DACL（不靠继承）
function Protect([string]$d) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    $acl = Get-Acl -LiteralPath $d
    $acl.SetSecurityDescriptorSddlForm($script:Sddl)
    Set-Acl -LiteralPath $d -AclObject $acl
}

# 已连接（独立审查中 1）：四个字段对、awg_ok、握手在 3 分钟内、moonsaged 起来超过 60 秒
function Connected($st) {
    if ($null -eq $st) { return $false }
    if ($st.down -or $st.link_down -or $st.iface_busy -or $st.enroll -or -not $st.awg_ok) { return $false }
    $now = [DateTime]::UtcNow
    function T($v) { if ($v -is [DateTime]) { $v.ToUniversalTime() } else { [DateTime]::Parse($v, $null, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } }
    try { $hs = T $st.handshake; $up = T $st.started } catch { return $false }
    return ($now - $hs).TotalSeconds -le 180 -and ($now - $up).TotalSeconds -ge 60
}
function Read-Status {
    if (-not (Test-Path -LiteralPath $script:Ms)) { return @($null, 'moonsage.exe 不在') }
    $raw = (& $script:Ms status --json 2>&1 | Out-String).Trim()
    try { $st = $raw | ConvertFrom-Json } catch { return @($null, "读不懂：$($raw.Substring(0, [Math]::Min(120, $raw.Length)))") }
    if ($null -eq $st) { return @($null, "空：$raw") }
    return @($st, ('down={0} link_down={1} iface_busy={2} enroll={3} awg_ok={4} handshake={5} started={6} phase={7}' -f `
                $st.down, $st.link_down, $st.iface_busy, [bool]$st.enroll, $st.awg_ok, $st.handshake, $st.started, $st.phase))
}

function Our-Filters {
    $x = Join-Path $script:LogDir 'filters.xml'
    Remove-Item -LiteralPath $x -ErrorAction SilentlyContinue
    netsh wfp show filters file="$x" | Out-Null
    if (-not (Test-Path -LiteralPath $x -PathType Leaf)) { return '读不到 WFP 规则表' } # 读不到不写 0（复看 N4）
    $n = @(Select-String -LiteralPath $x -Pattern ('<providerKey>' + $script:Provider + '</providerKey>') -SimpleMatch).Count
    Remove-Item -LiteralPath $x -ErrorAction SilentlyContinue
    return "$n 条（要是 0）"
}

# AmneziaWG 那条隧道：服务 Running 并且 3 分钟内握过手。-Note 时把服务状态和 awg.exe 的原始输出（公钥抹掉）记一行（复看 N2）
function Awg-Up([string]$name, [switch]$Note) { # 开关别叫 Log：会盖住 Say 里用的日志路径 $Log（PowerShell 按调用链找变量，上机撞到）
    $svc = Get-Service -Name ('AmneziaWGTunnel$' + $name) -ErrorAction SilentlyContinue
    $raw = ''
    $ok = $false
    if ($svc -and $svc.Status -eq 'Running') {
        $raw = ((& $script:AwgCli show $name latest-handshakes 2>&1) -join ' ') -replace '[A-Za-z0-9+/]{42,43}=', '<公钥>'
        if ($raw -match '(\d+)\s*$') {
            $t = [long]$Matches[1]
            $ok = $t -gt 0 -and ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $t) -le 180
        }
    }
    if ($Note) { Say ("AmneziaWG 的 {0}：服务 {1}；awg show latest-handshakes：「{2}」→ {3}" -f $name, $(if ($svc) { $svc.Status } else { '不在' }), $raw, $(if ($ok) { '有握手' } else { '没有握手' })) }
    return $ok
}
function Wait-Awg([string]$name, [int]$secs) {
    for ($i = 0; $i -lt $secs; $i += 5) { if (Awg-Up $name) { return $true }; Start-Sleep 5 }
    return (Awg-Up $name)
}

# 回到退回前的样子：MoonSage 恢复成自动启动、安装时的恢复动作（setup/win_windows.go：1 秒、1 秒、5 秒，300 秒清零，
# 非崩溃失败也拉），起来。AmneziaWG 只撤这一次自己装上的；MoonSage 服务不在（还没装、卸了）就什么都不撤：AmneziaWG
# 留着自己一直重试握手，网回来就通（复看 N1）
function Restore-MoonSage([string]$name, [bool]$installedHere) {
    Say '装回 AmneziaWG 不成：回到退回前的样子'
    if (-not (Get-Service MoonSage -ErrorAction SilentlyContinue)) {
        Say "MoonSage 服务不在：AmneziaWG 的 $name 留着（不撤），人在家处理"
        return
    }
    if ($installedHere) {
        $o = & $script:Awg /uninstalltunnelservice $name 2>&1; Say "撤这一次装上的 AmneziaWG 隧道服务 $name：$($o -join ' ')"
    } else {
        Say "AmneziaWG 的 $name 不是这一次装的：不撤"
    }
    Run-Sc @('failure', 'MoonSage', 'reset=', '300', 'actions=', 'restart/1000/restart/1000/restart/5000')
    Run-Sc @('failureflag', 'MoonSage', '1')
    Run-Sc @('config', 'MoonSage', 'start=', 'auto')
    Run-Sc @('start', 'MoonSage')
    Start-Sleep 10
    Say ("MoonSage 服务：{0}；看 moonsage status，人在家处理" -f (Get-Service MoonSage -ErrorAction SilentlyContinue).Status)
}

# 停 MoonSage：断网保护关掉，清恢复动作、改禁用（恢复动作对「手动」的服务照拉，Z9e 上机核过；禁用的拉不起来），停，30 秒没停按进程杀
function Stop-MoonSage {
    if (Test-Path -LiteralPath $script:Ms) {
        $o = & $script:Ms killswitch off 2>&1; Say "killswitch off：$($o -join ' / ')（退出码 $LASTEXITCODE）"
    }
    Run-Sc @('failure', 'MoonSage', 'reset=', '0', 'actions=', '""')
    Run-Sc @('config', 'MoonSage', 'start=', 'disabled')
    Run-Sc @('stop', 'MoonSage')
    for ($i = 0; $i -lt 30 -and (Get-Service MoonSage -ErrorAction SilentlyContinue).Status -ne 'Stopped'; $i++) { Start-Sleep 1 }
    $svc = Get-CimInstance Win32_Service -Filter "Name='MoonSage'" -ErrorAction SilentlyContinue
    if ($svc -and $svc.State -ne 'Stopped' -and $svc.ProcessId) {
        $o = taskkill /F /PID $svc.ProcessId 2>&1; Say "30 秒没停，按进程 $($svc.ProcessId) 杀：$($o -join ' ')"; Start-Sleep 5
    }
    Say ("MoonSage 服务：{0}" -f (Get-Service MoonSage -ErrorAction SilentlyContinue).Status)
}

switch ($Cmd) {
    'arm' {
        Need-Admin
        Protect $LogDir
        $p = Check-Conf $Conf
        if (-not $p) { throw "Conf 不对（见上一行）：给换密钥以后验过、在 $CfgDir 里的那份 .conf.dpapi" }
        if (-not (Test-Path -LiteralPath $Awg) -or -not (Test-Path -LiteralPath $AwgCli)) { throw "没装 AmneziaWG：$Awg、$AwgCli 不全" }
        $name = Tunnel-Name $p
        if (-not $Addr) {
            $Addr = (Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
        }
        if (-not $Addr) { throw "取不到隧道地址：先在 AmneziaWG 里连上 $name 再 arm（或 -Addr 给隧道地址）" }
        Protect $Dir
        $self = Join-Path $Dir 'autorollback.ps1'
        Copy-Item -Force -LiteralPath $PSCommandPath -Destination $self
        $argLine = '-NoProfile -ExecutionPolicy Bypass -File "{0}" run -Conf "{1}" -Addr {2}' -f $self, $p, $Addr
        $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $argLine
        $t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($Minutes)
        $pr = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $s = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 20)
        Register-ScheduledTask -TaskName $Task -Action $a -Trigger $t -Principal $pr -Settings $s -Force | Out-Null
        Say ("挂好了：{0:HH:mm} 到点，没连上就退回到 {1}（隧道地址 {2}）" -f (Get-Date).AddMinutes($Minutes), $p, $Addr)
    }
    'disarm' {
        Need-Admin
        Drop-Task
        Remove-Item -Recurse -Force -LiteralPath $Dir -ErrorAction SilentlyContinue
        $left = @()
        if (Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue) { $left += '任务' }
        if (Test-Path -LiteralPath $Dir) { $left += $Dir }
        if ($left) { Say "没撤干净：$($left -join '、') 还在"; exit 1 }
        Say "撤了自动退回（任务和 $Dir 都没了；日志在 $Log）"
    }
    'run' {
        $ErrorActionPreference = 'Continue' # 退回的每一步都尽力做，一步错了接着下一步
        if (-not (Same (Split-Path -Parent $PSCommandPath) $Dir)) { Say "不在 $Dir 里跑（$PSCommandPath）：不动"; exit 1 }
        Say '到点了：先看 moonsage status（约 2 分钟里看 8 次，有一次已连接就不退回）'
        for ($i = 1; $i -le 8; $i++) {
            $st, $why = Read-Status
            $ok = Connected $st
            Say ("第 {0} 次：{1}；{2}" -f $i, $(if ($ok) { '已连接' } else { '不是已连接' }), $why)
            if ($ok) { Say '已连接：不退回，撤掉任务'; Drop-Task; exit 0 }
            if ($i -lt 8) { Start-Sleep 15 }
        }
        Say '一直不是已连接'
        $p = Check-Conf $Conf
        if (-not $p -or -not (Test-Path -LiteralPath $Awg) -or -not (Test-Path -LiteralPath $AwgCli)) {
            Say "配置或 AmneziaWG 的程序不在（$Conf、$Awg）：什么都不拆，人在家处理"; Drop-Task; exit 1
        }
        $name = Tunnel-Name $p
        $msHere = [bool](Get-Service MoonSage -ErrorAction SilentlyContinue)
        # AmneziaWG 那条已经连着、有握手（照安装说明第 9 步连回的、手动退回过的、它先占了地址的）：机器经它是通的，不装回、不撤；
        # MoonSage 在的话只禁用、停掉它（它连不上，免得开机又起来抢地址）（复看 N1）
        if (Awg-Up $name -Note) {
            if ($msHere) { Stop-MoonSage; Say 'MoonSage 禁用、停了' } else { Say 'MoonSage 服务不在' }
            Say "AmneziaWG 的 $name 连着：没装回、没撤。撤掉任务"
            Drop-Task; exit 0
        }
        Say '退回 AmneziaWG'
        if ($msHere) { Stop-MoonSage } else { Say 'MoonSage 服务不在：不用停' }
        if (Test-Path -LiteralPath $Ms) {
            for ($i = 1; $i -le 3; $i++) {
                $o = & $Ms wfp-clear 2>&1; $rc = $LASTEXITCODE
                Say "wfp-clear 第 $i 次：$($o -join ' / ')（退出码 $rc）"
                if ($rc -eq 0) { break }
                Start-Sleep 10
            }
        }
        Say "WFP 里我们 provider 下的规则：$(Our-Filters)"
        # 装回之前：隧道地址不在任何网卡上（MoonSage 的网卡跟着服务没了；最多等 30 秒）
        for ($i = 0; $i -lt 30 -and (Get-NetIPAddress -IPAddress $Addr -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
        $on = Get-NetIPAddress -IPAddress $Addr -ErrorAction SilentlyContinue
        if ($on) {
            $who = @($on | % InterfaceAlias)
            if (($who -contains $name) -and (Awg-Up $name -Note)) {
                Say "隧道地址 $Addr 在 AmneziaWG 的 $name 上、它连着：当成退回成功"; Drop-Task; exit 0
            }
            Say "隧道地址 $Addr 还在网卡 $($who -join '、') 上：不装 AmneziaWG"
            Restore-MoonSage $name $false; Drop-Task; exit 1
        }
        $up = $false
        $installedHere = $false
        for ($try = 1; $try -le 2 -and -not $up; $try++) {
            if ($try -eq 2) { $o = & $Awg /uninstalltunnelservice $name 2>&1; Say "重装前先撤：$($o -join ' ')"; Start-Sleep 3 }
            $o = & $Awg /installtunnelservice $p 2>&1; Say "装回 AmneziaWG 第 $try 次：$($o -join ' ')"
            $installedHere = $true
            $up = Wait-Awg $name 60
            [void](Awg-Up $name -Note)
        }
        if (-not $up) { Restore-MoonSage $name $installedHere; Drop-Task; exit 1 }
        Drop-Task
        Say '退回做完：AmneziaWG 连上了。MoonSage App 要是还开着，按名字开内网要退出 App 才通；接着照安装说明「退回」卸 MoonSage、再跑一次 disarm'
    }
}

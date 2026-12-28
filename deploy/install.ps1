#Requires -Version 5.1
<#
.SYNOPSIS
    Anbo Alert — Windows Docker Desktop (WSL2) + Tailscale 一键安装与管理脚本
.DESCRIPTION
    支持全新安装、更新升级、状态查看、日志查看、安全热备与安全卸载。
    默认自动使用 System.Security.Cryptography 生成强随机加密主密钥与 JWT 密钥，
    自动检测 Tailscale MagicDNS 域名并可选配置 `tailscale serve` HTTPS。
.EXAMPLE
    .\install.ps1
    .\install.ps1 -Action update
    .\install.ps1 -Action install -Port 8080 -BindIP 127.0.0.1 -EnableDockerProbe -Yes
    .\install.ps1 -Action status
    .\install.ps1 -Action uninstall
#>
[CmdletBinding()]
param(
    [ValidateSet("install", "update", "status", "logs", "backup", "uninstall", "menu")]
    [string]$Action = "install",
    [string]$BindIP = "",
    [int]$Port = 0,
    [string]$PublicURL = "",
    [string]$AdminUsername = "",
    [string]$AdminEmail = "",
    [string]$AdminPassword = "",
    [string]$Timezone = "Asia/Shanghai",
    [switch]$EnableDockerProbe,
    [switch]$SkipTailscaleServe,
    [switch]$Yes,
    [switch]$InteractiveMenu
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$EnvFile = Join-Path $ScriptDir ".env"
$EnvExample = Join-Path $ScriptDir ".env.example"
$ComposeFile = Join-Path $ScriptDir "docker-compose.yml"
$BackupScript = Join-Path $ScriptDir "backup.ps1"

function Write-Banner {
    Write-Host ""
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host "   Anbo Alert — Windows Docker + Tailscale 一键部署工具" -ForegroundColor Cyan
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host ""
}

function Write-Info([string]$Msg)  { Write-Host "[INFO] $Msg" -ForegroundColor Gray }
function Write-Ok([string]$Msg)    { Write-Host "[ OK ] $Msg" -ForegroundColor Green }
function Write-Warn([string]$Msg)  { Write-Host "[WARN] $Msg" -ForegroundColor Yellow }
function Write-Err([string]$Msg)   { Write-Host "[FAIL] $Msg" -ForegroundColor Red }

function New-RandomBase64([int]$Bytes) {
    $buf = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($buf)
    } finally {
        $rng.Dispose()
    }
    return [Convert]::ToBase64String($buf)
}

function New-RandomPassword([int]$Length = 20) {
    $chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*-_"
    $buf = New-Object byte[] $Length
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($buf)
    } finally {
        $rng.Dispose()
    }
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Length; $i++) {
        [void]$sb.Append($chars[$buf[$i] % $chars.Length])
    }
    return $sb.ToString()
}

function Read-EnvMap([string]$Path) {
    $map = @{}
    if (-not (Test-Path $Path)) { return $map }
    foreach ($line in Get-Content -Path $Path -Encoding UTF8) {
        $trim = $line.Trim()
        if ($trim -eq "" -or $trim.StartsWith("#")) { continue }
        $idx = $trim.IndexOf("=")
        if ($idx -gt 0) {
            $k = $trim.Substring(0, $idx).Trim()
            $v = $trim.Substring($idx + 1).Trim()
            $map[$k] = $v
        }
    }
    return $map
}

function Set-EnvValue([string]$Path, [string]$Key, [string]$Value) {
    $lines = [System.Collections.Generic.List[string]]::new()
    if (Test-Path $Path) {
        foreach ($l in Get-Content -Path $Path -Encoding UTF8) {
            $lines.Add($l)
        }
    }
    $found = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match "^\s*$([regex]::Escape($Key))\s*=") {
            $lines[$i] = "$Key=$Value"
            $found = $true
            break
        }
    }
    if (-not $found) {
        $lines.Add("$Key=$Value")
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($Path, $lines, $utf8NoBom)
}

function Check-Docker {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Write-Err "未检测到 docker 命令。请先安装并启动 Docker Desktop（启用 WSL2 后端）。"
        exit 1
    }
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $null = & docker info 2>$null
        $dockerCode = $LASTEXITCODE
        $composeVer = & docker compose version 2>$null
        $composeCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEAP
    }
    if ($dockerCode -ne 0) {
        Write-Err "Docker Engine 未运行。请先打开 Docker Desktop 并等待左下角变为 Running。"
        exit 1
    }
    if ($composeCode -ne 0) {
        Write-Err "未检测到 docker compose 插件（Docker Compose v2）。请升级 Docker Desktop。"
        exit 1
    }
    Write-Ok "Docker 环境就绪（$($composeVer | Select-Object -First 1)）"
}

function Get-TailscaleInfo {
    $info = [PSCustomObject]@{
        Installed = $false
        Running   = $false
        DNSName   = ""
        IPv4      = ""
    }
    if (-not (Get-Command tailscale -ErrorAction SilentlyContinue)) {
        return $info
    }
    $info.Installed = $true
    try {
        $raw = & tailscale status --json 2>$null
        if ($LASTEXITCODE -eq 0 -and $raw) {
            $obj = $raw | ConvertFrom-Json
            if ($obj.BackendState -eq "Running") {
                $info.Running = $true
                if ($obj.Self -and $obj.Self.DNSName) {
                    $info.DNSName = $obj.Self.DNSName.TrimEnd(".")
                }
                if ($obj.Self -and $obj.Self.TailscaleIPs) {
                    $ip4 = $obj.Self.TailscaleIPs | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
                    if ($ip4) { $info.IPv4 = $ip4 }
                }
            }
        }
    } catch {
        # Ignore parse issues on older tailscale versions
    }
    return $info
}

function Prompt-WithDefault([string]$Label, [string]$Default) {
    if ($Yes) { return $Default }
    $ans = Read-Host "$Label [$Default]"
    if ([string]::IsNullOrWhiteSpace($ans)) { return $Default }
    return $ans.Trim()
}

function Prompt-YesNo([string]$Label, [bool]$Default = $true) {
    if ($Yes) { return $Default }
    $hint = if ($Default) { "Y/n" } else { "y/N" }
    $ans = Read-Host "$Label ($hint)"
    if ([string]::IsNullOrWhiteSpace($ans)) { return $Default }
    return ($ans.Trim().ToLower() -in @("y", "yes", "1", "true"))
}

function Wait-Healthy([int]$TargetPort, [int]$TimeoutSec = 120) {
    $url = "http://127.0.0.1:$TargetPort/readyz"
    Write-Info "等待服务就绪: $url ..."
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        try {
            $resp = Invoke-WebRequest -Uri $url -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
            if ($resp.StatusCode -eq 200) {
                Write-Ok "服务已启动并健康（/readyz 200 OK）"
                return $true
            }
        } catch {
            Start-Sleep -Seconds 2
        }
    }
    Write-Warn "等待超过 ${TimeoutSec}s 仍未就绪，请检查日志：docker compose -f `"$ComposeFile`" logs --tail=80"
    return $false
}

function Invoke-Compose([string[]]$ComposeArgs) {
    $all = @("compose", "-f", $ComposeFile) + $ComposeArgs
    & docker @all
    if ($LASTEXITCODE -ne 0) {
        throw "docker $($all -join ' ') 执行失败（exit=$LASTEXITCODE）"
    }
}

function Do-InstallOrUpdate([bool]$IsUpdate) {
    Check-Docker
    $ts = Get-TailscaleInfo
    if ($ts.Running) {
        Write-Ok "检测到 Tailscale 已连接: $($ts.DNSName) ($($ts.IPv4))"
    } elseif ($ts.Installed) {
        Write-Warn "已安装 Tailscale 但当前未处于 Running 状态，将仅绑定本地端口。"
    } else {
        Write-Info "未检测到 Tailscale CLI（后续安装后可运行: tailscale serve --bg http://127.0.0.1:8080）。"
    }

    $generatedPassword = ""
    $createdNewEnv = $false

    if (-not (Test-Path $EnvFile)) {
        if (-not (Test-Path $EnvExample)) {
            Write-Err "缺少模板文件: $EnvExample"
            exit 1
        }
        Copy-Item $EnvExample $EnvFile
        $createdNewEnv = $true
        Write-Info "已从 .env.example 创建 deploy\.env"
    } else {
        Write-Info "检测到现有 deploy\.env，保留原有主密钥与 JWT 密钥。"
    }

    $envMap = Read-EnvMap $EnvFile

    $finalBindIP = if ($BindIP) { $BindIP } elseif ($envMap["ANBO_BIND_IP"]) { $envMap["ANBO_BIND_IP"] } else { "127.0.0.1" }
    $finalPort = if ($Port -gt 0) { $Port } elseif ($envMap["ANBO_PORT"]) { [int]$envMap["ANBO_PORT"] } else { 8080 }
    $defaultURL = if ($PublicURL) {
        $PublicURL
    } elseif ($ts.DNSName) {
        "https://$($ts.DNSName)"
    } elseif ($envMap["ANBO_PUBLIC_BASE_URL"] -and $envMap["ANBO_PUBLIC_BASE_URL"] -notmatch "your-host") {
        $envMap["ANBO_PUBLIC_BASE_URL"]
    } elseif ($ts.IPv4) {
        "http://$($ts.IPv4):$finalPort"
    } else {
        "http://127.0.0.1:$finalPort"
    }

    $finalDockerProbe = $EnableDockerProbe.IsPresent -or ($envMap["ANBO_ENABLE_DOCKER_PROBE"] -eq "true")
    $finalTZ = if ($envMap["TZ"]) { $envMap["TZ"] } else { $Timezone }

    if ($createdNewEnv -or (-not $IsUpdate -and -not $Yes)) {
        if (-not $Yes) {
            Write-Host ""
            Write-Host "--- 配置参数（直接回车使用默认值）---" -ForegroundColor Cyan
        }
        $finalBindIP = Prompt-WithDefault "宿主机绑定 IP（走 tailscale serve 推荐 127.0.0.1；局域网直连填 0.0.0.0）" $finalBindIP
        $portStr = Prompt-WithDefault "宿主机映射端口" "$finalPort"
        $finalPort = [int]$portStr
        $finalURL = Prompt-WithDefault "外部访问 URL（用于 Bark 深链与链接）" $defaultURL
        $finalTZ = Prompt-WithDefault "时区 TZ" $finalTZ
        if (-not $EnableDockerProbe.IsPresent) {
            $finalDockerProbe = Prompt-YesNo "是否启用只读 docker-socket-proxy（用于监控宿主机 Docker 容器状态）？" $finalDockerProbe
        }

        if ($createdNewEnv) {
            $finalAdminUser = if ($AdminUsername) { $AdminUsername } else { Prompt-WithDefault "初始管理员用户名" "admin" }
            $finalAdminEmail = if ($AdminEmail) { $AdminEmail } else { Prompt-WithDefault "初始管理员邮箱" "admin@local" }
            $finalAdminPass = $AdminPassword
            if (-not $finalAdminPass -and -not $Yes) {
                $finalAdminPass = Read-Host "初始管理员密码（留空则自动生成强随机密码）"
            }
            if ([string]::IsNullOrWhiteSpace($finalAdminPass)) {
                $finalAdminPass = New-RandomPassword 20
                $generatedPassword = $finalAdminPass
            }
            Set-EnvValue $EnvFile "ANBO_ADMIN_USERNAME" $finalAdminUser
            Set-EnvValue $EnvFile "ANBO_ADMIN_EMAIL" $finalAdminEmail
            Set-EnvValue $EnvFile "ANBO_ADMIN_PASSWORD" $finalAdminPass
        }
    } else {
        $finalURL = $defaultURL
    }

    Set-EnvValue $EnvFile "ANBO_BIND_IP" $finalBindIP
    Set-EnvValue $EnvFile "ANBO_PORT" "$finalPort"
    Set-EnvValue $EnvFile "ANBO_PUBLIC_BASE_URL" $finalURL.TrimEnd("/")
    Set-EnvValue $EnvFile "TZ" $finalTZ
    Set-EnvValue $EnvFile "ANBO_ENABLE_DOCKER_PROBE" ($(if ($finalDockerProbe) { "true" } else { "false" }))

    # Ensure cryptographic secrets exist without overwriting existing ones.
    $envMap = Read-EnvMap $EnvFile
    if ([string]::IsNullOrWhiteSpace($envMap["ANBO_MASTER_KEY"])) {
        $mk = New-RandomBase64 32
        Set-EnvValue $EnvFile "ANBO_MASTER_KEY" $mk
        Write-Ok "已生成 32 字节加密主密钥 ANBO_MASTER_KEY（务必妥善备份 deploy\.env！）"
    }
    if ([string]::IsNullOrWhiteSpace($envMap["ANBO_JWT_SECRET"])) {
        $js = New-RandomBase64 48
        Set-EnvValue $EnvFile "ANBO_JWT_SECRET" $js
        Write-Ok "已生成 48 字节签名密钥 ANBO_JWT_SECRET"
    }

    # Check port availability on fresh install (skip if our container is already bound).
    if (-not $IsUpdate) {
        $prevEAP = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $existing = & docker ps --format "{{.Names}}" 2>$null | Where-Object { $_ -eq "anbo-alert" }
        } finally {
            $ErrorActionPreference = $prevEAP
        }
        if (-not $existing) {
            try {
                $tcp = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $finalPort)
                $tcp.Start()
                $tcp.Stop()
            } catch {
                Write-Warn "本地端口 $finalPort 似乎已被占用，若后续启动失败请改用其他 -Port。"
            }
        }
    }

    Write-Host ""
    $usePrebuilt = -not [string]::IsNullOrWhiteSpace($env:ANBO_PREBUILT_IMAGE)
    if ($usePrebuilt) {
        $env:ANBO_IMAGE = $env:ANBO_PREBUILT_IMAGE
        Write-Info "开始使用预构建镜像启动容器 ($($env:ANBO_PREBUILT_IMAGE))..."
        $upArgs = @("up", "-d", "--no-build")
    } else {
        Write-Info "开始构建并启动容器（首次构建需下载 Node/Go 依赖，约 2–5 分钟）..."
        $upArgs = @("up", "-d", "--build")
    }
    if ($finalDockerProbe) {
        Invoke-Compose (@("--profile", "docker-probe") + $upArgs)
    } else {
        Invoke-Compose $upArgs
    }

    $healthy = Wait-Healthy -TargetPort $finalPort -TimeoutSec 120

    # Optional Tailscale Serve HTTPS configuration.
    if ($ts.Running -and -not $SkipTailscaleServe -and $finalBindIP -eq "127.0.0.1") {
        $doServe = Prompt-YesNo "是否自动执行 'tailscale serve --bg http://127.0.0.1:$finalPort' 开启 Tailnet HTTPS 访问？" $true
        if ($doServe) {
            $prevEAP = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                $out = & tailscale serve --bg "http://127.0.0.1:$finalPort" 2>&1
                $tsCode = $LASTEXITCODE
            } finally {
                $ErrorActionPreference = $prevEAP
            }
            if ($tsCode -eq 0) {
                Write-Ok "Tailscale Serve HTTPS 已配置完成！"
            } else {
                Write-Warn "Tailscale Serve 未能自动启用（请在 Tailscale 控制台开启 MagicDNS + HTTPS Certificates 后重试）："
                Write-Host "  $out" -ForegroundColor DarkGray
            }
        }
    }

    $envMap = Read-EnvMap $EnvFile
    Write-Host ""
    Write-Host "==================================================================" -ForegroundColor Green
    if ($IsUpdate) {
        Write-Host "   Anbo Alert 更新完成！" -ForegroundColor Green
    } else {
        Write-Host "   Anbo Alert 部署完成！" -ForegroundColor Green
    }
    Write-Host "==================================================================" -ForegroundColor Green
    Write-Host "  本机地址   : http://127.0.0.1:$finalPort"
    Write-Host "  外部地址   : $($envMap['ANBO_PUBLIC_BASE_URL'])"
    Write-Host "  Docker探针 : $(if ($finalDockerProbe) { '已启用 (http://docker-proxy:2375)' } else { '未启用' })"
    Write-Host "  健康状态   : $(if ($healthy) { '正常 (ready)' } else { '请查看日志' })"
    if ($createdNewEnv) {
        Write-Host ""
        Write-Host "  初始管理员 : $($envMap['ANBO_ADMIN_USERNAME'])" -ForegroundColor Yellow
        if ($generatedPassword) {
            Write-Host "  随机密码   : $generatedPassword" -ForegroundColor Yellow
            Write-Host "  （请立即登录并修改密码！该密码也保存在 deploy\.env 中，修改后建议清空 .env 里的 ANBO_ADMIN_PASSWORD）" -ForegroundColor DarkYellow
        }
    }
    Write-Host ""
    Write-Host "  重要提醒：" -ForegroundColor Cyan
    Write-Host "   1. 请务必备份 deploy\.env（特别是 ANBO_MASTER_KEY），丢失后无法解密数据库中的 Bark 密钥与订阅。"
    Write-Host "   2. 建议在 Windows 电源选项中关闭自动休眠，确保 24x7 在线检测。"
    Write-Host "   3. 常用命令：.\install.ps1 -Action status | logs | backup | update | uninstall"
    Write-Host "==================================================================" -ForegroundColor Green
    Write-Host ""
}

function Do-Status {
    Check-Docker
    Write-Host "--- 容器状态 ---" -ForegroundColor Cyan
    Invoke-Compose @("ps")
    $envMap = Read-EnvMap $EnvFile
    $p = if ($envMap["ANBO_PORT"]) { [int]$envMap["ANBO_PORT"] } else { 8080 }
    Write-Host ""
    Write-Host "--- 健康检查 ---" -ForegroundColor Cyan
    try {
        $resp = Invoke-WebRequest -Uri "http://127.0.0.1:$p/api/v1/meta" -TimeoutSec 5 -UseBasicParsing
        Write-Ok "HTTP $($resp.StatusCode)"
        Write-Host $resp.Content
    } catch {
        Write-Warn "无法访问 http://127.0.0.1:$p/api/v1/meta ：$($_.Exception.Message)"
    }
    $ts = Get-TailscaleInfo
    if ($ts.Running) {
        Write-Host ""
        Write-Host "--- Tailscale Serve 状态 ---" -ForegroundColor Cyan
        & tailscale serve status
    }
}

function Do-Logs {
    Check-Docker
    Invoke-Compose @("logs", "-f", "--tail=100")
}

function Do-Backup {
    if (Test-Path $BackupScript) {
        & $BackupScript
    } else {
        Write-Err "未找到备份脚本: $BackupScript"
        exit 1
    }
}

function Do-Uninstall {
    Check-Docker
    if (-not (Prompt-YesNo "确定停止并移除 Anbo Alert 容器吗？（默认保留 SQLite 数据卷 anbo_data）" $false)) {
        Write-Info "已取消。"
        return
    }
    $wipe = $false
    if (-not $Yes) {
        $ans = Read-Host "是否同时删除数据卷 anbo_data（将永久清空全部监控/用户/订阅数据）？输入 DELETE 确认，否则回车保留"
        if ($ans -eq "DELETE") { $wipe = $true }
    }
    if ($wipe) {
        Invoke-Compose @("--profile", "docker-probe", "down", "-v")
        Write-Warn "容器与数据卷 anbo_data 已全部删除。"
    } else {
        Invoke-Compose @("--profile", "docker-probe", "down")
        Write-Ok "容器已移除，数据卷 anbo_data 已安全保留。"
    }
    if (Get-Command tailscale -ErrorAction SilentlyContinue) {
        Write-Info "如需关闭 Tailscale Serve 映射，可手动运行: tailscale serve --https=443 off"
    }
}

Write-Banner

if ($InteractiveMenu -or $Action -eq "menu") {
    Write-Host "请选择操作：" -ForegroundColor Cyan
    Write-Host "  1) 安装 Anbo Alert（首次部署 / 配置 Tailscale）"
    Write-Host "  2) 更新并重建（保留数据与密钥）"
    Write-Host "  3) 查看运行状态与健康检查"
    Write-Host "  4) 查看实时日志"
    Write-Host "  5) 执行 SQLite 安全热备份"
    Write-Host "  6) 卸载容器（默认保留数据）"
    Write-Host "  0) 退出"
    $choice = Read-Host "输入编号 [1]"
    if ([string]::IsNullOrWhiteSpace($choice)) { $choice = "1" }
    switch ($choice.Trim()) {
        "1" { $Action = "install" }
        "2" { $Action = "update" }
        "3" { $Action = "status" }
        "4" { $Action = "logs" }
        "5" { $Action = "backup" }
        "6" { $Action = "uninstall" }
        default { exit 0 }
    }
}

switch ($Action) {
    "install"   { Do-InstallOrUpdate -IsUpdate $false }
    "update"    { Do-InstallOrUpdate -IsUpdate $true }
    "status"    { Do-Status }
    "logs"      { Do-Logs }
    "backup"    { Do-Backup }
    "uninstall" { Do-Uninstall }
}

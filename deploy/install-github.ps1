<#
.SYNOPSIS
    Anbo Alert — 以 GitHub 为源的 Windows Docker 一键安装/更新脚本
    同时兼容 `irm ... | iex` (PowerShell 5.1/7+) 与 `powershell -File .\install-github.ps1`！
#>

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

# Parse optional -Key Value switches when executed as a file (safe under `iex` too)
$CliArgs = @{}
if ($args -and $args.Count -gt 0) {
    $i = 0
    while ($i -lt $args.Count) {
        $tok = "$($args[$i])"
        if ($tok.StartsWith("-")) {
            $k = $tok.TrimStart("-").ToLower()
            if ($k -in @("enabledockerprobe", "skiptailscaleserve", "yes")) {
                $CliArgs[$k] = $true
                $i++
            } elseif ($i + 1 -lt $args.Count) {
                $CliArgs[$k] = "$($args[$i + 1])"
                $i += 2
            } else {
                $i++
            }
        } else {
            $i++
        }
    }
}

function Get-Opt([string]$CliKey, [string]$EnvKey, [string]$Default) {
    if ($CliArgs.ContainsKey($CliKey) -and "$($CliArgs[$CliKey])" -ne "") { return "$($CliArgs[$CliKey])" }
    $ev = [Environment]::GetEnvironmentVariable($EnvKey)
    if ($ev) { return $ev }
    return $Default
}

$Repo               = Get-Opt "repo"       "ANBO_REPO"            "Francis-G-Liu/anbo-alert"
$Ref                = Get-Opt "ref"        "ANBO_REF"             "main"
$InstallDir         = Get-Opt "installdir" "ANBO_INSTALL_DIR"     (Join-Path $env:USERPROFILE "anbo-alert")
$Mirror             = Get-Opt "mirror"     "ANBO_MIRROR"          ""
$Token              = Get-Opt "token"      "GITHUB_TOKEN"         ""
$Mode               = (Get-Opt "mode"      "ANBO_MODE"            "auto").ToLower()
$Action             = (Get-Opt "action"    "ANBO_ACTION"          "install").ToLower()
$BindIP             = Get-Opt "bindip"     "ANBO_BIND_IP"         ""
$PortStr            = Get-Opt "port"       "ANBO_PORT"            "0"
$Port               = [int]$PortStr
$PublicURL          = Get-Opt "publicurl"  "ANBO_PUBLIC_BASE_URL" ""
$ProxyURL           = Get-Opt "proxy"      "HTTPS_PROXY"          ""
if (-not $ProxyURL) { $ProxyURL = $env:HTTP_PROXY }
$Yes                = ($CliArgs.ContainsKey("yes")) -or ($env:ANBO_YES -in @("1", "true", "TRUE", "yes"))
$EnableDockerProbe  = ($CliArgs.ContainsKey("enabledockerprobe")) -or ($env:ANBO_ENABLE_DOCKER_PROBE -in @("1", "true", "TRUE"))
$SkipTailscaleServe = ($CliArgs.ContainsKey("skiptailscaleserve")) -or ($env:ANBO_SKIP_TAILSCALE -in @("1", "true", "TRUE"))

function Write-Info([string]$Msg) { Write-Host "[INFO] $Msg" -ForegroundColor Gray }
function Write-Ok([string]$Msg)   { Write-Host "[ OK ] $Msg" -ForegroundColor Green }
function Write-Warn([string]$Msg) { Write-Host "[WARN] $Msg" -ForegroundColor Yellow }
function Write-Err([string]$Msg)  { Write-Host "[FAIL] $Msg" -ForegroundColor Red }

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "   Anbo Alert — GitHub 源 Docker 一键安装器 (Windows)" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Verify Docker Desktop
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Err "未检测到 docker 命令。请先安装 Docker Desktop for Windows (WSL2 后端)。"
    return
}
$prevEAP = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    $null = & docker info 2>$null
    $dockerCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevEAP
}
if ($dockerCode -ne 0) {
    Write-Err "Docker Engine 未运行。请先启动 Docker Desktop 并等待状态变为 Running。"
    return
}
Write-Ok "Docker Engine 就绪"

# 2. Ensure repo slug is valid
if (-not $Repo -or $Repo -notmatch '^[^/\s]+/[^/\s]+$') {
    if ($Yes) {
        Write-Err "请通过 -Repo 或环境变量 ANBO_REPO 指定 GitHub 仓库（格式: owner/repo）。"
        return
    }
    $Repo = (Read-Host "请输入 GitHub 仓库（格式: owner/repo）").Trim()
    if ($Repo -notmatch '^[^/\s]+/[^/\s]+$') {
        Write-Err "仓库格式无效: $Repo"
        return
    }
}
$RepoLower = $Repo.ToLower()
$ImgTag = if ($Ref -eq "main" -or $Ref -eq "master") { "latest" } else { $Ref }
$GhcrImage = "ghcr.io/$RepoLower`:$ImgTag"
Write-Info "仓库: https://github.com/$Repo (ref: $Ref)"
Write-Info "目录: $InstallDir"
Write-Info "模式: $Mode (优先 GHCR 镜像: $GhcrImage)"
if ($ProxyURL) { Write-Info "代理: $ProxyURL" }
if ($Mirror)   { Write-Info "加速: $Mirror" }

# 3. Preserve existing deploy/.env
$EnvBackup = $null
$ExistingEnv = Join-Path $InstallDir "deploy\.env"
if (Test-Path $ExistingEnv) {
    $EnvBackup = [System.IO.Path]::GetTempFileName()
    Copy-Item -Force $ExistingEnv $EnvBackup
    Write-Info "已临时备份现有 deploy\.env（确保主密钥不会丢失）"
}

function Build-MirrorURL([string]$Url) {
    if ([string]::IsNullOrWhiteSpace($Mirror)) { return $Url }
    return ($Mirror.TrimEnd("/") + "/" + $Url)
}

function Download-File([string]$Url, [string]$OutFile) {
    # Prefer Windows built-in curl.exe (native TLS 1.2/1.3 + honors HTTPS_PROXY cleanly!)
    $curlExe = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curlExe) {
        $cArgs = @("-fsSL", "--retry", "2", "--connect-timeout", "15", "-A", "anbo-alert-installer/1.0")
        if ($ProxyURL) { $cArgs += @("-x", $ProxyURL) }
        if ($Token)    { $cArgs += @("-H", "Authorization: Bearer $Token") }
        $cArgs += @("-o", $OutFile, $Url)
        & $curlExe.Source @cArgs
        if ($LASTEXITCODE -eq 0 -and (Test-Path $OutFile) -and (Get-Item $OutFile).Length -gt 0) {
            return
        }
        Write-Warn "curl.exe 下载失败 (exit=$LASTEXITCODE)，尝试使用 Invoke-WebRequest..."
    }

    $iwrArgs = @{
        Uri             = $Url
        OutFile         = $OutFile
        UseBasicParsing = $true
        Headers         = @{ "User-Agent" = "anbo-alert-installer/1.0" }
    }
    if ($Token)    { $iwrArgs["Headers"]["Authorization"] = "Bearer $Token" }
    if ($ProxyURL) { $iwrArgs["Proxy"] = $ProxyURL }
    Invoke-WebRequest @iwrArgs
}

function Sync-SourceFromGitHub {
    $hasGit = [bool](Get-Command git -ErrorAction SilentlyContinue)
    $parent = Split-Path -Parent $InstallDir
    if ($parent -and -not (Test-Path $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }

    if ($hasGit -and (Test-Path (Join-Path $InstallDir ".git"))) {
        Write-Info "使用 git 更新本地仓库..."
        Push-Location $InstallDir
        try {
            & git fetch origin $Ref --depth 1
            if ($LASTEXITCODE -eq 0) {
                & git checkout -f FETCH_HEAD
                if ($LASTEXITCODE -eq 0) {
                    Write-Ok "源码已更新到 $Ref"
                    return
                }
            }
        } finally {
            Pop-Location
        }
        Write-Warn "git 更新失败，自动回退为 GitHub ZIP 归档下载..."
    }

    if ($hasGit -and -not (Test-Path $InstallDir) -and [string]::IsNullOrWhiteSpace($Mirror)) {
        Write-Info "使用 git clone 拉取仓库..."
        $cloneUrl = if ($Token) {
            "https://x-access-token:$Token@github.com/$Repo.git"
        } else {
            "https://github.com/$Repo.git"
        }
        & git clone --depth 1 --branch $Ref $cloneUrl $InstallDir
        if ($LASTEXITCODE -eq 0) {
            if ($Token) {
                Push-Location $InstallDir
                try { & git remote set-url origin "https://github.com/$Repo.git" | Out-Null } finally { Pop-Location }
            }
            Write-Ok "仓库克隆完成"
            return
        }
        Write-Warn "git clone 失败，自动回退为 GitHub ZIP 归档下载..."
    }

    # Zero-git fallback: GitHub archive ZIP (honors proxy + mirror + TLS 1.2/1.3 via curl.exe!)
    $zipFile = Join-Path $env:TEMP ("anbo-alert-" + [Guid]::NewGuid().ToString("N") + ".zip")
    $extractDir = Join-Path $env:TEMP ("anbo-alert-ext-" + [Guid]::NewGuid().ToString("N"))
    try {
        $archiveUrl = if ($Token) {
            "https://api.github.com/repos/$Repo/zipball/$Ref"
        } else {
            Build-MirrorURL "https://github.com/$Repo/archive/refs/heads/$Ref.zip"
        }
        Write-Info "下载 GitHub 归档: $archiveUrl"
        try {
            Download-File -Url $archiveUrl -OutFile $zipFile
        } catch {
            if (-not $Token) {
                $tagUrl = Build-MirrorURL "https://github.com/$Repo/archive/$Ref.zip"
                Write-Warn "主地址失败，尝试备用地址: $tagUrl"
                Download-File -Url $tagUrl -OutFile $zipFile
            } else {
                throw
            }
        }
        New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
        Expand-Archive -Path $zipFile -DestinationPath $extractDir -Force
        $topDir = Get-ChildItem -Path $extractDir -Directory | Select-Object -First 1
        if (-not $topDir) { throw "解压归档后未找到根目录" }

        if (-not (Test-Path $InstallDir)) {
            New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        }
        Get-ChildItem -Path $topDir.FullName -Force | ForEach-Object {
            $dest = Join-Path $InstallDir $_.Name
            if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
            Move-Item -Path $_.FullName -Destination $dest
        }
        Write-Ok "已从 GitHub 归档解压到 $InstallDir"
    } finally {
        if (Test-Path $zipFile) { Remove-Item -Force $zipFile -ErrorAction SilentlyContinue }
        if (Test-Path $extractDir) { Remove-Item -Recurse -Force $extractDir -ErrorAction SilentlyContinue }
    }
}

try {
    if ($Action -in @("install", "update")) {
        Sync-SourceFromGitHub
    } elseif (-not (Test-Path $InstallDir)) {
        Write-Err "安装目录不存在: $InstallDir（请先执行 install）"
        return
    }

    if ($EnvBackup -and (Test-Path $EnvBackup)) {
        New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "deploy") | Out-Null
        Copy-Item -Force $EnvBackup $ExistingEnv
        Write-Ok "已恢复现有 deploy\.env"
    }

    $usePrebuilt = $false
    $overrideFile = Join-Path $InstallDir "deploy\docker-compose.override.yml"
    if ($Action -in @("install", "update") -and ($Mode -eq "image" -or $Mode -eq "auto")) {
        Write-Info "尝试拉取 GHCR 预构建镜像: $GhcrImage ..."
        $prevEAP = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $null = & docker pull $GhcrImage 2>$null
            $pullCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEAP
        }
        if ($pullCode -eq 0) {
            $usePrebuilt = $true
            $override = @"
services:
  anbo-alert:
    image: $GhcrImage
    pull_policy: missing
"@
            $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
            [System.IO.File]::WriteAllText($overrideFile, $override, $utf8NoBom)
            Write-Ok "已拉取预构建镜像 $GhcrImage（跳过源码编译！）"
        } elseif ($Mode -eq "image") {
            Write-Err "拉取预构建镜像 $GhcrImage 失败。若仓库尚未发布 GHCR 镜像，请改用 ANBO_MODE=source。"
            return
        } else {
            Write-Warn "未找到预构建镜像 $GhcrImage，自动回退为源码 docker compose build..."
            if (Test-Path $overrideFile) { Remove-Item -Force $overrideFile }
        }
    } elseif ($Mode -eq "source" -and (Test-Path $overrideFile)) {
        Remove-Item -Force $overrideFile
    }

    $innerScript = Join-Path $InstallDir "deploy\install.ps1"
    if (-not (Test-Path $innerScript)) {
        Write-Err "未找到 $innerScript，请检查仓库分支/目录结构。"
        return
    }

    $passArgs = @{ Action = $Action }
    if ($BindIP)             { $passArgs["BindIP"] = $BindIP }
    if ($Port -gt 0)         { $passArgs["Port"] = $Port }
    if ($PublicURL)          { $passArgs["PublicURL"] = $PublicURL }
    if ($EnableDockerProbe)  { $passArgs["EnableDockerProbe"] = $true }
    if ($SkipTailscaleServe) { $passArgs["SkipTailscaleServe"] = $true }
    if ($Yes)                { $passArgs["Yes"] = $true }

    if ($usePrebuilt -and $Action -in @("install", "update")) {
        $env:ANBO_PREBUILT_IMAGE = $GhcrImage
        Write-Info "使用预构建镜像启动容器..."
        & $innerScript @passArgs
        Remove-Item Env:\ANBO_PREBUILT_IMAGE -ErrorAction SilentlyContinue
    } else {
        & $innerScript @passArgs
    }
} finally {
    if ($EnvBackup -and (Test-Path $EnvBackup)) {
        Remove-Item -Force $EnvBackup -ErrorAction SilentlyContinue
    }
}

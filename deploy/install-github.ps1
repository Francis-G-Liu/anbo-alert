#Requires -Version 5.1
<#
.SYNOPSIS
    Anbo Alert — 以 GitHub 为源的 Windows Docker 一键安装/更新脚本
.DESCRIPTION
    无需手动 git clone，直接从 GitHub 拉取源码（或 GHCR 预构建镜像）并在
    Docker Desktop (WSL2) 中启动 Anbo Alert 单容器（Go 后端 + WebUI + Mihomo + SQLite）。
    支持公开仓库、私有仓库（GITHUB_TOKEN）、自定义镜像加速前缀以及无 git 环境。
.EXAMPLE
    # 一行安装（PowerShell）：
    irm https://raw.githubusercontent.com/Francis-G-Liu/anbo-alert/main/deploy/install-github.ps1 | iex

    # 指定版本 / 加速 / 强制源码构建：
    $env:ANBO_REF="v1.0.0"; $env:ANBO_MODE="source"
    irm https://raw.githubusercontent.com/Francis-G-Liu/anbo-alert/v1.0.0/deploy/install-github.ps1 | iex
#>
[CmdletBinding()]
param(
    [string]$Repo = "",
    [string]$Ref = "",
    [string]$InstallDir = "",
    [string]$Mirror = "",
    [string]$Token = "",
    [ValidateSet("", "auto", "image", "source")]
    [string]$Mode = "",
    [ValidateSet("", "install", "update", "status", "logs", "backup", "uninstall")]
    [string]$Action = "",
    [string]$BindIP = "",
    [int]$Port = 0,
    [string]$PublicURL = "",
    [switch]$EnableDockerProbe,
    [switch]$SkipTailscaleServe,
    [switch]$Yes
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# Defaults (can be passed via params OR env vars for `irm | iex`)
$DefaultRepo = "Francis-G-Liu/anbo-alert"
if (-not $Repo)       { $Repo       = if ($env:ANBO_REPO)        { $env:ANBO_REPO }        else { $DefaultRepo } }
if (-not $Ref)        { $Ref        = if ($env:ANBO_REF)         { $env:ANBO_REF }         else { "main" } }
if (-not $InstallDir) { $InstallDir = if ($env:ANBO_INSTALL_DIR) { $env:ANBO_INSTALL_DIR } else { Join-Path $env:USERPROFILE "anbo-alert" } }
if (-not $Mirror)     { $Mirror     = if ($env:ANBO_MIRROR)      { $env:ANBO_MIRROR }      else { "" } }
if (-not $Token)      { $Token      = if ($env:GITHUB_TOKEN)     { $env:GITHUB_TOKEN }     else { "" } }
if (-not $Mode)       { $Mode       = if ($env:ANBO_MODE)        { $env:ANBO_MODE.ToLower() } else { "auto" } }
if (-not $Action)     { $Action     = if ($env:ANBO_ACTION)      { $env:ANBO_ACTION.ToLower() } else { "install" } }
if (-not $Yes -and ($env:ANBO_YES -in @("1", "true", "TRUE", "yes"))) { $Yes = $true }
if (-not $EnableDockerProbe -and ($env:ANBO_ENABLE_DOCKER_PROBE -in @("1", "true", "TRUE"))) { $EnableDockerProbe = $true }
if (-not $SkipTailscaleServe -and ($env:ANBO_SKIP_TAILSCALE -in @("1", "true", "TRUE"))) { $SkipTailscaleServe = $true }
if (-not $BindIP -and $env:ANBO_BIND_IP) { $BindIP = $env:ANBO_BIND_IP }
if ($Port -eq 0 -and $env:ANBO_PORT)     { $Port = [int]$env:ANBO_PORT }
if (-not $PublicURL -and $env:ANBO_PUBLIC_BASE_URL) { $PublicURL = $env:ANBO_PUBLIC_BASE_URL }

function Write-Info([string]$Msg) { Write-Host "[INFO] $Msg" -ForegroundColor Gray }
function Write-Ok([string]$Msg)   { Write-Host "[ OK ] $Msg" -ForegroundColor Green }
function Write-Warn([string]$Msg) { Write-Host "[WARN] $Msg" -ForegroundColor Yellow }
function Write-Err([string]$Msg)  { Write-Host "[FAIL] $Msg" -ForegroundColor Red }

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "   Anbo Alert — GitHub 源 Docker 一键安装器 (Windows)" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Verify Docker Desktop first
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Err "未检测到 docker 命令。请先安装 Docker Desktop for Windows (WSL2 后端)。"
    exit 1
}
$null = & docker info 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Err "Docker Engine 未运行。请先启动 Docker Desktop 并等待状态变为 Running。"
    exit 1
}
Write-Ok "Docker Engine 就绪"

# 2. Ensure GitHub repo slug is specified
if (-not $Repo -or $Repo -notmatch '^[^/\s]+/[^/\s]+$') {
    if ($Yes) {
        Write-Err "请通过 -Repo 或环境变量 ANBO_REPO 指定 GitHub 仓库（格式: owner/repo）。"
        exit 1
    }
    $Repo = (Read-Host "请输入 GitHub 仓库（格式: owner/repo）").Trim()
    if ($Repo -notmatch '^[^/\s]+/[^/\s]+$') {
        Write-Err "仓库格式无效: $Repo（示例: yourname/anbo-alert）"
        exit 1
    }
}
$RepoLower = $Repo.ToLower()
$GhcrImage = "ghcr.io/$RepoLower`:$(if ($Ref -eq 'main' -or $Ref -eq 'master') { 'latest' } else { $Ref })"
Write-Info "仓库: https://github.com/$Repo (ref: $Ref)"
Write-Info "目录: $InstallDir"
Write-Info "模式: $Mode (优先 GHCR 镜像: $GhcrImage)"

# 3. Preserve existing deploy/.env if present
$EnvBackup = $null
$ExistingEnv = Join-Path $InstallDir "deploy\.env"
if (Test-Path $ExistingEnv) {
    $EnvBackup = [System.IO.Path]::GetTempFileName()
    Copy-Item -Force $ExistingEnv $EnvBackup
    Write-Info "已临时备份现有 deploy\.env（确保 ANBO_MASTER_KEY 与数据密钥不会丢失）"
}

function Build-MirrorURL([string]$Url) {
    if ([string]::IsNullOrWhiteSpace($Mirror)) { return $Url }
    $m = $Mirror.TrimEnd("/") + "/"
    return $m + $Url
}

function Get-GitHubHeaders {
    $h = @{ "User-Agent" = "anbo-alert-installer/1.0" }
    if ($Token) {
        $h["Authorization"] = "Bearer $Token"
    }
    return $h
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
            if ($LASTEXITCODE -ne 0) { throw "git fetch 失败" }
            & git checkout -f FETCH_HEAD
            if ($LASTEXITCODE -ne 0) { throw "git checkout 失败" }
        } finally {
            Pop-Location
        }
        Write-Ok "源码已更新到 $Ref"
        return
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
            # Strip token from git remote config so it isn't stored plaintext on disk
            if ($Token) {
                Push-Location $InstallDir
                try { & git remote set-url origin "https://github.com/$Repo.git" | Out-Null } finally { Pop-Location }
            }
            Write-Ok "仓库克隆完成"
            return
        }
        Write-Warn "git clone 失败，自动回退为 GitHub ZIP 归档下载..."
    }

    # Zero-git fallback: GitHub API/Archive ZIP download
    $zipFile = Join-Path $env:TEMP ("anbo-alert-" + [Guid]::NewGuid().ToString("N") + ".zip")
    $extractDir = Join-Path $env:TEMP ("anbo-alert-ext-" + [Guid]::NewGuid().ToString("N"))
    try {
        $archiveUrl = if ($Token) {
            "https://api.github.com/repos/$Repo/zipball/$Ref"
        } else {
            Build-MirrorURL "https://github.com/$Repo/archive/$Ref.zip"
        }
        Write-Info "下载 GitHub 归档: $archiveUrl"
        Invoke-WebRequest -Uri $archiveUrl -Headers (Get-GitHubHeaders) -OutFile $zipFile -UseBasicParsing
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
        exit 1
    }

    # Restore backed-up deploy/.env
    if ($EnvBackup -and (Test-Path $EnvBackup)) {
        New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "deploy") | Out-Null
        Copy-Item -Force $EnvBackup $ExistingEnv
        Write-Ok "已恢复现有 deploy\.env"
    }

    # Optional GHCR prebuilt image mode (skip local Go/Node compilation!)
    $usePrebuilt = $false
    $overrideFile = Join-Path $InstallDir "deploy\docker-compose.override.yml"
    if ($Action -in @("install", "update") -and ($Mode -eq "image" -or $Mode -eq "auto")) {
        Write-Info "尝试拉取 GitHub Container Registry 预构建镜像: $GhcrImage ..."
        $null = & docker pull $GhcrImage 2>&1
        if ($LASTEXITCODE -eq 0) {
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
            Write-Err "拉取预构建镜像 $GhcrImage 失败。若仓库尚未发布 GHCR 镜像，请改用 -Mode source。"
            exit 1
        } else {
            Write-Warn "未找到预构建镜像 $GhcrImage，自动回退为源码 docker compose build..."
            if (Test-Path $overrideFile) { Remove-Item -Force $overrideFile }
        }
    } elseif ($Mode -eq "source" -and (Test-Path $overrideFile)) {
        Remove-Item -Force $overrideFile
    }

    # Hand off to deploy/install.ps1 to manage .env secrets, Docker Compose, healthcheck & Tailscale Serve
    $innerScript = Join-Path $InstallDir "deploy\install.ps1"
    if (-not (Test-Path $innerScript)) {
        Write-Err "未找到 $innerScript，请检查仓库分支/目录结构。"
        exit 1
    }

    $passArgs = @{ Action = $Action }
    if ($BindIP)             { $passArgs["BindIP"] = $BindIP }
    if ($Port -gt 0)         { $passArgs["Port"] = $Port }
    if ($PublicURL)          { $passArgs["PublicURL"] = $PublicURL }
    if ($EnableDockerProbe)  { $passArgs["EnableDockerProbe"] = $true }
    if ($SkipTailscaleServe) { $passArgs["SkipTailscaleServe"] = $true }
    if ($Yes)                { $passArgs["Yes"] = $true }

    # Avoid unnecessary `--build` when GHCR prebuilt image is already pulled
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

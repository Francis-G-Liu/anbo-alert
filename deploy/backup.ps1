<#
.SYNOPSIS
  Safe hot backup for Anbo Alert SQLite WAL database running in Docker Desktop.

.DESCRIPTION
  Uses `sqlite3 ... "VACUUM INTO ..."` inside the running container so WAL pages
  are flushed into a consistent standalone snapshot. Never copy `/data/anbo.db`
  directly while the container is writing to it.

.EXAMPLE
  .\backup.ps1
  .\backup.ps1 -ContainerName anbo-alert -BackupDir "D:\Backups\AnboAlert" -Keep 14
#>
[CmdletBinding()]
param(
    [string]$ContainerName = "anbo-alert",
    [string]$BackupDir = "$PSScriptRoot\backups",
    [int]$Keep = 14,
    [switch]$IncludeMasterKey
)

$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null

$timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmssZ")
$tmpInContainer = "/data/.backup-tmp-$timestamp.db"
$localBackup = Join-Path $BackupDir "anbo-$timestamp.db"

try {
    Write-Host "[1/4] Creating consistent SQLite snapshot via VACUUM INTO..."
    docker exec $ContainerName sqlite3 /data/anbo.db "VACUUM INTO '$tmpInContainer';" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "docker exec sqlite3 VACUUM INTO failed (exit code $LASTEXITCODE)"
    }

    Write-Host "[2/4] Verifying snapshot integrity..."
    $integrity = docker exec $ContainerName sqlite3 $tmpInContainer "PRAGMA integrity_check;"
    if ($LASTEXITCODE -ne 0 -or ($integrity.Trim() -ne "ok")) {
        throw "SQLite integrity_check failed: $integrity"
    }

    Write-Host "[3/4] Copying snapshot to $localBackup ..."
    docker cp "${ContainerName}:${tmpInContainer}" $localBackup
    if ($LASTEXITCODE -ne 0) {
        throw "docker cp failed (exit code $LASTEXITCODE)"
    }

    if ($IncludeMasterKey) {
        $keyBackup = Join-Path $BackupDir "master-key-$timestamp.key"
        docker cp "${ContainerName}:/data/.master.key" $keyBackup 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "      Saved .master.key to $keyBackup (STORE SECURELY!)"
        } else {
            Write-Warning "      /data/.master.key not found (you may be using ANBO_MASTER_KEY in .env)."
        }
    } else {
        Write-Warning "Reminder: back up ANBO_MASTER_KEY (or /data/.master.key) separately! Without it, encrypted Bark keys and probe secrets cannot be decrypted."
    }

    Write-Host "[4/4] Pruning backups older than the newest $Keep snapshots..."
    Get-ChildItem -Path $BackupDir -Filter "anbo-*.db" |
        Sort-Object LastWriteTime -Descending |
        Select-Object -Skip $Keep |
        ForEach-Object {
            Remove-Item -Force $_.FullName
            Write-Host "      Removed old backup: $($_.Name)"
        }

    $sizeKB = [math]::Round((Get-Item $localBackup).Length / 1KB, 1)
    Write-Host "Backup complete: $localBackup ($sizeKB KB)"
}
finally {
    # Always clean up the temporary snapshot file inside the container.
    docker exec $ContainerName rm -f $tmpInContainer 2>$null | Out-Null
}

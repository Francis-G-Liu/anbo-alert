# Anbo Alert — Windows Docker Desktop (WSL2) + Tailscale 部署指南

本指南说明如何在一台常驻开机的 Windows 电脑上通过 **Docker Desktop (WSL2 后端)** 部署 **Anbo Alert**，并通过 **Tailscale Serve** 为手机（iPhone）与电脑提供自动 HTTPS 私人访问。

---

## 0. 一键安装脚本（推荐）

### 方式 A：以 GitHub 为源一行远程安装（无需手动 git clone）

> 仓库地址：`https://github.com/Francis-G-Liu/anbo-alert`
> 仓库推送到 `main` 或打 `v*` 标签后，[docker-publish.yml](../.github/workflows/docker-publish.yml) 会自动构建多架构镜像并发布到 `ghcr.io/francis-g-liu/anbo-alert`；脚本会**优先拉取预构建镜像秒启**，找不到镜像时自动回退为源码 `docker compose build`。

- **Windows PowerShell**：
  ```powershell
  irm https://raw.githubusercontent.com/Francis-G-Liu/anbo-alert/main/deploy/install-github.ps1 | iex
  ```
  - 指定版本：`$env:ANBO_REF="v1.0.0"`
  - 国内归档加速：`$env:ANBO_MIRROR="https://ghproxy.net/"`
  - 强制源码构建或镜像模式：`$env:ANBO_MODE="source"` / `"image"` / `"auto"`
  - 后续更新 / 状态 / 备份：`$env:ANBO_ACTION="update"` 后重新运行同一行即可（自动保留 `deploy\.env` 主密钥与 `anbo_data` 数据卷！）

- **Linux / macOS / WSL2**：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/Francis-G-Liu/anbo-alert/main/deploy/install-github.sh | bash
  ```

### 方式 B：本地仓库直接运行

仓库 `deploy/` 目录已提供交互式一键安装与管理脚本（自动检测 Docker/Tailscale、用 CSPRNG 生成强随机主密钥/JWT 密钥/管理员密码、构建单容器、等待 `/readyz` 就绪并可选自动执行 `tailscale serve` HTTPS）：

- **Windows 图形化菜单**：直接双击 **`deploy\install.bat`**（自动绕过 PowerShell ExecutionPolicy）
- **Windows PowerShell**：
  ```powershell
  cd deploy
  .\install.ps1                    # 首次安装 / 交互配置
  .\install.ps1 -Action update     # 更新并重建（保留数据与密钥）
  .\install.ps1 -Action status     # 查看容器、健康检查与 Tailscale 状态
  .\install.ps1 -Action logs       # 实时日志
  .\install.ps1 -Action backup     # 执行 SQLite 安全热备份
  .\install.ps1 -Action uninstall  # 卸载容器（默认保留数据卷 anbo_data）
  ```
- **Linux / macOS / WSL2**：
  ```bash
  ./deploy/install.sh install      # 或 update / status / logs / backup / uninstall
  ```

如需手动配置与部署，可继续阅读下方步骤。

---

## 1. Windows Docker Desktop (WSL2) 快速启动

### 前置条件
- Windows 10/11 已启用 WSL2
- 已安装 **Docker Desktop for Windows**，并在 `Settings -> General` 中勾选 **Use the WSL 2 based engine**
- （推荐）已在 Windows 上安装并登录 **Tailscale**

### 部署步骤

打开 **PowerShell**，进入仓库的 `deploy` 目录：

```powershell
cd deploy
Copy-Item .env.example .env
```

生成随机密钥（`ANBO_MASTER_KEY` 和 `ANBO_JWT_SECRET`）：

```powershell
# 生成 32 字节 Master Key (Base64)
[Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Maximum 256 }))

# 生成 48 字节 JWT Secret (Base64)
[Convert]::ToBase64String((1..48 | ForEach-Object { Get-Random -Maximum 256 }))
```

编辑 `deploy/.env`，填入：
- `ANBO_MASTER_KEY`：用于加密存储在 SQLite 中的 Bark Device Key、AES 密钥及探测凭据
- `ANBO_JWT_SECRET`：JWT 签名密钥
- `ANBO_ADMIN_PASSWORD`：首次初始化管理员密码（登录后请及时修改）
- `ANBO_PUBLIC_BASE_URL`：你的 Tailscale HTTPS 地址，例如 `https://my-pc.tail12345.ts.net`
- `ANBO_BIND_IP`：使用 Tailscale Serve 时保持 `127.0.0.1`（避免直接暴露到局域网）

构建并启动：

```powershell
docker compose up -d --build
docker compose ps
docker compose logs -f anbo-alert
```

验证健康检查：

```powershell
Invoke-RestMethod http://127.0.0.1:8080/healthz
```

> **⚠️ 重要警示：切勿使用 Windows NTFS 路径挂载 SQLite 数据库！**
> `docker-compose.yml` 已默认使用 **Docker Named Volume (`anbo_data:/data`)**，它位于 WSL2 原生 ext4 文件系统内。
> **不要**将其改为 `./data:/data` 或 `C:\anbo\data:/data` 这类 NTFS bind mount——SQLite 在 WAL 模式下依赖 POSIX 共享内存锁（`-wal` / `-shm`），跨越 WSL2 drvfs/9p 挂载极易导致数据库锁定超时、严重掉速甚至损坏。

---

## 2. 配置 Tailscale Serve 自动 HTTPS 与 iPhone 访问

### 开启 Tailscale HTTPS
1. 登录 [Tailscale Admin Console](https://login.tailscale.com/admin/dns)
2. 确认已开启 **MagicDNS** 与 **HTTPS Certificates**

### 配置 Tailscale Serve（仅限 Tailnet 内部访问，不暴露公网）

在 Windows PowerShell 中执行：

```powershell
tailscale serve --bg http://127.0.0.1:8080
tailscale serve status
```

完成后，你会获得一个带自动 TLS 证书的私有域名，例如：
```
https://<你的主机名>.<你的tailnet>.ts.net
```

确保 `.env` 中配置了：
```env
ANBO_BIND_IP=127.0.0.1
ANBO_PUBLIC_BASE_URL=https://<你的主机名>.<你的tailnet>.ts.net
ANBO_COOKIE_SECURE=auto
ANBO_TRUST_PROXY_CIDRS=127.0.0.1/32,::1/128,100.64.0.0/10,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
```

修改 `.env` 后重启容器生效：
```powershell
docker compose up -d
```

### iPhone 访问
1. 在 iPhone 上安装并登录同一 Tailnet 的 **Tailscale App**
2. 打开 Safari 访问 `https://<你的主机名>.<你的tailnet>.ts.net`
3. 点击「分享 -> 添加到主屏幕」，即可作为全屏 Web App 随时查看状态、执行「立即探测」或确认告警
4. 后续可配合 API Key 在 iPhone **快捷指令（Shortcuts）** 中查询状态或推送 Heartbeat

如以后需要取消映射：
```powershell
tailscale serve reset
```

---

## 3. WSL2 ICMP 注意事项与替代方案

`docker-compose.yml` 已添加 `cap_add: [NET_RAW]`，但受限于 WSL2 NAT/防火墙策略与容器权限，ICMP Ping 在部分 Windows 环境中可能存在以下现象：
- 探测公网 IP 正常，但探测部分内网/VPN 主机时丢包或返回权限错误
- 容器如改成非 root 用户（`USER anbo`），若未给二进制赋予 `cap_net_raw+ep` 或内核 `net.ipv4.ping_group_range` 未覆盖 UID `10001`，原始 ICMP socket 会报错
- 部分目标主机/云防火墙默认丢弃 ICMP Echo

**验证方式**：在容器内测试，或在 WebUI「协议能力」中查看启动时的 ICMP 自检状态。

**推荐替代方案**：
- 服务器存活优先使用 **TCP 端口探测**（如 `22` / `443` / `80` / `3389`），穿透性与准确率远高于 ICMP
- Web/API 服务优先使用 **HTTP(S) / TLS** 探测，可同时验证状态码、关键词与证书剩余天数
- 路由器/内网网关可使用 **DNS / SNMP / TCP** 探测作为替代

---

## 4. 禁止 Windows 休眠与开机自启

作为 24/7 监控宿主，请做好以下设置：

### 关闭休眠与睡眠
1. 打开 **设置 -> 系统 -> 电源和电池 -> 屏幕和睡眠**
   - 接通电源时，将「使设备进入睡眠状态」设为 **从不**
2. （可选）管理员 PowerShell 直接关闭休眠：
   ```powershell
   powercfg /change standby-timeout-ac 0
   powercfg /change hibernate-timeout-ac 0
   ```
3. 网卡省电：在「设备管理器 -> 网络适配器 -> 属性 -> 电源管理」中取消勾选「允许计算机关闭此设备以节约电源」。

### Docker Desktop 与容器自启
1. Docker Desktop -> `Settings -> General`：勾选 **Start Docker Desktop when you sign in**
2. Tailscale 系统托盘菜单：确保开启开机启动（Windows 服务 `Tailscale` 默认自动启动）
3. `docker-compose.yml` 已设置 `restart: unless-stopped`，Docker 启动后 `anbo-alert` 会自动拉起
4. 若需断电重启后免手动登录桌面：可将 Docker 运维脚本放到任务计划程序或保持自动登录（请评估物理环境安全）

---

## 5. 启用只读 `docker-socket-proxy`（可选）

出于最小权限原则，**不要**把 `/var/run/docker.sock` 直接挂载进 `anbo-alert`。
`docker-compose.yml` 内置了一个通过 Compose Profile 隔离的只读代理 `tecnativa/docker-socket-proxy`：
- 仅开放 `CONTAINERS=1`、`INFO=1`、`PING=1`
- 所有写操作及敏感接口（`POST=0`、`EXEC=0`、`SECRETS=0`、`VOLUMES=0`、`IMAGES=0`、`AUTH=0` 等）全部显式关闭
- **不向宿主机映射端口**，仅在 Compose 内部网络可达

启用步骤：
1. 在 `deploy/.env` 中设置：
   ```env
   ANBO_ENABLE_DOCKER_PROBE=true
   ```
2. 使用 `docker-probe` profile 启动：
   ```powershell
   docker compose --profile docker-probe up -d
   ```
3. 在 Anbo Alert 中新增 Docker 类型监控，Docker Host 填写：
   ```
   http://docker-proxy:2375
   ```

---

## 6. 接入官方 Bark 与自建 `bark-server`（Tailscale）

确保 `.env` 中保持：
```env
ANBO_ALLOW_PRIVATE_IPS=true
```
这样 Anbo Alert 才可以访问 Tailscale 网段（`100.64.0.0/10`）和局域网中的自建服务（同时仍通过 `ANBO_BLOCK_METADATA_IPS=true` 拦截云元数据 SSRF `169.254.169.254`）。

### 官方 Bark
- Server URL：`https://api.day.app`
- Device Key：在 iPhone Bark App 中复制（支持多个 Key 批量推送）
- 加密推送（可选但推荐）：开启 **AES-256-CBC**（或 GCM）与随机 IV，在 Bark App -> 右上角「推送加密」填入相同 Key 即可（Anbo Alert 会在数据库中使用 `ANBO_MASTER_KEY` 加密保存你的 Bark 密钥）

### 自建 `bark-server`（通过 Tailscale 私有访问）
- 若 `bark-server` 部署在另一台 Tailscale 设备（例如 NAS / VPS）上：
  - Server URL 填入：`https://<bark-host>.<tailnet>.ts.net` 或 `http://100.x.y.z:8080`
- 若 `bark-server` 部署在同一台 Windows Docker Desktop 宿主机上：
  - 若在同一 Compose 网络中可用服务名 `http://bark-server:8080`
  - 若通过宿主机暴露端口可用 `http://host.docker.internal:<port>`
- 如自建服务器使用自签证书，可在通道设置中开启 `TLS Skip Verify`
- 如自建服务器前置了 Basic Auth 或自定义 Token Header，可在 `Auth Headers` 中填写（加密存储）

配置完成后，点击「发送测试推送」验证端到端送达与加密解密是否正常。

---

## 7. 备份与恢复（SQLite WAL 热备份）

> **⚠️ 警告：运行中切勿直接 `docker cp anbo-alert:/data/anbo.db`！**
> 直接拷贝活跃的 WAL 数据库可能遗漏 `-wal` 中尚未 checkpoint 的事务，导致备份损坏。

### 自动/手动备份

在 `deploy` 目录下执行 PowerShell 脚本（内部自动使用 `sqlite3 ... "VACUUM INTO ..."` 并校验 `PRAGMA integrity_check`）：

```powershell
# 仅备份数据库（默认保留最近 14 份）
.\backup.ps1

# 自定义目录与保留份数，同时导出 /data/.master.key（若未使用 ANBO_MASTER_KEY）
.\backup.ps1 -BackupDir "D:\Backups\AnboAlert" -Keep 30 -IncludeMasterKey
```

WSL / Linux / macOS 可使用：
```bash
chmod +x ./backup.sh
./backup.sh
```

> **🔑 务必单独安全备份密钥！**
> 如果你的 Bark Device Key、加密密钥或探测密码是以密文形式存入 SQLite 的：
> - 若在 `.env` 中显式设置了 `ANBO_MASTER_KEY`，请将 `.env` 或该密钥单独备份至密码管理器
> - 若未设置 `ANBO_MASTER_KEY`，程序会在首次启动时生成 `/data/.master.key`，务必一并备份；**丢失主密钥后，已有数据库中的加密凭据将无法解密**。

可结合 Windows「任务计划程序」每天定时执行：
- 程序：`powershell.exe`
- 参数：`-NoProfile -ExecutionPolicy Bypass -File "C:\path\to\Anbo Alert\deploy\backup.ps1" -BackupDir "D:\Backups\AnboAlert"`

### 恢复步骤

```powershell
# 1. 停止应用容器（避免恢复期间写入）
docker compose stop anbo-alert

# 2. 将备份文件与（如需）主密钥写回命名卷 anbo_data
docker run --rm `
  -v anbo_data:/data `
  -v "D:\Backups\AnboAlert:/backup:ro" `
  alpine:3.21 sh -c "rm -f /data/anbo.db-wal /data/anbo.db-shm && cp /backup/anbo-YYYYMMDD-HHMMSSZ.db /data/anbo.db"

# 如使用自动生成的 .master.key 且需要一并恢复：
# docker run --rm -v anbo_data:/data -v "D:\Backups\AnboAlert:/backup:ro" alpine:3.21 cp /backup/master-key-YYYYMMDD-HHMMSSZ.key /data/.master.key

# 3. 校验恢复后的数据库
docker run --rm -v anbo_data:/data alpine:3.21 sh -c "apk add --no-cache sqlite && sqlite3 /data/anbo.db 'PRAGMA integrity_check;'"

# 4. 重新启动服务
docker compose start anbo-alert
```

# Anbo Alert

面向内部团队的**实时服务器 / 节点 / 服务在线检测与告警平台**，单容器打包 **Go 后端 + React WebUI + Mihomo v1.19 加密代理引擎 + SQLite WAL**，专为 **Windows Docker Desktop (WSL2) + Tailscale + iPhone Bark** 优化。

## 一键安装（Docker 容器）

### Windows PowerShell（推荐）

```powershell
irm https://raw.githubusercontent.com/Francis-G-Liu/anbo-alert/main/deploy/install-github.ps1 | iex
```

### Linux / macOS / WSL2

```bash
curl -fsSL https://raw.githubusercontent.com/Francis-G-Liu/anbo-alert/main/deploy/install-github.sh | bash
```

> 安装器会自动检测 Docker 与 Tailscale，使用 CSPRNG 生成 `ANBO_MASTER_KEY` / `ANBO_JWT_SECRET`，优先拉取 `ghcr.io/francis-g-liu/anbo-alert:latest` 预构建镜像（找不到时自动回退为源码 `docker compose build`），等待 `/readyz` 健康后可选自动配置 `tailscale serve --bg http://127.0.0.1:8080` HTTPS 映射。

### 常用运维参数

- 更新升级（自动保留 `deploy/.env` 密钥与 `anbo_data` 数据卷）：
  - Windows：`$env:ANBO_ACTION="update"; irm https://raw.githubusercontent.com/Francis-G-Liu/anbo-alert/main/deploy/install-github.ps1 | iex`
  - Linux/macOS：`ANBO_ACTION=update curl -fsSL https://raw.githubusercontent.com/Francis-G-Liu/anbo-alert/main/deploy/install-github.sh | bash`
- 其他操作：`ANBO_ACTION=status | logs | backup | uninstall`
- 国内归档加速：`$env:ANBO_MIRROR="https://ghproxy.net/"`（或 `ANBO_MIRROR=https://ghproxy.net/`）
- 强制源码构建：`$env:ANBO_MODE="source"`（默认 `auto`）

详细部署与故障排查见 [deploy/README_WINDOWS_TAILSCALE.md](deploy/README_WINDOWS_TAILSCALE.md)。

## 核心特性

- **23 类真实监控协议**（含 SSRF / DNS 重绑定防护与 TLS 证书到期预警）：
  - Web / TLS：`http`（含 HTTPS / 关键词 / 正则 / JSONPath / 分段耗时）、`tls`、`websocket`
  - 网络层：`tcp`、`udp`、`icmp`（含 WSL2 能力自检）、`dns`（UDP/TCP/DoT/DoH）、`ntp`、`snmp`（v1/v2c/v3）
  - 应用 / 邮件 / 远程：`grpc`、`mqtt`（3.1.1）、`smtp`、`imap`、`pop3`、`ssh`（指纹校验）、`ftp`
  - 数据库 / 缓存：`redis`、`postgres`、`mysql`、`mongodb`
  - 容器 / 被动：`docker`（只读代理，双门禁）、`heartbeat`（被动 Token 推送）
  - 加密代理：`clash_proxy`（内嵌 **`github.com/metacubex/mihomo v1.19.36`**）
- **Clash / Mihomo 订阅与测速**：
  - 支持导入订阅 URL（解析 `subscription-userinfo` 流量/到期时间与定时自动同步）、Clash YAML、Base64 / URI 列表
  - 支持 `ss` / `ssr` / `vmess` / `vless`（REALITY/Vision）/ `trojan` / `hysteria` / `hysteria2` / `tuic` / `wireguard` / `snell` / `anytls` / `mieru` / `http` / `socks5` / `ssh` 等全协议
  - 延迟/可用性检测、出口 IP 查询、流式下载测速（Mbps）、一键转为持续监控并联动 Bark 告警
- **完整 Bark 通知适配**：
  - 覆盖官方 `api.day.app` 与自建 `bark-server`、`POST /push` 全参数、多设备 `device_keys` 自动分片
  - 完整 **AES-128/192/256 × CBC/ECB/GCM** 端到端加密、4 KB APNs 截断保护、`id`/`delete` 更新与恢复撤回、31 种内置铃声
  - 安全模板引擎、跨零点免打扰（支持 `critical` 穿透）、重复提醒、超时升级、持久化重试队列
- **内部多用户权限与服务级授权**：
  - 完全关闭自助注册（无 `/auth/register`），账号仅管理员创建
  - 系统级 RBAC + 细粒度权限项 + `group → node → monitor` 级联授权（`view` / `operate` / `manage`、有效期、所有权移交与审计日志）
  - 全敏感字段（Bark Key、AES Key、订阅 URL、代理密码/UUID、监控凭据）AES-256-GCM 落库加密，API 统一脱敏
- **现代化 WebUI 与预留 iPhone API**：
  - React 19 + TypeScript + Tailwind v4 + Recharts + Lucide，深色石墨 / 浅色双主题，实时 SSE 推送
  - 完整 OpenAPI 3.1 契约见 [docs/openapi.json](docs/openapi.json)（服务端同时暴露于 `/api/v1/openapi.json`），已预留 `/api/v1/mobile/bootstrap`、`/api/v1/devices/register` 与 `anboalert://` 深链

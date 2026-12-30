# Anbo Alert — iOS 客户端（Liquid Glass）

原生 SwiftUI iOS 应用，基于 **Xcode 27 / iOS 26+ 原生 Liquid Glass** 设计（`glassEffect`、环境光极光背景、半透明胶囊、实时呼吸灯状态球），同时向下兼容 iOS 18（自动降级为 `.ultraThinMaterial` + 高光描边）。

## 功能模块
- **总览**：24 小时可用率环形仪表、实时 KPI 卡片（在线 / 降级 / 离线 / 未恢复告警）、节点健康概览、SSE 实时动态流。
- **监控**：搜索与状态胶囊筛选、长按快捷菜单（立即检测 / 暂停 / 恢复 / 删除）、详情页延迟曲线（Swift Charts）与 TLS 证书到期提醒、极简纯中文「新增监控」弹窗。
- **告警**：按未恢复 / 已确认 / 已恢复筛选，一键确认与标记恢复。
- **代理节点**：Clash/Mihomo 订阅流量进度条、节点延迟/速度测试与一键转为持续监控。
- **设置**：
  - **Bark 推送渠道**：新增 / 删除 / 测试推送，支持全部内置音色与**自定义音色名**输入。
  - **AI MCP 接入**：查看端点并一键生成/复制个人 API Key。
  - **外观模式**：跟随系统 / 深色 / 浅色。
- **深链支持**：注册 `anboalert://` URL Scheme（如 `anboalert://monitor/<id>`、`anboalert://incidents`、`anboalert://bark`、`anboalert://clash`）。
- **安全存储**：服务器地址、Access Token、Refresh Token 全部存于 iOS Keychain。

## 打开与真机安装
1. 用 Xcode 打开 `ios/AnboAlert.xcodeproj`（如需重新生成工程，运行 `cd ios && xcodegen generate`）。
2. 在 **Signing & Capabilities** 选择你的 Apple ID / Team。
3. 连接 iPhone 并点击 **Run** 安装；确保 iPhone 已开启 **Tailscale**。
4. 默认连接地址：`https://anbo-alert.tail730d4.ts.net`（登录页可展开「服务器地址」修改）。

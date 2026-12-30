import SwiftUI

struct OverviewView: View {
    @Environment(AppState.self) private var state

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 12) {
                    heroCard
                    kpiGrid
                    if state.openIncidentsCount > 0 {
                        activeIncidentsBanner
                    }
                    nodesSection
                    recentEventsSection
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
            }
            .scrollContentBackground(.hidden)
            .navigationTitle("Anbo Alert")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(state.sseConnected ? Color(red: 0.06, green: 0.78, blue: 0.52) : Color.orange)
                            .frame(width: 7, height: 7)
                        Text(state.sseConnected ? "实时" : "重连中")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .liquidPill()
                }
            }
            .refreshable {
                await state.refreshAll()
            }
        }
    }

    private var heroCard: some View {
        let sum = state.summary
        let total = max(sum?.total_monitors ?? 0, 1)
        let up = sum?.up ?? 0
        let degraded = sum?.degraded ?? 0
        let down = sum?.down ?? 0
        let uptime = sum?.uptime_24h ?? 100
        let healthRatio = Double(up) / Double(total)
        let accent: Color = down > 0 ? Color(red: 0.96, green: 0.28, blue: 0.42) : degraded > 0 ? .orange : Color(red: 0.06, green: 0.78, blue: 0.52)
        let headline = down > 0 ? "存在 \(down) 项离线服务" : degraded > 0 ? "\(degraded) 项服务延迟偏高" : "全部服务运行正常"

        return HStack(spacing: 18) {
            ZStack {
                Circle()
                    .stroke(Color.primary.opacity(0.08), lineWidth: 10)
                Circle()
                    .trim(from: 0, to: (sum?.total_monitors ?? 0) == 0 ? 1 : max(healthRatio, 0.04))
                    .stroke(accent, style: StrokeStyle(lineWidth: 10, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                    .animation(.spring(response: 0.7, dampingFraction: 0.8), value: healthRatio)
                VStack(spacing: 1) {
                    Text(String(format: "%.1f%%", uptime))
                        .font(.system(size: 18, weight: .bold).monospacedDigit())
                    Text("24h 可用")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .frame(width: 96, height: 96)

            VStack(alignment: .leading, spacing: 6) {
                Text(headline)
                    .font(.headline)
                Text("共 \(sum?.total_monitors ?? 0) 个监控 · \(sum?.total_nodes ?? 0) 台节点 · \(sum?.total_groups ?? 0) 个分组")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if let exp = sum?.tls_expiring, exp > 0 {
                    Label("\(exp) 张证书即将过期", systemImage: "lock.trianglebadge.exclamationmark")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.orange)
                        .padding(.top, 2)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(18)
        .liquidCard(cornerRadius: 26, tint: accent)
    }

    private var kpiGrid: some View {
        let sum = state.summary
        return LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
            kpiTile(title: "在线", value: "\(sum?.up ?? 0)", icon: "checkmark.circle.fill", color: StatusStyle.color(for: "up"))
            kpiTile(title: "降级", value: "\(sum?.degraded ?? 0)", icon: "exclamationmark.circle.fill", color: StatusStyle.color(for: "degraded"))
            kpiTile(title: "离线", value: "\(sum?.down ?? 0)", icon: "xmark.circle.fill", color: StatusStyle.color(for: "down"))
            kpiTile(title: "告警", value: "\(sum?.open_incidents ?? 0)", icon: "bell.badge.fill", color: (sum?.open_incidents ?? 0) > 0 ? StatusStyle.color(for: "down") : .secondary)
        }
    }

    private func kpiTile(title: String, value: String, icon: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Image(systemName: icon)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(color)
            Text(value)
                .font(.title3.weight(.bold).monospacedDigit())
            Text(title)
                .font(.caption2.weight(.medium))
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 10)
        .padding(.vertical, 10)
        .liquidCard(cornerRadius: 15, tint: color)
    }

    private var activeIncidentsBanner: some View {
        Button {
            state.selectedTab = .incidents
        } label: {
            HStack(spacing: 12) {
                LiquidStatusOrb(status: "down", size: 8)
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(state.openIncidentsCount) 条未恢复告警需要关注")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    if let first = state.incidents.first(where: { $0.state == "open" }) {
                        Text("\(first.monitor_name ?? "监控项") · \(first.last_error ?? first.summary ?? "探测失败")")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(14)
            .liquidCard(cornerRadius: 20, tint: StatusStyle.color(for: "down"), interactive: true)
        }
        .buttonStyle(.plain)
    }

    private var nodesSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("节点状态")
                    .font(.headline)
                Spacer()
                Text("\(state.nodes.count) 台")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if state.nodes.isEmpty {
                Text("暂无节点，可在“监控”页添加监控项。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
                    .liquidCard(cornerRadius: 18)
            } else {
                ForEach(state.nodes) { node in
                    HStack(spacing: 12) {
                        LiquidStatusOrb(status: node.derived_status ?? "pending", size: 7)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(node.name)
                                .font(.subheadline.weight(.semibold))
                            if let host = node.host, !host.isEmpty {
                                Text(host)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        VStack(alignment: .trailing, spacing: 2) {
                            Text("\(node.up_count ?? 0)/\(node.monitor_count ?? 0) 在线")
                                .font(.caption.weight(.medium).monospacedDigit())
                            if let region = node.region, !region.isEmpty {
                                Text(region)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 12)
                    .liquidCard(cornerRadius: 18)
                }
            }
        }
    }

    private var recentEventsSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("实时动态")
                .font(.headline)
            if state.recentEvents.isEmpty {
                Text("实时流已连接，等待新的探测事件…")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(14)
                    .liquidCard(cornerRadius: 18)
            } else {
                VStack(spacing: 8) {
                    ForEach(state.recentEvents.prefix(5)) { ev in
                        let status = ev.payload?["status"]?.stringValue ?? "up"
                        let mid = ev.payload?["monitor_id"]?.stringValue ?? ""
                        let mName = state.monitors.first(where: { $0.id == mid })?.name ?? "监控项"
                        let ms = ev.payload?["latency_ms"]?.doubleValue ?? 0
                        HStack(spacing: 10) {
                            Circle().fill(StatusStyle.color(for: status)).frame(width: 7, height: 7)
                            Text(mName)
                                .font(.caption.weight(.medium))
                                .lineLimit(1)
                            Spacer()
                            if ms > 0 {
                                Text(StatusStyle.formatLatency(ms))
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            Text(StatusStyle.relativeTime(ev.timestamp))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                        .liquidCard(cornerRadius: 14)
                    }
                }
            }
        }
    }
}

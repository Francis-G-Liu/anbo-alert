import SwiftUI

struct IncidentsView: View {
    @Environment(AppState.self) private var state
    @State private var filter = "open"

    private var filtered: [Incident] {
        if filter == "all" { return state.incidents }
        return state.incidents.filter { $0.state == filter }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 12) {
                    Picker("状态", selection: $filter) {
                        Text("未恢复").tag("open")
                        Text("已确认").tag("acked")
                        Text("已恢复").tag("resolved")
                        Text("全部").tag("all")
                    }
                    .pickerStyle(.segmented)

                    if filtered.isEmpty {
                        VStack(spacing: 10) {
                            Image(systemName: "checkmark.seal.fill")
                                .font(.system(size: 34))
                                .foregroundStyle(StatusStyle.color(for: "up"))
                            Text(filter == "open" ? "当前没有未恢复告警" : "暂无相关记录")
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(32)
                        .liquidCard(cornerRadius: 22)
                    } else {
                        ForEach(filtered) { inc in
                            incidentCard(inc)
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .scrollContentBackground(.hidden)
            .navigationTitle("告警")
            .refreshable {
                await state.refreshAll()
            }
        }
    }

    private func incidentCard(_ inc: Incident) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                LiquidStatusOrb(status: inc.state, size: 7)
                Text(inc.monitor_name ?? "监控项")
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(1)
                Spacer()
                StatusBadgePill(status: inc.state)
            }

            if let err = inc.last_error ?? inc.summary, !err.isEmpty {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(3)
            }

            HStack {
                Text("持续 \(StatusStyle.formatDuration(inc.duration_sec))")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                Spacer()
                Text(StatusStyle.relativeTime(inc.started_at))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            if inc.state == "open" || inc.state == "acked" {
                HStack(spacing: 8) {
                    if inc.state == "open" {
                        Button {
                            Task { await ack(inc) }
                        } label: {
                            Text("确认告警")
                                .font(.caption.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .liquidSecondaryButtonStyle()
                    }
                    Button {
                        Task { await resolve(inc) }
                    } label: {
                        Text("标记恢复")
                            .font(.caption.weight(.semibold))
                            .frame(maxWidth: .infinity)
                    }
                    .liquidPrimaryButtonStyle()
                    .tint(StatusStyle.color(for: "up"))
                }
            }
        }
        .padding(16)
        .liquidCard(cornerRadius: 20, tint: inc.state == "open" ? StatusStyle.color(for: "down") : nil)
    }

    private func ack(_ inc: Incident) async {
        do {
            _ = try await state.api.ackIncident(id: inc.id)
            await state.refreshAll()
            state.showToast("已确认告警")
        } catch {
            state.showToast("操作失败", subtitle: error.localizedDescription, kind: .error)
        }
    }

    private func resolve(_ inc: Incident) async {
        do {
            _ = try await state.api.resolveIncident(id: inc.id)
            await state.refreshAll()
            state.showToast("已标记恢复")
        } catch {
            state.showToast("操作失败", subtitle: error.localizedDescription, kind: .error)
        }
    }
}

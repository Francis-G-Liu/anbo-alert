import SwiftUI

struct ClashView: View {
    @Environment(AppState.self) private var state
    @State private var subs: [ClashSubscription] = []
    @State private var nodes: [ClashNode] = []
    @State private var testingIDs: Set<String> = []
    @State private var loading = true

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    if !subs.isEmpty {
                        subscriptionsSection
                    }
                    nodesSection
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .scrollContentBackground(.hidden)
            .navigationTitle("代理节点")
            .refreshable {
                await load()
            }
            .task {
                await load()
            }
        }
    }

    private var subscriptionsSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("订阅")
                .font(.headline)
            ForEach(subs) { sub in
                let used = (sub.upload_bytes ?? 0) + (sub.download_bytes ?? 0)
                let total = sub.total_bytes ?? 0
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text(sub.name).font(.subheadline.weight(.semibold))
                        Spacer()
                        Text("\(sub.available_count)/\(sub.node_count) 可用")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    if total > 0 {
                        ProgressView(value: min(Double(used) / Double(total), 1.0))
                            .tint(Color(red: 0.06, green: 0.78, blue: 0.52))
                        Text("已用 \(formatBytes(used)) / \(formatBytes(total))")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    Button {
                        Task {
                            try? await state.api.syncClashSubscription(id: sub.id)
                            await load()
                            state.showToast("已同步「\(sub.name)」")
                        }
                    } label: {
                        Label("立即同步订阅", systemImage: "arrow.triangle.2.circlepath")
                            .font(.caption.weight(.medium))
                    }
                    .liquidSecondaryButtonStyle()
                }
                .padding(14)
                .liquidCard(cornerRadius: 20)
            }
        }
    }

    private var nodesSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("节点列表")
                    .font(.headline)
                Spacer()
                Text("\(nodes.count) 个")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if loading && nodes.isEmpty {
                ProgressView()
                    .frame(maxWidth: .infinity, minHeight: 120)
            } else if nodes.isEmpty {
                Text("暂无代理节点，可在 Web 端导入订阅链接。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
                    .liquidCard(cornerRadius: 18)
            } else {
                ForEach(nodes) { node in
                    nodeCard(node)
                }
            }
        }
    }

    private func nodeCard(_ node: ClashNode) -> some View {
        let isTesting = testingIDs.contains(node.id)
        let statusStr = node.available == true ? "up" : node.available == false ? "down" : "pending"
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                LiquidStatusOrb(status: statusStr, size: 6)
                VStack(alignment: .leading, spacing: 2) {
                    Text(node.name).font(.subheadline.weight(.semibold)).lineLimit(1)
                    HStack(spacing: 6) {
                        ProtocolChip(type: node.protocolName)
                        Text("\(node.server):\(node.port)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 2) {
                    Text(StatusStyle.formatLatency(node.latency_ms ?? 0))
                        .font(.subheadline.weight(.semibold).monospacedDigit())
                        .foregroundStyle(StatusStyle.color(for: statusStr))
                    if let mbps = node.speed_mbps, mbps > 0 {
                        Text(String(format: "%.1f Mbps", mbps))
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
            }

            HStack(spacing: 8) {
                Button {
                    Task { await testNode(node, speed: false) }
                } label: {
                    Label(isTesting ? "测试中" : "测延迟", systemImage: "speedometer")
                        .font(.caption2.weight(.semibold))
                }
                .liquidSecondaryButtonStyle()
                .disabled(isTesting)

                Button {
                    Task { await testNode(node, speed: true) }
                } label: {
                    Label("测速度", systemImage: "arrow.down.circle")
                        .font(.caption2.weight(.semibold))
                }
                .liquidSecondaryButtonStyle()
                .disabled(isTesting)

                Spacer()

                if node.monitor_id == nil {
                    Button {
                        Task {
                            do {
                                try await state.api.promoteClashNode(id: node.id)
                                await load()
                                await state.refreshAll()
                                state.showToast("已加入持续监控")
                            } catch {
                                state.showToast("升级失败", subtitle: error.localizedDescription, kind: .error)
                            }
                        }
                    } label: {
                        Label("转监控", systemImage: "plus.circle")
                            .font(.caption2.weight(.semibold))
                    }
                    .liquidPrimaryButtonStyle()
                }
            }
        }
        .padding(14)
        .liquidCard(cornerRadius: 20)
    }

    private func load() async {
        loading = true
        defer { loading = false }
        subs = (try? await state.api.listClashSubscriptions()) ?? []
        nodes = (try? await state.api.listClashNodes()) ?? []
    }

    private func testNode(_ node: ClashNode, speed: Bool) async {
        testingIDs.insert(node.id)
        defer { testingIDs.remove(node.id) }
        do {
            let res = try await state.api.testClashNode(id: node.id, checkSpeed: speed, checkExitIP: true)
            await load()
            let msg = speed && (res.speed_mbps ?? 0) > 0
                ? String(format: "%.1f Mbps · %.0f ms", res.speed_mbps ?? 0, res.latency_ms ?? 0)
                : StatusStyle.formatLatency(res.latency_ms ?? 0)
            state.showToast(
                res.available ? "测试完成" : "节点不可用",
                subtitle: res.error_msg ?? msg,
                kind: res.available ? .success : .warn
            )
        } catch {
            state.showToast("测试失败", subtitle: error.localizedDescription, kind: .error)
        }
    }

    private func formatBytes(_ bytes: Int64) -> String {
        let gb = Double(bytes) / 1_073_741_824.0
        if gb >= 1 { return String(format: "%.1f GB", gb) }
        return String(format: "%.0f MB", Double(bytes) / 1_048_576.0)
    }
}

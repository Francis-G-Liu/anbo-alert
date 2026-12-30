import Charts
import SwiftUI

struct MonitorsView: View {
    @Environment(AppState.self) private var state
    @State private var query = ""
    @State private var statusFilter = "all"
    @State private var showCreateSheet = false
    @State private var selectedMonitor: MonitorItem?

    private let filters: [(String, String)] = [
        ("all", "全部"),
        ("up", "在线"),
        ("degraded", "降级"),
        ("down", "离线"),
        ("paused", "暂停"),
    ]

    private var filtered: [MonitorItem] {
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        return state.monitors.filter { m in
            if statusFilter != "all" && m.status != statusFilter { return false }
            if !q.isEmpty {
                let hay = "\(m.name) \(m.targetSummary) \(m.type)".lowercased()
                if !hay.includes(q) { return false }
            }
            return true
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 12) {
                    filterBar

                    if filtered.isEmpty {
                        VStack(spacing: 10) {
                            Image(systemName: "magnifyingglass")
                                .font(.title2)
                                .foregroundStyle(.secondary)
                            Text(state.monitors.isEmpty ? "还没有监控项" : "没有符合筛选条件的监控项")
                                .font(.subheadline.weight(.medium))
                            if state.monitors.isEmpty {
                                Button("新增第一个监控") { showCreateSheet = true }
                                    .liquidPrimaryButtonStyle()
                            }
                        }
                        .frame(maxWidth: .infinity)
                        .padding(30)
                        .liquidCard(cornerRadius: 22)
                    } else {
                        LazyVStack(spacing: 10) {
                            ForEach(filtered) { mon in
                                monitorCard(mon)
                            }
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
            }
            .scrollContentBackground(.hidden)
            .searchable(text: $query, prompt: "搜索名称、地址或协议")
            .navigationTitle("监控")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    if state.user?.hasPermission("monitors.create") == true {
                        Button {
                            showCreateSheet = true
                        } label: {
                            Image(systemName: "plus")
                                .fontWeight(.semibold)
                        }
                    }
                }
            }
            .refreshable {
                await state.refreshAll()
            }
            .sheet(isPresented: $showCreateSheet) {
                CreateMonitorSheet()
            }
            .navigationDestination(item: $selectedMonitor) { mon in
                MonitorDetailView(monitor: mon)
            }
            .onChange(of: state.deepLinkedMonitorID) { _, newID in
                guard let newID, let match = state.monitors.first(where: { $0.id == newID }) else { return }
                selectedMonitor = match
                state.deepLinkedMonitorID = nil
            }
        }
    }

    private var filterBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(filters, id: \.0) { key, label in
                    let active = statusFilter == key
                    Button {
                        withAnimation(.spring(response: 0.28, dampingFraction: 0.8)) {
                            statusFilter = key
                        }
                    } label: {
                        Text(label)
                            .font(.caption.weight(active ? .semibold : .medium))
                            .foregroundStyle(active ? (key == "all" ? Color(red: 0.06, green: 0.78, blue: 0.52) : StatusStyle.color(for: key)) : .secondary)
                            .padding(.horizontal, 13)
                            .padding(.vertical, 7)
                            .liquidPill(tint: active ? (key == "all" ? Color(red: 0.06, green: 0.78, blue: 0.52) : StatusStyle.color(for: key)) : nil, interactive: true)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.vertical, 2)
        }
    }

    private func monitorCard(_ mon: MonitorItem) -> some View {
        Button {
            selectedMonitor = mon
        } label: {
            HStack(spacing: 12) {
                LiquidStatusOrb(status: mon.status, size: 7)

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        Text(mon.name)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        ProtocolChip(type: mon.type)
                    }
                    Text(mon.targetSummary)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                VStack(alignment: .trailing, spacing: 4) {
                    Text(StatusStyle.formatLatency(mon.last_latency_ms))
                        .font(.subheadline.weight(.semibold).monospacedDigit())
                        .foregroundStyle(StatusStyle.color(for: mon.status))
                    Text(StatusStyle.relativeTime(mon.last_check_at))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 13)
            .liquidCard(cornerRadius: 20, tint: mon.status == "down" ? StatusStyle.color(for: "down") : nil, interactive: true)
        }
        .buttonStyle(.plain)
        .contextMenu {
            if mon.type != "heartbeat" {
                Button {
                    Task {
                        do {
                            let res = try await state.api.checkMonitorNow(id: mon.id)
                            await state.refreshAll()
                            state.showToast(
                                res.status == "down" ? "探测失败" : "探测完成",
                                subtitle: res.error_msg ?? StatusStyle.formatLatency(res.latency_ms),
                                kind: res.status == "down" ? .warn : .success
                            )
                        } catch {
                            state.showToast("探测失败", subtitle: error.localizedDescription, kind: .error)
                        }
                    }
                } label: {
                    Label("立即检测", systemImage: "bolt.fill")
                }
            }
            Button {
                Task {
                    do {
                        if mon.enabled && mon.status != "paused" {
                            _ = try await state.api.pauseMonitor(id: mon.id)
                            state.showToast("已暂停「\(mon.name)」", kind: .info)
                        } else {
                            _ = try await state.api.resumeMonitor(id: mon.id)
                            state.showToast("已恢复「\(mon.name)」")
                        }
                        await state.refreshAll()
                    } catch {
                        state.showToast("操作失败", subtitle: error.localizedDescription, kind: .error)
                    }
                }
            } label: {
                Label(mon.enabled && mon.status != "paused" ? "暂停" : "恢复", systemImage: mon.enabled && mon.status != "paused" ? "pause.circle" : "play.circle")
            }
            Button(role: .destructive) {
                Task {
                    do {
                        try await state.api.deleteMonitor(id: mon.id)
                        await state.refreshAll()
                        state.showToast("已删除「\(mon.name)」", kind: .info)
                    } catch {
                        state.showToast("删除失败", subtitle: error.localizedDescription, kind: .error)
                    }
                }
            } label: {
                Label("删除", systemImage: "trash")
            }
        }
    }
}

private extension String {
    func includes(_ sub: String) -> Bool { contains(sub) }
}

// MARK: - Monitor Detail

struct MonitorDetailView: View {
    @Environment(AppState.self) private var state
    @Environment(\.dismiss) private var dismiss
    let monitor: MonitorItem

    @State private var checks: [CheckResult] = []
    @State private var selectedRange = "24h"
    @State private var checkingNow = false
    @State private var current: MonitorItem

    init(monitor: MonitorItem) {
        self.monitor = monitor
        self._current = State(initialValue: monitor)
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                headerCard
                actionsRow
                chartCard
                recentChecksCard
            }
            .padding(16)
        }
        .scrollContentBackground(.hidden)
        .navigationTitle(current.name)
        .navigationBarTitleDisplayMode(.inline)
        .task {
            await loadHistory()
        }
    }

    private var headerCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                StatusBadgePill(status: current.status)
                ProtocolChip(type: current.type)
                Spacer()
                Text(StatusStyle.formatLatency(current.last_latency_ms))
                    .font(.title3.weight(.bold).monospacedDigit())
                    .foregroundStyle(StatusStyle.color(for: current.status))
            }

            Text(current.targetSummary)
                .font(.footnote.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)

            if let err = current.last_error, !err.isEmpty {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(StatusStyle.color(for: "down"))
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(StatusStyle.color(for: "down").opacity(0.12), in: RoundedRectangle(cornerRadius: 12))
            }

            if let days = current.tls_days_left {
                Label("TLS 证书剩余 \(days) 天", systemImage: "lock.shield")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(days <= 14 ? .orange : StatusStyle.color(for: "up"))
            }
        }
        .padding(18)
        .liquidCard(cornerRadius: 24, tint: StatusStyle.color(for: current.status))
    }

    private var actionsRow: some View {
        HStack(spacing: 10) {
            if current.type != "heartbeat" {
                Button {
                    Task { await runCheckNow() }
                } label: {
                    Label(checkingNow ? "检测中…" : "立即检测", systemImage: "bolt.fill")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)
                }
                .liquidPrimaryButtonStyle()
                .disabled(checkingNow)
            }

            Button {
                Task {
                    do {
                        if current.enabled && current.status != "paused" {
                            current = try await state.api.pauseMonitor(id: current.id)
                        } else {
                            current = try await state.api.resumeMonitor(id: current.id)
                        }
                        await state.refreshAll()
                    } catch {
                        state.showToast("操作失败", subtitle: error.localizedDescription, kind: .error)
                    }
                }
            } label: {
                Label(current.enabled && current.status != "paused" ? "暂停" : "恢复", systemImage: current.enabled && current.status != "paused" ? "pause.fill" : "play.fill")
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 4)
            }
            .liquidSecondaryButtonStyle()
        }
    }

    private var chartCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("延迟曲线")
                    .font(.headline)
                Spacer()
                Picker("Range", selection: $selectedRange) {
                    Text("1h").tag("1h")
                    Text("6h").tag("6h")
                    Text("24h").tag("24h")
                    Text("7d").tag("7d")
                }
                .pickerStyle(.segmented)
                .frame(width: 190)
            }

            let asc = Array(checks.reversed())
            if asc.isEmpty {
                Text("暂无足够历史探测记录")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, minHeight: 140)
            } else {
                Chart(asc) { item in
                    AreaMark(
                        x: .value("时间", item.checked_at),
                        y: .value("延迟", item.latency_ms)
                    )
                    .foregroundStyle(
                        LinearGradient(
                            colors: [StatusStyle.color(for: current.status).opacity(0.38), .clear],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    )
                    LineMark(
                        x: .value("时间", item.checked_at),
                        y: .value("延迟", item.latency_ms)
                    )
                    .foregroundStyle(StatusStyle.color(for: current.status))
                    .lineStyle(StrokeStyle(lineWidth: 2))
                }
                .frame(height: 180)
                .chartYAxisLabel("ms")
            }
        }
        .padding(16)
        .liquidCard(cornerRadius: 22)
    }

    private var recentChecksCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("最近探测记录")
                .font(.headline)
            ForEach(checks.prefix(15)) { c in
                HStack {
                    Circle().fill(StatusStyle.color(for: c.status)).frame(width: 7, height: 7)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(StatusStyle.label(for: c.status))
                            .font(.caption.weight(.semibold))
                        if let e = c.error_msg, !e.isEmpty {
                            Text(e).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                        }
                    }
                    Spacer()
                    Text(StatusStyle.formatLatency(c.latency_ms))
                        .font(.caption.monospacedDigit())
                    Text(StatusStyle.relativeTime(c.checked_at))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)
            }
        }
        .padding(16)
        .liquidCard(cornerRadius: 22)
    }

    private func loadHistory() async {
        checks = (try? await state.api.getMonitorChecks(id: current.id, limit: 36)) ?? []
    }

    private func runCheckNow() async {
        checkingNow = true
        defer { checkingNow = false }
        do {
            let res = try await state.api.checkMonitorNow(id: current.id)
            checks.insert(res, at: 0)
            current.status = res.status
            current.last_latency_ms = res.latency_ms
            current.last_error = res.error_msg
            current.last_check_at = res.checked_at
            await state.refreshAll()
            state.showToast(
                res.status == "down" ? "探测失败" : "探测完成",
                subtitle: res.error_msg ?? StatusStyle.formatLatency(res.latency_ms),
                kind: res.status == "down" ? .warn : .success
            )
        } catch {
            state.showToast("检测失败", subtitle: error.localizedDescription, kind: .error)
        }
    }
}

extension MonitorItem: Hashable {
    static func == (lhs: MonitorItem, rhs: MonitorItem) -> Bool { lhs.id == rhs.id }
    func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

// MARK: - Simplified Pure-Chinese Create Monitor Sheet

struct CreateMonitorSheet: View {
    @Environment(AppState.self) private var state
    @Environment(\.dismiss) private var dismiss

    @State private var name = ""
    @State private var type = "http"
    @State private var target = ""
    @State private var port = "443"
    @State private var intervalSec = "60"
    @State private var maxRetries = "3"
    @State private var saving = false
    @State private var errorMsg: String?

    private let quickTypes: [(String, String, String)] = [
        ("http", "HTTP 网页", "https://example.com"),
        ("icmp", "Ping", "100.127.236.71"),
        ("tcp", "TCP 端口", "127.0.0.1"),
        ("tls", "SSL 证书", "example.com"),
        ("dns", "DNS 解析", "example.com"),
        ("clash_proxy", "代理节点", "ss:// 或 vless://..."),
    ]

    var body: some View {
        NavigationStack {
            Form {
                Section("监控类型") {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            ForEach(quickTypes, id: \.0) { k, label, _ in
                                let active = type == k
                                Button {
                                    type = k
                                    if k == "tcp" { port = "80" }
                                    if k == "tls" { port = "443" }
                                } label: {
                                    Text(label)
                                        .font(.caption.weight(active ? .semibold : .medium))
                                        .padding(.horizontal, 12)
                                        .padding(.vertical, 7)
                                        .liquidPill(tint: active ? Color(red: 0.06, green: 0.78, blue: 0.52) : nil)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                    .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))
                }

                Section("基本信息") {
                    TextField("名称，例如：我的博客", text: $name)
                    TextField(placeholderText, text: $target)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(type == "http" ? .URL : .default)
                    if type == "tcp" || type == "tls" {
                        TextField("端口", text: $port)
                            .keyboardType(.numberPad)
                    }
                }

                Section {
                    DisclosureGroup("高级设置（默认每 60 秒 · 失败 3 次告警）") {
                        HStack {
                            Text("检测间隔（秒）")
                            Spacer()
                            TextField("60", text: $intervalSec)
                                .keyboardType(.numberPad)
                                .multilineTextAlignment(.trailing)
                                .frame(width: 80)
                        }
                        HStack {
                            Text("失败几次告警")
                            Spacer()
                            TextField("3", text: $maxRetries)
                                .keyboardType(.numberPad)
                                .multilineTextAlignment(.trailing)
                                .frame(width: 80)
                        }
                    }
                }

                if let errorMsg {
                    Section {
                        Text(errorMsg).font(.caption).foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("新增监控")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(saving ? "创建中…" : "创建") {
                        Task { await create() }
                    }
                    .disabled(saving || name.trimmingCharacters(in: .whitespaces).isEmpty || target.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
    }

    private var placeholderText: String {
        switch type {
        case "http": return "检测网址，如 https://example.com"
        case "icmp": return "服务器 IP 或域名"
        case "dns": return "要解析的域名，如 example.com"
        case "clash_proxy": return "粘贴 ss:// / vless:// / hy2:// 链接"
        default: return "服务器地址"
        }
    }

    private func create() async {
        let t = target.trimmingCharacters(in: .whitespaces)
        var config: [String: Any] = [:]
        switch type {
        case "http":
            guard t.lowercased().hasPrefix("http://") || t.lowercased().hasPrefix("https://") else {
                errorMsg = "检测网址需要以 http:// 或 https:// 开头"
                return
            }
            config["url"] = t
        case "icmp":
            config["host"] = t
        case "tcp", "tls":
            config["host"] = t
            config["port"] = Int(port) ?? (type == "tls" ? 443 : 80)
        case "dns":
            config["domain"] = t
            config["record_type"] = "A"
        case "clash_proxy":
            config["proxy_uri"] = t
        default:
            config["host"] = t
        }

        saving = true
        errorMsg = nil
        defer { saving = false }
        do {
            _ = try await state.api.createMonitor(payload: [
                "name": name.trimmingCharacters(in: .whitespaces),
                "type": type,
                "config": config,
                "interval_sec": max(5, Int(intervalSec) ?? 60),
                "max_retries": max(1, Int(maxRetries) ?? 3),
                "enabled": true,
            ])
            await state.refreshAll()
            state.showToast("已创建监控「\(name)」")
            dismiss()
        } catch {
            errorMsg = error.localizedDescription
        }
    }
}

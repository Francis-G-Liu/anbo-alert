import Foundation
import SwiftUI

enum AppTab: String, CaseIterable, Hashable {
    case overview
    case monitors
    case incidents
    case clash
    case settings

    var title: String {
        switch self {
        case .overview: return "总览"
        case .monitors: return "监控"
        case .incidents: return "告警"
        case .clash: return "节点"
        case .settings: return "设置"
        }
    }

    var icon: String {
        switch self {
        case .overview: return "waveform.path.ecg"
        case .monitors: return "server.rack"
        case .incidents: return "bell.badge"
        case .clash: return "network"
        case .settings: return "gearshape"
        }
    }
}

enum AppAppearance: String, CaseIterable, Identifiable {
    case system
    case dark
    case light

    var id: String { rawValue }
    var label: String {
        switch self {
        case .system: return "跟随系统"
        case .dark: return "深色"
        case .light: return "浅色"
        }
    }

    var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .dark: return .dark
        case .light: return .light
        }
    }
}

struct ToastNotice: Identifiable, Equatable {
    let id = UUID()
    let title: String
    let subtitle: String?
    let kind: Kind

    enum Kind { case success, warn, error, info }
}

@Observable
@MainActor
final class AppState {
    static let defaultServerURL = "https://anbo-alert.tail730d4.ts.net"

    let api: APIClient
    private let sse = SSEClient()

    var serverURL: String
    var appearance: AppAppearance = .dark
    var selectedTab: AppTab = .overview
    var deepLinkedMonitorID: String?

    var isBootstrapping = true
    var user: User?
    var summary: DashboardSummary?
    var groups: [GroupItem] = []
    var nodes: [NodeItem] = []
    var monitors: [MonitorItem] = []
    var incidents: [Incident] = []
    var recentEvents: [SSEEvent] = []
    var sseConnected = false
    var serverVersion: String = "1.0.0"

    var toast: ToastNotice?
    private var toastTask: Task<Void, Never>?

    init() {
        let saved = KeychainStore.load(forKey: KeychainStore.serverURLKey) ?? Self.defaultServerURL
        self.serverURL = saved
        self.api = APIClient(baseURL: saved)
        if let rawApp = UserDefaults.standard.string(forKey: "anbo_appearance"),
           let app = AppAppearance(rawValue: rawApp) {
            self.appearance = app
        }
    }

    func setAppearance(_ app: AppAppearance) {
        appearance = app
        UserDefaults.standard.set(app.rawValue, forKey: "anbo_appearance")
    }

    func showToast(_ title: String, subtitle: String? = nil, kind: ToastNotice.Kind = .success) {
        toastTask?.cancel()
        withAnimation(.spring(response: 0.35, dampingFraction: 0.82)) {
            toast = ToastNotice(title: title, subtitle: subtitle, kind: kind)
        }
        toastTask = Task {
            try? await Task.sleep(for: .seconds(2.8))
            if !Task.isCancelled {
                withAnimation(.easeOut(duration: 0.25)) {
                    toast = nil
                }
            }
        }
    }

    func bootstrap() async {
        isBootstrapping = true
        defer { isBootstrapping = false }

        let creds = await api.currentCredentials()
        guard let token = creds.token, !token.isEmpty else {
            user = nil
            return
        }
        do {
            let boot = try await api.bootstrap()
            self.user = boot.user
            self.summary = boot.summary
            self.serverVersion = boot.server_version ?? "1.0.0"
            if let open = boot.open_incidents {
                self.incidents = open
            }
            await refreshAll()
            startSSE(lastEventID: boot.sse_last_event_id ?? 0)
        } catch {
            user = nil
        }
    }

    func login(serverURL: String, username: String, password: String) async throws {
        await api.updateBaseURL(serverURL)
        self.serverURL = await api.currentCredentials().baseURL
        let res = try await api.login(username: username, password: password)
        self.user = res.user
        let boot = try await api.bootstrap()
        self.summary = boot.summary
        self.serverVersion = boot.server_version ?? "1.0.0"
        await refreshAll()
        startSSE(lastEventID: boot.sse_last_event_id ?? 0)
    }

    func logout() async {
        await sse.stop()
        await api.logout()
        user = nil
        summary = nil
        monitors = []
        nodes = []
        groups = []
        incidents = []
        recentEvents = []
        sseConnected = false
    }

    func refreshAll() async {
        async let mTask = api.listMonitors()
        async let nTask = api.listNodes()
        async let gTask = api.listGroups()
        async let iTask = api.listIncidents(limit: 50)
        async let bTask = api.bootstrap()

        do {
            let (m, n, g, i, b) = try await (mTask, nTask, gTask, iTask, bTask)
            self.monitors = m
            self.nodes = n
            self.groups = g
            self.incidents = i
            self.summary = b.summary
            self.user = b.user
        } catch APIError.unauthorized {
            await logout()
        } catch {
            showToast("刷新失败", subtitle: error.localizedDescription, kind: .error)
        }
    }

    func startSSE(lastEventID: Int64) {
        Task {
            await sse.start(
                api: api,
                initialLastEventID: lastEventID,
                onEvent: { [weak self] ev in
                    await self?.handleSSEEvent(ev)
                },
                onConnectionChange: { [weak self] connected in
                    await MainActor.run {
                        self?.sseConnected = connected
                    }
                }
            )
        }
    }

    private func handleSSEEvent(_ ev: SSEEvent) {
        recentEvents.insert(ev, at: 0)
        if recentEvents.count > 20 { recentEvents = Array(recentEvents.prefix(20)) }

        guard let p = ev.payload else { return }
        if ev.type == "monitor.checked" || ev.type == "monitor.status_changed" {
            guard let mid = p["monitor_id"]?.stringValue else { return }
            if let idx = monitors.firstIndex(where: { $0.id == mid }) {
                if let st = p["status"]?.stringValue { monitors[idx].status = st }
                if let ms = p["latency_ms"]?.doubleValue { monitors[idx].last_latency_ms = ms }
                if let code = p["status_code"]?.intValue { monitors[idx].last_status_code = code }
                if let err = p["error_msg"]?.stringValue { monitors[idx].last_error = err }
                if let days = p["tls_days_left"]?.intValue { monitors[idx].tls_days_left = days }
                monitors[idx].last_check_at = ev.timestamp ?? Date()
            }
            if ev.type == "monitor.status_changed" {
                Task { await refreshAll() }
            }
        } else if ev.type == "incident.updated" {
            Task {
                if let list = try? await api.listIncidents(limit: 50) {
                    self.incidents = list
                }
            }
        }
    }

    func handleDeepLink(_ url: URL) {
        guard url.scheme?.lowercased() == "anboalert" else { return }
        let host = url.host?.lowercased() ?? ""
        let pathID = url.pathComponents.dropFirst().first
        if host == "monitor", let id = pathID {
            selectedTab = .monitors
            deepLinkedMonitorID = id
        } else if host == "incident" || host == "incidents" {
            selectedTab = .incidents
        } else if host == "bark" {
            selectedTab = .settings
        } else if host == "clash" {
            selectedTab = .clash
        } else {
            selectedTab = .overview
        }
    }

    var openIncidentsCount: Int {
        incidents.filter { $0.state == "open" }.count
    }
}

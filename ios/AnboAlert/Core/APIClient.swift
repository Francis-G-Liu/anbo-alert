import Foundation

enum APIError: LocalizedError, Sendable {
    case invalidURL
    case unauthorized
    case server(status: Int, message: String)
    case decoding(String)

    var errorDescription: String? {
        switch self {
        case .invalidURL: return "服务器地址格式无效"
        case .unauthorized: return "登录已过期，请重新登录"
        case .server(_, let msg): return msg
        case .decoding(let msg): return "数据解析失败：\(msg)"
        }
    }
}

actor APIClient {
    private(set) var baseURL: String
    private(set) var accessToken: String?
    private(set) var refreshToken: String?
    private let session: URLSession
    private var refreshTask: Task<Bool, Never>?

    init(baseURL: String) {
        self.baseURL = Self.normalizeBaseURL(baseURL)
        self.accessToken = KeychainStore.load(forKey: KeychainStore.accessTokenKey)
        self.refreshToken = KeychainStore.load(forKey: KeychainStore.refreshTokenKey)
        let config = URLSessionConfiguration.default
        config.timeoutIntervalForRequest = 20
        config.timeoutIntervalForResource = 45
        self.session = URLSession(configuration: config)
    }

    static func normalizeBaseURL(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while s.hasSuffix("/") { s.removeLast() }
        if !s.isEmpty && !s.lowercased().hasPrefix("http://") && !s.lowercased().hasPrefix("https://") {
            s = "https://" + s
        }
        return s
    }

    func updateBaseURL(_ raw: String) {
        baseURL = Self.normalizeBaseURL(raw)
        KeychainStore.save(baseURL, forKey: KeychainStore.serverURLKey)
    }

    func setTokens(access: String, refresh: String?) {
        self.accessToken = access
        KeychainStore.save(access, forKey: KeychainStore.accessTokenKey)
        if let refresh, !refresh.isEmpty {
            self.refreshToken = refresh
            KeychainStore.save(refresh, forKey: KeychainStore.refreshTokenKey)
        }
    }

    func clearTokens() {
        self.accessToken = nil
        self.refreshToken = nil
        KeychainStore.delete(forKey: KeychainStore.accessTokenKey)
        KeychainStore.delete(forKey: KeychainStore.refreshTokenKey)
    }

    func currentCredentials() -> (baseURL: String, token: String?) {
        (baseURL, accessToken)
    }

    // MARK: - Core Request

    func request<T: Decodable>(
        _ method: String,
        _ path: String,
        body: [String: Any]? = nil,
        authenticated: Bool = true,
        allowRetry: Bool = true
    ) async throws -> T {
        let data = try await sendRaw(method, path, body: body, authenticated: authenticated, allowRetry: allowRetry)
        do {
            return try AnboJSON.makeDecoder().decode(T.self, from: data)
        } catch {
            throw APIError.decoding(error.localizedDescription)
        }
    }

    func requestVoid(
        _ method: String,
        _ path: String,
        body: [String: Any]? = nil,
        authenticated: Bool = true
    ) async throws {
        _ = try await sendRaw(method, path, body: body, authenticated: authenticated, allowRetry: true)
    }

    private func sendRaw(
        _ method: String,
        _ path: String,
        body: [String: Any]?,
        authenticated: Bool,
        allowRetry: Bool
    ) async throws -> Data {
        guard let url = URL(string: baseURL + path) else { throw APIError.invalidURL }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue("AnboAlert-iOS/1.0", forHTTPHeaderField: "User-Agent")
        if authenticated, let accessToken, !accessToken.isEmpty {
            req.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        }
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
        }

        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw APIError.server(status: 0, message: "无效的服务端响应")
        }

        if http.statusCode == 401 && authenticated && allowRetry {
            if await tryRefreshSession() {
                return try await sendRaw(method, path, body: body, authenticated: authenticated, allowRetry: false)
            }
            throw APIError.unauthorized
        }

        guard (200...299).contains(http.statusCode) else {
            if let problem = try? JSONDecoder().decode(ProblemError.self, from: data) {
                throw APIError.server(status: http.statusCode, message: problem.errorDescription ?? "请求失败")
            }
            let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            throw APIError.server(status: http.statusCode, message: text.isEmpty ? "HTTP \(http.statusCode)" : text)
        }
        return data
    }

    private func tryRefreshSession() async -> Bool {
        if let existing = refreshTask {
            return await existing.value
        }
        guard let refreshToken, !refreshToken.isEmpty else { return false }
        let task = Task<Bool, Never> {
            defer { self.refreshTask = nil }
            guard let url = URL(string: baseURL + "/api/v1/auth/refresh") else { return false }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try? JSONSerialization.data(withJSONObject: ["refresh_token": refreshToken])
            guard let (data, resp) = try? await session.data(for: req),
                  let http = resp as? HTTPURLResponse,
                  http.statusCode == 200,
                  let auth = try? AnboJSON.makeDecoder().decode(AuthResponse.self, from: data) else {
                return false
            }
            setTokens(access: auth.access_token, refresh: auth.refresh_token)
            return true
        }
        self.refreshTask = task
        return await task.value
    }

    // MARK: - Auth Endpoints

    func login(username: String, password: String) async throws -> AuthResponse {
        let res: AuthResponse = try await request("POST", "/api/v1/auth/login", body: [
            "username": username,
            "password": password,
            "platform": "ios",
            "device_name": "iPhone (Anbo Alert)",
        ], authenticated: false, allowRetry: false)
        setTokens(access: res.access_token, refresh: res.refresh_token)
        return res
    }

    func logout() async {
        try? await requestVoid("POST", "/api/v1/auth/logout", body: refreshToken.map { ["refresh_token": $0] })
        clearTokens()
    }

    func changePassword(current: String, newPassword: String) async throws {
        try await requestVoid("PUT", "/api/v1/auth/password", body: [
            "current_password": current,
            "new_password": newPassword,
        ])
    }

    func bootstrap() async throws -> MobileBootstrapResponse {
        try await request("GET", "/api/v1/mobile/bootstrap")
    }

    // MARK: - Monitors, Nodes & Groups

    func listGroups() async throws -> [GroupItem] {
        let r: ItemsResponse<GroupItem> = try await request("GET", "/api/v1/groups")
        return r.list
    }

    func listNodes() async throws -> [NodeItem] {
        let r: ItemsResponse<NodeItem> = try await request("GET", "/api/v1/nodes")
        return r.list
    }

    func listMonitors() async throws -> [MonitorItem] {
        let r: ItemsResponse<MonitorItem> = try await request("GET", "/api/v1/monitors")
        return r.list
    }

    func createMonitor(payload: [String: Any]) async throws -> MonitorItem {
        try await request("POST", "/api/v1/monitors", body: payload)
    }

    func deleteMonitor(id: String) async throws {
        try await requestVoid("DELETE", "/api/v1/monitors/\(id)")
    }

    func pauseMonitor(id: String) async throws -> MonitorItem {
        try await request("POST", "/api/v1/monitors/\(id)/pause")
    }

    func resumeMonitor(id: String) async throws -> MonitorItem {
        try await request("POST", "/api/v1/monitors/\(id)/resume")
    }

    func checkMonitorNow(id: String) async throws -> CheckResult {
        try await request("POST", "/api/v1/monitors/\(id)/check-now")
    }

    func getMonitorChecks(id: String, limit: Int = 24) async throws -> [CheckResult] {
        let r: ItemsResponse<CheckResult> = try await request("GET", "/api/v1/monitors/\(id)/checks?limit=\(limit)")
        return r.list
    }

    func getMonitorMetrics(id: String, range: String) async throws -> MetricsResponse {
        try await request("GET", "/api/v1/monitors/\(id)/metrics?range=\(range)")
    }

    // MARK: - Incidents

    func listIncidents(state: String? = nil, limit: Int = 50) async throws -> [Incident] {
        var qs = "?limit=\(limit)"
        if let state, !state.isEmpty, state != "all" {
            qs += "&state=\(state)"
        }
        let r: ItemsResponse<Incident> = try await request("GET", "/api/v1/incidents\(qs)")
        return r.list
    }

    func ackIncident(id: String) async throws -> Incident {
        try await request("POST", "/api/v1/incidents/\(id)/ack")
    }

    func resolveIncident(id: String) async throws -> Incident {
        try await request("POST", "/api/v1/incidents/\(id)/resolve")
    }

    // MARK: - Bark & Alert Rules

    func getBarkCatalog() async throws -> [BarkSoundInfo] {
        let r: BarkCatalogResponse = try await request("GET", "/api/v1/bark/catalog")
        return r.sounds ?? []
    }

    func listBarkChannels() async throws -> [BarkChannel] {
        let r: ItemsResponse<BarkChannel> = try await request("GET", "/api/v1/bark-channels")
        return r.list
    }

    func createBarkChannel(payload: [String: Any]) async throws -> BarkChannel {
        try await request("POST", "/api/v1/bark-channels", body: payload)
    }

    func updateBarkChannel(id: String, payload: [String: Any]) async throws -> BarkChannel {
        try await request("PATCH", "/api/v1/bark-channels/\(id)", body: payload)
    }

    func deleteBarkChannel(id: String) async throws {
        try await requestVoid("DELETE", "/api/v1/bark-channels/\(id)")
    }

    func testBarkChannel(id: String, sound: String? = nil, level: String? = nil) async throws -> BarkTestResponse {
        var body: [String: Any] = [:]
        if let sound, !sound.trimmingCharacters(in: .whitespaces).isEmpty {
            body["sound"] = sound.trimmingCharacters(in: .whitespaces)
        }
        if let level, !level.isEmpty {
            body["level"] = level
        }
        return try await request("POST", "/api/v1/bark-channels/\(id)/test", body: body)
    }

    func listAlertRules() async throws -> [AlertRule] {
        let r: ItemsResponse<AlertRule> = try await request("GET", "/api/v1/alert-rules")
        return r.list
    }

    func createAPIKey(name: String) async throws -> APIKeyCreateResponse {
        try await request("POST", "/api/v1/auth/api-keys", body: ["name": name])
    }

    func listAPIKeys() async throws -> [APIKeyItem] {
        let r: ItemsResponse<APIKeyItem> = try await request("GET", "/api/v1/auth/api-keys")
        return r.list
    }

    // MARK: - Clash / Mihomo

    func listClashSubscriptions() async throws -> [ClashSubscription] {
        let r: ItemsResponse<ClashSubscription> = try await request("GET", "/api/v1/clash/subscriptions")
        return r.list
    }

    func syncClashSubscription(id: String) async throws {
        try await requestVoid("POST", "/api/v1/clash/subscriptions/\(id)/sync", body: [:])
    }

    func listClashNodes(subscriptionID: String? = nil) async throws -> [ClashNode] {
        let qs = subscriptionID.map { "?subscription_id=\($0)" } ?? ""
        let r: ItemsResponse<ClashNode> = try await request("GET", "/api/v1/clash/nodes\(qs)")
        return r.list
    }

    func testClashNode(id: String, checkSpeed: Bool = false, checkExitIP: Bool = false) async throws -> ClashTestResult {
        try await request("POST", "/api/v1/clash/nodes/\(id)/test", body: [
            "check_speed": checkSpeed,
            "check_exit_ip": checkExitIP,
        ])
    }

    func promoteClashNode(id: String) async throws {
        try await requestVoid("POST", "/api/v1/clash/nodes/\(id)/promote", body: [:])
    }
}

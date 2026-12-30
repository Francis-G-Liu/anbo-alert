import Foundation

// MARK: - Generic JSON Value

enum JSONValue: Codable, Sendable, Hashable {
    case string(String)
    case number(Double)
    case bool(Bool)
    case object([String: JSONValue])
    case array([JSONValue])
    case null

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let n = try? container.decode(Double.self) {
            self = .number(n)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let a = try? container.decode([JSONValue].self) {
            self = .array(a)
        } else if let o = try? container.decode([String: JSONValue].self) {
            self = .object(o)
        } else {
            self = .null
        }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let s): try container.encode(s)
        case .number(let n): try container.encode(n)
        case .bool(let b): try container.encode(b)
        case .object(let o): try container.encode(o)
        case .array(let a): try container.encode(a)
        case .null: try container.encodeNil()
        }
    }

    var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    var intValue: Int? {
        if case .number(let n) = self { return Int(n) }
        return nil
    }

    var doubleValue: Double? {
        if case .number(let n) = self { return n }
        return nil
    }

    var boolValue: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }

    var objectValue: [String: JSONValue]? {
        if case .object(let o) = self { return o }
        return nil
    }

    var asAny: Any {
        switch self {
        case .string(let s): return s
        case .number(let n): return n
        case .bool(let b): return b
        case .object(let o): return o.mapValues { $0.asAny }
        case .array(let a): return a.map { $0.asAny }
        case .null: return NSNull()
        }
    }
}

// MARK: - Date Decoding Helper

enum AnboJSON {
    static func makeDecoder() -> JSONDecoder {
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let str = try container.decode(String.self)
            let isoFrac = ISO8601DateFormatter()
            isoFrac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let d = isoFrac.date(from: str) { return d }
            let iso = ISO8601DateFormatter()
            iso.formatOptions = [.withInternetDateTime]
            if let d = iso.date(from: str) { return d }
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Invalid ISO8601 date: \(str)")
        }
        return dec
    }

    static func makeEncoder() -> JSONEncoder {
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        return enc
    }
}

// MARK: - Shared List Envelope

struct ItemsResponse<T: Decodable>: Decodable {
    let items: [T]?

    var list: [T] { items ?? [] }
}

// MARK: - Error (RFC 9457 Problem Details)

struct ProblemError: Decodable, LocalizedError, Sendable {
    let title: String?
    let status: Int?
    let detail: String?
    let code: String?

    var errorDescription: String? {
        if let d = detail, !d.isEmpty { return d }
        if let t = title, !t.isEmpty { return t }
        return "请求失败 (\(status ?? 0))"
    }
}

// MARK: - Auth & Users

struct UserQuota: Codable, Sendable {
    let max_groups: Int
    let max_nodes: Int
    let max_monitors: Int
    let min_interval_sec: Int
}

struct User: Codable, Identifiable, Sendable {
    let id: String
    let username: String
    let display_name: String?
    let email: String?
    let role: String
    let permissions: [String]?
    let active: Bool
    let must_change_password: Bool
    let timezone: String?
    let quota: UserQuota?
    let last_login_at: Date?

    var isAdmin: Bool { role == "admin" }

    var labelName: String {
        if let d = display_name, !d.isEmpty { return d }
        return username
    }

    func hasPermission(_ perm: String) -> Bool {
        if isAdmin { return true }
        return permissions?.contains(perm) ?? false
    }
}

struct AuthResponse: Decodable, Sendable {
    let access_token: String
    let refresh_token: String?
    let user: User
}

struct SessionItem: Decodable, Identifiable, Sendable {
    let id: String
    let device_name: String?
    let platform: String
    let ip: String?
    let last_seen_at: Date?
    let created_at: Date?
}

struct SessionsResponse: Decodable, Sendable {
    let items: [SessionItem]?
    let current_session_id: String?
}

struct APIKeyItem: Decodable, Identifiable, Sendable {
    let id: String
    let name: String
    let key_prefix: String
    let revoked_at: Date?
    let created_at: Date
}

struct APIKeyCreateResponse: Decodable, Sendable {
    let token: String
    let api_key: APIKeyItem?
}

// MARK: - Dashboard & Bootstrap

struct DashboardSummary: Codable, Sendable {
    let total_groups: Int
    let total_nodes: Int
    let total_monitors: Int
    let up: Int
    let degraded: Int
    let down: Int
    let paused: Int
    let maintenance: Int
    let pending: Int
    let open_incidents: Int
    let uptime_24h: Double
    let tls_expiring: Int
    let updated_at: Date?
}

struct MobileBootstrapResponse: Decodable, Sendable {
    let user: User
    let summary: DashboardSummary
    let open_incidents: [Incident]?
    let sse_last_event_id: Int64?
    let deep_link_scheme: String?
    let public_base_url: String?
    let server_version: String?
    let icmp_available: Bool?
    let bark_sounds_count: Int?
}

// MARK: - Groups & Nodes

struct GroupItem: Codable, Identifiable, Sendable {
    let id: String
    let owner_id: String
    let name: String
    let color: String?
    let description: String?
    let shared: Bool?
    let my_access: String?
}

struct NodeItem: Codable, Identifiable, Sendable {
    let id: String
    let owner_id: String
    let group_id: String?
    let name: String
    let host: String?
    let region: String?
    let tags: [String]?
    let description: String?
    let shared: Bool?
    let derived_status: String?
    let monitor_count: Int?
    let up_count: Int?
    let degraded_count: Int?
    let down_count: Int?
}

// MARK: - Monitors & Checks

struct MonitorItem: Codable, Identifiable, Sendable {
    let id: String
    let owner_id: String
    let node_id: String?
    let group_id: String?
    var name: String
    let type: String
    var config: [String: JSONValue]?
    var interval_sec: Int
    var timeout_ms: Int
    var max_retries: Int?
    var recovery_threshold: Int?
    var enabled: Bool
    var shared: Bool?
    var tags: [String]?
    var description: String?
    var status: String
    var last_check_at: Date?
    var last_latency_ms: Double
    var last_status_code: Int?
    var last_error: String?
    var tls_expires_at: Date?
    var tls_days_left: Int?
    var heartbeat_token_masked: String?
    var my_access: String?

    var targetSummary: String {
        let c = config ?? [:]
        switch type.lowercased() {
        case "http", "websocket":
            return c["url"]?.stringValue ?? "—"
        case "dns":
            let rec = c["record_type"]?.stringValue ?? "A"
            let dom = c["domain"]?.stringValue ?? ""
            return dom.isEmpty ? "—" : "\(rec) \(dom)"
        case "docker":
            return c["container"]?.stringValue ?? "Docker 容器"
        case "heartbeat":
            return heartbeat_token_masked.map { "/heartbeat/\($0)" } ?? "被动心跳"
        case "clash_proxy":
            if let proxy = c["proxy"]?.objectValue, let n = proxy["name"]?.stringValue {
                return n
            }
            return c["proxy_uri"]?.stringValue ?? "代理节点"
        default:
            if let h = c["host"]?.stringValue, !h.isEmpty {
                if let p = c["port"]?.intValue, p > 0 { return "\(h):\(p)" }
                return h
            }
            return description ?? "—"
        }
    }
}

struct CheckResult: Codable, Identifiable, Sendable {
    let id: Int64
    let monitor_id: String
    let status: String
    let latency_ms: Double
    let status_code: Int?
    let timing: [String: Double]?
    let meta: [String: JSONValue]?
    let error_msg: String?
    let checked_at: Date
}

struct CheckRollup: Codable, Identifiable, Sendable {
    var id: Date { bucket_start }
    let monitor_id: String
    let bucket_type: String
    let bucket_start: Date
    let total_checks: Int
    let up_count: Int
    let degraded_count: Int
    let down_count: Int
    let avg_latency_ms: Double
    let p95_latency_ms: Double
    let max_latency_ms: Double
    let uptime_percent: Double
}

struct MetricsResponse: Decodable, Sendable {
    let bucket_type: String
    let items: [JSONValue]?
}

// MARK: - Incidents

struct Incident: Codable, Identifiable, Sendable {
    let id: String
    let monitor_id: String
    let node_id: String?
    let monitor_name: String?
    let node_name: String?
    let severity: String
    let state: String
    let started_at: Date
    let acknowledged_at: Date?
    let acknowledged_by: String?
    let resolved_at: Date?
    let duration_sec: Int64
    let summary: String?
    let last_error: String?
    let repeat_count: Int?
    let escalated: Bool?
}

// MARK: - Bark

struct BarkSoundInfo: Decodable, Identifiable, Sendable {
    var id: String { name }
    let name: String
    let label: String?
}

struct BarkCatalogResponse: Decodable, Sendable {
    let sounds: [BarkSoundInfo]?
}

struct BarkDefaults: Codable, Sendable {
    var level: String?
    var volume: Int?
    var call: Int?
    var sound: String?
    var soundUrl: String?
    var group: String?
    var icon: String?
    var recall_on_recovery: Bool?
    var update_same_id: Bool?
    var use_markdown: Bool?
}

struct BarkChannel: Codable, Identifiable, Sendable {
    let id: String
    let owner_id: String
    var name: String
    var server_url: String
    let device_keys_masked: [String]?
    let is_self_hosted: Bool
    var defaults: BarkDefaults
    var enabled: Bool
    let last_test_at: Date?
    let last_test_status: String?
    let last_test_error: String?
}

struct BarkTestResponse: Decodable, Sendable {
    let ok: Bool?
    let http_status: Int?
    let encrypted: Bool?
    let error_msg: String?
}

struct AlertRule: Codable, Identifiable, Sendable {
    let id: String
    let name: String
    let scope_type: String
    let scope_id: String?
    let events: [String]
    let channel_ids: [String]
    let enabled: Bool
}

// MARK: - Clash / Mihomo

struct ClashSubscription: Codable, Identifiable, Sendable {
    let id: String
    let name: String
    let source_type: String
    let url_masked: String?
    let upload_bytes: Int64?
    let download_bytes: Int64?
    let total_bytes: Int64?
    let expire_at: Date?
    let node_count: Int
    let available_count: Int
    let last_sync_at: Date?
    let last_sync_status: String?
    let last_sync_error: String?
}

struct ClashNode: Codable, Identifiable, Sendable {
    let id: String
    let subscription_id: String
    let name: String
    let protocolName: String
    let server: String
    let port: Int
    let available: Bool?
    let latency_ms: Double?
    let speed_mbps: Double?
    let exit_ip: String?
    let last_error: String?
    let last_test_at: Date?
    let monitor_id: String?

    enum CodingKeys: String, CodingKey {
        case id, subscription_id, name, server, port, available, latency_ms, speed_mbps, exit_ip, last_error, last_test_at, monitor_id
        case protocolName = "protocol"
    }
}

struct ClashTestResult: Decodable, Sendable {
    let available: Bool
    let latency_ms: Double?
    let speed_mbps: Double?
    let exit_ip: String?
    let error_msg: String?
}

// MARK: - SSE Event

struct SSEEvent: Decodable, Identifiable, Sendable {
    let id: Int64
    let type: String
    let payload: [String: JSONValue]?
    let timestamp: Date?
}

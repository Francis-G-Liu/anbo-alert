import SwiftUI

// MARK: - Palette & Status Tokens

enum StatusStyle {
    static func color(for status: String) -> Color {
        switch status.lowercased() {
        case "up", "ok", "resolved": return Color(red: 0.06, green: 0.78, blue: 0.52)
        case "degraded", "warning", "acked", "pending": return Color(red: 0.96, green: 0.65, blue: 0.14)
        case "down", "critical", "open", "failed": return Color(red: 0.96, green: 0.28, blue: 0.42)
        case "maintenance": return Color(red: 0.25, green: 0.72, blue: 0.98)
        case "paused": return Color.secondary
        default: return Color.secondary
        }
    }

    static func label(for status: String) -> String {
        switch status.lowercased() {
        case "up": return "在线"
        case "degraded": return "降级"
        case "down": return "离线"
        case "maintenance": return "维护中"
        case "paused": return "已暂停"
        case "pending": return "待检测"
        case "open": return "未恢复"
        case "acked": return "已确认"
        case "resolved": return "已恢复"
        default: return status
        }
    }

    static func protocolLabel(for type: String) -> String {
        switch type.lowercased() {
        case "http": return "HTTP"
        case "tls": return "SSL"
        case "websocket": return "WS"
        case "tcp": return "TCP"
        case "udp": return "UDP"
        case "icmp": return "Ping"
        case "dns": return "DNS"
        case "ntp": return "NTP"
        case "snmp": return "SNMP"
        case "grpc": return "gRPC"
        case "mqtt": return "MQTT"
        case "smtp": return "SMTP"
        case "imap": return "IMAP"
        case "pop3": return "POP3"
        case "ssh": return "SSH"
        case "ftp": return "FTP"
        case "redis": return "Redis"
        case "postgres": return "PG"
        case "mysql": return "MySQL"
        case "mongodb": return "Mongo"
        case "docker": return "Docker"
        case "heartbeat": return "心跳"
        case "clash_proxy": return "代理"
        default: return type.uppercased()
        }
    }

    static func relativeTime(_ date: Date?) -> String {
        guard let date else { return "暂无" }
        let sec = Int(Date().timeIntervalSince(date))
        if sec < 5 { return "刚刚" }
        if sec < 60 { return "\(sec) 秒前" }
        if sec < 3600 { return "\(sec / 60) 分钟前" }
        if sec < 86400 { return "\(sec / 3600) 小时前" }
        return "\(sec / 86400) 天前"
    }

    static func formatLatency(_ ms: Double) -> String {
        if ms <= 0 { return "—" }
        return ms < 10 ? String(format: "%.1f ms", ms) : String(format: "%.0f ms", ms)
    }

    static func formatDuration(_ sec: Int64) -> String {
        if sec < 60 { return "\(sec) 秒" }
        if sec < 3600 { return "\(sec / 60) 分 \(sec % 60) 秒" }
        return "\(sec / 3600) 小时 \((sec % 3600) / 60) 分"
    }
}

// MARK: - Ambient Aurora Backdrop (enhances Liquid Glass refraction)

struct AuroraBackdrop: View {
    @Environment(\.colorScheme) private var scheme
    @State private var drift = false

    var body: some View {
        Group {
        if scheme == .dark {
            ZStack {
                Color(red: 0.025, green: 0.03, blue: 0.05)
                // Crisp subtle radial glow — rich obsidian instead of murky washed grey
                Circle()
                    .fill(Color(red: 0.04, green: 0.72, blue: 0.48).opacity(drift ? 0.16 : 0.12))
                    .frame(width: 320, height: 320)
                    .blur(radius: 100)
                    .offset(x: drift ? -90 : -130, y: drift ? -260 : -310)
                Circle()
                    .fill(Color(red: 0.18, green: 0.48, blue: 0.96).opacity(drift ? 0.15 : 0.11))
                    .frame(width: 300, height: 300)
                    .blur(radius: 105)
                    .offset(x: drift ? 130 : 100, y: drift ? 120 : 60)
                Circle()
                    .fill(Color(red: 0.48, green: 0.28, blue: 0.96).opacity(0.10))
                    .frame(width: 280, height: 280)
                    .blur(radius: 110)
                    .offset(x: -40, y: 340)
            }
        } else {
            ZStack {
                LinearGradient(
                    colors: [
                        Color(red: 0.94, green: 0.96, blue: 0.99),
                        Color(red: 0.96, green: 0.97, blue: 0.99),
                    ],
                    startPoint: .top,
                    endPoint: .bottom
                )
                Circle()
                    .fill(Color(red: 0.06, green: 0.78, blue: 0.52).opacity(0.16))
                    .frame(width: 320, height: 320)
                    .blur(radius: 95)
                    .offset(x: -110, y: -260)
                Circle()
                    .fill(Color(red: 0.22, green: 0.62, blue: 0.98).opacity(0.14))
                    .frame(width: 300, height: 300)
                    .blur(radius: 95)
                    .offset(x: 130, y: 120)
            }
        }
        }
        .ignoresSafeArea()
        .onAppear {
            withAnimation(.easeInOut(duration: 9).repeatForever(autoreverses: true)) {
                drift.toggle()
            }
        }
    }
}

// MARK: - Liquid Glass Surface Modifiers (iOS 26 native + iOS 18 fallback)

struct LiquidCardModifier: ViewModifier {
    @Environment(\.colorScheme) private var scheme
    var cornerRadius: CGFloat = 18
    var tint: Color? = nil
    var interactive: Bool = false

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        // High-density Utility Glass: razor-sharp hairline border + subtle tint,
        // avoiding murky over-blurred stacking on data cards per iOS 26 HIG.
        content
            .background {
                ZStack {
                    shape.fill(scheme == .dark ? Color(red: 0.075, green: 0.09, blue: 0.125).opacity(0.78) : Color.white.opacity(0.78))
                    shape.fill(.thinMaterial).opacity(0.35)
                    if let tint {
                        shape.fill(
                            LinearGradient(
                                colors: [tint.opacity(scheme == .dark ? 0.14 : 0.09), tint.opacity(0.02)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                    }
                    shape.strokeBorder(
                        LinearGradient(
                            colors: [
                                Color.white.opacity(scheme == .dark ? 0.18 : 0.90),
                                Color.white.opacity(scheme == .dark ? 0.05 : 0.35),
                            ],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        ),
                        lineWidth: 0.75
                    )
                }
            }
            .clipShape(shape)
    }
}

struct LiquidPanelModifier: ViewModifier {
    @Environment(\.colorScheme) private var scheme
    var cornerRadius: CGFloat = 26

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        if #available(iOS 26.0, *) {
            content.glassEffect(.regular, in: shape)
        } else {
            content.background {
                shape.fill(.ultraThinMaterial)
                    .overlay {
                        shape.strokeBorder(Color.white.opacity(scheme == .dark ? 0.22 : 0.7), lineWidth: 0.8)
                    }
            }
        }
    }
}

struct LiquidPillModifier: ViewModifier {
    @Environment(\.colorScheme) private var scheme
    var tint: Color? = nil
    var interactive: Bool = false

    func body(content: Content) -> some View {
        if #available(iOS 26.0, *) {
            var g = Glass.regular
            if let tint { g = g.tint(tint.opacity(0.22)) }
            if interactive { g = g.interactive() }
            return AnyView(content.glassEffect(g, in: Capsule()))
        } else {
            return AnyView(
                content.background {
                    Capsule()
                        .fill(.ultraThinMaterial)
                        .overlay {
                            if let tint {
                                Capsule().fill(tint.opacity(scheme == .dark ? 0.18 : 0.14))
                            }
                        }
                        .overlay {
                            Capsule().strokeBorder(
                                Color.white.opacity(scheme == .dark ? 0.22 : 0.65),
                                lineWidth: 0.7
                            )
                        }
                }
            )
        }
    }
}

extension View {
    func liquidCard(cornerRadius: CGFloat = 18, tint: Color? = nil, interactive: Bool = false) -> some View {
        modifier(LiquidCardModifier(cornerRadius: cornerRadius, tint: tint, interactive: interactive))
    }

    func liquidPanel(cornerRadius: CGFloat = 26) -> some View {
        modifier(LiquidPanelModifier(cornerRadius: cornerRadius))
    }

    func liquidPill(tint: Color? = nil, interactive: Bool = false) -> some View {
        modifier(LiquidPillModifier(tint: tint, interactive: interactive))
    }

    @ViewBuilder
    func liquidPrimaryButtonStyle() -> some View {
        if #available(iOS 26.0, *) {
            self.buttonStyle(.glassProminent)
        } else {
            self.buttonStyle(.borderedProminent)
        }
    }

    @ViewBuilder
    func liquidSecondaryButtonStyle() -> some View {
        if #available(iOS 26.0, *) {
            self.buttonStyle(.glass)
        } else {
            self.buttonStyle(.bordered)
        }
    }
}

// MARK: - Reusable Glass Atoms

struct LiquidStatusOrb: View {
    let status: String
    var size: CGFloat = 10
    @State private var pulse = false

    var body: some View {
        let color = StatusStyle.color(for: status)
        let shouldPulse = ["up", "down", "open", "degraded"].contains(status.lowercased())
        ZStack {
            if shouldPulse {
                Circle()
                    .fill(color.opacity(0.45))
                    .frame(width: size * 2.1, height: size * 2.1)
                    .scaleEffect(pulse ? 1.15 : 0.65)
                    .opacity(pulse ? 0.0 : 0.7)
            }
            Circle()
                .fill(color)
                .frame(width: size, height: size)
                .shadow(color: color.opacity(0.65), radius: size * 0.45)
        }
        .frame(width: size * 2, height: size * 2)
        .onAppear {
            guard shouldPulse else { return }
            withAnimation(.easeOut(duration: 1.8).repeatForever(autoreverses: false)) {
                pulse = true
            }
        }
    }
}

struct StatusBadgePill: View {
    let status: String

    var body: some View {
        let c = StatusStyle.color(for: status)
        HStack(spacing: 5) {
            Circle().fill(c).frame(width: 6, height: 6)
            Text(StatusStyle.label(for: status))
                .font(.caption2.weight(.semibold))
                .foregroundStyle(c)
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .liquidPill(tint: c)
    }
}

struct ProtocolChip: View {
    let type: String

    var body: some View {
        Text(StatusStyle.protocolLabel(for: type))
            .font(.caption2.weight(.semibold).monospaced())
            .foregroundStyle(.secondary)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(.quaternary.opacity(0.65), in: Capsule())
    }
}

struct LiquidToastOverlay: View {
    let toast: ToastNotice

    var body: some View {
        let tint: Color = switch toast.kind {
        case .success: Color(red: 0.06, green: 0.78, blue: 0.52)
        case .warn: Color(red: 0.96, green: 0.65, blue: 0.14)
        case .error: Color(red: 0.96, green: 0.28, blue: 0.42)
        case .info: Color(red: 0.25, green: 0.72, blue: 0.98)
        }
        let icon: String = switch toast.kind {
        case .success: "checkmark.circle.fill"
        case .warn: "exclamationmark.triangle.fill"
        case .error: "xmark.octagon.fill"
        case .info: "info.circle.fill"
        }

        HStack(spacing: 10) {
            Image(systemName: icon)
                .foregroundStyle(tint)
                .font(.system(size: 16, weight: .semibold))
            VStack(alignment: .leading, spacing: 1) {
                Text(toast.title)
                    .font(.subheadline.weight(.semibold))
                if let sub = toast.subtitle, !sub.isEmpty {
                    Text(sub)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 11)
        .liquidPill(tint: tint)
        .shadow(color: .black.opacity(0.25), radius: 14, y: 6)
        .padding(.horizontal, 16)
    }
}

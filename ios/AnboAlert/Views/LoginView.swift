import SwiftUI

struct LoginView: View {
    @Environment(AppState.self) private var state
    @State private var serverURL = ""
    @State private var username = ""
    @State private var password = ""
    @State private var showServerConfig = false
    @State private var loading = false
    @State private var errorMsg: String?

    private var canSubmit: Bool {
        !loading && !username.trimmingCharacters(in: .whitespaces).isEmpty && !password.isEmpty
    }

    private let accent = Color(red: 0.06, green: 0.78, blue: 0.52)

    var body: some View {
        GeometryReader { geo in
            ScrollView(showsIndicators: false) {
                VStack(spacing: 18) {
                    Spacer(minLength: max(20, geo.size.height * 0.04))

                    // Compact Brand Hero
                    VStack(spacing: 10) {
                        HStack(spacing: 12) {
                            ZStack {
                                RoundedRectangle(cornerRadius: 16, style: .continuous)
                                    .fill(
                                        LinearGradient(
                                            colors: [accent.opacity(0.95), Color(red: 0.05, green: 0.56, blue: 0.44)],
                                            startPoint: .topLeading,
                                            endPoint: .bottomTrailing
                                        )
                                    )
                                    .frame(width: 48, height: 48)
                                    .shadow(color: accent.opacity(0.42), radius: 14, y: 4)
                                Image(systemName: "waveform.path.ecg")
                                    .font(.system(size: 22, weight: .bold))
                                    .foregroundStyle(.white)
                            }
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Anbo Alert")
                                    .font(.system(size: 26, weight: .bold))
                                    .tracking(-0.5)
                                Text("实时监测 · 告警 · 代理控制台")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer(minLength: 0)
                        }

                        // Compact Capability Strip — eliminates dead space & communicates app density
                        HStack(spacing: 8) {
                            miniChip(icon: "globe", text: "23 种协议")
                            miniChip(icon: "bell.badge", text: "Bark 加密")
                            miniChip(icon: "network", text: "Mihomo")
                            miniChip(icon: "sparkles", text: "MCP")
                        }
                    }

                    // Live Preview Telemetry Card (gives instant visual depth like pro SRE apps)
                    HStack(spacing: 14) {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 6) {
                                Circle().fill(accent).frame(width: 6, height: 6)
                                Text("Tailnet 安全直连")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(accent)
                            }
                            Text(serverDisplayHost)
                                .font(.footnote.weight(.semibold).monospaced())
                                .lineLimit(1)
                            Text("端到端 HTTPS · Keychain 凭据保护")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Image(systemName: "lock.shield.fill")
                            .font(.system(size: 24))
                            .foregroundStyle(accent.opacity(0.85))
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 13)
                    .liquidCard(cornerRadius: 18, tint: accent)

                    // Dense Login Panel (true iOS 26 Liquid Glass container)
                    VStack(spacing: 13) {
                        VStack(alignment: .leading, spacing: 5) {
                            Text("账号")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.secondary)
                            HStack(spacing: 10) {
                                Image(systemName: "person.fill")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .frame(width: 16)
                                TextField("输入管理员分配的用户名", text: $username)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    .font(.subheadline)
                            }
                            .padding(.horizontal, 13)
                            .padding(.vertical, 11)
                            .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .strokeBorder(Color.white.opacity(0.10), lineWidth: 0.7)
                            )
                        }

                        VStack(alignment: .leading, spacing: 5) {
                            Text("密码")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.secondary)
                            HStack(spacing: 10) {
                                Image(systemName: "key.fill")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .frame(width: 16)
                                SecureField("输入登录密码", text: $password)
                                    .font(.subheadline)
                            }
                            .padding(.horizontal, 13)
                            .padding(.vertical, 11)
                            .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .strokeBorder(Color.white.opacity(0.10), lineWidth: 0.7)
                            )
                        }

                        DisclosureGroup(isExpanded: $showServerConfig) {
                            VStack(alignment: .leading, spacing: 6) {
                                TextField("https://anbo-alert.tail730d4.ts.net", text: $serverURL)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    .keyboardType(.URL)
                                    .font(.caption.monospaced())
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 9)
                                    .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                Text("切换自建域名时在此修改，保存后自动加密存入 Keychain。")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.top, 8)
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: "server.rack")
                                    .font(.caption2)
                                Text("更改服务端地址")
                                    .font(.caption2.weight(.medium))
                                Spacer()
                            }
                        }
                        .tint(.secondary)

                        if let errorMsg {
                            HStack(spacing: 8) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .font(.caption)
                                Text(errorMsg)
                                    .font(.caption)
                                    .lineLimit(2)
                            }
                            .foregroundStyle(Color(red: 0.96, green: 0.35, blue: 0.45))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 9)
                            .background(Color(red: 0.96, green: 0.28, blue: 0.42).opacity(0.14), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                        }

                        Button {
                            Task { await submit() }
                        } label: {
                            HStack(spacing: 8) {
                                if loading {
                                    ProgressView().tint(.white)
                                } else {
                                    Image(systemName: "arrow.right")
                                        .font(.subheadline.weight(.bold))
                                }
                                Text(loading ? "正在连接…" : "进入控制台")
                                    .font(.subheadline.weight(.semibold))
                            }
                            .foregroundStyle(.white.opacity(canSubmit ? 1.0 : 0.65))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 13)
                            .background(
                                RoundedRectangle(cornerRadius: 14, style: .continuous)
                                    .fill(
                                        LinearGradient(
                                            colors: canSubmit
                                                ? [accent, Color(red: 0.04, green: 0.62, blue: 0.48)]
                                                : [accent.opacity(0.38), Color(red: 0.04, green: 0.45, blue: 0.38).opacity(0.38)],
                                            startPoint: .topLeading,
                                            endPoint: .bottomTrailing
                                        )
                                    )
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 14, style: .continuous)
                                    .strokeBorder(Color.white.opacity(canSubmit ? 0.28 : 0.10), lineWidth: 0.7)
                            )
                        }
                        .buttonStyle(.plain)
                        .disabled(!canSubmit)
                        .padding(.top, 2)
                    }
                    .padding(18)
                    .liquidPanel(cornerRadius: 24)

                    // Quick Status / Footer Strip filling lower balance cleanly
                    VStack(spacing: 10) {
                        HStack(spacing: 10) {
                            infoTile(title: "探测引擎", value: "Go + Mihomo", icon: "cpu")
                            infoTile(title: "通知通道", value: "Bark APNs", icon: "bell.fill")
                        }
                        Text("内部运维系统 · 账号仅由管理员创建 · 需开启 Tailscale")
                            .font(.caption2)
                            .foregroundStyle(.secondary.opacity(0.85))
                            .multilineTextAlignment(.center)
                    }

                    Spacer(minLength: 16)
                }
                .frame(minHeight: geo.size.height)
                .padding(.horizontal, 18)
            }
        }
        .onAppear {
            serverURL = state.serverURL
        }
    }

    private var serverDisplayHost: String {
        let s = serverURL.isEmpty ? AppState.defaultServerURL : serverURL
        return s.replacingOccurrences(of: "https://", with: "").replacingOccurrences(of: "http://", with: "")
    }

    private func miniChip(icon: String, text: String) -> some View {
        HStack(spacing: 4) {
            Image(systemName: icon)
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(accent)
            Text(text)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(.primary.opacity(0.88))
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 6)
        .liquidCard(cornerRadius: 10)
    }

    private func infoTile(title: String, value: String, icon: String) -> some View {
        HStack(spacing: 9) {
            Image(systemName: icon)
                .font(.caption)
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .liquidCard(cornerRadius: 14)
    }

    private func submit() async {
        loading = true
        errorMsg = nil
        defer { loading = false }
        do {
            try await state.login(
                serverURL: serverURL.isEmpty ? AppState.defaultServerURL : serverURL,
                username: username.trimmingCharacters(in: .whitespaces),
                password: password
            )
        } catch {
            errorMsg = error.localizedDescription
        }
    }
}

struct ForcePasswordChangeView: View {
    @Environment(AppState.self) private var state
    @State private var currentPass = ""
    @State private var newPass = ""
    @State private var confirmPass = ""
    @State private var saving = false
    @State private var errMsg: String?

    var body: some View {
        VStack(spacing: 18) {
            VStack(spacing: 8) {
                Image(systemName: "lock.rotation")
                    .font(.system(size: 34))
                    .foregroundStyle(.orange)
                Text("请修改初始密码")
                    .font(.title2.weight(.bold))
                Text("首次登录需要设置至少 8 位的新密码。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            VStack(spacing: 12) {
                SecureField("当前密码", text: $currentPass)
                    .padding(12)
                    .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12))
                SecureField("新密码（至少 8 位）", text: $newPass)
                    .padding(12)
                    .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12))
                SecureField("再次输入新密码", text: $confirmPass)
                    .padding(12)
                    .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12))

                if let errMsg {
                    Text(errMsg).font(.caption).foregroundStyle(.red)
                }

                Button {
                    Task { await save() }
                } label: {
                    Text(saving ? "保存中…" : "更新密码并进入")
                        .fontWeight(.semibold)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                }
                .liquidPrimaryButtonStyle()
                .disabled(saving)
            }
            .padding(20)
            .liquidPanel(cornerRadius: 24)
        }
        .padding(20)
    }

    private func save() async {
        guard newPass.count >= 8 else { errMsg = "新密码至少 8 位"; return }
        guard newPass == confirmPass else { errMsg = "两次新密码不一致"; return }
        saving = true
        errMsg = nil
        defer { saving = false }
        do {
            try await state.api.changePassword(current: currentPass, newPassword: newPass)
            await state.bootstrap()
            state.showToast("密码已更新")
        } catch {
            errMsg = error.localizedDescription
        }
    }
}

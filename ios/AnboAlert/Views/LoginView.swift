import SwiftUI

struct LoginView: View {
    @Environment(AppState.self) private var state
    @State private var serverURL = ""
    @State private var username = ""
    @State private var password = ""
    @State private var showServerConfig = false
    @State private var loading = false
    @State private var errorMsg: String?

    var body: some View {
        ScrollView {
            VStack(spacing: 24) {
                Spacer(minLength: 44)

                VStack(spacing: 12) {
                    ZStack {
                        Circle()
                            .fill(Color(red: 0.06, green: 0.78, blue: 0.52).opacity(0.22))
                            .frame(width: 78, height: 78)
                        Image(systemName: "waveform.path.ecg")
                            .font(.system(size: 34, weight: .semibold))
                            .foregroundStyle(Color(red: 0.06, green: 0.78, blue: 0.52))
                    }
                    .liquidPill(tint: Color(red: 0.06, green: 0.78, blue: 0.52))

                    Text("Anbo Alert")
                        .font(.largeTitle.weight(.bold).rounded())
                    Text("实时服务器 · 节点 · 代理监测控制台")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }

                VStack(spacing: 14) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("账号")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                        TextField("输入用户名", text: $username)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .padding(.horizontal, 14)
                            .padding(.vertical, 12)
                            .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("密码")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                        SecureField("输入密码", text: $password)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 12)
                            .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }

                    DisclosureGroup(isExpanded: $showServerConfig) {
                        VStack(alignment: .leading, spacing: 6) {
                            TextField("https://anbo-alert.tail730d4.ts.net", text: $serverURL)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .keyboardType(.URL)
                                .font(.footnote.monospaced())
                                .padding(.horizontal, 12)
                                .padding(.vertical, 10)
                                .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            Text("默认连接你的 Tailscale 专属域名，使用前请确保 iPhone 已开启 Tailscale。")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.top, 8)
                    } label: {
                        HStack {
                            Image(systemName: "link")
                                .font(.caption)
                            Text("服务器地址")
                                .font(.caption.weight(.medium))
                            Spacer()
                            Text(serverURL.replacingOccurrences(of: "https://", with: ""))
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    .tint(.secondary)

                    if let errorMsg {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                            Text(errorMsg)
                                .font(.caption)
                        }
                        .foregroundStyle(Color(red: 0.96, green: 0.28, blue: 0.42))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                        .liquidCard(cornerRadius: 12, tint: Color(red: 0.96, green: 0.28, blue: 0.42))
                    }

                    Button {
                        Task { await submit() }
                    } label: {
                        HStack(spacing: 8) {
                            if loading {
                                ProgressView().tint(.white)
                            } else {
                                Image(systemName: "arrow.right.circle.fill")
                            }
                            Text(loading ? "正在连接…" : "登录")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                    }
                    .liquidPrimaryButtonStyle()
                    .tint(Color(red: 0.06, green: 0.78, blue: 0.52))
                    .disabled(loading || username.trimmingCharacters(in: .whitespaces).isEmpty || password.isEmpty)
                    .padding(.top, 6)
                }
                .padding(22)
                .liquidCard(cornerRadius: 28)

                Text("内部系统 · 账号由管理员创建")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 32)
        }
        .onAppear {
            serverURL = state.serverURL
        }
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
        VStack(spacing: 20) {
            VStack(spacing: 8) {
                Image(systemName: "lock.rotation")
                    .font(.system(size: 36))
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
                    .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 12))
                SecureField("新密码（至少 8 位）", text: $newPass)
                    .padding(12)
                    .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 12))
                SecureField("再次输入新密码", text: $confirmPass)
                    .padding(12)
                    .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 12))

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
            .liquidCard(cornerRadius: 24)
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

private extension Font {
    func rounded() -> Font {
        self
    }
}

import SwiftUI

struct SettingsView: View {
    @Environment(AppState.self) private var state
    @State private var showBarkChannels = false
    @State private var mcpKeyCreated: String?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    profileCard
                    quickLinksCard
                    appearanceCard
                    mcpCard
                    signOutButton
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .scrollContentBackground(.hidden)
            .navigationTitle("设置")
            .navigationDestination(isPresented: $showBarkChannels) {
                BarkChannelsView()
            }
        }
    }

    private var profileCard: some View {
        HStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(Color(red: 0.06, green: 0.78, blue: 0.52).opacity(0.22))
                    .frame(width: 52, height: 52)
                Text(String((state.user?.labelName ?? "A").prefix(1)).uppercased())
                    .font(.title2.weight(.bold))
                    .foregroundStyle(Color(red: 0.06, green: 0.78, blue: 0.52))
            }
            VStack(alignment: .leading, spacing: 3) {
                Text(state.user?.labelName ?? "—")
                    .font(.headline)
                Text("\(state.user?.username ?? "") · \(state.user?.isAdmin == true ? "管理员" : "成员")")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(state.serverURL)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer()
        }
        .padding(16)
        .liquidCard(cornerRadius: 24)
    }

    private var quickLinksCard: some View {
        VStack(spacing: 0) {
            Button {
                showBarkChannels = true
            } label: {
                HStack(spacing: 12) {
                    Image(systemName: "bell.and.waves.left.and.right.fill")
                        .foregroundStyle(Color(red: 0.96, green: 0.65, blue: 0.14))
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Bark 推送渠道")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                        Text("管理设备 Key、自定义音色与测试推送")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                .padding(16)
            }
            .buttonStyle(.plain)
        }
        .liquidCard(cornerRadius: 22, interactive: true)
    }

    private var appearanceCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("外观模式")
                .font(.subheadline.weight(.semibold))
            Picker("外观", selection: Binding(
                get: { state.appearance },
                set: { state.setAppearance($0) }
            )) {
                ForEach(AppAppearance.allCases) { a in
                    Text(a.label).tag(a)
                }
            }
            .pickerStyle(.segmented)
        }
        .padding(16)
        .liquidCard(cornerRadius: 22)
    }

    private var mcpCard: some View {
        let mcpURL = "\(state.serverURL)/mcp"
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: "sparkles")
                    .foregroundStyle(Color(red: 0.54, green: 0.36, blue: 0.98))
                Text("AI MCP 接入")
                    .font(.subheadline.weight(.semibold))
            }
            Text("端点：\(mcpURL)")
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
            if let mcpKeyCreated {
                Text(mcpKeyCreated)
                    .font(.caption2.monospaced())
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 10))
                    .textSelection(.enabled)
            }
            HStack(spacing: 8) {
                Button("复制端点") {
                    UIPasteboard.general.string = mcpURL
                    state.showToast("MCP 地址已复制", kind: .info)
                }
                .liquidSecondaryButtonStyle()

                if state.user?.hasPermission("api_keys.manage") == true {
                    Button("生成 MCP 密钥") {
                        Task {
                            do {
                                let res = try await state.api.createAPIKey(name: "iPhone MCP")
                                mcpKeyCreated = res.token
                                UIPasteboard.general.string = res.token
                                state.showToast("已生成并复制 API Key")
                            } catch {
                                state.showToast("生成失败", subtitle: error.localizedDescription, kind: .error)
                            }
                        }
                    }
                    .liquidPrimaryButtonStyle()
                }
            }
        }
        .padding(16)
        .liquidCard(cornerRadius: 22)
    }

    private var signOutButton: some View {
        Button(role: .destructive) {
            Task { await state.logout() }
        } label: {
            Text("退出登录")
                .fontWeight(.semibold)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
        }
        .liquidSecondaryButtonStyle()
        .tint(StatusStyle.color(for: "down"))
    }
}

// MARK: - Bark Channels Manager (with Custom Sound Input!)

struct BarkChannelsView: View {
    @Environment(AppState.self) private var state
    @State private var channels: [BarkChannel] = []
    @State private var sounds: [BarkSoundInfo] = []
    @State private var showAddSheet = false
    @State private var testingID: String?

    var body: some View {
        ScrollView {
            VStack(spacing: 12) {
                if channels.isEmpty {
                    VStack(spacing: 10) {
                        Image(systemName: "bell.slash")
                            .font(.title2)
                            .foregroundStyle(.secondary)
                        Text("还没有 Bark 推送渠道")
                            .font(.subheadline.weight(.medium))
                        Button("添加 Bark 渠道") { showAddSheet = true }
                            .liquidPrimaryButtonStyle()
                    }
                    .frame(maxWidth: .infinity)
                    .padding(32)
                    .liquidCard(cornerRadius: 22)
                } else {
                    ForEach(channels) { ch in
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Text(ch.name).font(.subheadline.weight(.semibold))
                                Spacer()
                                Text(ch.defaults.sound ?? "alarm")
                                    .font(.caption2.monospaced())
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .liquidPill()
                            }
                            Text(ch.server_url)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                            HStack(spacing: 8) {
                                Button {
                                    Task { await sendTest(ch) }
                                } label: {
                                    Label(testingID == ch.id ? "发送中…" : "测试推送", systemImage: "paperplane.fill")
                                        .font(.caption.weight(.semibold))
                                }
                                .liquidPrimaryButtonStyle()
                                .disabled(testingID == ch.id)

                                Spacer()

                                Button(role: .destructive) {
                                    Task {
                                        try? await state.api.deleteBarkChannel(id: ch.id)
                                        await load()
                                        state.showToast("已删除渠道", kind: .info)
                                    }
                                } label: {
                                    Image(systemName: "trash")
                                        .font(.caption)
                                }
                                .liquidSecondaryButtonStyle()
                            }
                        }
                        .padding(16)
                        .liquidCard(cornerRadius: 20)
                    }
                }
            }
            .padding(16)
        }
        .scrollContentBackground(.hidden)
        .navigationTitle("Bark 渠道")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button { showAddSheet = true } label: { Image(systemName: "plus") }
            }
        }
        .sheet(isPresented: $showAddSheet) {
            AddBarkChannelSheet(sounds: sounds) {
                Task { await load() }
            }
        }
        .task { await load() }
    }

    private func load() async {
        channels = (try? await state.api.listBarkChannels()) ?? []
        sounds = (try? await state.api.getBarkCatalog()) ?? []
    }

    private func sendTest(_ ch: BarkChannel) async {
        testingID = ch.id
        defer { testingID = nil }
        do {
            let res = try await state.api.testBarkChannel(id: ch.id, sound: ch.defaults.sound)
            state.showToast(
                res.ok == true ? "测试推送已发出" : "推送失败",
                subtitle: res.error_msg ?? "HTTP \(res.http_status ?? 0)",
                kind: res.ok == true ? .success : .error
            )
        } catch {
            state.showToast("发送失败", subtitle: error.localizedDescription, kind: .error)
        }
    }
}

struct AddBarkChannelSheet: View {
    @Environment(AppState.self) private var state
    @Environment(\.dismiss) private var dismiss
    let sounds: [BarkSoundInfo]
    let onCreated: () -> Void

    @State private var name = "我的 iPhone"
    @State private var serverURL = "https://anbo-alert-bark.tail730d4.ts.net"
    @State private var deviceKey = ""
    @State private var selectedSound = "alarm"
    @State private var customSound = ""
    @State private var level = "active"
    @State private var saving = false
    @State private var errMsg: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("基本配置") {
                    TextField("渠道名称", text: $name)
                    TextField("服务端地址", text: $serverURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    TextField("Device Key", text: $deviceKey)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }

                Section("提醒与音色") {
                    Picker("级别", selection: $level) {
                        Text("静默 (passive)").tag("passive")
                        Text("默认 (active)").tag("active")
                        Text("即时 (timeSensitive)").tag("timeSensitive")
                        Text("紧急穿透静音 (critical)").tag("critical")
                    }

                    Picker("提示音色", selection: $selectedSound) {
                        ForEach(sounds.isEmpty ? [BarkSoundInfo(name: "alarm", label: "alarm")] : sounds) { s in
                            Text(s.name).tag(s.name)
                        }
                        Text("自定义音色…").tag("__custom__")
                    }

                    if selectedSound == "__custom__" {
                        TextField("输入自定义音色名，如 my_alert.caf", text: $customSound)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                }

                if let errMsg {
                    Section { Text(errMsg).font(.caption).foregroundStyle(.red) }
                }
            }
            .navigationTitle("新增 Bark 渠道")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(saving ? "保存中…" : "创建") {
                        Task { await save() }
                    }
                    .disabled(saving || deviceKey.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
    }

    private func save() async {
        let finalSound = selectedSound == "__custom__"
            ? customSound.trimmingCharacters(in: .whitespaces)
            : selectedSound
        saving = true
        errMsg = nil
        defer { saving = false }
        do {
            _ = try await state.api.createBarkChannel(payload: [
                "name": name.trimmingCharacters(in: .whitespaces),
                "server_url": serverURL.trimmingCharacters(in: .whitespaces),
                "device_keys": [deviceKey.trimmingCharacters(in: .whitespaces)],
                "is_self_hosted": !serverURL.lowercased().contains("api.day.app"),
                "defaults": [
                    "level": level,
                    "sound": finalSound.isEmpty ? "alarm" : finalSound,
                    "volume": 5,
                ],
            ])
            state.showToast("已创建 Bark 渠道")
            onCreated()
            dismiss()
        } catch {
            errMsg = error.localizedDescription
        }
    }
}

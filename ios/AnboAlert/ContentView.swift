import SwiftUI

struct ContentView: View {
    @Environment(AppState.self) private var state

    var body: some View {
        ZStack(alignment: .top) {
            AuroraBackdrop()

            if state.isBootstrapping {
                VStack(spacing: 16) {
                    Image(systemName: "waveform.path.ecg")
                        .font(.system(size: 42, weight: .semibold))
                        .foregroundStyle(Color(red: 0.06, green: 0.78, blue: 0.52))
                        .symbolEffect(.pulse)
                    Text("Anbo Alert")
                        .font(.title2.weight(.bold))
                    ProgressView()
                }
                .padding(32)
                .liquidCard(cornerRadius: 28)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if state.user == nil {
                LoginView()
                    .transition(.opacity.combined(with: .scale(scale: 0.96)))
            } else if state.user?.must_change_password == true {
                ForcePasswordChangeView()
                    .transition(.opacity)
            } else {
                MainTabShell()
                    .transition(.opacity)
            }

            if let toast = state.toast {
                LiquidToastOverlay(toast: toast)
                    .padding(.top, 8)
                    .transition(.move(edge: .top).combined(with: .opacity))
                    .zIndex(99)
            }
        }
        .animation(.spring(response: 0.38, dampingFraction: 0.85), value: state.isBootstrapping)
        .animation(.spring(response: 0.38, dampingFraction: 0.85), value: state.user?.id)
    }
}

struct MainTabShell: View {
    @Environment(AppState.self) private var state

    var body: some View {
        @Bindable var bindable = state
        TabView(selection: $bindable.selectedTab) {
            OverviewView()
                .tabItem { Label(AppTab.overview.title, systemImage: AppTab.overview.icon) }
                .tag(AppTab.overview)

            MonitorsView()
                .tabItem { Label(AppTab.monitors.title, systemImage: AppTab.monitors.icon) }
                .tag(AppTab.monitors)

            IncidentsView()
                .tabItem { Label(AppTab.incidents.title, systemImage: AppTab.incidents.icon) }
                .badge(state.openIncidentsCount > 0 ? state.openIncidentsCount : 0)
                .tag(AppTab.incidents)

            ClashView()
                .tabItem { Label(AppTab.clash.title, systemImage: AppTab.clash.icon) }
                .tag(AppTab.clash)

            SettingsView()
                .tabItem { Label(AppTab.settings.title, systemImage: AppTab.settings.icon) }
                .tag(AppTab.settings)
        }
        .tint(Color(red: 0.06, green: 0.78, blue: 0.52))
    }
}

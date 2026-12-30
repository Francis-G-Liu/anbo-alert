import SwiftUI

@main
struct AnboAlertApp: App {
    @State private var state = AppState()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environment(state)
                .preferredColorScheme(state.appearance.colorScheme)
                .onOpenURL { url in
                    state.handleDeepLink(url)
                }
                .task {
                    await state.bootstrap()
                }
        }
    }
}

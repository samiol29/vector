import SwiftUI
import VectorKit

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(AppStore.self) private var store
    @State private var tab = Tab.sessions
    @State private var openPermission: String?
    private let router = Router.shared

    enum Tab: Hashable { case sessions, approvals, health, settings }

    var body: some View {
        Group {
            if !model.isPaired {
                PairingView()
            } else {
                TabView(selection: $tab) {
                    SessionsView().tabItem { Label("Sessions", systemImage: "terminal") }.tag(Tab.sessions)
                    PermissionsView(openID: $openPermission).tabItem { Label("Approvals", systemImage: "checkmark.shield") }
                        .badge(store.pending.count).tag(Tab.approvals)
                    HealthView().tabItem { Label("Health", systemImage: "heart.text.square") }.tag(Tab.health)
                    SettingsView().tabItem { Label("Settings", systemImage: "gearshape") }.tag(Tab.settings)
                }
                .safeAreaInset(edge: .top, spacing: 0) { ConnectionBanner() }
            }
        }
        .onOpenURL { router.open($0) }
        .onChange(of: router.pending) { _, link in navigate(link) }
        .onChange(of: store.connection) { _, newValue in
            if newValue == .authRequired {
                Task { await model.handleAuthRequired() }
            }
        }
        .task { navigate(router.pending) }
    }

    /// Only the closed `DeepLink` set reaches here (widgets, notifications, intents).
    private func navigate(_ link: DeepLink?) {
        guard let link = router.consume() ?? link, model.isPaired else { return }
        switch link {
        case .inbox: tab = .approvals
        case .sessions: tab = .sessions
        case .health: tab = .health
        case let .permission(id): tab = .approvals; openPermission = id
        case .pair: break
        }
    }
}

struct ConnectionBanner: View {
    @Environment(AppStore.self) private var store

    var body: some View {
        TimelineView(.periodic(from: .now, by: 5)) { ctx in
            let state = store.liveness(at: ctx.date)
            if let p = ConnectionPresentation.make(state, attempts: store.reconnectAttempts) {
                Text(p.text)
                    .font(.footnote.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                    .background(color(p).opacity(0.18))
                    .foregroundStyle(color(p))
                    .accessibilityLabel("Connection: \(p.text)")
            }
        }
    }

    private func color(_ p: ConnectionPresentation) -> Color {
        switch p.severity {
        case .none, .info: .secondary
        case .warning: .orange
        case .error: .red
        }
    }
}

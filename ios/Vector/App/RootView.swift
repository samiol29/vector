import SwiftUI
import VectorKit

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(AppStore.self) private var store
    @State private var tab = Tab.sessions
    @State private var openPermission: String?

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
        .onAppear {
            model.notifier.onOpenPermission = { id in Task { @MainActor in tab = .approvals; openPermission = id } }
        }
        .onChange(of: store.connection) { _, newValue in
            if newValue == .authRequired {
                Task { await model.handleAuthRequired() }
            }
        }
    }
}

struct ConnectionBanner: View {
    @Environment(AppStore.self) private var store

    var body: some View {
        TimelineView(.periodic(from: .now, by: 5)) { ctx in
            let state = store.liveness(at: ctx.date)
            if let (text, color) = Self.describe(state) {
                Text(text)
                    .font(.footnote.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                    .background(color.opacity(0.18))
                    .foregroundStyle(color)
                    .accessibilityLabel("Connection: \(text)")
            }
        }
    }

    static func describe(_ s: ConnectionState) -> (String, Color)? {
        switch s {
        case .live: nil
        case .connecting: ("Connecting to your Mac…", .secondary)
        case .stale: ("No heartbeat from your Mac. It may be asleep.", .orange)
        case .authRequired: ("This iPhone needs to be paired again.", .red)
        case .unpaired: nil
        case let .offline(r):
            switch r {
            case .noNetwork: ("No network. Showing the last known state.", .orange)
            case .macUnreachable: ("Can't reach your Mac. Check Tailscale on both devices.", .orange)
            case .daemonUnavailable: ("The Vector daemon is unavailable.", .orange)
            case .secureConnection: ("Secure connection to your Mac failed.", .red)
            case let .server(c): ("Your Mac reported an error (\(c)).", .orange)
            }
        }
    }
}

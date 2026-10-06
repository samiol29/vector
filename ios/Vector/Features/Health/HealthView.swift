import SwiftUI
import VectorKit

struct HealthView: View {
    @Environment(AppStore.self) private var store

    private static let order = [
        "daemon",
        "store",
        "ipc",
        "api",
        "sse",
        "hooks",
        "sessions",
        "git",
        "gh",
        "checks",
        "permissions",
        "notifications",
        "apns",
        "live_activity",
        "presence",
        "tailscale",
        "config",
        "audit",
        "devices",
        "retention"
    ]

    var body: some View {
        NavigationStack {
            List {
                if let h = store.health {
                    Section("Mac") {
                        LabeledContent("Daemon", value: "v\(h.daemon.version)")
                        LabeledContent(
                            "Uptime",
                            value: Duration.seconds(h.daemon.uptimeS).formatted(.units(allowed: [.days, .hours, .minutes], width: .abbreviated))
                        )
                        LabeledContent("Presence", value: h.mac.presence.rawValue.capitalized)
                    }
                    Section("Components") {
                        let comps = h.components ?? [:]
                        ForEach(Self.order.filter { comps[$0] != nil } + comps.keys.filter { !Self.order.contains($0) }.sorted(), id: \.self) { name in
                            ComponentRow(name: name, comp: comps[name]!)
                        }
                    }
                    Section {
                        Text("“Unsupported” means a capability this setup cannot have (for example APNs on a free Apple Personal Team). It is not a fault.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                } else {
                    ContentUnavailableView(
                        "No health data yet",
                        systemImage: "heart.text.square",
                        description: Text("Connect to your Mac to see the daemon's health.")
                    )
                }
            }
            .refreshable { await store.refreshNow() }
            .navigationTitle("Health")
        }
    }
}

struct ComponentRow: View {
    let name: String
    let comp: HealthComponent

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack {
                Image(systemName: icon).foregroundStyle(color).accessibilityHidden(true)
                Text(name.replacingOccurrences(of: "_", with: " ").capitalized)
                Spacer()
                Text(comp.state.rawValue.capitalized).font(.caption).foregroundStyle(color)
            }
            if let d = comp.detail, !d.isEmpty {
                Text(d).font(.caption).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private var icon: String {
        switch comp.state {
        case .healthy: "checkmark.circle.fill"
        case .degraded: "exclamationmark.triangle.fill"
        case .unavailable: "xmark.octagon.fill"
        case .unsupported, .unrecognized: "minus.circle"
        }
    }

    private var color: Color {
        switch comp.state {
        case .healthy: .green
        case .degraded: .orange
        case .unavailable: .red
        case .unsupported, .unrecognized: .secondary
        }
    }
}

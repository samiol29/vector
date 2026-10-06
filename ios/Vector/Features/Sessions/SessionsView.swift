import SwiftUI
import VectorKit

struct SessionsView: View {
    @Environment(AppStore.self) private var store

    var body: some View {
        NavigationStack {
            List {
                if store.sessions.isEmpty {
                    ContentUnavailableView("No Claude sessions", systemImage: "terminal",
                                           description: Text("Start `claude` on your Mac and it will appear here."))
                }
                ForEach(store.sessions, id: \.id) { s in SessionRow(session: s) }
            }
            .refreshable { await store.refreshNow() }
            .navigationTitle("Sessions")
        }
    }
}

struct SessionRow: View {
    let session: SessionSummary

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Circle().fill(StatusStyle.color(session.status)).frame(width: 10, height: 10).accessibilityHidden(true)
                Text(session.projectName ?? session.title ?? "Session").font(.headline)
                Spacer()
                if session.pendingPermissions > 0 {
                    Label("\(session.pendingPermissions)", systemImage: "hand.raised.fill").font(.caption.bold()).foregroundStyle(.orange)
                        .accessibilityLabel("\(session.pendingPermissions) pending approvals")
                }
            }
            Text(StatusStyle.label(session)).font(.subheadline).foregroundStyle(.secondary)
            HStack(spacing: 12) {
                if let b = session.branch {
                    Label(b, systemImage: "arrow.triangle.branch")
                }
                if let n = session.changedFiles, n > 0 {
                    Label("\(n) changed", systemImage: "doc.badge.ellipsis")
                }
                if let a = session.ahead, a > 0 {
                    Label("↑\(a)", systemImage: "arrow.up")
                }
                if let b = session.behind, b > 0 {
                    Label("↓\(b)", systemImage: "arrow.down")
                }
                if let m = session.permissionMode {
                    Text(m.rawValue).font(.caption2).padding(.horizontal, 6).background(.quaternary, in: Capsule())
                }
            }
            .font(.caption).foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
    }
}

enum StatusStyle {
    static func color(_ s: SessionStatus) -> Color {
        switch s {
        case .working: .blue
        case .awaitingPermission, .needsInput: .orange
        case .errored, .lost: .red
        case .idle: .green
        case .ended, .stale, .unrecognized: .gray
        }
    }

    static func label(_ s: SessionSummary) -> String {
        if let a = s.currentActivity, s.status == .working {
            return a
        }
        switch s.status {
        case .idle: return "Idle"
        case .working: return "Working"
        case .awaitingPermission: return "Waiting for permission"
        case .needsInput: return "Needs your input"
        case .errored: return "Error"
        case .ended: return "Ended"
        case .lost: return "Lost: the Claude process is gone"
        case .stale: return "No recent activity"
        case let .unrecognized(r): return r
        }
    }
}

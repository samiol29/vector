import SwiftUI
import VectorKit

struct PermissionsView: View {
    @Environment(AppStore.self) private var store
    @Binding var openID: String?
    @State private var path: [String] = []

    var body: some View {
        NavigationStack(path: $path) {
            List {
                if store.pending.isEmpty {
                    ContentUnavailableView("Nothing waiting", systemImage: "checkmark.shield",
                                           description: Text("When Claude Code asks for permission and you're away from the Mac, it shows up here."))
                }
                ForEach(store.pending, id: \.id) { p in
                    NavigationLink(value: p.id) { PermissionRow(p: p) }
                }
            }
            .navigationDestination(for: String.self) { id in PermissionDetailView(permissionID: id) }
            .navigationTitle("Approvals")
            .refreshable { await store.refreshNow() }
        }
        .onChange(of: openID) { _, id in
            if let id {
                path = [id]; openID = nil
            }
        }
    }
}

struct PermissionRow: View {
    let p: Permission
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(p.projectName ?? "Claude Code").font(.caption).foregroundStyle(.secondary)
            Text("\(p.toolName) · \(Notifier.summary(p))").font(.body).lineLimit(2)
            HStack {
                ForEach(p.riskFlags, id: \.self) { f in Text(f).font(.caption2.bold()).padding(.horizontal, 6).padding(.vertical, 2).background(
                    .red.opacity(0.15),
                    in: Capsule()
                ).foregroundStyle(.red) }
                Spacer()
                CountdownText(until: p.expiresAt.date)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

struct CountdownText: View {
    let until: Date
    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { ctx in
            let s = Int(until.timeIntervalSince(ctx.date))
            Text(s > 0 ? "\(s)s left" : "expired").font(.caption.monospacedDigit()).foregroundStyle(s > 10 ? Color.secondary : Color.red)
        }
    }
}

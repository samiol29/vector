import ActivityKit
import SwiftUI
import VectorKit
import WidgetKit

@main
struct VectorWidgetBundle: WidgetBundle {
    var body: some Widget {
        VectorStatusWidget()
        VectorLiveActivityWidget()
    }
}

// MARK: status widget (Home Screen + Lock Screen)

struct StatusEntry: TimelineEntry {
    let date: Date
    let snapshot: SurfaceSnapshot
    var presentation: WidgetPresentation {
        WidgetPresentation.make(snapshot, now: date)
    }
}

/// Reads only the App Group snapshot the app (or the notification extension) wrote. Widgets never touch the network, the Keychain or any key.
struct StatusProvider: TimelineProvider {
    private func snapshot() -> SurfaceSnapshot {
        AppIdentity.snapshotDirectory.map { FileSnapshotStore(directory: $0).read() } ?? .offline
    }

    func placeholder(in _: Context) -> StatusEntry {
        StatusEntry(
            date: .now,
            snapshot: SurfaceSnapshot(
                generatedAt: .now,
                link: .live,
                health: .healthy,
                sessions: 2,
                working: 1,
                attention: 0,
                approvals: 1,
                label: "Project",
                lastSeq: 0
            )
        )
    }

    func getSnapshot(in _: Context, completion: @escaping (StatusEntry) -> Void) {
        completion(StatusEntry(date: .now, snapshot: snapshot()))
    }

    func getTimeline(in _: Context, completion: @escaping (Timeline<StatusEntry>) -> Void) {
        let s = snapshot()
        let plan = WidgetPresentation.timelineDates(s, now: .now)
        completion(Timeline(entries: plan.entries.map { StatusEntry(date: $0, snapshot: s) }, policy: .after(plan.reload)))
    }
}

struct VectorStatusWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "dev.vector.status", provider: StatusProvider()) { entry in
            StatusView(entry: entry).containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("Vector")
        .description("Sessions and approvals waiting on your Mac.")
        .supportedFamilies([.systemSmall, .accessoryRectangular, .accessoryInline])
    }
}

struct StatusView: View {
    @Environment(\.widgetFamily) private var family
    let entry: StatusEntry

    private var color: Color {
        switch entry.presentation.tone {
        case .ok: .green
        case .attention: .orange
        case .offline, .stale: .secondary
        }
    }

    private var asOfText: Text? {
        entry.presentation.asOf.map { Text("as of \($0, format: .dateTime.hour().minute())") }
    }

    var body: some View {
        let p = entry.presentation
        Group {
            switch family {
            case .accessoryInline:
                Text(p.asOf == nil ? "Vector: \(p.headline)" : "Vector: \(p.headline) (stale)")
            case .accessoryRectangular:
                VStack(alignment: .leading, spacing: 2) {
                    Text("Vector").font(.caption2).foregroundStyle(.secondary)
                    Text(p.headline).font(.headline)
                    if let a = asOfText {
                        a.font(.caption2).foregroundStyle(.secondary)
                    } else {
                        Text(p.detail).font(.caption2).lineLimit(1)
                    }
                }
            default:
                VStack(alignment: .leading, spacing: 4) {
                    HStack { Image(systemName: icon).foregroundStyle(color); Text("Vector").font(.caption.bold()) }
                    Text(p.headline).font(.title3.bold()).minimumScaleFactor(0.7).lineLimit(1)
                    Text(p.detail).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                    Spacer(minLength: 0)
                    if let a = asOfText {
                        a.font(.caption2).foregroundStyle(.secondary)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .widgetURL(p.link)
    }

    private var icon: String {
        switch entry.presentation.tone {
        case .ok: "checkmark.circle.fill"
        case .attention: "exclamationmark.circle.fill"
        case .offline: "wifi.slash"
        case .stale: "clock"
        }
    }
}

// MARK: Live Activity (Lock Screen / banner; ActivityKit requires the other presentations too, kept trivial: no Dynamic Island on iPhone 12)

struct VectorLiveActivityWidget: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: VectorAttributes.self) { context in
            LockScreenActivityView(state: context.state, macName: context.attributes.macName, isStale: context.isStale)
                .widgetURL(URL(string: context.state.awaiting > 0 ? "vector://inbox" : "vector://sessions"))
                .activityBackgroundTint(.black.opacity(0.35))
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.center) { Text(summary(context.state)).font(.headline) }
            } compactLeading: {
                Image(systemName: "terminal")
            } compactTrailing: {
                Text("\(context.state.awaiting + context.state.needsInput)")
            } minimal: {
                Image(systemName: "terminal")
            }
        }
    }

    private func summary(_ s: LiveActivityContentState) -> String {
        "\(s.awaiting) waiting · \(s.working) working"
    }
}

struct LockScreenActivityView: View {
    let state: LiveActivityContentState
    let macName: String
    let isStale: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Image(systemName: "terminal")
                Text(macName).font(.caption.bold())
                Spacer()
                if isStale {
                    Text("Mac not reporting since \(state.updatedAt.date, format: .dateTime.hour().minute())").font(.caption2).foregroundStyle(.orange)
                }
            }
            Text("\(state.awaiting) waiting · \(state.needsInput) need input · \(state.working) working").font(.headline)
            ForEach(Array(state.rows.prefix(3).enumerated()), id: \.offset) { _, row in
                HStack {
                    Circle().fill(color(row.status)).frame(width: 8, height: 8)
                    Text(row.label.isEmpty ? row.status.rawValue.replacingOccurrences(of: "_", with: " ") : row.label).font(.subheadline).lineLimit(1)
                    Spacer()
                    Text(row.status.rawValue.replacingOccurrences(of: "_", with: " ")).font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .padding()
        .opacity(isStale ? 0.7 : 1)
    }

    private func color(_ s: LiveRowStatus) -> Color {
        switch s {
        case .awaiting, .needsInput: .orange
        case .failed: .red
        case .working: .blue
        case .idle, .unrecognized: .gray
        }
    }
}

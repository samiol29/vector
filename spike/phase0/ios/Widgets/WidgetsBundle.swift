import WidgetKit
import SwiftUI
import ActivityKit

struct SpikeLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: SpikeAttributes.self) { ctx in
            VStack(alignment: .leading) {
                Text(ctx.isStale ? "Mac not reporting since \(ctx.state.updatedAt.formatted(date: .omitted, time: .shortened))" : "\(ctx.state.awaiting) waiting · \(ctx.state.working) working").font(.headline)
                Text("\(ctx.attributes.macName) · updated \(ctx.state.updatedAt.formatted(date: .omitted, time: .standard))").font(.caption)
            }.padding()
        } dynamicIsland: { ctx in
            DynamicIsland { DynamicIslandExpandedRegion(.center) { Text("\(ctx.state.awaiting) waiting") } }
            compactLeading: { Text("\(ctx.state.awaiting)") } compactTrailing: { Text("\(ctx.state.working)") } minimal: { Text("V") }
        }
    }
}
struct SnapEntry: TimelineEntry { let date: Date; let text: String }
struct SnapProvider: TimelineProvider {
    func placeholder(in c: Context) -> SnapEntry { .init(date: .now, text: "—") }
    func getSnapshot(in c: Context, completion: @escaping (SnapEntry) -> Void) { completion(read()) }
    func getTimeline(in c: Context, completion: @escaping (Timeline<SnapEntry>) -> Void) { completion(Timeline(entries: [read()], policy: .never)) }
    func read() -> SnapEntry {
        let u = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.dev.mrithul.vspike")?.appending(path: "snapshot.json")
        let s = u.flatMap { try? String(contentsOf: $0, encoding: .utf8) }
        return .init(date: .now, text: s == nil ? "no app group data" : "group data ok")
    }
}
struct SnapWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "snap", provider: SnapProvider()) { e in Text(e.text).containerBackground(.background, for: .widget) }
            .supportedFamilies([.systemSmall, .accessoryRectangular, .accessoryInline])
    }
}
@main struct SpikeWidgets: WidgetBundle { var body: some Widget { SpikeLiveActivity(); SnapWidget() } }

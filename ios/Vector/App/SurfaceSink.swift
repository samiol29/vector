import ActivityKit
import Foundation
import VectorKit
import WidgetKit

/// Everything the app does with a fresh authoritative snapshot beyond showing it: the App Group file for widgets, a widget reload, and the
/// local Live Activity. The privacy mode comes from the daemon's settings (`live_activity_labels`), defaulting to `name`.
actor SurfaceSink {
    private let store: FileSnapshotStore?
    private let activities: LiveActivityManager
    private var lastWritten: SurfaceSnapshot?
    var labelMode: LabelMode = .name

    init(macName: String) {
        store = AppIdentity.snapshotDirectory.map(FileSnapshotStore.init(directory:))
        activities = LiveActivityManager(driver: ActivityKitDriver(), macName: macName)
    }

    func setLabelMode(_ m: LabelMode) {
        labelMode = m
    }

    func handle(_ surface: SurfaceSnapshot, daemon: Snapshot?, mode: LabelMode) async {
        labelMode = mode
        if let store, (try? store.write(surface)) != nil, changedMeaningfully(surface) {
            WidgetCenter.shared.reloadAllTimelines()
        }
        lastWritten = surface
        guard let daemon else { await activities.endAll(); return }
        // an unreachable Mac must not keep pretending: the activity's stale-date handles it, but a revoked device ends it
        if surface.link == .authRequired || surface.link == .unpaired {
            await activities.endAll(); return
        }
        let state = ContentStateBuilder.make(from: daemon, mode: labelMode, now: Date())
        _ = await activities.reconcile(state, now: Date())
    }

    func endAll() async {
        await activities.endAll()
    }

    private func changedMeaningfully(_ s: SurfaceSnapshot) -> Bool {
        guard let l = lastWritten else { return true }
        return !l.sameContent(as: s)
    }
}

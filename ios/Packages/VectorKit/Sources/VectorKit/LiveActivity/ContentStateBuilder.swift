import Foundation

/// Builds the Live Activity content state from a daemon snapshot with exactly the daemon's rules (`internal/liveactivity`):
/// four counters, at most three rows (awaiting, needs_input, failed, working, idle), labels per privacy mode, redacted, no control
/// characters, 40 characters. The state has no other field, so nothing else can reach the Lock Screen.
public enum ContentStateBuilder {
    public static let maxRows = 3
    public static let maxLabel = 40
    public static let failedWindow: TimeInterval = 3600
    public static let version = 1

    public static func make(from s: Snapshot, mode: LabelMode, alias: @Sendable (String) -> String? = { _ in nil }, now: Date) -> LiveActivityContentState {
        let pending = s.pendingPermissions.filter { $0.state == .pending }
        var working = 0, needsInput = 0, failed = 0
        var rows: [(rank: Int, row: LiveActivityRow)] = []
        for x in s.sessions where x.status != .ended {
            let status: LiveRowStatus, rank: Int
            switch x.status {
            case .working: status = .working; rank = 3; working += 1
            case .awaitingPermission: status = .awaiting; rank = 0; working += 1
            case .needsInput: status = .needsInput; rank = 1; needsInput += 1
            case .errored, .lost:
                guard now.timeIntervalSince(x.lastEventAt.date) <= failedWindow else { continue }
                status = .failed; rank = 2; failed += 1
            default: status = .idle; rank = 4
            }
            rows.append((
                rank,
                LiveActivityRow(label: label(mode, name: x.projectName, alias: x.projectID.flatMap(alias)), status: status, since: x.lastEventAt)
            ))
        }
        rows.sort { ($0.rank, $0.row.since) < ($1.rank, $1.row.since) }
        return LiveActivityContentState(v: version, working: working, awaiting: pending.count, needsInput: needsInput, failed: failed,
                                        rows: rows.prefix(maxRows).map(\.row), updatedAt: Timestamp(now))
    }

    /// Something is happening that deserves a Lock Screen presence (the daemon's start rule).
    public static func isLive(_ c: LiveActivityContentState) -> Bool {
        c.working + c.awaiting + c.needsInput > 0
    }

    static func label(_ mode: LabelMode, name: String?, alias: String?) -> String {
        let raw: String
        switch mode {
        case .name: raw = name ?? ""
        case .alias: raw = alias ?? ""
        default: return "" // none, or any unknown mode: status only
        }
        return SurfaceSnapshot.clean(String(raw.prefix(maxLabel * 2)))
    }

    /// Fields that decide whether an update is worth sending (everything but the timestamp).
    public static func fingerprint(_ c: LiveActivityContentState) -> String {
        "\(c.working)|\(c.awaiting)|\(c.needsInput)|\(c.failed)|" + c.rows.map { "\($0.label)/\($0.status.rawValue)/\($0.since.unixMilliseconds)" }
            .joined(separator: ",")
    }
}

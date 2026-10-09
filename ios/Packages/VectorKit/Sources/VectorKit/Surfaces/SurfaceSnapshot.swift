import Foundation

/// The only state shared with widgets, the Live Activity and the notification extension (App Group `snapshot.json`).
/// Counts and one short label: no transcript, prompt, command, path, tool output, token or key can be represented here,
/// and the encoded file is capped (`maxBytes`). A missing, oversized or corrupt file reads as `.offline`.
public struct SurfaceSnapshot: Codable, Equatable, Sendable {
    public static let version = 1
    public static let maxBytes = 4096
    public static let maxLabel = 40
    /// A snapshot older than this is shown as "as of hh:mm", never as live (spec §13.4).
    public static let staleAfter: TimeInterval = 30 * 60
    /// While the app is streaming it rewrites the snapshot at least this often; older than this with a live connection means the writer stopped.
    public static let liveWindow: TimeInterval = 2 * 60

    public enum Link: String, Codable, Sendable {
        case live, stale, offline, authRequired = "auth_required", unpaired

        public init(_ c: ConnectionState) {
            switch c {
            case .live: self = .live
            case .stale: self = .stale
            case .authRequired: self = .authRequired
            case .unpaired: self = .unpaired
            case .connecting, .offline: self = .offline
            }
        }
    }

    public enum Overall: String, Codable, Sendable { case healthy, degraded, unavailable, unknown }

    public var v: Int
    public var generatedAt: Date
    public var link: Link
    public var health: Overall
    public var sessions: Int // not ended
    public var working: Int
    public var attention: Int // needs input + failed/lost + pending approvals' sessions
    public var approvals: Int // pending permission requests
    public var label: String? // most urgent project label, capped
    public var lastSeq: Int64

    public init(generatedAt: Date, link: Link, health: Overall, sessions: Int, working: Int, attention: Int, approvals: Int, label: String?, lastSeq: Int64) {
        self.v = Self.version
        self.generatedAt = generatedAt
        self.link = link
        self.health = health
        self.sessions = max(0, min(sessions, 999))
        self.working = max(0, min(working, 999))
        self.attention = max(0, min(attention, 999))
        self.approvals = max(0, min(approvals, 999))
        self.label = label.map(Self.clean)
        self.lastSeq = lastSeq
    }

    public static let offline = SurfaceSnapshot(generatedAt: Date(timeIntervalSince1970: 0), link: .offline, health: .unknown, sessions: 0, working: 0,
                                                attention: 0, approvals: 0, label: nil, lastSeq: 0)

    /// Control characters out, length capped.
    public static func clean(_ s: String) -> String {
        let stripped = String(s.unicodeScalars.map { $0.value < 0x20 || $0.value == 0x7F ? " " : Character($0) })
        return String(stripped.trimmingCharacters(in: .whitespaces).prefix(maxLabel))
    }

    /// Same visible content (ignores the write time and cursor): a widget reload is only worth it when this is false.
    public func sameContent(as o: SurfaceSnapshot) -> Bool {
        link == o.link && health == o.health && sessions == o.sessions && working == o.working && attention == o.attention && approvals == o
            .approvals && label == o.label
    }

    public enum Freshness: Equatable, Sendable { case live, recent, stale, never }

    public func freshness(at now: Date) -> Freshness {
        guard generatedAt.timeIntervalSince1970 > 0 else { return .never }
        let age = now.timeIntervalSince(generatedAt)
        if age >= Self.staleAfter {
            return .stale
        }
        if link == .live, age < Self.liveWindow {
            return .live
        }
        return .recent
    }
}

public extension SurfaceSnapshot {
    /// Reduces the daemon snapshot to what device surfaces may show.
    static func make(from s: Snapshot, link: ConnectionState, now: Date, labelMode: LabelMode = .name) -> SurfaceSnapshot {
        let live = s.sessions.filter { $0.status != .ended }
        var working = 0, attention = 0
        var best: (rank: Int, label: String?)?
        for x in live {
            let rank: Int
            switch x.status {
            case .awaitingPermission: rank = 0; attention += 1
            case .needsInput: rank = 1; attention += 1
            case .errored, .lost: rank = 2; attention += 1
            case .working: rank = 3; working += 1
            default: rank = 4
            }
            if best == nil || rank < best!.rank {
                best = (rank, x.projectName)
            }
        }
        let approvals = s.pendingPermissions.filter { $0.state == .pending }.count
        return SurfaceSnapshot(generatedAt: now, link: Link(link), health: overall(s.health), sessions: live.count, working: working, attention: attention,
                               approvals: approvals, label: labelMode == .name ? best?.label : nil, lastSeq: s.lastSeq)
    }

    private static func overall(_ h: VectorKit.Health) -> SurfaceSnapshot.Overall {
        guard let comps = h.components, !comps.isEmpty else { return h.degraded == true ? .degraded : .unknown }
        let states = comps.values.map(\.state)
        if states.contains(.unavailable) {
            return .unavailable
        }
        if states.contains(.degraded) {
            return .degraded
        }
        return .healthy
    }
}

/// Where snapshots live. The app writes; widgets and the extension read.
public protocol SnapshotStoring: Sendable {
    func write(_ snapshot: SurfaceSnapshot) throws
    func read() -> SurfaceSnapshot
}

public struct FileSnapshotStore: SnapshotStoring {
    public let url: URL
    public init(directory: URL) {
        url = directory.appendingPathComponent("snapshot.json")
    }

    public func write(_ snapshot: SurfaceSnapshot) throws {
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .secondsSince1970
        enc.outputFormatting = [.sortedKeys]
        let data = try enc.encode(snapshot)
        guard data.count <= SurfaceSnapshot.maxBytes else { throw CocoaError(.fileWriteUnknown) }
        #if os(iOS)
            try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
            try data.write(to: url, options: [.atomic])
        #endif
    }

    /// Never throws: a missing, oversized or corrupt file is the safe offline state.
    public func read() -> SurfaceSnapshot {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path), let size = attrs[.size] as? Int, size <= SurfaceSnapshot.maxBytes,
              let data = try? Data(contentsOf: url) else { return .offline }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .secondsSince1970
        guard let s = try? dec.decode(SurfaceSnapshot.self, from: data), s.v == SurfaceSnapshot.version else { return .offline }
        return SurfaceSnapshot(generatedAt: s.generatedAt, link: s.link, health: s.health, sessions: s.sessions, working: s.working,
                               attention: s.attention, approvals: s.approvals, label: s.label, lastSeq: s.lastSeq)
    }
}

public final class MemorySnapshotStore: SnapshotStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var value = SurfaceSnapshot.offline
    public init() {}
    public func write(_ s: SurfaceSnapshot) throws {
        lock.withLock { value = s }
    }

    public func read() -> SurfaceSnapshot {
        lock.withLock { value }
    }
}

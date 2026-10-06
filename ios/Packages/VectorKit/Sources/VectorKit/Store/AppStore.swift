import Foundation
import Observation

public enum ConnectionState: Equatable, Sendable {
    case unpaired
    case connecting
    case live // stream open and heartbeats arriving
    case stale // stream open but no heartbeat for 45 s (the Mac may be asleep)
    case offline(OfflineReason)
    case authRequired // revoked, or the device key is gone: pair again
}

public enum OfflineReason: Equatable, Sendable {
    case noNetwork, macUnreachable, daemonUnavailable, secureConnection(String), server(Int)
}

/// Receives the moments the user should hear about. The app implements it with local notifications.
public protocol AlertSink: Sendable {
    func permissionRequested(_ p: Permission) async
    func permissionResolved(id: String) async
    func turnCompleted(sessionTitle: String?) async
}

public protocol Pacing: Sendable { func sleep(_ seconds: Double) async }
public struct RealPacing: Pacing { public init() {}; public func sleep(_ s: Double) async {
    try? await Task.sleep(for: .seconds(s))
} }

/// Connection, snapshot and stream orchestration. The server's snapshot is authoritative: events only say *that* something
/// changed (and in what order), and the app refetches what it shows. A cursor older than the server's retention yields `reset`.
@MainActor @Observable
public final class AppStore {
    public private(set) var connection: ConnectionState = .unpaired
    public private(set) var sessions: [SessionSummary] = []
    public private(set) var pending: [Permission] = []
    public private(set) var health: Health?
    public private(set) var lastSeq: Int64
    public private(set) var lastHeartbeat: Date?
    public private(set) var lastSnapshotAt: Date?
    public private(set) var scopes: [Scope] = []

    private let auth: SessionAuth
    private let defaults: UserDefaults
    private let alerts: (any AlertSink)?
    private let pacing: any Pacing
    private let clock: @Sendable () -> Date
    private let notificationsAuthorized: @Sendable () async -> Bool
    private var runTask: Task<Void, Never>?
    private var refreshPending = false
    private var knownPending: Set<String> = []
    private var attempts = 0
    private static let cursorKey = "vector.lastSeq"

    public init(auth: SessionAuth, defaults: UserDefaults = .standard, alerts: (any AlertSink)? = nil, pacing: any Pacing = RealPacing(),
                clock: @escaping @Sendable () -> Date = { Date() }, notificationsAuthorized: @escaping @Sendable () async -> Bool = { false }) {
        self.notificationsAuthorized = notificationsAuthorized
        self.auth = auth
        self.defaults = defaults
        self.alerts = alerts
        self.pacing = pacing
        self.clock = clock
        self.lastSeq = Int64(defaults.integer(forKey: Self.cursorKey))
    }

    public var canApprove: Bool {
        scopes.contains(.approve)
    }

    /// Heartbeat-based liveness, evaluated against the clock (live < 20 s, stale from 45 s).
    public func liveness(at now: Date) -> ConnectionState {
        guard connection == .live || connection == .stale else { return connection }
        guard let hb = lastHeartbeat else { return connection }
        return now.timeIntervalSince(hb) >= 45 ? .stale : .live
    }

    // MARK: lifecycle

    public func start() async {
        if let p = await auth.current {
            scopes = p.scopes
        } else {
            connection = .unpaired; return
        }
        guard runTask == nil else { return }
        runTask = Task { [weak self] in await self?.run() }
    }

    /// App went to the background: the stream is held only while foreground. Local state is kept.
    public func stop() {
        runTask?.cancel()
        runTask = nil
        if connection == .live || connection == .stale || connection == .connecting {
            connection = .offline(.noNetwork)
        }
    }

    /// Foreground: reconnect and reconcile (never assume events arrived while backgrounded).
    public func foreground() async {
        stop()
        attempts = 0
        await start()
    }

    public func didPair() async {
        await start()
    }

    public func didUnpair() async {
        stop()
        sessions = []; pending = []; health = nil; scopes = []
        lastSeq = 0
        defaults.removeObject(forKey: Self.cursorKey)
        connection = .unpaired
    }

    // MARK: main loop

    private func run() async {
        connection = .connecting
        while !Task.isCancelled {
            do {
                let api = try await auth.client()
                try await reconcile(api)
                let items = try await api.items(since: lastSeq)
                await announceCapabilities(api)
                attempts = 0
                connection = .live
                lastHeartbeat = clock()
                for try await item in items {
                    if Task.isCancelled {
                        return
                    }
                    await handle(item, api: api)
                }
                // the server closed the stream cleanly (restart, expiry): reconnect
                if !Task.isCancelled {
                    connection = .connecting
                }
            } catch {
                if Task.isCancelled {
                    return
                }
                if await classify(error) {
                    return
                }
            }
            attempts += 1
            await pacing.sleep(Self.backoff(attempts))
        }
    }

    public nonisolated static func backoff(_ attempt: Int) -> Double {
        min(30, pow(2, Double(max(0, attempt - 1))))
    }

    /// Returns true when the loop must stop (the pairing is no longer valid).
    private func classify(_ error: Error) async -> Bool {
        switch error {
        case APIError.unauthorized, SigningError.keyInvalidated:
            connection = .authRequired
            return true
        case APIError.forbidden:
            connection = .authRequired
            return true
        case APIError.offline: connection = .offline(.noNetwork)
        case APIError.unavailable: connection = .offline(.daemonUnavailable)
        case let APIError.server(c): connection = .offline(.server(c))
        case let APIError.transport(m): connection = .offline(.secureConnection(m))
        case APIError.rateLimited: connection = .offline(.daemonUnavailable)
        default: connection = .offline(.macUnreachable)
        }
        return false
    }

    /// Tells the daemon how this phone can be reached right now. With the stream open the route is `foreground`; without this
    /// the arbiter sees no deliverable device and never holds a request for the phone (spec §0.1, `PUT /push/capabilities`).
    /// Best effort: a failure here must not stop the stream.
    func announceCapabilities(_ api: APIClient) async {
        let caps = await Capabilities(notificationsAuthorized: notificationsAuthorized(), timeSensitiveAllowed: false, activitiesEnabled: false,
                                      frequentPushesEnabled: false, apnsRegistered: false, remoteActivityAvailable: false, foregroundStream: true)
        let _: Ack? = try? await api.call("PUT", "/push/capabilities", body: caps)
    }

    private func reconcile(_ api: APIClient) async throws {
        let snap: Snapshot = try await api.call("GET", "/snapshot")
        apply(snap)
        if lastSeq == 0 || lastSeq > snap.lastSeq {
            setCursor(snap.lastSeq)
        }
    }

    private func apply(_ s: Snapshot) {
        sessions = s.sessions.sorted { $0.lastEventAt > $1.lastEventAt }
        let fresh = s.pendingPermissions.filter { $0.state == .pending }
        let ids = Set(fresh.map(\.id))
        let newOnes = fresh.filter { !knownPending.contains($0.id) }
        let gone = knownPending.subtracting(ids)
        knownPending = ids
        pending = fresh
        health = s.health
        lastSnapshotAt = clock()
        if let alerts {
            Task { for p in newOnes {
                await alerts.permissionRequested(p)
            }; for g in gone {
                await alerts.permissionResolved(id: g)
            } }
        }
    }

    private func setCursor(_ seq: Int64) {
        lastSeq = seq
        defaults.set(Int(seq), forKey: Self.cursorKey)
    }

    func handle(_ item: StreamItem, api: APIClient) async {
        switch item {
        case let .heartbeat(hb):
            lastHeartbeat = clock()
            if connection == .stale {
                connection = .live
            }
            if hb.lastSeq < lastSeq {
                setCursor(hb.lastSeq)
            } // the server's history restarted behind us
        case let .reset(r):
            // the cursor is unusable: take the authoritative snapshot, then resume from its last_seq
            if let snap: Snapshot = try? await api.call("GET", "/snapshot") {
                apply(snap); setCursor(snap.lastSeq)
            } else {
                setCursor(r.lastSeq)
            }
        case .authExpired:
            await auth.invalidate()
        case let .event(e):
            guard e.seq > lastSeq else { return } // duplicates and replays are ignored
            setCursor(e.seq)
            lastHeartbeat = clock()
            if Self.relevant(e.type) {
                await refresh(api)
            }
            if e.type == "turn.completed", let alerts {
                let title = sessions.first { $0.id == e.sessionID }?.title
                await alerts.turnCompleted(sessionTitle: title)
            }
        }
    }

    static func relevant(_ type: String) -> Bool {
        ["session.", "permission.", "git.", "check.", "turn.", "mode.", "attention.", "device.", "daemon."].contains { type.hasPrefix($0) }
    }

    /// Coalesces bursts: while a refresh runs, further events only mark it dirty.
    private func refresh(_ api: APIClient) async {
        if refreshPending {
            return
        }
        refreshPending = true
        defer { refreshPending = false }
        if let snap: Snapshot = try? await api.call("GET", "/snapshot") {
            apply(snap)
        }
    }

    /// Called by the UI after a decision attempt so the list reflects the server at once.
    public func refreshNow() async {
        guard let api = try? await auth.client() else { return }
        if let snap: Snapshot = try? await api.call("GET", "/snapshot") {
            apply(snap)
        }
    }
}

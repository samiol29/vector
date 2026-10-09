import Foundation

/// One activity the system knows about.
public struct ActivityRecord: Equatable, Sendable {
    public var id: String
    public var state: LiveActivityContentState
    public var staleDate: Date?
    public var isActive: Bool
    public init(id: String, state: LiveActivityContentState, staleDate: Date?, isActive: Bool) {
        self.id = id; self.state = state; self.staleDate = staleDate; self.isActive = isActive
    }
}

/// The ActivityKit surface, as a protocol so the lifecycle is tested without a device. `ActivityKitDriver` (app target) implements it.
public protocol ActivityDriver: Sendable {
    var activitiesEnabled: Bool { get }
    func current() async -> [ActivityRecord]
    func start(_ state: LiveActivityContentState, staleDate: Date, activityID: String, macName: String) async throws -> String
    func update(id: String, _ state: LiveActivityContentState, staleDate: Date) async
    func end(id: String, _ state: LiveActivityContentState?, dismissAfter: TimeInterval) async
}

public enum ActivityAvailability: Equatable, Sendable { case enabled, disabledByUser, unsupported }

/// Local Live Activity lifecycle for the free Personal Team (spec §13.7): the foreground app starts, updates and ends one aggregate
/// activity from the stream. Remote (push-to-start / push updates) is a separate, entitlement-gated path that is not used here.
///
/// Rules: at most one activity (duplicates are ended); update only when the content changed, at most every `minInterval`, plus a
/// heartbeat so `stale-date` (now + 6 min) keeps moving while the app is live; end after `endAfterIdle` with nothing live; a user
/// dismissal is honoured until the next time something becomes live.
public actor LiveActivityManager {
    public static let staleAfter: TimeInterval = 6 * 60
    public static let minInterval: TimeInterval = 5
    public static let heartbeat: TimeInterval = 4 * 60
    public static let endAfterIdle: TimeInterval = 10 * 60
    public static let dismissalAfter: TimeInterval = 15 * 60
    /// The system ends an activity after 8 hours; end and restart before that (spec §13.3).
    public static let rotateAfter: TimeInterval = 7 * 3600 + 45 * 60

    private let driver: any ActivityDriver
    private let macName: String
    private var lastFingerprint: String?
    private var lastSent = Date.distantPast
    private var idleSince: Date?
    private var userDismissed = false
    private var knownID: String?
    private var startedAt: Date?

    public init(driver: any ActivityDriver, macName: String) {
        self.driver = driver; self.macName = macName
    }

    public enum Outcome: Equatable, Sendable { case started, updated, ended, unchanged, unavailable, skipped }

    /// Brings the system's activities in line with the desired state. Safe to call on every change and after relaunch.
    @discardableResult
    public func reconcile(_ desired: LiveActivityContentState, now: Date) async -> Outcome {
        guard driver.activitiesEnabled else { return .unavailable }
        let existing = await driver.current().filter(\.isActive)
        let live = ContentStateBuilder.isLive(desired)
        // a dismissal by the user is final until something becomes live again after idleness
        if existing.isEmpty, knownID != nil {
            userDismissed = true; knownID = nil
        }
        if !live {
            if existing.isEmpty {
                userDismissed = false
            }
        }

        // duplicates: keep the newest, end the rest
        let keep = existing.last
        for extra in existing.dropLast() {
            await driver.end(id: extra.id, nil, dismissAfter: 0)
        }

        if !live {
            idleSince = idleSince ?? now
            if let keep, now.timeIntervalSince(idleSince!) >= Self.endAfterIdle {
                await driver.end(id: keep.id, desired, dismissAfter: Self.dismissalAfter)
                knownID = nil; lastFingerprint = nil; idleSince = nil; startedAt = nil
                return .ended
            }
            if let keep {
                return await refresh(keep, desired, now: now, force: false)
            }
            return .unchanged
        }
        idleSince = nil
        guard let keep else {
            if userDismissed {
                return .skipped
            }
            do {
                knownID = try await driver.start(desired, staleDate: now.addingTimeInterval(Self.staleAfter), activityID: UUID().uuidString, macName: macName)
            } catch { return .unavailable }
            lastFingerprint = ContentStateBuilder.fingerprint(desired); lastSent = now; startedAt = now
            return .started
        }
        knownID = keep.id
        userDismissed = false
        if startedAt == nil {
            startedAt = now
        } // adopted after a relaunch: its age is unknown, so count from here
        if let started = startedAt, now.timeIntervalSince(started) >= Self.rotateAfter {
            await driver.end(id: keep.id, nil, dismissAfter: 0)
            do {
                knownID = try await driver.start(desired, staleDate: now.addingTimeInterval(Self.staleAfter), activityID: UUID().uuidString, macName: macName)
            } catch { knownID = nil; return .unavailable }
            startedAt = now; lastFingerprint = ContentStateBuilder.fingerprint(desired); lastSent = now
            return .started
        }
        return await refresh(keep, desired, now: now, force: false)
    }

    private func refresh(_ rec: ActivityRecord, _ desired: LiveActivityContentState, now: Date, force: Bool) async -> Outcome {
        let fp = ContentStateBuilder.fingerprint(desired)
        let changed = fp != (lastFingerprint ?? ContentStateBuilder.fingerprint(rec.state))
        let due = now.timeIntervalSince(lastSent) >= Self.heartbeat
        guard force || due || (changed && now.timeIntervalSince(lastSent) >= Self.minInterval) else { return .unchanged }
        await driver.update(id: rec.id, desired, staleDate: now.addingTimeInterval(Self.staleAfter))
        lastFingerprint = fp; lastSent = now
        return .updated
    }

    /// The device was revoked or unpaired: nothing about the Mac may stay on the Lock Screen.
    public func endAll() async {
        for r in await driver.current() {
            await driver.end(id: r.id, nil, dismissAfter: 0)
        }
        knownID = nil; lastFingerprint = nil; userDismissed = false; idleSince = nil
    }
}

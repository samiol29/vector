import CoreImage
import CryptoKit
import Foundation
import Testing
@testable import VectorKit

let t0 = Date(timeIntervalSince1970: 1_790_000_000)

func session(_ id: String, _ status: String, project: String? = "MIL", pending: Int = 0, ago: TimeInterval = 10) -> String {
    let at = Timestamp(t0.addingTimeInterval(-ago)).date
        .formatted(.iso8601.year().month().day().time(includingFractionalSeconds: true).timeZone(separator: .omitted))
    let p = project.map { $0.replacingOccurrences(of: "\n", with: "\\n") }.map { #","project_name":"\#($0)","project_id":"p-\#($0)""# } ?? ""
    return #"{"id":"\#(id)","claude_session_id":"c\#(id)","status":"\#(status)","started_at":"\#(at)","last_event_at":"\#(at)","contended":false,"pending_permissions":\#(pending)\#(p)}"#
}

func snap(_ sessions: [String] = [], pending: [String] = [], seq: Int64 = 5) throws -> Snapshot {
    // swiftlint:disable:next line_length
    let json = #"{"generated_at":"2026-10-06T08:00:00.000Z","last_seq":\#(seq),"sessions":[\#(sessions.joined(separator: ","))],"pending_permissions":[\#(pending.joined(separator: ","))],"health":\#(healthJSON())}"#
    return try VectorCoding.decoder.decode(Snapshot.self, from: Data(json.utf8))
}

// MARK: shared snapshot

struct SurfaceSnapshotTests {
    @Test func reducesTheDaemonSnapshotToCountsAndOneLabel() throws {
        let s = try snap(
            [session("a", "working"), session("b", "awaiting_permission", project: "Zed"), session("c", "idle"), session("d", "ended")],
            pending: [permissionJSON()]
        )
        let x = SurfaceSnapshot.make(from: s, link: .live, now: t0)
        #expect(x.sessions == 3 && x.working == 1 && x.attention == 1 && x.approvals == 1 && x.link == .live && x.label == "Zed")
        let data = try JSONEncoder().encode(x)
        #expect(data.count < SurfaceSnapshot.maxBytes)
        let text = String(decoding: data, as: UTF8.self)
        for banned in ["token", "key", "command", "prompt", "transcript", "vtk_", "ls"] where banned != "ls" {
            #expect(!text.lowercased().contains(banned))
        }
    }

    @Test func theDaemonsLabelPrivacyModeAppliesToWidgetsToo() throws {
        let s = try snap([session("a", "working", project: "Secret Project")])
        #expect(SurfaceSnapshot.make(from: s, link: .live, now: t0, labelMode: .name).label == "Secret Project")
        for mode in [LabelMode.none, .alias, .unrecognized("future")] {
            #expect(SurfaceSnapshot.make(from: s, link: .live, now: t0, labelMode: mode).label == nil, "\(mode)")
        }
    }

    @Test func labelsAreCappedAndStrippedOfControlCharacters() {
        let x = SurfaceSnapshot(generatedAt: t0, link: .live, health: .healthy, sessions: 1, working: 1, attention: 0, approvals: 0,
                                label: "evil\nproject\u{7}" + String(repeating: "x", count: 100), lastSeq: 1)
        #expect(x.label?.count == SurfaceSnapshot.maxLabel && !x.label!.contains("\n") && !x.label!.contains("\u{7}"))
        let big = SurfaceSnapshot(
            generatedAt: t0,
            link: .live,
            health: .healthy,
            sessions: 100_000,
            working: -4,
            attention: 5000,
            approvals: 77,
            label: nil,
            lastSeq: 1
        )
        #expect(big.sessions == 999 && big.working == 0 && big.attention == 999)
    }

    @Test func fileStoreIsAtomicBoundedAndSafeWhenCorrupt() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = FileSnapshotStore(directory: dir)
        #expect(store.read() == .offline) // missing
        let a = SurfaceSnapshot(generatedAt: t0, link: .live, health: .healthy, sessions: 2, working: 1, attention: 0, approvals: 1, label: "MIL", lastSeq: 9)
        try store.write(a)
        #expect(store.read().approvals == 1 && store.read().label == "MIL" && store.read().lastSeq == 9)
        try store.write(SurfaceSnapshot(
            generatedAt: t0,
            link: .offline,
            health: .unknown,
            sessions: 0,
            working: 0,
            attention: 0,
            approvals: 0,
            label: nil,
            lastSeq: 10
        ))
        #expect(store.read().lastSeq == 10) // replaced whole, never half-written
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path) == ["snapshot.json"]) // no temp files left
        try Data("{not json".utf8).write(to: store.url)
        #expect(store.read() == .offline)
        try Data(repeating: 0x20, count: SurfaceSnapshot.maxBytes + 1).write(to: store.url)
        #expect(store.read() == .offline) // oversized
        try Data(#"{"v":99}"#.utf8).write(to: store.url)
        #expect(store.read() == .offline)
    }

    @Test func freshnessNeverCallsOldDataLive() {
        let s = SurfaceSnapshot(generatedAt: t0, link: .live, health: .healthy, sessions: 1, working: 1, attention: 0, approvals: 0, label: nil, lastSeq: 1)
        #expect(s.freshness(at: t0.addingTimeInterval(30)) == .live)
        #expect(s.freshness(at: t0.addingTimeInterval(5 * 60)) == .recent)
        #expect(s.freshness(at: t0.addingTimeInterval(31 * 60)) == .stale)
        #expect(SurfaceSnapshot.offline.freshness(at: t0) == .never)
    }
}

// MARK: widget presentation

struct WidgetTests {
    func s(_ link: SurfaceSnapshot.Link = .live, w: Int = 0, a: Int = 0, ap: Int = 0, n: Int = 0, label: String? = "MIL",
           age: TimeInterval = 5) -> SurfaceSnapshot {
        SurfaceSnapshot(
            generatedAt: t0.addingTimeInterval(-age),
            link: link,
            health: .healthy,
            sessions: n,
            working: w,
            attention: a,
            approvals: ap,
            label: label,
            lastSeq: 1
        )
    }

    @Test func statesAreExplicit() {
        let live = WidgetPresentation.make(s(w: 1, ap: 2, n: 3), now: t0)
        #expect(live.headline == "2 waiting" && live.tone == .attention && live.asOf == nil && live.link.absoluteString == "vector://inbox")
        #expect(WidgetPresentation.make(s(w: 2, n: 2), now: t0).headline == "2 working")
        #expect(WidgetPresentation.make(s(n: 1), now: t0).headline == "Idle")
        #expect(WidgetPresentation.make(s(), now: t0).headline == "No sessions")
        #expect(WidgetPresentation.make(s(a: 1, n: 1), now: t0).headline == "1 need you")
    }

    @Test func staleOrOfflineDataIsNeverPresentedAsLive() {
        let stale = WidgetPresentation.make(s(w: 1, n: 1, age: 31 * 60), now: t0)
        #expect(stale.tone == .stale && stale.asOf != nil)
        let offline = WidgetPresentation.make(s(.offline, w: 1, n: 1, age: 60), now: t0)
        #expect(offline.tone == .offline && offline.asOf != nil)
        let midway = WidgetPresentation.make(s(w: 1, n: 1, age: 5 * 60), now: t0) // connected once, not confirmed since
        #expect(midway.asOf != nil)
        #expect(WidgetPresentation.make(.offline, now: t0).headline == "No data yet")
        #expect(WidgetPresentation.make(s(.unpaired), now: t0).headline == "Not paired")
        #expect(WidgetPresentation.make(s(.authRequired), now: t0).headline == "Pair again")
    }

    @Test func timelineIsBoundedNotAPollingLoop() {
        let snap = s(w: 1, n: 1, age: 10)
        let t = WidgetPresentation.timelineDates(snap, now: t0)
        #expect(t.entries.first == t0 && t.entries.count == 3 && t.entries == t.entries.sorted())
        #expect(t.reload.timeIntervalSince(t0) == 15 * 60)
        #expect(WidgetPresentation.timelineDates(.offline, now: t0).entries == [t0])
    }
}

// MARK: links, pairing payload, QR

struct LinkTests {
    @Test func onlyKnownLinksNavigate() throws {
        #expect(try DeepLink(#require(URL(string: "vector://inbox"))) == .inbox)
        #expect(try DeepLink(#require(URL(string: "vector://sessions"))) == .sessions)
        #expect(try DeepLink(#require(URL(string: "vector://permissions/01JA9Z6Q0Y6S8M3K2B1V7T4XQH"))) == .permission(id: "01JA9Z6Q0Y6S8M3K2B1V7T4XQH"))
        for bad in [
            "https://inbox",
            "vector://permissions/x",
            "vector://permissions/../../etc",
            "vector://permissions/01JA9Z6Q0Y6S8M3K2B1V7T4XQH/extra",
            "vector://unknown",
            "vector://u:p@inbox",
            "vector://inbox#frag",
            "vector://permissions/01ja9z6q0y6s8m3k2b1v7t4xqh",
            "javascript:alert(1)",
            "vector://shell/ls"
        ] {
            #expect(try DeepLink(#require(URL(string: bad))) == nil, "\(bad)")
        }
    }

    @Test func pairingPayloadRoundTripsAndRejectsEverythingElse() {
        let p = PairingPayload(endpoint: ep, code: "ABCDE12345")
        #expect(p.url.absoluteString == "vector://pair?u=https://mac.tail1234.ts.net&c=ABCDE12345")
        #expect(PairingPayload(p.url) == p)
        #expect(DeepLink(p.url) == .pair(endpoint: ep, code: "ABCDE12345"))
        #expect(PairingPayload(string: "vector://pair?u=https%3A%2F%2Fmac.tail1234.ts.net&c=abcde12345") == p) // Go's encoding, lower-case code
        for bad in [
            "vector://pair",
            "vector://pair?u=http://mac.ts.net&c=ABCDE12345",
            "vector://pair?u=https://mac.ts.net&c=SHORT",
            "vector://pair?u=https://mac.ts.net&c=ABCDE1234I",
            "vector://pair?u=https://mac.ts.net&c=ABCDE12345&t=vtk_secret",
            "vector://pair?u=https://mac.ts.net&u=https://evil.example&c=ABCDE12345",
            "vector://pair?u=https://u:p@mac.ts.net&c=ABCDE12345",
            "vector://pair?u=https://mac.ts.net/path&c=ABCDE12345",
            "https://pair?u=https://mac.ts.net&c=ABCDE12345",
            "vector://pair?u=https://mac.ts.net&c=" + String(repeating: "A", count: 400)
        ] {
            #expect(PairingPayload(string: bad) == nil, "\(bad)")
        }
    }

    @Test func theQRCarriesNoSecretMaterial() {
        let text = PairingPayload(endpoint: ep, code: "ABCDE12345").url.absoluteString.lowercased()
        for banned in ["vtk_", "token", "private", "key", "secret", "push", "bearer"] {
            #expect(!text.contains(banned))
        }
    }

    @Test func appleDecoderReadsOurRenderedQR() throws {
        let p = PairingPayload(endpoint: ep, code: "ABCDE12345")
        let img = try #require(QRCode.image(for: p))
        #expect(QRCode.messages(in: CIImage(cgImage: img)) == [p.url.absoluteString])
        #expect(img.width > 100 && img.width == img.height)
    }

    @Test func theGoEncodersQRDecodesToTheExpectedPayload() throws {
        let url = repoRoot.appendingPathComponent("test/fixtures/qr/pair.png")
        let img = try #require(CIImage(contentsOf: url))
        let msgs = QRCode.messages(in: img)
        #expect(msgs == ["vector://pair?u=https%3A%2F%2Fmrithuls-macbook-air.tailbf23e4.ts.net&c=ABCDE12345"])
        let p = try #require(PairingPayload(string: msgs[0]))
        #expect(p.code == "ABCDE12345" && p.endpoint.host == "mrithuls-macbook-air.tailbf23e4.ts.net")
    }
}

// MARK: live activity

struct LiveActivityContentTests {
    @Test func buildsTheDaemonsContentStateWithItsRules() throws {
        let s = try snap([session("a", "working", project: "Alpha"), session("b", "needs_input", project: "Beta\nX"), session("c", "errored", project: "Gamma"),
                          session("d", "idle", project: "Delta"), session("e", "lost", project: "Old", ago: 7200)], pending: [permissionJSON()])
        let c = ContentStateBuilder.make(from: s, mode: .name, now: t0)
        #expect(c.v == 1 && c.working == 1 && c.awaiting == 1 && c.needsInput == 1 && c.failed == 1)
        #expect(c.rows.count == 3 && c.rows.map(\.status) == [.needsInput, .failed, .working]) // most urgent first, capped at 3, old failure dropped
        #expect(c.rows[0].label == "Beta X")
        #expect(ContentStateBuilder.make(from: s, mode: .none, now: t0).rows.allSatisfy { $0.label.isEmpty })
        #expect(ContentStateBuilder.make(from: s, mode: .unrecognized("future"), now: t0).rows.allSatisfy { $0.label.isEmpty })
        #expect(ContentStateBuilder.make(from: s, mode: .alias, alias: { $0 == "p-Alpha" ? "Project A" : nil }, now: t0).rows
            .contains { $0.label == "Project A" })
        let json = try String(decoding: VectorCoding.encoder.encode(c), as: UTF8.self)
        #expect(try Set(#require((JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])?.keys)) == [
            "v",
            "working",
            "awaiting",
            "needs_input",
            "failed",
            "rows",
            "updated_at"
        ])
        #expect(json.utf8.count < 1024)
    }

    @Test func labelsAreCappedAt40() throws {
        let s = try snap([session("a", "working", project: String(repeating: "z", count: 90))])
        #expect(ContentStateBuilder.make(from: s, mode: .name, now: t0).rows[0].label.count == 40)
    }
}

actor FakeDriver: ActivityDriver {
    nonisolated let activitiesEnabled: Bool
    var records: [ActivityRecord] = []
    var starts = 0, updates = 0, ends = 0
    var failStart = false
    init(enabled: Bool = true) {
        activitiesEnabled = enabled
    }

    func current() async -> [ActivityRecord] {
        records
    }

    func start(_ state: LiveActivityContentState, staleDate: Date, activityID _: String, macName _: String) async throws -> String {
        if failStart {
            throw CocoaError(.userCancelled)
        }
        starts += 1
        let id = "act\(starts)"
        records.append(ActivityRecord(id: id, state: state, staleDate: staleDate, isActive: true))
        return id
    }

    func update(id: String, _ state: LiveActivityContentState, staleDate: Date) async {
        updates += 1
        if let i = records.firstIndex(where: { $0.id == id }) {
            records[i].state = state; records[i].staleDate = staleDate
        }
    }

    func end(id: String, _: LiveActivityContentState?, dismissAfter _: TimeInterval) async {
        ends += 1; records.removeAll { $0.id == id }
    }

    func dismissByUser() {
        records.removeAll()
    }

    func seed(_ n: Int, _ c: LiveActivityContentState) {
        for i in 0 ..< n {
            records.append(ActivityRecord(
                id: "old\(i)",
                state: c,
                staleDate: nil,
                isActive: true
            ))
        }
    }

    func counts() -> (Int, Int, Int, Int) {
        (starts, updates, ends, records.count)
    }
}

struct LiveActivityLifecycleTests {
    func state(w: Int = 1, a: Int = 0) -> LiveActivityContentState {
        LiveActivityContentState(
            v: 1,
            working: w,
            awaiting: a,
            needsInput: 0,
            failed: 0,
            rows: [LiveActivityRow(label: "MIL", status: w > 0 ? .working : .idle, since: Timestamp(t0))],
            updatedAt: Timestamp(t0)
        )
    }

    @Test func startsOnceUpdatesOnChangeAndCoalesces() async {
        let d = FakeDriver()
        let m = LiveActivityManager(driver: d, macName: "Mac")
        #expect(await m.reconcile(state(), now: t0) == .started)
        #expect(await m.reconcile(state(), now: t0.addingTimeInterval(10)) == .unchanged) // same content
        #expect(await m.reconcile(state(w: 2), now: t0.addingTimeInterval(2)) == .unchanged) // inside the 5 s coalescing window
        #expect(await m.reconcile(state(w: 2), now: t0.addingTimeInterval(20)) == .updated)
        #expect(await m.reconcile(state(w: 2), now: t0.addingTimeInterval(20 + 4 * 60 + 1)) == .updated) // heartbeat keeps stale-date moving
        let c = await d.counts()
        #expect(c.0 == 1 && c.3 == 1)
    }

    @Test func staleDateIsSixMinutesAhead() async {
        let d = FakeDriver()
        let m = LiveActivityManager(driver: d, macName: "Mac")
        _ = await m.reconcile(state(), now: t0)
        #expect(await d.records.first?.staleDate == t0.addingTimeInterval(6 * 60))
    }

    @Test func duplicateActivitiesAreEndedOnRelaunch() async {
        let d = FakeDriver()
        await d.seed(3, state())
        let m = LiveActivityManager(driver: d, macName: "Mac")
        _ = await m.reconcile(state(w: 2), now: t0)
        let c = await d.counts()
        #expect(c.3 == 1 && c.2 == 2 && c.0 == 0, "adopt one, end two, start none: \(c)")
    }

    @Test func endsAfterIdleAndNotBefore() async {
        let d = FakeDriver()
        let m = LiveActivityManager(driver: d, macName: "Mac")
        _ = await m.reconcile(state(), now: t0)
        #expect(await m.reconcile(state(w: 0), now: t0.addingTimeInterval(60)) != .ended)
        #expect(await m.reconcile(state(w: 0), now: t0.addingTimeInterval(60 + 9 * 60)) != .ended)
        #expect(await m.reconcile(state(w: 0), now: t0.addingTimeInterval(60 + 10 * 60)) == .ended)
        #expect(await d.counts().3 == 0)
        #expect(await m.reconcile(state(w: 0), now: t0.addingTimeInterval(3600)) == .unchanged) // nothing live, nothing to start
    }

    @Test func aUserDismissalIsRespectedUntilSomethingBecomesLiveAgain() async {
        let d = FakeDriver()
        let m = LiveActivityManager(driver: d, macName: "Mac")
        _ = await m.reconcile(state(), now: t0)
        await d.dismissByUser()
        #expect(await m.reconcile(state(w: 2), now: t0.addingTimeInterval(60)) == .skipped)
        #expect(await m.reconcile(state(w: 0), now: t0.addingTimeInterval(120)) == .unchanged) // quiet: the episode is over
        #expect(await m.reconcile(state(), now: t0.addingTimeInterval(180)) == .started)
    }

    @Test func unavailableWhenDisabledOrStartFails() async {
        let off = LiveActivityManager(driver: FakeDriver(enabled: false), macName: "Mac")
        #expect(await off.reconcile(state(), now: t0) == .unavailable)
        let d = FakeDriver()
        await d.setFail()
        #expect(await LiveActivityManager(driver: d, macName: "Mac").reconcile(state(), now: t0) == .unavailable)
    }

    @Test func rotatesBeforeTheEightHourLimit() async {
        let d = FakeDriver()
        let m = LiveActivityManager(driver: d, macName: "Mac")
        _ = await m.reconcile(state(), now: t0)
        #expect(await m.reconcile(state(), now: t0.addingTimeInterval(7 * 3600 + 45 * 60)) == .started)
        let c = await d.counts()
        #expect(c.0 == 2 && c.2 == 1 && c.3 == 1)
    }

    @Test func endAllClearsEverything() async {
        let d = FakeDriver()
        await d.seed(2, state())
        await LiveActivityManager(driver: d, macName: "Mac").endAll()
        #expect(await d.counts().3 == 0)
    }
}

extension FakeDriver { func setFail() {
    failStart = true
} }

// MARK: push envelope (Go-produced vectors)

struct PushTests {
    struct Vec: Decodable { var name: String; var key_hex: String; var device_id: String; var plaintext: PushPlaintext; var envelope: PushEnvelope }
    struct File: Decodable { var vectors: [Vec] }

    func vectors() throws -> [Vec] {
        try JSONDecoder().decode(File.self, from: Data(contentsOf: repoRoot.appendingPathComponent("test/fixtures/push/vectors.json"))).vectors
    }

    func key(_ hex: String) -> Data {
        Data(stride(from: 0, to: hex.count, by: 2).map { UInt8(hex.dropFirst($0).prefix(2), radix: 16)! })
    }

    @Test func decryptsTheVectorsGoProduced() throws {
        let vs = try vectors()
        #expect(!vs.isEmpty)
        for v in vs {
            let out = PushDecryptor.open(v.envelope, deviceID: v.device_id, pushKey: key(v.key_hex))
            #expect(out == v.plaintext, "\(v.name)")
        }
    }

    @Test func failsClosedOnEveryKindOfDamage() throws {
        let v = try #require(try vectors().first)
        let k = key(v.key_hex)
        #expect(PushDecryptor.open(v.envelope, deviceID: "other-device", pushKey: k) == nil) // wrong AAD
        #expect(PushDecryptor.open(v.envelope, deviceID: v.device_id, pushKey: Data(repeating: 1, count: 32)) == nil) // wrong key
        #expect(PushDecryptor.open(v.envelope, deviceID: v.device_id, pushKey: Data(count: 16)) == nil)
        var bad = v.envelope
        bad.v = 2
        #expect(PushDecryptor.open(bad, deviceID: v.device_id, pushKey: k) == nil)
        var tampered = try #require(Data(base64Encoded: v.envelope.c))
        tampered[0] ^= 1
        #expect(PushDecryptor.open(PushEnvelope(v: 1, n: v.envelope.n, c: tampered.base64EncodedString()), deviceID: v.device_id, pushKey: k) == nil)
        #expect(PushDecryptor.open(PushEnvelope(v: 1, n: "AAAA", c: v.envelope.c), deviceID: v.device_id, pushKey: k) == nil)
        #expect(PushDecryptor.open(PushEnvelope(v: 1, n: v.envelope.n, c: "!!"), deviceID: v.device_id, pushKey: k) == nil)
        #expect(PushDecryptor.open(userInfo: ["aps": [:]], deviceID: v.device_id, pushKey: k) == nil)
        #expect(PushDecryptor.open(userInfo: ["vector": "not an object"], deviceID: v.device_id, pushKey: k) == nil)
    }

    @Test func refusesPlaintextWithAnUnsafeLinkOrOversizedText() {
        let key = SymmetricKey(size: .bits256)
        func seal(_ json: String) -> PushEnvelope {
            let nonce = AES.GCM.Nonce()
            let box = try! AES.GCM.seal(Data(json.utf8), using: key, nonce: nonce, authenticating: Data("vector-push-v1|dev".utf8))
            return PushEnvelope(v: 1, n: Data(nonce).base64EncodedString(), c: (box.ciphertext + box.tag).base64EncodedString())
        }
        let kd = key.withUnsafeBytes { Data($0) }
        let ok = #"{"k":"x","t":"T","b":"B","counts":{"working":0,"awaiting":0},"u":"vector://inbox"}"#
        #expect(PushDecryptor.open(seal(ok), deviceID: "dev", pushKey: kd) != nil)
        #expect(PushDecryptor.open(seal(ok.replacingOccurrences(of: "vector://inbox", with: "https://evil.example")), deviceID: "dev", pushKey: kd) == nil)
        #expect(PushDecryptor.open(
            seal(ok.replacingOccurrences(of: #""b":"B""#, with: #""b":"\#(String(repeating: "x", count: 400))""#)),
            deviceID: "dev",
            pushKey: kd
        ) == nil)
    }
}

// MARK: connection UX and capabilities

@MainActor struct ConnectionUXTests {
    @Test func wordingIsCalmAndNeverATransportError() {
        for (state, expect): (ConnectionState, String) in [
            (.connecting, "Connecting"),
            (.offline(.macUnreachable), "reconnecting"),
            (.offline(.noNetwork), "No network"),
            (.stale, "heartbeat"),
            (.authRequired, "paired again"),
            (.offline(.secureConnection("x")), "Secure connection")
        ] {
            #expect(ConnectionPresentation.make(state)?.text.contains(expect) == true, "\(state)")
        }
        #expect(ConnectionPresentation.make(.connecting, attempts: 2)?.text == "Vector is reconnecting…")
        #expect(ConnectionPresentation.make(.live) == nil && ConnectionPresentation.make(.unpaired) == nil)
        #expect(ConnectionPresentation.make(.offline(.rateLimited(retryAfter: 7)))?.text == "Too many requests. Vector will retry in 7s.")
        let any = [ConnectionState.offline(.server(502)), .offline(.daemonUnavailable), .offline(.rateLimited(retryAfter: nil))]
            .compactMap { ConnectionPresentation.make($0)?.text }
        #expect(any.allSatisfy { !$0.contains("502") && !$0.lowercased().contains("error") && !$0.contains("URL") })
    }

    @Test func capabilityStatusSeparatesLocalRemoteAndUnsupported() {
        let free = DeviceCapabilities(notificationsAuthorized: true, activitiesEnabled: true)
        #expect(free.alerts == .localOnly && free.liveActivity == .localOnly && free.remotePush == .unsupportedByProfile && free
            .timeSensitive == .unsupportedByProfile)
        let paid = DeviceCapabilities(
            notificationsAuthorized: true,
            timeSensitiveAllowed: true,
            activitiesEnabled: true,
            apnsRegistered: true,
            remoteActivityAvailable: true
        )
        #expect(paid.alerts == .available && paid.liveActivity == .available && paid.remotePush == .available && paid.timeSensitive == .available)
        #expect(DeviceCapabilities.none.liveActivity == .unsupportedByProfile)
    }
}

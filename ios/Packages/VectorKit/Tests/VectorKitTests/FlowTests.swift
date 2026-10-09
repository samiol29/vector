import CryptoKit
import Foundation
import Testing
@testable import VectorKit

/// Software keys with a hardware flag, so pairing runs in tests.
struct TestKeys: KeyFactory {
    var hardwareBacked = true
    func generate(_ role: KeyRole) throws -> (signer: any KeySigner, blob: Data) {
        try SoftwareKeyFactory().generate(role)
    }

    func load(_ role: KeyRole, blob: Data) throws -> any KeySigner {
        try SoftwareKeyFactory().load(role, blob: blob)
    }
}

let device = DeviceInfo(name: "iPhone", model: "iPhone13,2", osVersion: "18.0", appVersion: "1.0")

func verifies(_ pubB64: String, _ sigB64: String, _ msg: Data) -> Bool {
    guard let pub = Data(base64Encoded: pubB64), let sig = Data(base64Encoded: sigB64),
          let k = try? P256.Signing.PublicKey(x963Representation: pub), let s = try? P256.Signing.ECDSASignature(derRepresentation: sig) else { return false }
    return k.isValidSignature(s, for: msg)
}

func decodeBody<T: Decodable>(_ r: URLRequest, _: T.Type) throws -> T {
    try VectorCoding.decoder.decode(T.self, from: r.httpBody ?? Data())
}

struct PairingTests {
    func make() -> (SessionAuth, FakeTransport, MemorySecretStorage) {
        let t = FakeTransport(), s = MemorySecretStorage()
        t.json("POST /api/v1/auth/pair", #"{"device_id":"dev1","scopes":["observe","approve","checks","admin"],"push_key":"c2VjcmV0cHVzaGtleQ=="}"#)
        return (SessionAuth(storage: s, keys: TestKeys(), transport: t), t, s)
    }

    @Test func pairingSendsProofsTheServerCanVerifyAndStoresSecretsInTheKeychainOnly() async throws {
        let (auth, t, store) = make()
        let p = try await auth.pair(endpoint: "mac.tail1234.ts.net", code: "abcde-12345", device: device)
        #expect(p.deviceID == "dev1" && p.scopes.count == 4)
        let req = try decodeBody(t.requests[0], PairRequest.self)
        #expect(req.code == "ABCDE12345")
        let dpub = try #require(Data(base64Encoded: req.deviceKey.publicKey)), apub = try #require(Data(base64Encoded: req.approvalKey.publicKey))
        let msg = Statements.pairing(code: "ABCDE12345", devicePub: dpub, approvalPub: apub)
        #expect(verifies(req.deviceKey.publicKey, req.proofs.deviceSig, msg))
        #expect(verifies(req.approvalKey.publicKey, req.proofs.approvalSig, msg))
        #expect(req.deviceKey.accessControl == "privateKeyUsage" && req.approvalKey.accessControl == "privateKeyUsage+biometryCurrentSet")
        #expect(t.requests[0].value(forHTTPHeaderField: "Authorization") == nil)
        #expect(Set(store.keys) == ["pairing", "key.device", "key.approval", "push.key"])
        #expect(await auth.isPaired)
        // the stored pairing survives a restart of the app
        let again = SessionAuth(storage: store, keys: TestKeys(), transport: t)
        #expect(await again.current?.deviceID == "dev1")
    }

    @Test func refusesNonHTTPSEndpointsBadCodesAndSoftwareKeys() async {
        let (auth, t, _) = make()
        await #expect(throws: PairingError.invalidEndpoint(.notHTTPS)) { try await auth.pair(endpoint: "http://mac.ts.net", code: "ABCDE12345", device: device)
        }
        await #expect(throws: PairingError.badCode) { try await auth.pair(endpoint: "mac.ts.net", code: "short", device: device) }
        let weak = SessionAuth(storage: MemorySecretStorage(), keys: TestKeys(hardwareBacked: false), transport: t)
        await #expect(throws: PairingError.secureEnclaveRequired) { try await weak.pair(endpoint: "mac.ts.net", code: "ABCDE12345", device: device) }
        #expect(t.requests.isEmpty)
    }

    @Test func serverRefusalsBecomeActionableErrorsAndLeaveNothingStored() async {
        for (status, expected): (Int, PairingError) in [(410, .badCode), (422, .badCode), (429, .api(.rateLimited(retryAfter: nil)))] {
            let t = FakeTransport(), s = MemorySecretStorage()
            t.json("POST /api/v1/auth/pair", #"{"error":{"code":"gone","message":"x"}}"#, status)
            let auth = SessionAuth(storage: s, keys: TestKeys(), transport: t)
            await #expect(throws: expected) { try await auth.pair(endpoint: "mac.ts.net", code: "ABCDE12345", device: device) }
            let paired = await auth.isPaired
            #expect(s.keys.isEmpty && !paired)
        }
        let t = FakeTransport()
        t.on("POST /api/v1/auth/pair", .init(error: .unreachable))
        let auth = SessionAuth(storage: MemorySecretStorage(), keys: TestKeys(), transport: t)
        await #expect(throws: PairingError.api(.unreachable)) { try await auth.pair(endpoint: "mac.ts.net", code: "ABCDE12345", device: device) }
    }

    @Test func sessionTokensAreObtainedBySigningAChallengeCachedAndRenewedOn401() async throws {
        let (auth, t, _) = make()
        _ = try await auth.pair(endpoint: "mac.ts.net", code: "ABCDE12345", device: device)
        t.json("POST /api/v1/auth/challenge", #"{"challenge":"chal1","expires_at":"2026-10-06T08:01:00.000Z"}"#)
        t.on("POST /api/v1/auth/session", .init(status: 200, body: Data(#"{"access_token":"vtk_one","expires_at":"2099-01-01T00:00:00.000Z"}"#.utf8)),
             .init(status: 200, body: Data(#"{"access_token":"vtk_two","expires_at":"2099-01-01T00:00:00.000Z"}"#.utf8)))
        #expect(try await auth.token() == "vtk_one")
        #expect(try await auth.token() == "vtk_one") // cached: one exchange only
        #expect(t.count("POST /api/v1/auth/session") == 1)
        let sess = try decodeBody(t.requests(for: "POST /api/v1/auth/session")[0], SessionRequest.self)
        let devPub = try decodeBody(t.requests[0], PairRequest.self).deviceKey.publicKey
        #expect(verifies(devPub, sess.signature, Statements.session(deviceID: "dev1", challenge: "chal1", issuedAt: sess.issuedAt)))
        await auth.invalidate()
        #expect(try await auth.token() == "vtk_two")
    }

    @Test func expiringTokensAreRenewedBeforeUse() async throws {
        let (auth, t, _) = make()
        _ = try await auth.pair(endpoint: "mac.ts.net", code: "ABCDE12345", device: device)
        t.json("POST /api/v1/auth/challenge", #"{"challenge":"c","expires_at":"2026-10-06T08:01:00.000Z"}"#)
        t.on("POST /api/v1/auth/session", .init(status: 200, body: Data(#"{"access_token":"soon","expires_at":"2001-01-01T00:00:00.000Z"}"#.utf8)),
             .init(status: 200, body: Data(#"{"access_token":"later","expires_at":"2099-01-01T00:00:00.000Z"}"#.utf8)))
        #expect(try await auth.token() == "soon")
        #expect(try await auth.token() == "later")
    }

    @Test func unpairDeletesEverythingLocal() async throws {
        let (auth, _, store) = make()
        _ = try await auth.pair(endpoint: "mac.ts.net", code: "ABCDE12345", device: device)
        await auth.unpair()
        let paired = await auth.isPaired
        #expect(store.keys.isEmpty && !paired)
        let tok = try await auth.token()
        #expect(tok == nil)
    }

    @Test func rekeyReplacesTheApprovalKeyOnlyAfterTheServerAccepts() async throws {
        let (auth, t, store) = make()
        _ = try await auth.pair(endpoint: "mac.ts.net", code: "ABCDE12345", device: device)
        t.json("POST /api/v1/auth/challenge", #"{"challenge":"c","expires_at":"2026-10-06T08:01:00.000Z"}"#)
        t.json("POST /api/v1/auth/session", #"{"access_token":"vtk","expires_at":"2099-01-01T00:00:00.000Z"}"#)
        let old = try store.get("key.approval")
        t.json("POST /api/v1/auth/rekey-approval", #"{"error":{"code":"gone","message":"x"}}"#, 410)
        await #expect(throws: PairingError.badCode) { try await auth.rekey(code: "ZZZZZ99999") }
        #expect(try store.get("key.approval") == old)
        t.json("POST /api/v1/auth/rekey-approval", #"{"ok":true}"#)
        try await auth.rekey(code: "ZZZZZ-99999")
        #expect(try store.get("key.approval") != old)
        let r = try decodeBody(#require(t.requests(for: "POST /api/v1/auth/rekey-approval").last), RekeyRequest.self)
        #expect(try verifies(
            r.approvalKey.publicKey,
            r.proof,
            Statements.rekey(code: "ZZZZZ99999", approvalPub: #require(Data(base64Encoded: r.approvalKey.publicKey)))
        ))
    }
}

struct DecisionTests {
    func paired() async throws -> (SessionAuth, FakeTransport, String, String) {
        let t = FakeTransport(), s = MemorySecretStorage()
        t.json("POST /api/v1/auth/pair", #"{"device_id":"dev1","scopes":["observe","approve"],"push_key":"cGs="}"#)
        t.json("POST /api/v1/auth/challenge", #"{"challenge":"c","expires_at":"2026-10-06T08:01:00.000Z"}"#)
        t.json("POST /api/v1/auth/session", #"{"access_token":"vtk","expires_at":"2099-01-01T00:00:00.000Z"}"#)
        let a = SessionAuth(storage: s, keys: TestKeys(), transport: t)
        _ = try await a.pair(endpoint: "mac.ts.net", code: "ABCDE12345", device: device)
        let req = try decodeBody(t.requests[0], PairRequest.self)
        return (a, t, req.deviceKey.publicKey, req.approvalKey.publicKey)
    }

    func perm(_ state: String = "pending") throws -> Permission {
        try VectorCoding.decoder
            .decode(Permission.self, from: Data(permissionJSON(state: state).utf8))
    }

    func detail(_ state: String = "pending")
        -> String {
        #"{"permission":\#(permissionJSON(state: state)),"challenge":{"challenge":"dchal","expires_at":"2099-01-01T00:00:00.000Z"}}"#
    }

    @Test func denyUsesTheDeviceKeyAndAllowUsesTheApprovalKeyWithMatchingStatements() async throws {
        let (auth, t, dev, app) = try await paired()
        t.json("GET /api/v1/permissions/p1", detail())
        t.json("POST /api/v1/permissions/p1/decision", #"{"permission":\#(permissionJSON(state: "delivered"))}"#)
        let svc = DecisionService(auth: auth, now: { Date(timeIntervalSince1970: 1_790_000_000) }, makeKey: { "idem-1" })

        for (kind, pub, purpose): (DecisionKind, String, KeyPurpose) in [
            (.deny, dev, .device),
            (.denyInterrupt, dev, .device),
            (.allowOnce, app, .approval),
            (.allowSessionRule, app, .approval)
        ] {
            let out = try await svc.decide(perm(), kind: kind)
            guard case .delivered = out else { Issue.record("\(kind) → \(out)"); continue }
            let r = try decodeBody(#require(t.requests(for: "POST /api/v1/permissions/p1/decision").last), DecisionRequest.self)
            let stmt = try #require(Data(base64Encoded: r.statement.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + "=="))
            #expect(verifies(pub, r.signature, stmt), "\(kind) must verify under the \(purpose) key")
            let o = try #require(try JSONSerialization.jsonObject(with: stmt) as? [String: Any])
            #expect(o["key"] as? String == purpose.rawValue && o["kind"] as? String == kind.rawValue && o["challenge"] as? String == "dchal"
                && o["issued_at"] as? Int == 1_790_000_000 && o["device_id"] as? String == "dev1" && o["request_id"] as? String == "p1")
            #expect(o["note_sha256"] == nil)
        }
        #expect(t.requests(for: "POST /api/v1/permissions/p1/decision").allSatisfy { $0.value(forHTTPHeaderField: "Idempotency-Key") == "idem-1" })
    }

    @Test func aFailedFaceIDSendsNothing() async throws {
        let (_, t, _, _) = try await paired()
        struct Denying: KeyFactory {
            var hardwareBacked: Bool {
                true
            }

            let inner = TestKeys()
            func generate(_ role: KeyRole) throws -> (signer: any KeySigner, blob: Data) {
                try inner.generate(role)
            }

            func load(_ role: KeyRole, blob: Data) throws -> any KeySigner {
                role == .approval ? CancelSigner() : try inner.load(role, blob: blob)
            }
        }
        struct CancelSigner: KeySigner { var publicKeyX963: Data {
            Data()
        }; func sign(_: Data) async throws -> Data {
            throw SigningError.cancelled
        } }
        let s = MemorySecretStorage()
        let auth = SessionAuth(storage: s, keys: Denying(), transport: t)
        _ = try await auth.pair(endpoint: "mac.ts.net", code: "ABCDE12345", device: device)
        t.json("GET /api/v1/permissions/p1", detail())
        let before = t.count("POST /api/v1/permissions/p1/decision")
        await #expect(throws: SigningError.cancelled) { try await DecisionService(auth: auth).decide(perm(), kind: .allowOnce) }
        #expect(t.count("POST /api/v1/permissions/p1/decision") == before)
        // deny never needs Face ID
        t.json("POST /api/v1/permissions/p1/decision", #"{"permission":\#(permissionJSON(state: "delivered"))}"#)
        if case .delivered = try await DecisionService(auth: auth).decide(perm(), kind: .deny) {} else {
            Issue.record("deny should not need the approval key")
        }
    }

    @Test func racesExpiryAndKeyProblemsAreStatesNotErrors() async throws {
        let (auth, t, _, _) = try await paired()
        let svc = DecisionService(auth: auth)
        t.json("GET /api/v1/permissions/p1", detail())
        let current = permissionJSON(state: "released")
        t.json("POST /api/v1/permissions/p1/decision", #"{"error":{"code":"conflict","message":"x","current":\#(current)}}"#, 409)
        if case let .lostRace(p?) = try await svc.decide(perm(), kind: .deny) {
            #expect(p.state == .released)
        } else {
            Issue.record("409 → lostRace")
        }
        t.json("POST /api/v1/permissions/p1/decision", #"{"error":{"code":"challenge_expired","message":"x"}}"#, 410)
        if case .expired = try await svc.decide(perm(), kind: .deny) {} else {
            Issue.record("410")
        }
        for (code, want): (String, DecisionOutcome) in [
            ("wrong_key", .needsRekey),
            ("bad_signature", .needsRekey),
            ("clock", .clockSkew),
            ("input_changed", .inputChanged)
        ] {
            t.json("POST /api/v1/permissions/p1/decision", #"{"error":{"code":"\#(code)","message":"x"}}"#, 422)
            #expect(try await svc.decide(perm(), kind: .deny) == want, "\(code)")
        }
        // the request is no longer pending when the challenge is fetched
        t.json("GET /api/v1/permissions/p1", detail("released"))
        if case let .expired(p?) = try await svc.decide(perm(), kind: .deny) {
            #expect(p.state == .released)
        } else {
            Issue.record("not pending")
        }
        t.on("GET /api/v1/permissions/p1", .init(status: 404))
        if case .expired(nil) = try await svc.decide(perm(), kind: .deny) {} else {
            Issue.record("404")
        }
    }

    @Test func onlyOfferedKindsAndShortNotesAreSent() async throws {
        let (auth, t, _, _) = try await paired()
        let svc = DecisionService(auth: auth)
        let p = try VectorCoding.decoder.decode(Permission.self, from: Data(permissionJSON(offered: #"["deny","deny_interrupt","allow_once"]"#).utf8))
        if case .rejected = try await svc.decide(p, kind: .allowAcceptEdits) {} else {
            Issue.record("unoffered kind sent")
        }
        if case .rejected = try await svc.decide(p, kind: .deny, note: String(repeating: "x", count: 201)) {} else {
            Issue.record("long note")
        }
        #expect(t.count("POST /api/v1/permissions/p1/decision") == 0)
    }
}

@MainActor struct StoreTests {
    final class Sink: AlertSink, @unchecked Sendable {
        let lock = NSLock(); var requested: [String] = []; var resolved: [String] = []; var turns: [String] = []
        func permissionRequested(_ p: Permission) async {
            lock.withLock { requested.append(p.id) }
        }

        func permissionResolved(id: String) async {
            lock.withLock { resolved.append(id) }
        }

        func turnCompleted(sessionID: String, sessionTitle _: String?) async {
            lock.withLock { turns.append(sessionID) }
        }
    }

    func make(_ t: FakeTransport) async throws -> (AppStore, UserDefaults, Sink) {
        t.json("POST /api/v1/auth/pair", #"{"device_id":"dev1","scopes":["observe","approve"],"push_key":"cGs="}"#)
        t.json("POST /api/v1/auth/challenge", #"{"challenge":"c","expires_at":"2026-10-06T08:01:00.000Z"}"#)
        t.json("POST /api/v1/auth/session", #"{"access_token":"vtk","expires_at":"2099-01-01T00:00:00.000Z"}"#)
        let auth = SessionAuth(storage: MemorySecretStorage(), keys: TestKeys(), transport: t)
        _ = try await auth.pair(endpoint: "mac.ts.net", code: "ABCDE12345", device: device)
        let d = UserDefaults(suiteName: "vk.test.\(UUID().uuidString)")!
        let sink = Sink()
        return (AppStore(auth: auth, defaults: d, alerts: sink, pacing: ImmediatePacing()), d, sink)
    }

    func until(_ what: String, _ cond: @MainActor () -> Bool) async {
        for _ in 0 ..< 2000 {
            if cond() {
                return
            }; try? await Task.sleep(for: .milliseconds(2))
        }
        Issue.record("timed out: \(what)")
    }

    @Test func connectsReconcilesAndResumesWithLastEventID() async throws {
        let t = FakeTransport()
        let (store, defaults, _) = try await make(t)
        t.on("GET /api/v1/snapshot", .init(status: 200, body: Data(snapshotJSON(seq: 10).utf8)), .init(status: 200, body: Data(snapshotJSON(seq: 12).utf8)))
        t.streamLines = [eventLine(11) + eventLine(12) + ["event: hb", #"data: {"t":"2026-10-06T08:00:00.000Z","last_seq":12}"#, ""], []]
        await store.start()
        await until("seq 12") { store.lastSeq == 12 }
        #expect(store.connection == .live || store.connection == .connecting)
        #expect(defaults.integer(forKey: "vector.lastSeq") == 12)
        // the first stream ended (server closed it): the client reconnects with Last-Event-ID
        await until("second stream") { t.requests.filter { $0.url?.path == "/api/v1/stream" }.count >= 2 }
        let second = t.requests.filter { $0.url?.path == "/api/v1/stream" }[1]
        #expect(second.value(forHTTPHeaderField: "Last-Event-ID") == "12")
        #expect(second.value(forHTTPHeaderField: "Authorization") == "Bearer vtk")
        store.stop()
    }

    @Test func theStreamAnnouncesTheForegroundRouteSoTheMacWillHoldRequests() async throws {
        let t = FakeTransport()
        let (store, _, _) = try await make(t)
        t.json("GET /api/v1/snapshot", snapshotJSON(seq: 1))
        t.json("PUT /api/v1/push/capabilities", #"{"ok":true}"#)
        t.streamLines = [[]]
        await store.start()
        await until("capabilities") { t.count("PUT /api/v1/push/capabilities") >= 1 }
        let c = try decodeBody(t.requests(for: "PUT /api/v1/push/capabilities")[0], Capabilities.self)
        #expect(c.foregroundStream && !c.apnsRegistered && !c.remoteActivityAvailable && !c.activitiesEnabled && !c.timeSensitiveAllowed)
        store.stop()
    }

    @Test func onlyFreshTurnsAlertAndReplayedHistoryIsSilent() async throws {
        let t = FakeTransport()
        let (store, _, sink) = try await make(t)
        t.json("GET /api/v1/snapshot", snapshotJSON(seq: 1))
        let old = eventLine(2, "turn.completed").map { $0.replacingOccurrences(of: "2026-10-06T08:00:00.000Z", with: "2020-01-01T00:00:00.000Z") }
        t.streamLines = [
            old + eventLine(3, "turn.completed").map { $0.replacingOccurrences(
                of: "2026-10-06T08:00:00.000Z",
                with: Timestamp(Date()).date.formatted(.iso8601.year().month().day().time(includingFractionalSeconds: true).timeZone(separator: .omitted))
            ) },
            []
        ]
        await store.start()
        await until("seq 3") { store.lastSeq == 3 }
        await until("one alert") { sink.lock.withLock { sink.turns.count == 1 } }
        #expect(sink.lock.withLock { sink.turns } == ["s1"])
        store.stop()
    }

    @Test func duplicateAndStaleEventsAreIgnored() async throws {
        let t = FakeTransport()
        let (store, _, _) = try await make(t)
        t.json("GET /api/v1/snapshot", snapshotJSON(seq: 5))
        t.streamLines = [eventLine(6) + eventLine(6) + eventLine(4) + eventLine(7), []]
        await store.start()
        await until("seq 7") { store.lastSeq == 7 }
        #expect(t.count("GET /api/v1/snapshot") <= 4) // reconcile + at most one refresh per applied event (6, 7)
        store.stop()
    }

    @Test func resetTakesTheAuthoritativeSnapshotAndResumesFromItsSeq() async throws {
        let t = FakeTransport()
        let (store, _, _) = try await make(t)
        t.on("GET /api/v1/snapshot", .init(status: 200, body: Data(snapshotJSON(seq: 3).utf8)), .init(status: 200, body: Data(snapshotJSON(seq: 500).utf8)))
        t.streamLines = [["event: reset", #"data: {"reason":"gap","last_seq":500}"#, ""], []]
        await store.start()
        await until("seq 500") { store.lastSeq == 500 }
        await until("resume") { t.requests.filter { $0.url?.path == "/api/v1/stream" }.count >= 2 }
        #expect(t.requests.filter { $0.url?.path == "/api/v1/stream" }[1].value(forHTTPHeaderField: "Last-Event-ID") == "500")
        store.stop()
    }

    @Test func pendingPermissionsAreRaisedOnceAndClearedWhenResolved() async throws {
        let t = FakeTransport()
        let (store, _, sink) = try await make(t)
        t.on("GET /api/v1/snapshot", .init(status: 200, body: Data(snapshotJSON(seq: 1, pending: "[\(permissionJSON())]").utf8)),
             .init(status: 200, body: Data(snapshotJSON(seq: 2).utf8)))
        t.streamLines = [eventLine(2, "permission.released"), []]
        await store.start()
        await until("pending cleared") { store.pending.isEmpty && store.lastSeq == 2 }
        await until("alerts") { sink.lock.withLock { sink.resolved == ["p1"] } }
        #expect(sink.lock.withLock { sink.requested } == ["p1"])
        store.stop()
    }

    @Test func connectionFailuresMapToDistinctStatesAndBackOffWithoutHammering() async throws {
        for (err, expected): (APIError, ConnectionState) in [
            (.offline, .offline(.noNetwork)),
            (.unreachable, .offline(.macUnreachable)),
            (.unavailable, .offline(.daemonUnavailable)),
            (.server(502), .offline(.server(502))),
            (.transport("tls"), .offline(.secureConnection("tls")))
        ] {
            let t = FakeTransport()
            let (store, _, _) = try await make(t)
            t.on("GET /api/v1/snapshot", .init(error: err))
            await store.start()
            await until("\(expected)") { store.connection == expected }
            store.stop()
        }
        #expect(AppStore.backoff(1) == 1 && AppStore.backoff(2) == 2 && AppStore.backoff(4) == 8 && AppStore.backoff(50) == 30)
    }

    final class Pace: Pacing, @unchecked Sendable {
        let lock = NSLock(); var waits: [Double] = []
        func sleep(_ seconds: Double) async {
            lock.withLock { waits.append(seconds) }; await Task.yield()
        }
    }

    @Test func rateLimitingHonoursRetryAfterAndShowsAQuietState() async throws {
        let t = FakeTransport()
        t.json("POST /api/v1/auth/pair", #"{"device_id":"dev1","scopes":["observe","approve"],"push_key":"cGs="}"#)
        t.json("POST /api/v1/auth/challenge", #"{"challenge":"c","expires_at":"2026-10-06T08:01:00.000Z"}"#)
        t.json("POST /api/v1/auth/session", #"{"access_token":"vtk","expires_at":"2099-01-01T00:00:00.000Z"}"#)
        let auth = SessionAuth(storage: MemorySecretStorage(), keys: TestKeys(), transport: t)
        _ = try await auth.pair(endpoint: "mac.ts.net", code: "ABCDE12345", device: device)
        let pace = Pace()
        let store = try AppStore(auth: auth, defaults: #require(UserDefaults(suiteName: "vk.test.\(UUID().uuidString)")), pacing: pace)
        t.on("GET /api/v1/snapshot", .init(status: 429, headers: ["Retry-After": "42"]))
        await store.start()
        await until("rate limited") { store.connection == .offline(.rateLimited(retryAfter: 42)) }
        await until("a wait") { pace.lock.withLock { !pace.waits.isEmpty } }
        #expect(pace.lock.withLock { pace.waits[0] } >= 42, "Retry-After must be honoured, not the 1 s backoff")
        #expect(ConnectionPresentation.make(store.connection)?.severity == .info)
        store.stop()
    }

    @Test func surfaceSnapshotsAreWrittenFromTheAuthoritativeState() async throws {
        let t = FakeTransport()
        t.json("POST /api/v1/auth/pair", #"{"device_id":"dev1","scopes":["observe","approve"],"push_key":"cGs="}"#)
        t.json("POST /api/v1/auth/challenge", #"{"challenge":"c","expires_at":"2026-10-06T08:01:00.000Z"}"#)
        t.json("POST /api/v1/auth/session", #"{"access_token":"vtk","expires_at":"2099-01-01T00:00:00.000Z"}"#)
        let auth = SessionAuth(storage: MemorySecretStorage(), keys: TestKeys(), transport: t)
        _ = try await auth.pair(endpoint: "mac.ts.net", code: "ABCDE12345", device: device)
        let mem = MemorySnapshotStore()
        let store = try AppStore(auth: auth, defaults: #require(UserDefaults(suiteName: "vk.test.\(UUID().uuidString)")), pacing: ImmediatePacing(),
                                 surface: { snap, _, _ in try? mem.write(snap) })
        t.json("GET /api/v1/snapshot", snapshotJSON(seq: 4, pending: "[\(permissionJSON())]"))
        t.streamLines = [[]]
        await store.start()
        await until("surface written") { mem.read().approvals == 1 }
        #expect(mem.read().lastSeq == 4)
        store.stop()
        await until("offline written") { mem.read().link == .offline }
        #expect(mem.read().approvals == 1, "the last known counts stay, marked offline, never relabelled live")
    }

    @Test func revocationStopsTheLoopAndRequiresPairingAgain() async throws {
        let t = FakeTransport()
        let (store, _, _) = try await make(t)
        t.on("POST /api/v1/auth/session", .init(status: 401))
        t.on("GET /api/v1/snapshot", .init(status: 401))
        await store.start()
        await until("auth required") { store.connection == .authRequired }
        let n = t.requests.count
        try? await Task.sleep(for: .milliseconds(50))
        #expect(t.requests.count == n, "a revoked device must not keep retrying")
    }

    @Test func localStateSurvivesATemporaryOutage() async throws {
        let t = FakeTransport()
        let (store, _, _) = try await make(t)
        t.on("GET /api/v1/snapshot", .init(status: 200, body: Data(snapshotJSON(seq: 1, pending: "[\(permissionJSON())]").utf8)), .init(error: .unreachable))
        t.streamLines = [[]]
        await store.start()
        await until("pending shown") { store.pending.count == 1 }
        store.stop()
        await store.foreground()
        await until("offline") { store.connection == .offline(.macUnreachable) }
        #expect(store.pending.count == 1, "valid local state must not be erased by an outage")
        store.stop()
    }

    @Test func livenessGoesStaleAfter45SecondsWithoutAHeartbeat() async throws {
        let t = FakeTransport()
        let (store, _, _) = try await make(t)
        t.json("GET /api/v1/snapshot", snapshotJSON(seq: 1))
        t.streamLines = [[]]
        await store.start()
        await until("live") { store.connection == .live }
        let hb = try #require(store.lastHeartbeat)
        #expect(store.liveness(at: hb.addingTimeInterval(19)) == .live)
        #expect(store.liveness(at: hb.addingTimeInterval(46)) == .stale)
        store.stop()
    }
}

@MainActor struct BurstTests {
    final class Slow: Pacing, @unchecked Sendable {
        func sleep(_ seconds: Double) async {
            try? await Task.sleep(for: .milliseconds(seconds >= 1 ? 120 : 1))
        }
    }

    @Test func aBacklogOfEventsCostsAFewSnapshotFetchesNotOnePerEvent() async throws {
        let t = FakeTransport()
        t.json("POST /api/v1/auth/pair", #"{"device_id":"dev1","scopes":["observe","approve"],"push_key":"cGs="}"#)
        t.json("POST /api/v1/auth/challenge", #"{"challenge":"c","expires_at":"2026-10-06T08:01:00.000Z"}"#)
        t.json("POST /api/v1/auth/session", #"{"access_token":"vtk","expires_at":"2099-01-01T00:00:00.000Z"}"#)
        let auth = SessionAuth(storage: MemorySecretStorage(), keys: TestKeys(), transport: t)
        _ = try await auth.pair(endpoint: "mac.ts.net", code: "ABCDE12345", device: device)
        let store = try AppStore(auth: auth, defaults: #require(UserDefaults(suiteName: "vk.test.\(UUID().uuidString)")), pacing: Slow())
        t.on("GET /api/v1/snapshot", .init(status: 200, body: Data(snapshotJSON(seq: 1).utf8)), .init(status: 200, body: Data(snapshotJSON(seq: 201).utf8)))
        t.streamLines = [(2 ... 201).flatMap { eventLine(Int64($0), "git.changed") }, []]
        await store.start()
        for _ in 0 ..< 2000 where store.lastSeq < 201 {
            try? await Task.sleep(for: .milliseconds(2))
        }
        try? await Task.sleep(for: .milliseconds(300))
        #expect(store.lastSeq == 201)
        let fetches = t.count("GET /api/v1/snapshot")
        #expect(fetches <= 6, "200 events produced \(fetches) snapshot fetches")
        store.stop()
    }
}

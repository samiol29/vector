import CryptoKit
import Foundation
import Testing
@testable import VectorKit

// MARK: statements and encoding

struct StatementTests {
    @Test func base64URLHasNoPaddingOrUnsafeCharacters() {
        #expect(Base64URL.encode(Data([0xFB, 0xFF, 0xFE])) == "-__-")
        #expect(Base64URL.encode(Data([1])) == "AQ")
    }

    @Test func pairingSessionRekeyMessagesMatchGo() {
        let d = Data(repeating: 1, count: 65), a = Data(repeating: 2, count: 65)
        let h = Data(SHA256.hash(data: d + a)).hex
        #expect(String(decoding: Statements.pairing(code: "ABCDE12345", devicePub: d, approvalPub: a), as: UTF8.self) == "vector-pair-v1|ABCDE12345|\(h)")
        #expect(String(decoding: Statements.session(deviceID: "dev", challenge: "ch", issuedAt: 1_790_000_000), as: UTF8.self) ==
            "vector-session-v1|dev|ch|1790000000")
        #expect(String(decoding: Statements.rekey(code: "ABCDE12345", approvalPub: a), as: UTF8.self) ==
            "vector-rekey-v1|ABCDE12345|\(Data(SHA256.hash(data: a)).hex)")
        #expect(Statements.noteHash("hi") == "sha256:8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4")
    }

    @Test func decisionStatementIsStrictJSONWithExactlyTheExpectedMembers() throws {
        let b = try Statements.decision(
            deviceID: "dev",
            key: .approval,
            requestID: "p1",
            kind: .allowOnce,
            inputHash: "sha256:" + String(repeating: "a", count: 64),
            note: nil,
            challenge: "chal",
            issuedAt: 1_790_000_000
        )
        let o = try #require(try JSONSerialization.jsonObject(with: b) as? [String: Any])
        #expect(Set(o.keys) == ["v", "typ", "device_id", "key", "request_id", "kind", "input_hash", "challenge", "issued_at"])
        #expect(o["typ"] as? String == "vector.decision" && o["v"] as? Int == 1 && o["key"] as? String == "approval" && o["kind"] as? String == "allow_once")
        let withNote = try Statements.decision(
            deviceID: "dev",
            key: .device,
            requestID: "p1",
            kind: .deny,
            inputHash: "x",
            note: "no",
            challenge: "c",
            issuedAt: 1
        )
        #expect(String(decoding: withNote, as: UTF8.self).contains(Statements.noteHash("no")))
    }

    @Test func softwareSignatureVerifiesAsDERP256() async throws {
        let k = P256.Signing.PrivateKey()
        let s = SoftwareSigner(key: k)
        let sig = try await s.sign(Data("hello".utf8))
        #expect(s.publicKeyX963.count == 65 && s.publicKeyX963.first == 4)
        #expect(try k.publicKey.isValidSignature(P256.Signing.ECDSASignature(derRepresentation: sig), for: Data("hello".utf8)))
    }
}

// MARK: endpoint

struct EndpointTests {
    @Test func acceptsOnlyPlainHTTPSOrigins() throws {
        #expect(try Endpoint("mac.tail1234.ts.net").origin.absoluteString == "https://mac.tail1234.ts.net")
        #expect(try Endpoint(" https://Mac.Tail1234.ts.net:8443/ ").origin.absoluteString == "https://mac.tail1234.ts.net:8443")
        for bad in [
            "http://mac.ts.net",
            "https://u:p@mac.ts.net",
            "https://mac.ts.net/api",
            "https://mac.ts.net?x=1",
            "https://mac.ts.net#f",
            "",
            "   ",
            "ftp://x"
        ] {
            #expect(throws: Endpoint.Invalid.self) { try Endpoint(bad) }
        }
    }

    @Test func routesAreBuiltUnderAPIV1() {
        #expect(ep.url("/snapshot").absoluteString == "https://mac.tail1234.ts.net/api/v1/snapshot")
        #expect(ep.url("/sessions", query: [.init(name: "a", value: "b")]).absoluteString.hasSuffix("/api/v1/sessions?a=b"))
    }
}

// MARK: SSE

struct SSETests {
    @Test func parsesEventsCommentsMultilineDataAndRetry() {
        var p = SSEParser()
        var out: [SSEFrame] = []
        for l in ["retry: 3000", "", ": keepalive", "id: 7", "event: ev", "data: {\"a\":", "data: 1}", "", "event: hb", "data: {}", ""] {
            if let f = p.feed(line: l) {
                out.append(f)
            }
        }
        #expect(out.count == 2)
        #expect(out[0].id == "7" && out[0].event == "ev" && out[0].data == "{\"a\":\n1}")
        #expect(out[1].id == nil && out[1].event == "hb")
        #expect(p.lastEventID == "7")
    }

    @Test func decodesKnownItemsAndSkipsUnknownOrBrokenOnes() {
        #expect(SSEDecoder.item(from: SSEFrame(event: "nope", data: "{}")) == nil)
        #expect(SSEDecoder.item(from: SSEFrame(event: "ev", data: "not json")) == nil)
        if case let .heartbeat(h)? = SSEDecoder
            .item(from: SSEFrame(event: "hb", data: #"{"t":"2026-10-06T08:00:00.000Z","last_seq":5}"#)) {
            #expect(h.lastSeq == 5)
        } else {
            Issue.record("hb")
        }
        if case let .reset(r)? = SSEDecoder.item(from: SSEFrame(event: "reset", data: #"{"reason":"gap","last_seq":9}"#)) {
            #expect(r.lastSeq == 9)
        } else {
            Issue.record("reset")
        }
        #expect(SSEDecoder.item(from: SSEFrame(event: "auth", data: "")) == .authExpired)
    }
}

// MARK: API client

struct APIClientTests {
    struct Fixed: TokenProvider {
        let box = Box()
        final class Box: @unchecked Sendable { var tokens = ["t1", "t2"]; var invalidated = 0 }
        func token() async throws -> String? {
            box.tokens.first
        }

        func invalidate() async {
            box.invalidated += 1; if box.tokens.count > 1 {
                box.tokens.removeFirst()
            }
        }
    }

    @Test func sendsBearerAndMapsStatusCodes() async throws {
        let t = FakeTransport()
        t.json("GET /api/v1/snapshot", snapshotJSON(seq: 3))
        let api = APIClient(endpoint: ep, transport: t, tokens: Fixed())
        let s: Snapshot = try await api.call("GET", "/snapshot")
        #expect(s.lastSeq == 3)
        #expect(t.requests[0].value(forHTTPHeaderField: "Authorization") == "Bearer t1")
        #expect(t.requests[0].url?.absoluteString.contains("t1") == false) // never in the URL

        let cases: [(Int, APIError)] = [(403, .forbidden("m")), (404, .notFound), (409, .conflict(ErrorBody(code: .conflict, message: "m"))),
                                        (410, .gone(ErrorBody(code: .conflict, message: "m"))), (422, .rejected(ErrorBody(code: .conflict, message: "m"))),
                                        (503, .unavailable), (500, .server(500))]
        for (code, want) in cases {
            let t = FakeTransport()
            t.on("GET /api/v1/x", .init(status: code, body: Data(#"{"error":{"code":"conflict","message":"m"}}"#.utf8)))
            do {
                let _: Ack = try await APIClient(endpoint: ep, transport: t, tokens: nil).call("GET", "/x", authenticated: false)
                Issue.record("no error for \(code)")
            } catch let e as APIError {
                #expect(e == want, "\(code) → \(e)")
            }
        }
        let t2 = FakeTransport()
        t2.on("GET /api/v1/x", .init(status: 429, headers: ["Retry-After": "7"]))
        do { let _: Ack = try await APIClient(endpoint: ep, transport: t2, tokens: nil).call("GET", "/x", authenticated: false) } catch {
            #expect(error as? APIError == .rateLimited(retryAfter: 7))
        }
    }

    @Test func a401RenewsTheTokenAndRetriesOnce() async throws {
        let t = FakeTransport()
        t.on("GET /api/v1/snapshot", .init(status: 401), .init(status: 200, body: Data(snapshotJSON(seq: 1).utf8)))
        let tok = Fixed()
        let s: Snapshot = try await APIClient(endpoint: ep, transport: t, tokens: tok).call("GET", "/snapshot")
        #expect(s.lastSeq == 1 && tok.box.invalidated == 1)
        #expect(t.requests.map { $0.value(forHTTPHeaderField: "Authorization") } == ["Bearer t1", "Bearer t2"])
        // a second 401 is surfaced, not looped
        let t3 = FakeTransport()
        t3.on("GET /api/v1/snapshot", .init(status: 401))
        do { let _: Snapshot = try await APIClient(endpoint: ep, transport: t3, tokens: Fixed()).call("GET", "/snapshot"); Issue.record("expected 401")
        } catch {
            #expect(error as? APIError == .unauthorized)
        }
        #expect(t3.count("GET /api/v1/snapshot") == 2)
    }

    @Test func mutationsAreNotRetriedOnTransportFailure() async throws {
        let t = FakeTransport()
        t.on("POST /api/v1/permissions/p1/decision", .init(error: .timeout))
        do { let _: Ack = try await APIClient(endpoint: ep, transport: t, tokens: Fixed()).call(
            "POST",
            "/permissions/p1/decision",
            body: Ack(ok: true),
            idempotencyKey: "k"
        ) } catch { #expect(error as? APIError == .timeout) }
        #expect(t.count("POST /api/v1/permissions/p1/decision") == 1)
        #expect(t.requests[0].value(forHTTPHeaderField: "Idempotency-Key") == "k")
    }

    @Test func undecodableBodiesAreAnErrorNotACrash() async {
        let t = FakeTransport()
        t.json("GET /api/v1/snapshot", "{\"nope\":1}")
        do { let _: Snapshot = try await APIClient(endpoint: ep, transport: t, tokens: nil).call("GET", "/snapshot", authenticated: false) } catch {
            #expect(error as? APIError == .decoding)
        }
    }
}

struct GoFixtureTests {
    /// The same bytes the Go parser test (`TestSwiftDecisionStatementsParse`) accepts.
    @Test func statementsMatchTheFixtureTheServerParses() throws {
        let b = try Data(contentsOf: repoRoot.appendingPathComponent("test/fixtures/statements/swift-decisions.json"))
        let fx = try #require(try JSONSerialization.jsonObject(with: b) as? [String: String])
        let hash = "sha256:" + String(repeating: "a", count: 64)
        let plain = try Statements.decision(
            deviceID: "dev1",
            key: .approval,
            requestID: "p1",
            kind: .allowOnce,
            inputHash: hash,
            note: nil,
            challenge: String(repeating: "A", count: 43),
            issuedAt: 1_790_000_000
        )
        #expect(String(decoding: plain, as: UTF8.self) == fx["plain"])
        let note = try Statements.decision(
            deviceID: "dev1",
            key: .device,
            requestID: "p1",
            kind: .deny,
            inputHash: hash,
            note: "hi",
            challenge: String(repeating: "A", count: 43),
            issuedAt: 1_790_000_000
        )
        #expect(String(decoding: note, as: UTF8.self) == fx["with_note"])
    }
}

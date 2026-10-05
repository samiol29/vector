import Foundation
import Testing
@testable import VectorKit

/// Repository root, found by walking up from this file (tests run from a checkout).
let repoRoot: URL = {
    var url = URL(fileURLWithPath: #filePath)
    while url.path != "/" {
        url.deleteLastPathComponent()
        if FileManager.default.fileExists(atPath: url.appendingPathComponent("schema/vector.schema.json").path) {
            return url
        }
    }
    fatalError("repository root not found")
}()

func jsonObject(_ data: Data) throws -> Any {
    try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
}

func text(_ data: Data) -> String {
    String(bytes: data, encoding: .utf8) ?? "<non-utf8>"
}

/// Semantic JSON equality (key order and whitespace ignored).
func jsonEqual(_ a: Data, _ b: Data) throws -> Bool {
    guard let x = try jsonObject(a) as? NSObject, let y = try jsonObject(b) as? NSObject else { return false }
    return x.isEqual(y)
}

func exampleFiles() throws -> [(def: String, url: URL)] {
    var out: [(String, URL)] = []
    for dir in ["schema/examples", "schema/examples/generated"] {
        let d = repoRoot.appendingPathComponent(dir)
        let files = try FileManager.default.contentsOfDirectory(at: d, includingPropertiesForKeys: nil).filter { $0.pathExtension == "json" }
        for f in files {
            out.append((String(f.lastPathComponent.split(separator: ".").first!), f))
        }
    }
    return out.sorted { $0.1.path < $1.1.path }
}

@Suite("Go↔Swift contract conformance")
struct ContractConformanceTests {
    @Test("every shared example decodes and re-encodes to the same JSON")
    func examplesRoundTrip() throws {
        let files = try exampleFiles()
        #expect(files.count > 100)
        for (def, url) in files {
            let data = try Data(contentsOf: url)
            let rt = try #require(ContractRegistry.roundTrips[def], "no Swift type for \(def)")
            let out = try rt(data)
            let same = try jsonEqual(data, out)
            #expect(
                same,
                "round trip differs for \(url.lastPathComponent)\n in:  \(text(data))\n out: \(text(out))"
            )
        }
    }

    @Test("every schema object definition has a Swift type and examples")
    func registryCoversSchema() throws {
        let schemaData = try Data(contentsOf: repoRoot.appendingPathComponent("schema/vector.schema.json"))
        let root = try #require(try jsonObject(schemaData) as? [String: Any])
        let defs = try #require(root["$defs"] as? [String: [String: Any]])
        let examples = try Set(exampleFiles().map(\.def))
        for (name, node) in defs where node["enum"] == nil {
            #expect(ContractRegistry.roundTrips[name] != nil, "\(name) missing from ContractRegistry")
            #expect(examples.contains(name), "\(name) has no examples")
        }
        let types = try #require(root["x-event-types"] as? [String: [String: Any]])
        #expect(EventTypeRegistry.known.count == types.count)
        for (name, info) in types {
            #expect(EventTypeRegistry.known[name] == info["data"] as? String)
        }
    }

    @Test("unknown enum values survive a round trip")
    func unknownEnumValue() throws {
        let json = """
        {"id":"1","claude_session_id":"c","status":"hibernating","started_at":"2026-10-05T08:41:02.113Z",
         "last_event_at":"2026-10-05T08:41:02Z","contended":false,"pending_permissions":0}
        """
        let data = Data(json.utf8)
        let s = try VectorCoding.decoder.decode(SessionSummary.self, from: data)
        #expect(s.status == .unrecognized("hibernating"))
        #expect(try text(VectorCoding.encoder.encode(s)).contains("hibernating"))
    }

    @Test("timestamps encode as UTC milliseconds and decode with or without fractions")
    func timestamps() throws {
        let t = Timestamp(unixMilliseconds: 1_759_650_000_123)
        #expect(t.wireString == "2025-10-05T07:40:00.123Z")
        for s in ["2025-10-05T07:40:00.123Z", "2025-10-05T07:40:00Z", "2025-10-05T08:40:00.123+01:00"] {
            let d = try VectorCoding.decoder.decode(Timestamp.self, from: Data("\"\(s)\"".utf8))
            #expect(abs(d.date.timeIntervalSince1970 - 1_759_650_000) < 1)
        }
        #expect(throws: (any Error).self) { try VectorCoding.decoder.decode(Timestamp.self, from: Data("\"yesterday\"".utf8)) }
    }

    @Test("typed event data decodes by type and tolerates unknown types and keys")
    func typedEventData() throws {
        let json = """
        {"schema":"vector.event/1","seq":7,"id":"e1","type":"tool.started","severity":"info",
         "occurred_at":"2026-10-05T08:41:02.113Z","received_at":"2026-10-05T08:41:02.119Z",
         "source":{"kind":"claude_hook","name":"PreToolUse"},
         "data":{"tool":"Bash","summary":"npm test","future_key":1},"unknown_fields":[]}
        """
        let known = Data(json.utf8)
        let env = try VectorCoding.decoder.decode(EventEnvelope.self, from: known)
        guard case let .toolStarted(d) = env.typedData() else { Issue.record("expected toolStarted"); return }
        #expect(d.tool == "Bash")
        var future = env
        future.type = "tool.started.v2"
        guard case let .unknown(type, _) = future.typedData() else { Issue.record("expected unknown"); return }
        #expect(type == "tool.started.v2")
    }
}

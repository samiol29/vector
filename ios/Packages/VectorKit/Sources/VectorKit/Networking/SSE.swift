import Foundation

/// One server-sent event as the wire framed it.
public struct SSEFrame: Equatable, Sendable {
    public var id: String?
    public var event: String
    public var data: String
    public var retry: Int?
}

/// Incremental SSE parser (WHATWG rules): feed lines, get a frame at each blank line. Comments (`:`) are ignored.
public struct SSEParser: Sendable {
    private var id: String?
    private var event = ""
    private var data: [String] = []
    private var retry: Int?
    public private(set) var lastEventID: String?

    public init() {}

    public mutating func feed(line: String) -> SSEFrame? {
        if line.isEmpty {
            defer { event = ""; data = []; retry = nil; id = nil }
            guard !data.isEmpty || !event.isEmpty else { return nil }
            return SSEFrame(id: id, event: event.isEmpty ? "message" : event, data: data.joined(separator: "\n"), retry: retry)
        }
        if line.hasPrefix(":") {
            return nil
        }
        let name: Substring, value: Substring
        if let i = line.firstIndex(of: ":") {
            name = line[..<i]
            var v = line[line.index(after: i)...]
            if v.first == " " {
                v = v.dropFirst()
            }
            value = v
        } else {
            name = Substring(line)
            value = ""
        }
        switch name {
        case "id": if !value.contains("\0") {
                id = String(value); lastEventID = id
            }
        case "event": event = String(value)
        case "data": data.append(String(value))
        case "retry": retry = Int(value)
        default: break
        }
        return nil
    }
}

/// What the app cares about from the stream.
public enum StreamItem: Equatable, Sendable {
    case event(EventEnvelope)
    case heartbeat(StreamHeartbeat)
    case reset(StreamReset)
    case authExpired
}

public enum SSEDecoder {
    /// Unknown event names and undecodable payloads are skipped, never fatal (forward compatibility).
    public static func item(from f: SSEFrame) -> StreamItem? {
        let d = Data(f.data.utf8)
        switch f.event {
        case "ev": return (try? VectorCoding.decoder.decode(EventEnvelope.self, from: d)).map(StreamItem.event)
        case "hb": return (try? VectorCoding.decoder.decode(StreamHeartbeat.self, from: d)).map(StreamItem.heartbeat)
        case "reset": return (try? VectorCoding.decoder.decode(StreamReset.self, from: d)).map(StreamItem.reset)
        case "auth": return .authExpired
        default: return nil
        }
    }
}

public extension APIClient {
    /// Opens `/stream` resuming after `since` and yields decoded items until the connection ends.
    func items(since: Int64?) async throws -> AsyncThrowingStream<StreamItem, Error> {
        let lines = try await stream(since: since)
        return AsyncThrowingStream { cont in
            let task = Task {
                var parser = SSEParser()
                do {
                    for try await line in lines {
                        if let f = parser.feed(line: line), let item = SSEDecoder.item(from: f) {
                            cont.yield(item)
                        }
                    }
                    cont.finish()
                } catch { cont.finish(throwing: error) }
            }
            cont.onTermination = { _ in task.cancel() }
        }
    }
}

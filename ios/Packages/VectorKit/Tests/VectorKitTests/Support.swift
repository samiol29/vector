import Foundation
@testable import VectorKit

/// A scripted server: routes by "METHOD /path". Records every request.
final class FakeTransport: HTTPTransport, @unchecked Sendable {
    struct Reply { var status = 200; var body = Data(); var headers: [String: String] = [:]; var error: APIError? }
    private let lock = NSLock()
    private var routes: [String: [Reply]] = [:]
    private(set) var requests: [URLRequest] = []
    var streamLines: [[String]] = [] // one entry per stream() call
    var streamError: APIError?
    var streamStatus = 200

    func on(_ key: String, _ replies: Reply...) {
        lock.withLock { routes[key] = replies }
    }

    func json(_ key: String, _ obj: String, _ status: Int = 200) {
        on(key, Reply(status: status, body: Data(obj.utf8)))
    }

    func count(_ key: String) -> Int {
        lock.withLock { requests.filter { key == "\($0.httpMethod ?? "GET") \($0.url?.path ?? "")" }.count }
    }

    func requests(for key: String) -> [URLRequest] {
        lock.withLock { requests.filter { key == "\($0.httpMethod ?? "GET") \($0.url?.path ?? "")" } }
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let key = "\(request.httpMethod ?? "GET") \(request.url?.path ?? "")"
        let reply: Reply = lock.withLock {
            requests.append(request)
            guard var list = routes[key], !list.isEmpty else { return Reply(status: 404) }
            let r = list.count > 1 ? list.removeFirst() : list[0]
            routes[key] = list
            return r
        }
        if let e = reply.error {
            throw e
        }
        return (reply.body, HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: nil, headerFields: reply.headers)!)
    }

    func lines(_ request: URLRequest) async throws -> (HTTPURLResponse, AsyncThrowingStream<String, Error>) {
        let batch: [String]? = lock.withLock {
            requests.append(request)
            return streamLines.isEmpty ? nil : streamLines.removeFirst()
        }
        if let e = streamError {
            throw e
        }
        let resp = HTTPURLResponse(url: request.url!, statusCode: streamStatus, httpVersion: nil, headerFields: nil)!
        let stream = AsyncThrowingStream<String, Error> { c in
            for l in batch ?? [] {
                c.yield(l)
            }
            if batch != nil {
                c.finish()
            } // an empty script keeps the stream open until cancelled
        }
        return (resp, stream)
    }
}

struct ImmediatePacing: Pacing { func sleep(_: Double) async {
    await Task.yield()
} }

let ep = try! Endpoint("https://mac.tail1234.ts.net")

func permissionJSON(id: String = "p1", state: String = "pending", offered: String = #"["deny","deny_interrupt","allow_once","allow_session_rule"]"#) -> String {
    """
    {"id":"\(id)","session_id":"s1","tool_name":"Bash","input_summary":{"command":"ls"},"input_hash":"sha256:\(String(repeating: "a", count: 64))",
     "offered":\(offered),"risk_flags":[],"state":"\(state)","hold_seconds":60,"requested_at":"2026-10-06T08:00:00.000Z","expires_at":"2026-10-06T08:01:00.000Z"}
    """
}

func healthJSON() -> String {
    """
    {"daemon":{"version":"t","started_at":"2026-10-06T08:00:00.000Z","uptime_s":1,"db":"ok","spool_pending":0},"mac":{"presence":"away","hid_idle_s":1,"on_ac":true},
     "tailscale":{"serve":"ok","funnel":false},"claude":{"hooks_installed":true,"hooks_missing":[],"parse_errors_24h":0,"unknown_events_24h":0},
     "sessions":{"live":0,"working":0,"awaiting_permission":0,"lost":0},
     "push":{"routes":{"apns":0,"foreground":1,"none":0},"apns":{"production":"not_configured","sandbox":"not_configured"},"alert_registrations":0,"failures_24h":0,"live_activity":{"state":"none"}}}
    """
}

func snapshotJSON(seq: Int64, pending: String = "[]") -> String {
    #"{"generated_at":"2026-10-06T08:00:00.000Z","last_seq":\#(seq),"sessions":[],"pending_permissions":\#(pending),"health":\#(healthJSON())}"#
}

func eventLine(_ seq: Int64, _ type: String = "session.started", session: String = "s1") -> [String] {
    // swiftlint:disable:next line_length
    let data = #"{"schema":"vector.event/1","seq":\#(seq),"id":"e\#(seq)","type":"\#(type)","severity":"info","occurred_at":"2026-10-06T08:00:00.000Z","received_at":"2026-10-06T08:00:00.000Z","source":{"kind":"hook","name":"x"},"data":{},"unknown_fields":[],"session_id":"\#(session)"}"#
    return ["id: \(seq)", "event: ev", "data: \(data)", ""]
}

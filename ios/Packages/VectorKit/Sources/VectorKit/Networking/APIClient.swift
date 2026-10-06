import Foundation

/// Supplies and renews the bearer token. The client asks for a fresh one after a 401.
public protocol TokenProvider: Sendable {
    func token() async throws -> String?
    func invalidate() async
}

/// A small authenticated JSON client for the Vector API (`/api/v1`).
public struct APIClient: Sendable {
    public let endpoint: Endpoint
    private let transport: any HTTPTransport
    private let tokens: (any TokenProvider)?

    public init(endpoint: Endpoint, transport: any HTTPTransport, tokens: (any TokenProvider)?) {
        self.endpoint = endpoint
        self.transport = transport
        self.tokens = tokens
    }

    public func request(_ method: String, _ path: String, query: [URLQueryItem] = [], body: (any Encodable)? = nil,
                        idempotencyKey: String? = nil, bearer: String? = nil, timeout: TimeInterval = 15) throws -> URLRequest {
        var r = URLRequest(url: endpoint.url(path, query: query), cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
        r.httpMethod = method
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body {
            r.httpBody = try VectorCoding.encoder.encode(AnyEncodable(body))
            r.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        if let idempotencyKey {
            r.setValue(idempotencyKey, forHTTPHeaderField: "Idempotency-Key")
        }
        if let bearer {
            r.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        }
        return r
    }

    /// Sends a request with the bearer token. A 401 means the server did nothing, so one renewed attempt is always safe.
    public func call<T: Decodable & Sendable>(_ method: String, _ path: String, query: [URLQueryItem] = [], body: (any Encodable)? = nil,
                                              idempotencyKey: String? = nil, authenticated: Bool = true, as _: T.Type = T.self) async throws -> T {
        var attempt = 0
        while true {
            let bearer = authenticated ? try await tokens?.token() : nil
            let req = try request(method, path, query: query, body: body, idempotencyKey: idempotencyKey, bearer: bearer)
            do {
                let (data, resp) = try await transport.send(req)
                try Self.check(resp, data)
                return try Self.decode(T.self, data)
            } catch APIError.unauthorized where authenticated && attempt == 0 && tokens != nil {
                attempt += 1
                await tokens?.invalidate()
            }
        }
    }

    public func stream(since: Int64?) async throws -> AsyncThrowingStream<String, Error> {
        var attempt = 0
        while true {
            let bearer = try await tokens?.token()
            var req = try request("GET", "/stream", bearer: bearer, timeout: 60)
            req.setValue("text/event-stream", forHTTPHeaderField: "Accept")
            if let since {
                req.setValue(String(since), forHTTPHeaderField: "Last-Event-ID")
            }
            let (resp, lines) = try await transport.lines(req)
            do {
                try Self.check(resp, Data())
                return lines
            } catch APIError.unauthorized where attempt == 0 && tokens != nil {
                attempt += 1
                await tokens?.invalidate()
            }
        }
    }

    static func decode<T: Decodable>(_: T.Type, _ data: Data) throws -> T {
        do { return try VectorCoding.decoder.decode(T.self, from: data) } catch { throw APIError.decoding }
    }

    static func check(_ resp: HTTPURLResponse, _ data: Data) throws {
        let code = resp.statusCode
        if (200 ..< 300).contains(code) {
            return
        }
        let body = (try? VectorCoding.decoder.decode(ErrorResponse.self, from: data))?.error
        let fallback = ErrorBody(code: .unrecognized("http_\(code)"), message: "HTTP \(code)")
        switch code {
        case 401: throw APIError.unauthorized
        case 403: throw APIError.forbidden(body?.message ?? "forbidden")
        case 404: throw APIError.notFound
        case 409: throw APIError.conflict(body ?? fallback)
        case 410: throw APIError.gone(body ?? fallback)
        case 429: throw APIError.rateLimited(retryAfter: resp.value(forHTTPHeaderField: "Retry-After").flatMap(TimeInterval.init))
        case 503: throw APIError.unavailable
        case 400 ..< 500: throw APIError.rejected(body ?? fallback)
        default: throw APIError.server(code)
        }
    }
}

struct AnyEncodable: Encodable {
    let wrapped: any Encodable
    init(_ w: any Encodable) {
        wrapped = w
    }

    func encode(to encoder: Encoder) throws {
        try wrapped.encode(to: encoder)
    }
}

import Foundation

/// The seam between Vector and `URLSession`, so networking is testable without a network.
public protocol HTTPTransport: Sendable {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
    /// Opens a long-lived response and yields its lines (blank lines included: they delimit SSE events).
    func lines(_ request: URLRequest) async throws -> (HTTPURLResponse, AsyncThrowingStream<String, Error>)
}

public struct URLSessionTransport: HTTPTransport {
    private let session: URLSession
    public static let maxBody = 4 << 20

    public init(configuration: URLSessionConfiguration? = nil) {
        let c = configuration ?? {
            let c = URLSessionConfiguration.ephemeral
            c.waitsForConnectivity = false
            c.timeoutIntervalForRequest = 20
            c.timeoutIntervalForResource = 40
            c.httpCookieStorage = nil
            c.urlCache = nil
            c.requestCachePolicy = .reloadIgnoringLocalCacheData
            c.tlsMinimumSupportedProtocolVersion = .TLSv12
            return c
        }()
        session = URLSession(configuration: c)
    }

    private static func check(_ request: URLRequest) throws {
        let secure = request.url?.scheme == "https"
        let loopback = Endpoint.allowsLoopbackHTTP && request.url?.scheme == "http" && Endpoint.isLoopback(request.url?.host ?? "")
        guard secure || loopback else { throw APIError.transport("only https endpoints are allowed") }
    }

    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        try Self.check(request)
        do {
            let (data, resp) = try await session.data(for: request)
            guard let http = resp as? HTTPURLResponse else { throw APIError.transport("not an HTTP response") }
            guard data.count <= Self.maxBody else { throw APIError.tooLarge }
            return (data, http)
        } catch let e as APIError {
            throw e
        } catch {
            throw Self.map(error)
        }
    }

    public func lines(_ request: URLRequest) async throws -> (HTTPURLResponse, AsyncThrowingStream<String, Error>) {
        try Self.check(request)
        var req = request
        req.timeoutInterval = 60
        do {
            let (bytes, resp) = try await session.bytes(for: req)
            guard let http = resp as? HTTPURLResponse else { throw APIError.transport("not an HTTP response") }
            let stream = AsyncThrowingStream<String, Error> { cont in
                let task = Task {
                    var line = [UInt8]()
                    do {
                        for try await b in bytes {
                            if b == 0x0A {
                                if line.last == 0x0D {
                                    line.removeLast()
                                }
                                cont.yield(String(decoding: line, as: UTF8.self))
                                line.removeAll(keepingCapacity: true)
                            } else {
                                line.append(b)
                                if line.count > 1 << 20 {
                                    throw APIError.tooLarge
                                }
                            }
                        }
                        cont.finish()
                    } catch {
                        cont.finish(throwing: error is APIError ? error : Self.map(error))
                    }
                }
                cont.onTermination = { _ in task.cancel() }
            }
            return (http, stream)
        } catch let e as APIError {
            throw e
        } catch {
            throw Self.map(error)
        }
    }

    static func map(_ error: Error) -> APIError {
        if error is CancellationError {
            return .cancelled
        }
        guard let e = error as? URLError else { return .transport(error.localizedDescription) }
        switch e.code {
        case .cancelled: return .cancelled
        case .notConnectedToInternet, .dataNotAllowed, .internationalRoamingOff: return .offline
        case .timedOut: return .timeout
        case .cannotFindHost, .cannotConnectToHost, .networkConnectionLost, .dnsLookupFailed, .resourceUnavailable: return .unreachable
        case .secureConnectionFailed, .serverCertificateUntrusted, .serverCertificateHasBadDate, .serverCertificateHasUnknownRoot,
             .serverCertificateNotYetValid, .clientCertificateRejected, .appTransportSecurityRequiresSecureConnection:
            return .transport("The connection to your Mac is not secure (\(e.code.rawValue)). Check that Tailscale HTTPS is set up.")
        default: return .transport(e.localizedDescription)
        }
    }
}

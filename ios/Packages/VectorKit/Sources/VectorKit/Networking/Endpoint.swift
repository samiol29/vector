import Foundation

/// The Mac's address as the user typed it, reduced to a validated `https://host[:port]` origin.
public struct Endpoint: Hashable, Sendable, Codable {
    public let origin: URL

    public enum Invalid: Error, Equatable, Sendable {
        case empty, notHTTPS, noHost, hasCredentials, extraComponents
    }

    public init(_ raw: String) throws {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty {
            throw Invalid.empty
        }
        if !s.contains("://") {
            s = "https://" + s
        }
        guard let c = URLComponents(string: s), let scheme = c.scheme?.lowercased() else { throw Invalid.noHost }
        guard let host = c.host, !host.isEmpty else { throw Invalid.noHost }
        guard scheme == "https" || (scheme == "http" && Self.allowsLoopbackHTTP && Self.isLoopback(host)) else { throw Invalid.notHTTPS }
        if c.user != nil || c.password != nil {
            throw Invalid.hasCredentials
        }
        if (!c.path.isEmpty && c.path != "/") || c.query != nil || c.fragment != nil {
            throw Invalid.extraComponents
        }
        var out = URLComponents()
        out.scheme = scheme
        out.host = host.lowercased()
        out.port = c.port
        guard let url = out.url else { throw Invalid.noHost }
        origin = url
    }

    /// Plain http to a loopback address exists only in iOS Simulator builds, where the end-to-end tests reach a daemon on the same Mac.
    /// It is a compile-time property: device and macOS builds can never accept it.
    public static var allowsLoopbackHTTP: Bool {
        #if targetEnvironment(simulator)
            true
        #else
            false
        #endif
    }

    public static func isLoopback(_ host: String) -> Bool {
        host == "127.0.0.1" || host == "localhost" || host == "::1"
    }

    public var host: String {
        origin.host ?? ""
    }

    /// `https://host/api/v1/<path>`; `path` is a fixed route chosen by the app, never user input.
    public func url(_ path: String, query: [URLQueryItem] = []) -> URL {
        var c = URLComponents(url: origin, resolvingAgainstBaseURL: false) ?? URLComponents()
        c.path = "/api/v1" + path
        c.queryItems = query.isEmpty ? nil : query
        return c.url ?? origin
    }
}

import Foundation

/// The URLs the app accepts (widgets, notifications, App Intents, QR). Anything else is ignored: no arbitrary host, path or scheme
/// reaches navigation, and pairing links only ever prefill the form (they never pair by themselves).
public enum DeepLink: Equatable, Sendable {
    case inbox
    case sessions
    case health
    case permission(id: String)
    case pair(endpoint: Endpoint, code: String)

    static func validID(_ s: String) -> Bool {
        s.count == 26 && s.allSatisfy { $0.isASCII && ($0.isUppercase || $0.isNumber) }
    }

    public init?(_ url: URL) {
        guard url.scheme == "vector", url.user == nil, url.password == nil, url.fragment == nil else { return nil }
        let host = url.host(percentEncoded: false) ?? ""
        let path = url.pathComponents.filter { $0 != "/" }
        switch (host, path.count) {
        case ("inbox", 0): self = .inbox
        case ("sessions", 0): self = .sessions
        case ("health", 0): self = .health
        case ("permissions", 1):
            guard Self.validID(path[0]) else { return nil }
            self = .permission(id: path[0])
        case ("pair", 0):
            guard let p = PairingPayload(url) else { return nil }
            self = .pair(endpoint: p.endpoint, code: p.code)
        default: return nil
        }
    }

    public var url: URL {
        switch self {
        case .inbox: URL(string: "vector://inbox")!
        case .sessions: URL(string: "vector://sessions")!
        case .health: URL(string: "vector://health")!
        case let .permission(id): URL(string: "vector://permissions/\(id)")!
        case let .pair(e, c): PairingPayload(endpoint: e, code: c).url
        }
    }
}

/// `vector://pair?u=<https address>&c=<10-character code>`: the whole QR payload. It carries the address and the one-time code only.
public struct PairingPayload: Equatable, Sendable {
    public let endpoint: Endpoint
    public let code: String

    public init(endpoint: Endpoint, code: String) {
        self.endpoint = endpoint; self.code = code
    }

    /// Strict: scheme, host, exactly the two parameters once each, https address, Crockford code. Anything else is rejected.
    public init?(_ url: URL) {
        guard url.scheme == "vector", url.host(percentEncoded: false) == "pair", url.absoluteString.count <= 300,
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems, items.count == 2 else { return nil }
        let names = Set(items.map(\.name))
        guard names == ["u", "c"], let u = items.first(where: { $0.name == "u" })?.value, let c = items.first(where: { $0.name == "c" })?.value,
              let endpoint = try? Endpoint(u), u.lowercased().hasPrefix("https://") else { return nil }
        let code = c.uppercased()
        guard code.count == 10, code.allSatisfy({ "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains($0) }) else { return nil }
        self.endpoint = endpoint
        self.code = code
    }

    public init?(string: String) {
        guard let url = URL(string: string.trimmingCharacters(in: .whitespacesAndNewlines)) else { return nil }
        self.init(url)
    }

    public var url: URL {
        var c = URLComponents()
        c.scheme = "vector"
        c.host = "pair"
        c.queryItems = [URLQueryItem(name: "u", value: endpoint.origin.absoluteString), URLQueryItem(name: "c", value: code)]
        return c.url!
    }
}

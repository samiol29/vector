import Foundation

public enum APIError: Error, Equatable, Sendable {
    case offline // no network at all
    case unreachable // the Mac, Tailscale or the tunnel cannot be reached
    case timeout
    case transport(String) // TLS / certificate / other transport failure
    case unauthorized // 401: token missing, expired or revoked
    case forbidden(String) // 403: owner check or missing scope
    case notFound
    case conflict(ErrorBody) // 409: the request was already resolved; `current` has the truth
    case gone(ErrorBody) // 410: challenge or request expired
    case rejected(ErrorBody) // 422 and other 4xx: the server refused the content
    case rateLimited(retryAfter: TimeInterval?)
    case unavailable // 503
    case server(Int)
    case decoding
    case tooLarge
    case cancelled

    /// Failures a retry of the same request could cure.
    public var isTransient: Bool {
        switch self {
        case .offline, .unreachable, .timeout, .unavailable, .server, .rateLimited: true
        default: false
        }
    }
}

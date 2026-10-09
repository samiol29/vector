import Foundation

/// What this phone can do under its current provisioning, reported to the daemon (`PUT /push/capabilities`) and shown in Settings.
public struct DeviceCapabilities: Equatable, Sendable {
    public var notificationsAuthorized = false
    public var timeSensitiveAllowed = false
    public var activitiesEnabled = false
    public var frequentPushesEnabled = false
    public var apnsRegistered = false
    public var remoteActivityAvailable = false
    public static let none = DeviceCapabilities()
    public init(notificationsAuthorized: Bool = false, timeSensitiveAllowed: Bool = false, activitiesEnabled: Bool = false, frequentPushesEnabled: Bool = false,
                apnsRegistered: Bool = false, remoteActivityAvailable: Bool = false) {
        self.notificationsAuthorized = notificationsAuthorized; self.timeSensitiveAllowed = timeSensitiveAllowed; self.activitiesEnabled = activitiesEnabled
        self.frequentPushesEnabled = frequentPushesEnabled; self.apnsRegistered = apnsRegistered; self.remoteActivityAvailable = remoteActivityAvailable
    }
}

/// How a capability stands: works locally, works remotely when entitled, or is not available with this provisioning profile.
public enum CapabilityStatus: Equatable, Sendable {
    case available, localOnly, unsupportedByProfile
}

public extension DeviceCapabilities {
    var liveActivity: CapabilityStatus {
        activitiesEnabled ? (remoteActivityAvailable ? .available : .localOnly) : .unsupportedByProfile
    }

    var alerts: CapabilityStatus {
        notificationsAuthorized ? (apnsRegistered ? .available : .localOnly) : .unsupportedByProfile
    }

    var remotePush: CapabilityStatus {
        apnsRegistered ? .available : .unsupportedByProfile
    }

    var timeSensitive: CapabilityStatus {
        timeSensitiveAllowed ? .available : .unsupportedByProfile
    }
}

/// The calm, user-facing wording for a connection state ("Vector is reconnecting", never a transport error).
public struct ConnectionPresentation: Equatable, Sendable {
    public enum Severity: Equatable, Sendable { case none, info, warning, error }
    public var text: String
    public var severity: Severity

    public static func make(_ s: ConnectionState, attempts: Int = 0) -> ConnectionPresentation? {
        switch s {
        case .live, .unpaired: return nil
        case .connecting: return .init(text: attempts > 0 ? "Vector is reconnecting…" : "Connecting to your Mac…", severity: .info)
        case .stale: return .init(text: "No heartbeat from your Mac. It may be asleep.", severity: .warning)
        case .authRequired: return .init(text: "This iPhone needs to be paired again.", severity: .error)
        case let .offline(r):
            switch r {
            case .noNetwork: return .init(text: "No network. Showing the last known state.", severity: .warning)
            case .macUnreachable: return .init(text: "Vector is reconnecting. Check Tailscale on both devices.", severity: .warning)
            case .daemonUnavailable: return .init(text: "The Vector daemon is unavailable. Retrying.", severity: .warning)
            case .secureConnection: return .init(text: "Secure connection to your Mac failed.", severity: .error)
            case .server: return .init(text: "Your Mac reported a problem. Retrying.", severity: .warning)
            case let .rateLimited(r):
                let when = r.map { " in \(Int($0.rounded(.up)))s" } ?? " shortly"
                return .init(text: "Too many requests. Vector will retry\(when).", severity: .info)
            }
        }
    }
}

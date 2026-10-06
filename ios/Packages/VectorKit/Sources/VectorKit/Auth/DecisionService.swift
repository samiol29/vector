import Foundation

/// What happened to a decision. Races are normal states, not errors (the native prompt or another device may answer first).
public enum DecisionOutcome: Equatable, Sendable {
    case delivered(Permission) // the daemon accepted it and forwarded it to Claude Code (not "allowed": see api.md §4.1)
    case lostRace(Permission?) // 409: already resolved; carries the authoritative state when the server sent it
    case expired(Permission?) // 410 or the request is no longer pending
    case needsRekey // the approval key is revoked or unusable
    case clockSkew // device clock differs from the Mac's by more than two minutes
    case inputChanged // the request changed after it was shown
    case rejected(String)
}

public struct DecisionService: Sendable {
    public let auth: SessionAuth
    public let now: @Sendable () -> Date
    public let makeKey: @Sendable () -> String

    public init(auth: SessionAuth, now: @escaping @Sendable () -> Date = { Date() }, makeKey: @escaping @Sendable () -> String = { UUID().uuidString }) {
        self.auth = auth
        self.now = now
        self.makeKey = makeKey
    }

    public static func needsApprovalKey(_ kind: DecisionKind) -> Bool {
        switch kind {
        case .allowOnce, .allowSessionRule, .allowAcceptEdits: true
        default: false
        }
    }

    /// Decides by id (notification actions, where only the id is known): the current request is fetched first.
    public func decide(id: String, kind: DecisionKind, note: String? = nil) async throws -> DecisionOutcome {
        let api = try await auth.client()
        do {
            let d: PermissionDetail = try await api.call("GET", "/permissions/\(id)")
            return try await decide(d.permission, kind: kind, note: note)
        } catch APIError.notFound { return .expired(nil) }
    }

    /// Fetches a fresh single-use challenge, signs the statement (device key for deny, Face ID approval key for allow) and posts it.
    /// Face ID cancellation or failure throws `SigningError` *before* anything is sent.
    public func decide(_ permission: Permission, kind: DecisionKind, note: String? = nil) async throws -> DecisionOutcome {
        guard permission.offered.contains(kind) else { return .rejected("This decision is not offered for this request.") }
        if let n = note, n.count > 200 {
            return .rejected("Notes are limited to 200 characters.")
        }
        let api = try await auth.client()
        let id = permission.id
        let detail: PermissionDetail
        do { detail = try await api.call("GET", "/permissions/\(id)") } catch APIError.notFound { return .expired(nil) }
        guard detail.permission.state == .pending else { return .expired(detail.permission) }
        guard let challenge = detail.challenge else { return .rejected("The Mac did not issue a challenge (is the approve scope granted?).") }

        let purpose: KeyPurpose = Self.needsApprovalKey(kind) ? .approval : .device
        let signer: any KeySigner
        do { signer = purpose == .approval ? try await auth.approvalSigner() : try await auth.deviceKeySigner() } catch { return .needsRekey }
        let issued = Int64(now().timeIntervalSince1970)
        let statement = try await Statements.decision(deviceID: auth.current?.deviceID ?? "", key: purpose, requestID: id, kind: kind,
                                                      inputHash: detail.permission.inputHash, note: note, challenge: challenge.challenge, issuedAt: issued)
        let sig: Data
        do { sig = try await signer.sign(statement) } catch SigningError.keyInvalidated { return .needsRekey }
        let body = DecisionRequest(statement: Base64URL.encode(statement), signature: sig.base64, note: note)
        do {
            let r: DecisionResult = try await api.call("POST", "/permissions/\(id)/decision", body: body, idempotencyKey: makeKey())
            return .delivered(r.permission)
        } catch let e as APIError {
            switch e {
            case let .conflict(b): return .lostRace(Self.permission(from: b))
            case let .gone(b): return .expired(Self.permission(from: b))
            case let .rejected(b):
                switch b.code {
                case .wrongKey, .badSignature: return .needsRekey
                case .clock: return .clockSkew
                case .inputChanged: return .inputChanged
                default: return .rejected(b.message)
                }
            default: throw e
            }
        }
    }

    static func permission(from b: ErrorBody) -> Permission? {
        guard let cur = b.current, let data = try? VectorCoding.encoder.encode(cur) else { return nil }
        return try? VectorCoding.decoder.decode(Permission.self, from: data)
    }
}

import Foundation

public enum PairingError: Error, Equatable, Sendable {
    case invalidEndpoint(Endpoint.Invalid)
    case badCode // wrong, expired or already used (the server does not say which)
    case secureEnclaveRequired
    case api(APIError)
    case storage
}

public struct DeviceInfo: Sendable {
    public var name: String, model: String, osVersion: String, appVersion: String
    public init(name: String, model: String, osVersion: String, appVersion: String) {
        self.name = name; self.model = model; self.osVersion = osVersion; self.appVersion = appVersion
    }
}

/// Owns the paired identity: pairing, silent session tokens (device key, no Face ID), re-keying and unpairing.
/// Tokens live 15 minutes with no refresh token; a new one is obtained by signing a fresh server challenge.
public actor SessionAuth: TokenProvider {
    private let storage: any SecretStorage
    private let keys: any KeyFactory
    private let transport: any HTTPTransport
    private let clock: @Sendable () -> Date
    private var pairing: StoredPairing?
    private var deviceSigner: (any KeySigner)?
    private var cached: (token: String, expires: Date)?
    private var inflight: Task<String, Error>?

    public init(storage: any SecretStorage, keys: any KeyFactory, transport: any HTTPTransport, clock: @escaping @Sendable () -> Date = { Date() }) {
        self.storage = storage
        self.keys = keys
        self.transport = transport
        self.clock = clock
        if let b = try? storage.get(StoreKey.pairing), let p = try? JSONDecoder().decode(StoredPairing.self, from: b) {
            pairing = p
        }
    }

    public var current: StoredPairing? {
        pairing
    }

    public var isPaired: Bool {
        pairing != nil
    }

    // MARK: pairing

    public func pair(endpoint raw: String, code rawCode: String, device: DeviceInfo) async throws -> StoredPairing {
        let endpoint: Endpoint
        do { endpoint = try Endpoint(raw) } catch let e as Endpoint.Invalid { throw PairingError.invalidEndpoint(e) }
        let code = rawCode.uppercased().filter { !"- ".contains($0) }
        guard code.count == 10 else { throw PairingError.badCode }
        guard keys.hardwareBacked else { throw PairingError.secureEnclaveRequired }

        let dev: (signer: any KeySigner, blob: Data), app: (signer: any KeySigner, blob: Data)
        do { dev = try keys.generate(.device); app = try keys.generate(.approval) } catch { throw PairingError.secureEnclaveRequired }
        let msg = Statements.pairing(code: code, devicePub: dev.signer.publicKeyX963, approvalPub: app.signer.publicKeyX963)
        let req: PairRequest
        do {
            req = try await PairRequest(code: code, deviceName: device.name, model: device.model, osVersion: device.osVersion, appVersion: device.appVersion,
                                        deviceKey: KeyRegistration(publicKey: dev.signer.publicKeyX963.base64, accessControl: KeyRole.device.accessControl),
                                        approvalKey: KeyRegistration(publicKey: app.signer.publicKeyX963.base64, accessControl: KeyRole.approval.accessControl),
                                        proofs: PairProofs(deviceSig: dev.signer.sign(msg).base64, approvalSig: app.signer.sign(msg).base64))
        } catch { throw PairingError.secureEnclaveRequired } // the approval key demands Face ID: proving possession is part of pairing

        let api = APIClient(endpoint: endpoint, transport: transport, tokens: nil)
        let resp: PairResponse
        do { resp = try await api.call("POST", "/auth/pair", body: req, authenticated: false) } catch let e as APIError {
            switch e {
            case .gone, .rejected: throw PairingError.badCode
            default: throw PairingError.api(e)
            }
        }
        let p = StoredPairing(endpoint: endpoint, deviceID: resp.deviceID, scopes: resp.scopes, pairedAt: clock())
        do {
            try storage.set(dev.blob, for: StoreKey.deviceBlob)
            try storage.set(app.blob, for: StoreKey.approvalBlob)
            try storage.set(Data(resp.pushKey.utf8), for: StoreKey.pushKey)
            try storage.set(JSONEncoder().encode(p), for: StoreKey.pairing)
        } catch { throw PairingError.storage }
        pairing = p
        deviceSigner = dev.signer
        cached = nil
        return p
    }

    // MARK: tokens

    public func token() async throws -> String? {
        guard pairing != nil else { return nil }
        if let c = cached, c.expires.timeIntervalSince(clock()) > 60 {
            return c.token
        }
        if let t = inflight {
            return try await t.value
        }
        let t = Task { try await self.renew() }
        inflight = t
        defer { inflight = nil }
        return try await t.value
    }

    public func invalidate() {
        cached = nil
    }

    private func signer() throws -> any KeySigner {
        if let s = deviceSigner {
            return s
        }
        guard let blob = try storage.get(StoreKey.deviceBlob) else { throw SigningError.keyInvalidated }
        let s = try keys.load(.device, blob: blob)
        deviceSigner = s
        return s
    }

    private func renew() async throws -> String {
        guard let p = pairing else { throw APIError.unauthorized }
        let api = APIClient(endpoint: p.endpoint, transport: transport, tokens: nil)
        let ch: Challenge = try await api.call("POST", "/auth/challenge", body: ChallengeRequest(deviceID: p.deviceID, purpose: .session), authenticated: false)
        let issued = Int64(clock().timeIntervalSince1970)
        let sig = try await signer().sign(Statements.session(deviceID: p.deviceID, challenge: ch.challenge, issuedAt: issued))
        let resp: SessionResponse = try await api.call(
            "POST",
            "/auth/session",
            body: SessionRequest(deviceID: p.deviceID, challenge: ch.challenge, issuedAt: issued, signature: sig.base64),
            authenticated: false
        )
        cached = (resp.accessToken, resp.expiresAt.date)
        return resp.accessToken
    }

    /// The device was revoked or its key is gone: everything local is deleted and the app returns to the pairing screen.
    public func unpair() {
        for k in [StoreKey.pairing, StoreKey.deviceBlob, StoreKey.approvalBlob, StoreKey.pushKey, StoreKey.token] {
            try? storage.delete(k)
        }
        pairing = nil
        deviceSigner = nil
        cached = nil
    }

    // MARK: approval key

    public func approvalSigner() throws -> any KeySigner {
        guard let blob = try storage.get(StoreKey.approvalBlob) else { throw SigningError.keyInvalidated }
        return try keys.load(.approval, blob: blob)
    }

    public func deviceKeySigner() throws -> any KeySigner {
        try signer()
    }

    /// Replaces the approval key after Face ID/biometry changed. `code` comes from `vector rekey <device-id>` on the Mac.
    public func rekey(code rawCode: String) async throws {
        guard let p = pairing else { throw APIError.unauthorized }
        let code = rawCode.uppercased().filter { !"- ".contains($0) }
        guard code.count == 10 else { throw PairingError.badCode }
        let fresh = try keys.generate(.approval)
        let sig = try await fresh.signer.sign(Statements.rekey(code: code, approvalPub: fresh.signer.publicKeyX963))
        let api = APIClient(endpoint: p.endpoint, transport: transport, tokens: self)
        let req = RekeyRequest(
            code: code,
            approvalKey: KeyRegistration(publicKey: fresh.signer.publicKeyX963.base64, accessControl: KeyRole.approval.accessControl),
            proof: sig.base64
        )
        do { let _: Ack = try await api.call("POST", "/auth/rekey-approval", body: req) } catch let e as APIError {
            if case .gone = e {
                throw PairingError.badCode
            }
            if case .rejected = e {
                throw PairingError.badCode
            }
            throw PairingError.api(e)
        }
        try storage.set(fresh.blob, for: StoreKey.approvalBlob)
    }

    public func client() throws -> APIClient {
        guard let p = pairing else { throw APIError.unauthorized }
        return APIClient(endpoint: p.endpoint, transport: transport, tokens: self)
    }
}

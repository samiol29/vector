import Foundation
import Observation
import SwiftUI
import UIKit
import VectorKit

enum PairingPhase: Equatable {
    case idle, working
    case failed(String)
}

/// Composition root for the app. Holds the auth actor, the store and the services; the views only read state and call intents.
@MainActor @Observable
final class AppModel {
    let auth: SessionAuth
    let store: AppStore
    let decisions: DecisionService
    let notifier: Notifier
    let keychain: KeychainStorage
    let appGroup = AppGroupStore(groupID: Configuration.appGroup)
    let sink: SurfaceSink
    var capabilities = DeviceCapabilities.none
    var remotePushInProfile = false

    var pairing: PairingPhase = .idle
    var isPaired = false
    var deviceID: String?
    var endpointHost: String?
    var notificationsAuthorized = false

    init() {
        let keychain = KeychainStorage(service: "dev.vector.app", accessGroup: nil)
        self.keychain = keychain
        let transport = URLSessionTransport()
        #if targetEnvironment(simulator)
            auth = SessionAuth(storage: keychain, keys: SimulatorKeyFactory(), transport: transport) // the Simulator has no Secure Enclave
        #else
            auth = SessionAuth(storage: keychain, keys: SecureEnclaveKeyFactory(), transport: transport)
        #endif
        let notifier = Notifier()
        self.notifier = notifier
        let sink = SurfaceSink(macName: "Mac")
        self.sink = sink
        store = AppStore(auth: auth, alerts: notifier, capabilities: { await DeviceCapabilitiesProvider.current() },
                         surface: { snap, daemon, mode in await sink.handle(snap, daemon: daemon, mode: mode) })
        decisions = DecisionService(auth: auth)
        notifier.handler = { [weak self] id, kind in await self?.actOnNotification(id: id, kind: kind) }
        notifier.onOpenLink = { url in Task { @MainActor in Router.shared.open(url) } }
        notifier.onOpenPermission = { id in Task { @MainActor in Router.shared.route(.permission(id: id)) } }
    }

    func bootstrap() async {
        if let p = await auth.current {
            isPaired = true; deviceID = p.deviceID; endpointHost = p.endpoint.host
        }
        notificationsAuthorized = await notifier.refreshAuthorization()
        await refreshCapabilities()
        if isPaired {
            await store.start()
        }
    }

    func refreshCapabilities() async {
        capabilities = await DeviceCapabilitiesProvider.current()
        remotePushInProfile = ProvisioningProfile.load().allowsRemotePush
    }

    func requestNotifications() async {
        notificationsAuthorized = await notifier.requestAuthorization()
    }

    // MARK: pairing

    func pair(endpoint: String, code: String) async {
        pairing = .working
        let d = UIDevice.current
        let info = DeviceInfo(name: d.name, model: Self.modelIdentifier(), osVersion: d.systemVersion, appVersion: Configuration.appVersion)
        do {
            let p = try await auth.pair(endpoint: endpoint, code: code, device: info)
            isPaired = true; deviceID = p.deviceID; endpointHost = p.endpoint.host
            pairing = .idle
            await store.didPair()
            if !notificationsAuthorized {
                await requestNotifications()
            }
        } catch let e as PairingError {
            pairing = .failed(Self.describe(e))
        } catch {
            pairing =
                .failed(error is SigningError ? "Face ID did not confirm. Pairing needs it once to prove your approval key." :
                    "Pairing failed: \(error.localizedDescription)")
        }
    }

    func unpair() async {
        await auth.unpair()
        await store.didUnpair()
        await sink.endAll()
        isPaired = false; deviceID = nil; endpointHost = nil
    }

    /// Called when the server says this device is revoked or its key is gone.
    func handleAuthRequired() async {
        await unpair()
    }

    static func describe(_ e: PairingError) -> String {
        switch e {
        case .invalidEndpoint(.notHTTPS): "Use the https:// address of your Mac (from `vector pair`)."
        case .invalidEndpoint: "That address does not look right. Use the https address that `vector pair` printed."
        case .badCode: "The code was not accepted. It may be wrong, expired (5 minutes) or already used. Run `vector pair` again."
        case .secureEnclaveRequired: "This iPhone could not create hardware-protected keys, or Face ID was not confirmed."
        case .storage: "The keys could not be saved in the Keychain."
        case let .api(a): describe(a)
        }
    }

    static func describe(_ e: APIError) -> String {
        switch e {
        case .offline: "No network connection."
        case .unreachable: "Your Mac cannot be reached. Is Tailscale connected on both devices and the Mac awake?"
        case .timeout: "Your Mac did not answer in time."
        case let .transport(m): m
        case .unauthorized: "This iPhone is not authorised (any more). Pair again."
        case let .forbidden(m): "Refused by the Mac: \(m)"
        case .notFound: "The Mac does not know that address. Check the Vector daemon and `tailscale serve`."
        case .rateLimited: "Too many attempts. Wait a minute."
        case .unavailable: "The Vector daemon is up but its storage is unavailable."
        case let .server(c): "The Mac answered with an error (\(c))."
        case .conflict, .gone, .rejected, .decoding, .tooLarge: "The Mac sent an unexpected answer."
        case .cancelled: "Cancelled."
        }
    }

    static func modelIdentifier() -> String {
        var s = utsname()
        uname(&s)
        return withUnsafePointer(to: &s.machine) { $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) } }
    }

    // MARK: decisions

    /// Notification actions: Deny / Deny + interrupt sign with the device key (no Face ID), exactly like the in-app buttons.
    func actOnNotification(id: String, kind: DecisionKind) async {
        guard !(kind == .allowOnce) else { return }
        _ = try? await decisions.decide(id: id, kind: kind)
        await store.refreshNow()
    }

    // MARK: lifecycle

    private var graceTask: UIBackgroundTaskIdentifier = .invalid

    func scenePhaseChanged(_ phase: ScenePhase) async {
        switch phase {
        case .active:
            endGrace()
            notificationsAuthorized = await notifier.refreshAuthorization()
            await refreshCapabilities()
            if isPaired {
                await store.foreground()
            }
        case .background:
            // keep the stream for the short grace iOS gives, so a request that arrives right after leaving the app still alerts
            graceTask = UIApplication.shared.beginBackgroundTask(withName: "vector.stream.grace") { [weak self] in
                Task { @MainActor in self?.store.stop(); self?.endGrace() }
            }
        default: break
        }
    }

    private func endGrace() {
        if graceTask != .invalid {
            UIApplication.shared.endBackgroundTask(graceTask); graceTask = .invalid
        }
    }
}

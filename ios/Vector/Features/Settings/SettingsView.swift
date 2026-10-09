import LocalAuthentication
import SwiftUI
import VectorKit

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(AppStore.self) private var store
    @State private var showRekey = false
    @State private var rekeyCode = ""
    @State private var rekeyMessage: String?
    @State private var confirmUnpair = false
    @State private var groupOK: Bool?
    @State private var seAvailable = SecureEnclaveKeyFactory().hardwareBacked

    var body: some View {
        NavigationStack {
            Form {
                thisPhone
                security
                notifications
                capabilitiesSection
                diagnostics
                unpair
            }
            .navigationTitle("Settings")
            .alert("Re-key approval key", isPresented: $showRekey) {
                TextField("Code", text: $rekeyCode).textInputAutocapitalization(.characters)
                Button("Re-key") { Task { await rekey() } }
                Button("Cancel", role: .cancel) {}
            } message: { Text("Enter the code from `vector rekey`. Face ID confirms the new key.") }
            .alert(rekeyMessage ?? "", isPresented: Binding(get: { rekeyMessage != nil }, set: {
                if !$0 {
                    rekeyMessage = nil
                }
            })) { Button("OK") {} }
            .confirmationDialog("Unpair this iPhone?", isPresented: $confirmUnpair, titleVisibility: .visible) {
                Button("Unpair", role: .destructive) { Task { await model.unpair() } }
            }
        }
    }

    private var thisPhone: some View {
        Section("This iPhone") {
            LabeledContent("Paired with", value: model.endpointHost ?? "–")
            LabeledContent("Device id", value: model.deviceID ?? "–").font(.footnote)
            LabeledContent("Scopes", value: store.scopes.map(\.rawValue).joined(separator: ", "))
            LabeledContent("Connection", value: Self.text(store.connection))
            LabeledContent("Event cursor", value: String(store.lastSeq))
        }
    }

    private var security: some View {
        Section {
            LabeledContent("Secure Enclave", value: seAvailable ? "Available" : "Missing")
            LabeledContent("Face ID", value: Self.biometry())
            Button("Re-key approval key") { showRekey = true }
        } header: { Text("Security") } footer: {
            Text("Use this after Face ID or Touch ID changed on this iPhone. Get the code with `vector rekey <device-id>` on your Mac.")
        }
    }

    private var notifications: some View {
        Section {
            LabeledContent("Local notifications", value: model.notificationsAuthorized ? "On" : "Off")
            if !model.notificationsAuthorized {
                Button("Allow notifications") { Task { await model.requestNotifications() } }
            }
        } header: { Text("Notifications") } footer: {
            Text(
                "Alerts appear while Vector is open or just after you leave it. Remote push and Live Activities need a paid Apple Developer account and are not available with a free Personal Team."
            )
        }
    }

    private var capabilitiesSection: some View {
        Section {
            CapabilityRow(title: "Alerts", status: model.capabilities.alerts, local: "Local notifications", missing: "Notifications are off")
            CapabilityRow(
                title: "Live Activity",
                status: model.capabilities.liveActivity,
                local: "Local activity while Vector runs",
                missing: "Live Activities are off"
            )
            CapabilityRow(
                title: "Remote push (APNs)",
                status: model.capabilities.remotePush,
                local: "",
                missing: model.remotePushInProfile ? "Not enabled in this build" : "Not in this provisioning profile"
            )
            CapabilityRow(title: "Time Sensitive alerts", status: model.capabilities.timeSensitive, local: "", missing: "Not in this provisioning profile")
        } header: { Text("Capabilities") } footer: {
            Text(
                // swiftlint:disable:next line_length
                "A free Apple Personal Team has no remote push, no remote Live Activity updates and no Time Sensitive alerts. Vector works fully without them; closed-app alerts come from Claude Code's own Remote Control push."
            )
        }
    }

    private var diagnostics: some View {
        Section("Diagnostics") {
            Button("Test App Group") { groupOK = model.appGroup.selfTest() }
            if let g = groupOK {
                GroupResult(ok: g)
            }
            LabeledContent("Version", value: Configuration.appVersion)
        }
    }

    private var unpair: some View {
        Section {
            Button("Unpair this iPhone", role: .destructive) { confirmUnpair = true }
        } footer: { Text("Deletes the keys from this iPhone. To revoke the device on the Mac use `vector revoke <device-id>`.") }
    }

    private func rekey() async {
        do {
            try await model.auth.rekey(code: rekeyCode)
            rekeyMessage = "The approval key was replaced."
            rekeyCode = ""
        } catch PairingError.badCode {
            rekeyMessage = "That code was not accepted. It may be expired or used."
        } catch {
            rekeyMessage = "Re-keying failed. Face ID must confirm the new key."
        }
    }

    static func biometry() -> String {
        let c = LAContext()
        var e: NSError?
        guard c.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &e) else { return "Unavailable" }
        return c.biometryType == .faceID ? "Face ID" : c.biometryType == .touchID ? "Touch ID" : "None"
    }

    static func text(_ s: ConnectionState) -> String {
        switch s {
        case .unpaired: "Not paired"
        case .connecting: "Connecting"
        case .live: "Live"
        case .stale: "Stale"
        case .authRequired: "Pair again"
        case .offline: "Offline"
        }
    }
}

struct GroupResult: View {
    let ok: Bool
    var body: some View {
        let text: String = ok ? "App Group container works" : "App Group unavailable"
        let icon: String = ok ? "checkmark.circle" : "xmark.circle"
        let color: Color = ok ? .green : .red
        Label(text, systemImage: icon).foregroundStyle(color)
    }
}

struct CapabilityRow: View {
    let title: String
    let status: CapabilityStatus
    let local: String
    let missing: String

    var body: some View {
        LabeledContent(title) {
            switch status {
            case .available: Text("Available").foregroundStyle(.green)
            case .localOnly: Text(local).foregroundStyle(.secondary)
            case .unsupportedByProfile: Text(missing).foregroundStyle(.secondary)
            }
        }
    }
}

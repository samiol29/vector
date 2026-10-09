import SwiftUI
import VectorKit

struct PairingView: View {
    @Environment(AppModel.self) private var model
    @State private var endpoint = ""
    @State private var code = ""
    @State private var scanning = false
    @State private var scanNote: String?
    @FocusState private var focus: Field?
    private let router = Router.shared
    enum Field { case endpoint, code }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text("On your Mac, run `vector pair`. It shows a QR code, a one-time code and your Mac's address.")
                        .font(.callout).foregroundStyle(.secondary)
                    Button { scanNote = nil; scanning = true } label: { Label("Scan QR code", systemImage: "qrcode.viewfinder") }
                    if let n = scanNote {
                        Text(n).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                Section("Your Mac") {
                    TextField("https://your-mac.tailnet.ts.net", text: $endpoint)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL).textContentType(.URL)
                        .focused($focus, equals: .endpoint)
                        .accessibilityIdentifier("pair.endpoint")
                }
                Section("Pairing code") {
                    TextField("XXXXX-XXXXX", text: $code)
                        .textInputAutocapitalization(.characters).autocorrectionDisabled()
                        .font(.title3.monospaced())
                        .focused($focus, equals: .code)
                        .accessibilityIdentifier("pair.code")
                }
                Section {
                    Button {
                        focus = nil
                        Task { await model.pair(endpoint: endpoint, code: code) }
                    } label: {
                        HStack {
                            Spacer(); if model.pairing == .working {
                                ProgressView()
                            } else {
                                Text("Pair this iPhone").bold()
                            }; Spacer()
                        }
                    }
                    .accessibilityIdentifier("pair.submit")
                    .disabled(endpoint.isEmpty || code.filter { $0.isLetter || $0.isNumber }.count != 10 || model.pairing == .working)
                } footer: {
                    if case let .failed(m) = model.pairing {
                        Text(m).foregroundStyle(.red)
                    } else {
                        Text(
                            // swiftlint:disable:next line_length
                            "Face ID is asked once, to prove this iPhone holds its approval key. Keys are created in the Secure Enclave and never leave it. The QR code holds only your Mac's address and the one-time code."
                        )
                        .font(.footnote)
                    }
                }
            }
            .navigationTitle("Pair with your Mac")
            .sheet(isPresented: $scanning) {
                NavigationStack {
                    QRScannerView(onPayload: { apply($0); scanning = false }, onUnavailable: { scanNote = $0; scanning = false })
                        .ignoresSafeArea()
                        .navigationTitle("Scan pairing code").navigationBarTitleDisplayMode(.inline)
                        .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { scanning = false } } }
                }
            }
            .onChange(of: router.pairingPrefill) { takePrefill() }
            .task {
                if let p = router.pairingPrefill {
                    apply(p); router.pairingPrefill = nil
                }
            }
        }
    }

    private func takePrefill() {
        guard let p = router.pairingPrefill else { return }
        apply(p)
        router.pairingPrefill = nil
    }

    private func apply(_ p: PairingPayload) {
        endpoint = p.endpoint.origin.absoluteString
        code = p.code
        scanNote = "Scanned. Check the address, then tap Pair."
    }
}

import SwiftUI

struct PairingView: View {
    @Environment(AppModel.self) private var model
    @State private var endpoint = ""
    @State private var code = ""
    @FocusState private var focus: Field?
    enum Field { case endpoint, code }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text("On your Mac, run `vector pair`. It prints a one-time code and your Mac's address.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                Section("Your Mac") {
                    TextField("https://your-mac.tailnet.ts.net", text: $endpoint)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL).textContentType(.URL)
                        .focused($focus, equals: .endpoint)
                }
                Section("Pairing code") {
                    TextField("XXXXX-XXXXX", text: $code)
                        .textInputAutocapitalization(.characters).autocorrectionDisabled()
                        .font(.system(.title3, design: .monospaced))
                        .focused($focus, equals: .code)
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
                    .disabled(endpoint.isEmpty || code.filter { $0.isLetter || $0.isNumber }.count != 10 || model.pairing == .working)
                } footer: {
                    if case let .failed(m) = model.pairing {
                        Text(m).foregroundStyle(.red)
                    } else {
                        Text("Face ID is asked once, to prove this iPhone holds its approval key. Keys are created in the Secure Enclave and never leave it.")
                    }
                }
            }
            .navigationTitle("Pair with your Mac")
        }
    }
}

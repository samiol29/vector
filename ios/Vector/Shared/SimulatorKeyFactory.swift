#if targetEnvironment(simulator)
    import Foundation
    import VectorKit

    /// iOS Simulator builds only (the type does not exist in a device build): software P-256 keys, because the Simulator has no Secure Enclave
    /// and no Face ID. It lets the end-to-end tests run the real pairing, session and signed-decision protocol. It reports itself as
    /// "hardware backed" only so the pairing gate lets the test through; a device can never reach this code.
    struct SimulatorKeyFactory: KeyFactory {
        private let inner = SoftwareKeyFactory()
        var hardwareBacked: Bool {
            true
        }

        func generate(_ role: KeyRole) throws -> (signer: any KeySigner, blob: Data) {
            try inner.generate(role)
        }

        func load(_ role: KeyRole, blob: Data) throws -> any KeySigner {
            try inner.load(role, blob: blob)
        }
    }
#endif

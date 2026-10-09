import AVFoundation
import SwiftUI
import VectorKit

/// Scans a Vector pairing QR with the camera (AVFoundation). Only a valid `PairingPayload` is accepted; anything else is ignored. The
/// result pre-fills the pairing form: pairing itself still goes through the normal code + Face ID flow.
struct QRScannerView: UIViewControllerRepresentable {
    let onPayload: (PairingPayload) -> Void
    let onUnavailable: (String) -> Void

    func makeUIViewController(context _: Context) -> ScannerController {
        let c = ScannerController()
        c.onPayload = onPayload
        c.onUnavailable = onUnavailable
        return c
    }

    func updateUIViewController(_: ScannerController, context _: Context) {}

    final class ScannerController: UIViewController, @preconcurrency AVCaptureMetadataOutputObjectsDelegate {
        var onPayload: ((PairingPayload) -> Void)?
        var onUnavailable: ((String) -> Void)?
        private let session = AVCaptureSession()
        private var done = false

        override func viewDidLoad() {
            super.viewDidLoad()
            view.backgroundColor = .black
            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized: configure()
            case .notDetermined:
                AVCaptureDevice.requestAccess(for: .video) { ok in
                    DispatchQueue.main
                        .async { ok ? self.configure() : self.onUnavailable?("Camera access was not allowed. Enter the address and code by hand.") }
                }
            default: onUnavailable?("Camera access is off for Vector. Enter the address and code by hand, or enable it in Settings.")
            }
        }

        private func configure() {
            guard let device = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: device), session.canAddInput(input) else {
                onUnavailable?("No camera is available. Enter the address and code by hand.")
                return
            }
            session.addInput(input)
            let output = AVCaptureMetadataOutput()
            guard session.canAddOutput(output) else { return }
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            output.metadataObjectTypes = [.qr]
            let preview = AVCaptureVideoPreviewLayer(session: session)
            preview.videoGravity = .resizeAspectFill
            preview.frame = view.layer.bounds
            view.layer.addSublayer(preview)
            DispatchQueue.global(qos: .userInitiated).async { [session] in session.startRunning() }
        }

        override func viewDidLayoutSubviews() {
            super.viewDidLayoutSubviews()
            view.layer.sublayers?.first { $0 is AVCaptureVideoPreviewLayer }?.frame = view.layer.bounds
        }

        override func viewWillDisappear(_ animated: Bool) {
            super.viewWillDisappear(animated)
            let s = session
            DispatchQueue.global(qos: .userInitiated).async { s.stopRunning() }
        }

        func metadataOutput(_: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from _: AVCaptureConnection) {
            guard !done, let code = objects.compactMap({ ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }).first,
                  let payload = PairingPayload(string: code) else { return }
            done = true
            onPayload?(payload)
        }
    }
}

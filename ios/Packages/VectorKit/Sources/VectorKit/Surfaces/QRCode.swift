import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation

/// QR rendering and decoding with Apple frameworks only. The payload is `PairingPayload` (address + one-time code), nothing else.
public enum QRCode {
    /// A crisp, scaled QR bitmap for `payload` (error correction M).
    public static func image(for payload: PairingPayload, scale: CGFloat = 8) -> CGImage? {
        image(forString: payload.url.absoluteString, scale: scale)
    }

    public static func image(forString s: String, scale: CGFloat = 8) -> CGImage? {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(s.utf8)
        f.correctionLevel = "M"
        guard let out = f.outputImage?.transformed(by: CGAffineTransform(scaleX: scale, y: scale)) else { return nil }
        return CIContext().createCGImage(out, from: out.extent)
    }

    /// Decodes QR messages in an image (used by tests and by the import-from-photo path).
    public static func messages(in image: CIImage) -> [String] {
        guard let d = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]) else { return [] }
        return d.features(in: image).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
    }
}

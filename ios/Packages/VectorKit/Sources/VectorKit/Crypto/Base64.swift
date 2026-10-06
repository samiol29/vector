import Foundation

public enum Base64URL {
    /// base64url without padding (the encoding of `DecisionRequest.statement`).
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

public extension Data {
    var base64: String {
        base64EncodedString()
    }

    var hex: String {
        map { String(format: "%02x", $0) }.joined()
    }
}

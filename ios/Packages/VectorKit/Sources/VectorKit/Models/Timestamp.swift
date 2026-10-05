import Foundation

/// A wire timestamp. Encodes as UTC RFC 3339 with millisecond precision (`2026-10-05T08:41:02.113Z`);
/// decodes RFC 3339 with or without fractional seconds. Mirrors `contract.Time` in Go.
public struct Timestamp: Hashable, Sendable, Codable, Comparable {
    public var date: Date

    public init(_ date: Date) {
        self.date = Date(timeIntervalSince1970: (date.timeIntervalSince1970 * 1000).rounded() / 1000)
    }

    public init(unixMilliseconds ms: Int64) {
        self.init(Date(timeIntervalSince1970: Double(ms) / 1000))
    }

    public static func now() -> Timestamp {
        Timestamp(Date())
    }

    public var unixMilliseconds: Int64 {
        Int64((date.timeIntervalSince1970 * 1000).rounded())
    }

    public init(from decoder: Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        guard let d = Timestamp.parse(s) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "invalid timestamp \(s)"))
        }
        self.init(d)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(wireString)
    }

    public var wireString: String {
        Timestamp.format(date)
    }

    public static func < (a: Timestamp, b: Timestamp) -> Bool {
        a.date < b.date
    }

    /// ISO8601DateFormatter is not Sendable; build per call (cheap enough for the volumes involved).
    static func parse(_ s: String) -> Date? {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f.date(from: s) {
            return d
        }
        f.formatOptions = [.withInternetDateTime]
        return f.date(from: s)
    }

    static func format(_ d: Date) -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        f.timeZone = TimeZone(identifier: "UTC")
        return f.string(from: d)
    }
}

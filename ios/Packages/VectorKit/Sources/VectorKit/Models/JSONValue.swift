import Foundation

/// An arbitrary JSON value, used for the schema's `x-raw` members (event `data`, tool input summaries, ...).
public enum JSONValue: Hashable, Sendable, Codable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() {
            self = .null
        } else if let b = try? c.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? c.decode(Int64.self) {
            self = .int(i)
        } else if let d = try? c.decode(Double.self) {
            self = .double(d)
        } else if let s = try? c.decode(String.self) {
            self = .string(s)
        } else if let a = try? c.decode([JSONValue].self) {
            self = .array(a)
        } else if let o = try? c.decode([String: JSONValue].self) {
            self = .object(o)
        } else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "unsupported JSON value"))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case let .bool(b): try c.encode(b)
        case let .int(i): try c.encode(i)
        case let .double(d): try c.encode(d)
        case let .string(s): try c.encode(s)
        case let .array(a): try c.encode(a)
        case let .object(o): try c.encode(o)
        }
    }

    /// Decodes this value into a concrete type by round-tripping through JSON.
    public func decode<T: Decodable>(_: T.Type) throws -> T {
        let data = try VectorCoding.encoder.encode(self)
        return try VectorCoding.decoder.decode(T.self, from: data)
    }

    public subscript(key: String) -> JSONValue? {
        if case let .object(o) = self {
            return o[key]
        }
        return nil
    }

    public var stringValue: String? {
        if case let .string(s) = self {
            return s
        }; return nil
    }

    public var intValue: Int64? {
        if case let .int(i) = self {
            return i
        }; return nil
    }
}

/// Shared coders: keys are already snake_case-mapped by the generated `CodingKeys`; dates use `Timestamp`.
public enum VectorCoding {
    public static var decoder: JSONDecoder {
        JSONDecoder()
    }

    public static var encoder: JSONEncoder {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return e
    }
}

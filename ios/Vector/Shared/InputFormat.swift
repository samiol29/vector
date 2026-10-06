import VectorKit

/// Renders the daemon's minimised tool input for display. Not main-actor bound, so it is usable from anywhere and from tests.
enum InputFormat {
    static func render(_ v: JSONValue) -> String {
        switch v {
        case let .string(s): s
        case let .object(o): o.keys.sorted().map { "\($0): \(render(o[$0]!))" }.joined(separator: "\n")
        case let .array(a): a.map(render).joined(separator: ", ")
        case let .int(n): String(n)
        case let .double(n): String(n)
        case let .bool(b): b ? "true" : "false"
        case .null: "–"
        }
    }
}

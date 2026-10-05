import ActivityKit
import Foundation
struct SpikeAttributes: ActivityAttributes {
    let macName: String
    struct ContentState: Codable, Hashable {
        let v: Int; let working: Int; let awaiting: Int; let updatedAt: Date
    }
}

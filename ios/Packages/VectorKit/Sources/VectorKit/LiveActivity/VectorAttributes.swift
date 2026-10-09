#if os(iOS) && canImport(ActivityKit)
    import ActivityKit
    import Foundation

    /// The ActivityKit attributes. `ContentState` is the daemon contract type itself (closed set of fields, `internal/liveactivity`), so the
    /// local activity and a future push-updated one decode the same payload.
    public struct VectorAttributes: ActivityAttributes {
        public typealias ContentState = LiveActivityContentState
        public var vectorActivityID: String
        public var macName: String
        public init(vectorActivityID: String, macName: String) {
            self.vectorActivityID = vectorActivityID; self.macName = macName
        }
    }

    public struct ActivityKitDriver: ActivityDriver {
        public init() {}
        public var activitiesEnabled: Bool {
            ActivityAuthorizationInfo().areActivitiesEnabled
        }

        public func current() async -> [ActivityRecord] {
            Activity<VectorAttributes>.activities.map { a in
                ActivityRecord(
                    id: a.id,
                    state: a.content.state,
                    staleDate: a.content.staleDate,
                    isActive: a.activityState == .active || a.activityState == .stale
                )
            }
        }

        public func start(_ state: LiveActivityContentState, staleDate: Date, activityID: String, macName: String) async throws -> String {
            let a = try Activity.request(attributes: VectorAttributes(vectorActivityID: activityID, macName: macName),
                                         content: .init(state: state, staleDate: staleDate), pushType: nil)
            return a.id
        }

        public func update(id: String, _ state: LiveActivityContentState, staleDate: Date) async {
            guard let a = Activity<VectorAttributes>.activities.first(where: { $0.id == id }) else { return }
            await a.update(.init(state: state, staleDate: staleDate))
        }

        public func end(id: String, _ state: LiveActivityContentState?, dismissAfter: TimeInterval) async {
            guard let a = Activity<VectorAttributes>.activities.first(where: { $0.id == id }) else { return }
            let content = state.map { ActivityContent(state: $0, staleDate: nil) }
            await a.end(content, dismissalPolicy: dismissAfter > 0 ? .after(Date().addingTimeInterval(dismissAfter)) : .immediate)
        }
    }
#endif

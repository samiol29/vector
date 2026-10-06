import SwiftUI
import VectorKit

@main
struct VectorApp: App {
    @State private var model = AppModel()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .environment(model.store)
                .task { await model.bootstrap() }
        }
        .onChange(of: phase) { _, new in Task { await model.scenePhaseChanged(new) } }
    }
}

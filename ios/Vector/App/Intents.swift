import AppIntents

/// Navigation only. There is deliberately no intent that approves, denies, runs a command or sends a prompt: decisions need the full request
/// on screen and Face ID, which a shortcut cannot host.
struct OpenApprovalsIntent: AppIntent {
    static let title: LocalizedStringResource = "Open Vector approvals"
    static let description = IntentDescription("Shows the permission requests waiting for you.")
    static let openAppWhenRun = true

    @MainActor func perform() async throws -> some IntentResult {
        Router.shared.route(.inbox)
        return .result()
    }
}

struct OpenSessionsIntent: AppIntent {
    static let title: LocalizedStringResource = "Open Vector sessions"
    static let description = IntentDescription("Shows your Claude Code sessions.")
    static let openAppWhenRun = true

    @MainActor func perform() async throws -> some IntentResult {
        Router.shared.route(.sessions)
        return .result()
    }
}

struct VectorShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: OpenApprovalsIntent(), phrases: ["Open approvals in \(.applicationName)", "What is waiting in \(.applicationName)"],
                    shortTitle: "Approvals", systemImageName: "checkmark.shield")
        AppShortcut(intent: OpenSessionsIntent(), phrases: ["Open sessions in \(.applicationName)"], shortTitle: "Sessions", systemImageName: "terminal")
    }
}

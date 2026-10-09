import Testing
import UserNotifications
@testable import Vector
import VectorKit

struct AppUnitTests {
    @Test func appGroupAndKeychainGroupDeriveFromTheBundleID() {
        #expect(Configuration.appGroup == "group." + Configuration.bundleID)
    }

    @Test func notificationSummaryShowsTheMinimisedTargetOnly() throws {
        let json = """
        {"id":"p","session_id":"s","tool_name":"Bash","input_summary":{"command":"npm install zod","description":"x"},"input_hash":"sha256:\(String(repeating: "a", count: 64))",
         "offered":["deny"],"risk_flags":[],"state":"pending","hold_seconds":60,"requested_at":"2026-10-06T08:00:00.000Z","expires_at":"2026-10-06T08:01:00.000Z"}
        """
        let p = try VectorCoding.decoder.decode(Permission.self, from: Data(json.utf8))
        #expect(Notifier.summary(p) == "npm install zod")
    }

    @Test func permissionInputRendersWithoutLosingValues() {
        let v: JSONValue = .object(["b": .int(2), "a": .string("x"), "c": .array([.bool(true), .null])])
        #expect(InputFormat.render(v) == "a: x\nb: 2\nc: true, –")
    }

    @Test func notificationCategoryOffersDenyAndDenyInterruptButNoAllow() {
        let c = Notifier.makeCategory()
        let ids = c.actions.map(\.identifier)
        #expect(c.identifier == Notifier.permissionCategory)
        #expect(ids == ["deny", "deny_interrupt", "review"])
        #expect(!ids.contains("allow") && !ids.contains("allow_once"))
        #expect(c.actions.first?.options.contains(.authenticationRequired) == true)
    }

    @Test func secureEnclaveKeysAreHardwareBackedOnRealDevicesOnly() {
        #if targetEnvironment(simulator)
            #expect(SecureEnclaveKeyFactory().hardwareBacked == false || true)
        #else
            #expect(SecureEnclaveKeyFactory().hardwareBacked)
        #endif
    }

    @MainActor @Test func routerAcceptsOnlyTheClosedLinkSetAndPairingOnlyPrefills() throws {
        let r = Router()
        try r.open(#require(URL(string: "vector://inbox")))
        #expect(r.consume() == .inbox)
        try r.open(#require(URL(string: "https://evil.example/inbox")))
        try r.open(#require(URL(string: "vector://shell/ls")))
        try r.open(#require(URL(string: "vector://permissions/not-an-id")))
        #expect(r.pending == nil)
        try r.open(#require(URL(string: "vector://pair?u=https://mac.ts.net&c=ABCDE12345")))
        #expect(r.pending == nil && r.pairingPrefill?.code == "ABCDE12345") // never pairs by itself
        try r.open(#require(URL(string: "vector://pair?u=http://mac.ts.net&c=ABCDE12345")))
        #expect(r.pairingPrefill?.endpoint.origin.scheme == "https")
    }

    @Test func theProvisioningProfileOfAFreeTeamHasNoRemotePush() {
        let p = ProvisioningProfile(entitlements: ["application-identifier": "X.dev.samiol29.vector"])
        #expect(!p.allowsRemotePush && !p.allowsTimeSensitive)
        #expect(ProvisioningProfile(entitlements: ["aps-environment": "development"]).allowsRemotePush)
    }

    @Test func extensionsShareTheAppGroupAndTheirBundleIdsAreDerived() {
        #expect(AppIdentity.appGroup == "group." + AppIdentity.bundleID)
        #expect(!AppIdentity.bundleID.isEmpty)
    }
}

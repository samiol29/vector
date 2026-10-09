import XCTest

/// Drives the app against a REAL daemon started by `go test -tags e2eios ./test/e2e` (see docs/ios.md). The driver passes the daemon's address and
/// a one-time pairing code, and signals progress through marker files in a shared directory (the Simulator shares the Mac's file system).
/// Without that environment every test skips, so a plain `xcodebuild test` stays green.
///
/// Simulator limits, stated plainly: software keys instead of the Secure Enclave, and no Face ID prompt. Allow-with-Face-ID is validated on the
/// physical iPhone (Phase 15); this suite covers pairing, the stream, the Approvals screen and a signed Deny end to end.
final class VectorE2ETests: XCTestCase {
    private var env: [String: String] {
        ProcessInfo.processInfo.environment
    }

    private var dir: String {
        env["VECTOR_E2E_DIR"] ?? ""
    }

    override func setUpWithError() throws {
        continueAfterFailure = false
        try XCTSkipIf(env["VECTOR_E2E_ENDPOINT"] == nil, "needs the daemon started by test/e2e (go test -tags e2eios)")
    }

    private func signal(_ name: String) {
        FileManager.default.createFile(atPath: dir + "/" + name, contents: Data())
    }

    /// The Simulator keeps the app's Keychain between runs, so a previous run leaves the app paired: start every test from the pairing screen.
    private func ensureUnpaired(_ app: XCUIApplication) {
        let settings = app.tabBars.buttons["Settings"]
        if settings.waitForExistence(timeout: 8) {
            settings.tap()
            let unpair = app.buttons["Unpair this iPhone"]
            var swipes = 0
            while !unpair.exists, swipes < 6 { // the button is at the bottom of a long form
                app.swipeUp()
                swipes += 1
            }
            XCTAssertTrue(unpair.waitForExistence(timeout: 10))
            unpair.tap()
            let confirm = app.buttons["Unpair"]
            XCTAssertTrue(confirm.waitForExistence(timeout: 10))
            confirm.tap()
        }
        XCTAssertTrue(app.textFields["pair.endpoint"].waitForExistence(timeout: 20), "the pairing screen")
    }

    private func pair(_ app: XCUIApplication) {
        ensureUnpaired(app)
        let endpoint = app.textFields["pair.endpoint"]
        endpoint.tap()
        endpoint.typeText(env["VECTOR_E2E_ENDPOINT"] ?? "")
        let code = app.textFields["pair.code"]
        code.tap()
        code.typeText(env["VECTOR_E2E_CODE"] ?? "")
        let submit = app.buttons["pair.submit"]
        XCTAssertTrue(submit.isEnabled)
        submit.tap()
        if !app.tabBars.buttons["Sessions"].waitForExistence(timeout: 40) {
            // leave what the screen said for the driver to print: pairing errors are shown in the form's footer
            try? app.debugDescription.write(toFile: dir + "/ui-failure.txt", atomically: true, encoding: .utf8)
            XCTFail("pairing must land on the tab bar")
        }
    }

    func testPairSeeSessionsDenyAPermissionBackgroundAndRecover() {
        let app = XCUIApplication()
        app.launch()
        pair(app)

        // the live session the driver started is listed
        XCTAssertTrue(app.staticTexts["e2eproj"].waitForExistence(timeout: 30), "the Claude session must appear in Sessions")
        signal("paired")

        // a permission request arrives while the stream is open
        let approvals = app.tabBars.buttons["Approvals"]
        approvals.tap()
        let row = app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", "Bash")).firstMatch
        XCTAssertTrue(row.waitForExistence(timeout: 45), "the pending request must reach the Approvals tab")
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", "e2e-deny-me")).firstMatch.exists, "the minimised command is shown")
        row.tap()

        // the decision surface: Deny on the left, Allow never the default
        let deny = app.buttons["Deny"]
        XCTAssertTrue(deny.waitForExistence(timeout: 20))
        XCTAssertTrue(app.buttons["Allow once"].exists)
        deny.tap()
        XCTAssertTrue(
            app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", "Denied")).firstMatch.waitForExistence(timeout: 30),
            "the app must say the denial was sent"
        )
        signal("denied")

        // background, wait for the driver to restart nothing yet: just leave and come back
        XCUIDevice.shared.press(.home)
        sleep(2)
        app.activate()
        XCTAssertTrue(app.tabBars.buttons["Sessions"].waitForExistence(timeout: 20), "the app returns with its state")
        app.tabBars.buttons["Sessions"].tap()
        XCTAssertTrue(app.staticTexts["e2eproj"].waitForExistence(timeout: 30), "the session list is reconciled after returning to the foreground")
        signal("foregrounded")

        // the daemon is restarted by the driver: the app shows the calm banner and recovers by itself
        let marker = dir + "/daemon-restarting"
        let deadline = Date().addingTimeInterval(90)
        while !FileManager.default.fileExists(atPath: marker), Date() < deadline {
            usleep(200_000)
        }
        let reconnecting = app.staticTexts.containing(NSPredicate(format: "label CONTAINS[c] %@ OR label CONTAINS[c] %@", "reconnecting", "Connecting"))
            .firstMatch
        XCTAssertTrue(reconnecting.waitForExistence(timeout: 60), "a restart must show the quiet reconnecting banner")
        let recoverBy = Date().addingTimeInterval(90)
        while reconnecting.exists, Date() < recoverBy {
            usleep(300_000)
        }
        XCTAssertFalse(reconnecting.exists, "the banner must clear once the daemon is back")
        signal("recovered")
    }

    func testAccessibilityAuditOfThePairingScreen() throws {
        try XCTSkipIf(env["VECTOR_E2E_AUDIT"] == nil, "runs with the simulator suite")
        let app = XCUIApplication()
        app.launch()
        ensureUnpaired(app)
        // Audited and failing the test: element descriptions, hit regions, traits and element detection (labels, targets and roles of
        // Vector's own controls). Not audited here: contrast, Dynamic Type and clipped text, because on this Form screen Apple's audit
        // reports only the system's own section titles, footers and placeholder greys, which Vector does not style; those categories
        // are checked by hand on the device (docs/ios.md).
        try app.performAccessibilityAudit(for: [.hitRegion, .sufficientElementDescription, .trait, .elementDetection])
    }
}

// THROWAWAY Phase 0 spike app. Not the permanent Vector app.
import SwiftUI
import CryptoKit
import LocalAuthentication
import UserNotifications
import ActivityKit
import BackgroundTasks
import UIKit

let groupID = "group.dev.mrithul.vspike"
let kcGroup = "7DWM8C64RQ.dev.mrithul.vspike.shared"

enum Log {
    static let url = URL.documentsDirectory.appending(path: "spike.log")
    static func w(_ s: String) {
        let line = "\(ISO8601DateFormatter.ms.string(from: Date())) \(s)\n"
        print(line, terminator: "")
        if let h = try? FileHandle(forWritingTo: url) { h.seekToEndOfFile(); h.write(line.data(using: .utf8)!); try? h.close() }
        else { try? line.write(to: url, atomically: true, encoding: .utf8) }
    }
}
extension ISO8601DateFormatter { static let ms: ISO8601DateFormatter = { let f = ISO8601DateFormatter(); f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]; return f }() }

// MARK: Secure Enclave (E11)
enum SE {
    static func ac(_ flags: SecAccessControlCreateFlags, _ acc: CFString) throws -> SecAccessControl {
        var e: Unmanaged<CFError>?
        guard let a = SecAccessControlCreateWithFlags(nil, acc, flags, &e) else { throw e!.takeRetainedValue() as Error }
        return a
    }
    static func kcStore(_ account: String, _ data: Data, group: String? = nil) -> OSStatus {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "vspike", kSecAttrAccount as String: account]
        if let g = group { q[kSecAttrAccessGroup as String] = g }
        SecItemDelete(q as CFDictionary)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(q as CFDictionary, nil)
    }
    static func kcLoad(_ account: String, group: String? = nil) -> Data? {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "vspike", kSecAttrAccount as String: account, kSecReturnData as String: true]
        if let g = group { q[kSecAttrAccessGroup as String] = g }
        var out: AnyObject?; return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }
    static func deviceKey() throws -> SecureEnclave.P256.Signing.PrivateKey {
        if let d = kcLoad("device-key") { return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: d) }
        let k = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac(.privateKeyUsage, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly))
        Log.w("SE device key created; keychain store status=\(kcStore("device-key", k.dataRepresentation))"); return k
    }
    static func run() async {
        Log.w("E11 begin; SE available=\(SecureEnclave.isAvailable)")
        do {
            let dk = try deviceKey()
            var vec: [[String: String]] = []; var lat: [Double] = []
            for i in 0..<100 {
                let msg = Data("{\"v\":1,\"typ\":\"mc.decision\",\"n\":\(i)}".utf8)
                let t0 = DispatchTime.now(); let sig = try dk.signature(for: msg)
                lat.append(Double(DispatchTime.now().uptimeNanoseconds - t0.uptimeNanoseconds) / 1e6)
                vec.append(["key": "device", "msg": msg.base64EncodedString(), "sig_der": sig.derRepresentation.base64EncodedString()])
            }
            lat.sort(); Log.w("E11 device key: 100 signatures ok; latency ms p50=\(lat[50]) p95=\(lat[95]) max=\(lat[99])")
            var out: [String: Any] = ["device_pub_x963": dk.publicKey.x963Representation.base64EncodedString()]
            // approval key
            var ak: SecureEnclave.P256.Signing.PrivateKey
            if let d = kcLoad("approval-key") {
                let ctx = LAContext(); ctx.localizedReason = "Approve spike: Bash npm install zod"
                ak = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: d, authenticationContext: ctx); Log.w("approval key RELOADED from keychain")
            } else {
                let ctx = LAContext(); ctx.localizedReason = "Create spike approval key"
                var ce: NSError?; let can = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &ce)
                Log.w("canEvaluate biometrics=\(can) type=\(ctx.biometryType.rawValue) err=\(String(describing: ce))")
                ak = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac([.privateKeyUsage, .biometryCurrentSet], kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly), authenticationContext: ctx)
                Log.w("approval key created; keychain store status=\(kcStore("approval-key", ak.dataRepresentation))")
            }
            out["approval_pub_x963"] = ak.publicKey.x963Representation.base64EncodedString()
            for i in 0..<3 {
                let ctx = LAContext(); ctx.localizedReason = "Approve spike request \(i)"
                let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: ak.dataRepresentation, authenticationContext: ctx)
                let msg = Data("{\"v\":1,\"typ\":\"mc.decision\",\"key\":\"approval\",\"n\":\(i)}".utf8)
                let t0 = Date(); let sig = try key.signature(for: msg)   // Face ID prompt expected
                Log.w("approval signature \(i) ok after \(Date().timeIntervalSince(t0))s (includes Face ID)")
                vec.append(["key": "approval", "msg": msg.base64EncodedString(), "sig_der": sig.derRepresentation.base64EncodedString()])
            }
            out["vectors"] = vec
            let data = try JSONSerialization.data(withJSONObject: out, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: URL.documentsDirectory.appending(path: "se-vectors.json")); Log.w("E11 wrote se-vectors.json (\(data.count) bytes)")
        } catch { Log.w("E11 FAILED: \(error)") }
    }
    static func deviceSignDeny() -> (Double, String) {
        let t0 = DispatchTime.now()
        do { let k = try deviceKey(); _ = try k.signature(for: Data("deny".utf8))
            return (Double(DispatchTime.now().uptimeNanoseconds - t0.uptimeNanoseconds) / 1e6, "ok") } catch { return (0, "FAIL \(error)") }
    }
}

// MARK: Notifications (E9 local part / E17)
final class NotifDelegate: NSObject, UNUserNotificationCenterDelegate {
    func userNotificationCenter(_ c: UNUserNotificationCenter, willPresent n: UNNotification) async -> UNNotificationPresentationOptions { Log.w("willPresent (foreground) \(n.request.identifier)"); return [.banner, .sound] }
    func userNotificationCenter(_ c: UNUserNotificationCenter, didReceive r: UNNotificationResponse) async {
        let t0 = Date(); Log.w("didReceive action=\(r.actionIdentifier) appState=\(await UIApplication.shared.applicationState.rawValue) (0 active,1 inactive,2 background)")
        if r.actionIdentifier == "DENY" {
            let (ms, st) = SE.deviceSignDeny(); Log.w("E17 Deny action: device-key sign \(st) in \(ms) ms"); let el = await Net.deny(); Log.w("E17 Deny action total (sign+network) handler elapsed \(Date().timeIntervalSince(t0))s (net \(el)s)")
        }
    }
}
enum Notif {
    static let delegate = NotifDelegate()
    static func run(delay: Double = 25, level: UNNotificationInterruptionLevel = .timeSensitive) async {
        let c = UNUserNotificationCenter.current(); c.delegate = delegate
        let granted = try? await c.requestAuthorization(options: [.alert, .sound, .badge])
        let s = await c.notificationSettings()
        Log.w("E9 settings: granted=\(String(describing: granted)) auth=\(s.authorizationStatus.rawValue) alert=\(s.alertSetting.rawValue) lock=\(s.lockScreenSetting.rawValue) timeSensitive=\(s.timeSensitiveSetting.rawValue) (0 notSupported,1 disabled,2 enabled) criticalAlert=\(s.criticalAlertSetting.rawValue) badge=\(s.badgeSetting.rawValue)")
        let deny = UNNotificationAction(identifier: "DENY", title: "Deny", options: [.destructive, .authenticationRequired])
        let review = UNNotificationAction(identifier: "REVIEW", title: "Review", options: [.foreground])
        c.setNotificationCategories([UNNotificationCategory(identifier: "PERMISSION", actions: [deny, review], intentIdentifiers: [])])
        let n = UNMutableNotificationContent(); n.title = "Permission needed · SPIKE"; n.body = "Bash: npm install zod"; n.categoryIdentifier = "PERMISSION"; n.interruptionLevel = level; n.threadIdentifier = "t1"
        do { try await c.add(UNNotificationRequest(identifier: "perm-1", content: n, trigger: UNTimeIntervalNotificationTrigger(timeInterval: delay, repeats: false)))
            Log.w("E17 local notification scheduled in \(delay)s level=\(level.rawValue) (lock the phone now)") } catch { Log.w("schedule failed \(error)") }
    }
}

// MARK: Live Activity (E15/E16 local part)
enum LA {
    static func run() async {
        let info = ActivityAuthorizationInfo()
        Log.w("LA enabled=\(info.areActivitiesEnabled) frequentPushes=\(info.frequentPushesEnabled)")
        Task { for await tok in Activity<SpikeAttributes>.pushToStartTokenUpdates { Log.w("LA push-to-start token len=\(tok.count)") } }
        do { // remote-capable activity (needs push entitlement?)
            let a = try Activity.request(attributes: SpikeAttributes(macName: "SpikeMac"), content: .init(state: .init(v: 1, working: 1, awaiting: 0, updatedAt: .now), staleDate: .now.addingTimeInterval(60)), pushType: .token)
            Log.w("LA request(pushType:.token) OK id=\(a.id)"); Task { for await t in a.pushTokenUpdates { Log.w("LA update token len=\(t.count)") } }
            await a.end(nil, dismissalPolicy: .immediate)
        } catch { Log.w("LA request(pushType:.token) FAILED: \(error)") }
        do {
            let a = try Activity.request(attributes: SpikeAttributes(macName: "SpikeMac"), content: .init(state: .init(v: 1, working: 1, awaiting: 0, updatedAt: .now), staleDate: .now.addingTimeInterval(45)), pushType: nil)
            Log.w("LA local request OK id=\(a.id) state=\(a.activityState)")
            Task { for await s in a.activityStateUpdates { Log.w("LA state -> \(s)") } }
            Task { for await c in a.contentUpdates { Log.w("LA content update stale=\(c.staleDate.map { $0 < .now } ?? false)") } }
            try? await Task.sleep(for: .seconds(10))
            await a.update(.init(state: .init(v: 1, working: 0, awaiting: 2, updatedAt: .now), staleDate: .now.addingTimeInterval(30)), alertConfiguration: nil)
            Log.w("LA local update sent")
        } catch { Log.w("LA local request FAILED: \(error)") }
    }
}


// MARK: Network (HTTPS over tailnet, SSE, signed decision) — E10/E12/E14/E17 network leg
enum Net {
    static var base: String { UserDefaults.standard.string(forKey: "base") ?? "https://mrithuls-macbook-air.tailbf23e4.ts.net" }
    static var lastSeq: Int { get { UserDefaults.standard.integer(forKey: "lastSeq") } set { UserDefaults.standard.set(newValue, forKey: "lastSeq") } }
    static var streamTask: Task<Void, Never>?
    static func health() async {
        let t0 = Date()
        do { let (d, r) = try await URLSession.shared.data(from: URL(string: base + "/api/v1/health")!)
            let h = (r as! HTTPURLResponse)
            Log.w("NET health HTTP \(h.statusCode) in \(Int(Date().timeIntervalSince(t0) * 1000)) ms (ATS default, so the TLS certificate validated) body=\(String(data: d.prefix(400), encoding: .utf8) ?? "")")
        } catch { Log.w("NET health FAILED after \(Date().timeIntervalSince(t0))s: \(error)") }
    }
    /// challenge -> sign (device key) -> POST; returns elapsed seconds
    @discardableResult static func deny() async -> Double {
        let t0 = Date()
        do {
            let (cd, _) = try await URLSession.shared.data(from: URL(string: base + "/spike/challenge")!)
            let ch = (try JSONSerialization.jsonObject(with: cd) as! [String: Any])["challenge"] as! String
            let st = try JSONSerialization.data(withJSONObject: ["v": 1, "typ": "vector.decision", "kind": "deny", "challenge": ch, "issued_at": Int(Date().timeIntervalSince1970)])
            let sig = try SE.deviceKey().signature(for: st)
            var rq = URLRequest(url: URL(string: base + "/spike/decision")!); rq.httpMethod = "POST"; rq.setValue("application/json", forHTTPHeaderField: "Content-Type")
            rq.httpBody = try JSONSerialization.data(withJSONObject: ["statement": st.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: ""), "signature": sig.derRepresentation.base64EncodedString()])
            let (d, r) = try await URLSession.shared.data(for: rq)
            let el = Date().timeIntervalSince(t0)
            Log.w("NET deny round trip HTTP \((r as! HTTPURLResponse).statusCode) in \(Int(el * 1000)) ms body=\(String(data: d, encoding: .utf8) ?? "")"); return el
        } catch { Log.w("NET deny FAILED: \(error)"); return Date().timeIntervalSince(t0) }
    }
    static func stream(seconds: Double?, tag: String) {
        streamTask?.cancel()
        streamTask = Task {
            let t0 = Date(); var first = true; var n = 0; var lastEvt = Date()
            var rq = URLRequest(url: URL(string: base + "/api/v1/stream")!); rq.timeoutInterval = 3600
            if lastSeq > 0 { rq.setValue(String(lastSeq), forHTTPHeaderField: "Last-Event-ID") }
            Log.w("NET SSE[\(tag)] connecting Last-Event-ID=\(lastSeq)")
            do {
                let (bytes, resp) = try await URLSession.shared.bytes(for: rq)
                Log.w("NET SSE[\(tag)] HTTP \((resp as! HTTPURLResponse).statusCode) after \(Int(Date().timeIntervalSince(t0) * 1000)) ms")
                var event = ""
                for try await line in bytes.lines {
                    if line.hasPrefix("event:") { event = String(line.dropFirst(6)).trimmingCharacters(in: .whitespaces) }
                    else if line.hasPrefix("id:") { lastSeq = Int(line.dropFirst(3).trimmingCharacters(in: .whitespaces)) ?? lastSeq }
                    else if line.hasPrefix("data:") {
                        n += 1; let now = Date()
                        if first { Log.w("NET SSE[\(tag)] first data after \(Int(now.timeIntervalSince(t0) * 1000)) ms (\(event))"); first = false }
                        if event == "hb" { Log.w("NET SSE[\(tag)] hb gap \(String(format: "%.1f", now.timeIntervalSince(lastEvt)))s") }
                        if event == "ev" && n % 50 == 0 { Log.w("NET SSE[\(tag)] \(n) data lines, lastSeq=\(lastSeq)") }
                        lastEvt = now
                    }
                    if let s = seconds, Date().timeIntervalSince(t0) > s { break }
                }
                Log.w("NET SSE[\(tag)] ended: \(n) data lines, lastSeq=\(lastSeq)")
            } catch { Log.w("NET SSE[\(tag)] error after \(Int(Date().timeIntervalSince(t0)))s: \(error)") }
        }
    }
}

// MARK: misc probes
enum Probes {
    static func appGroup() {
        if let u = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupID) {
            let f = u.appending(path: "snapshot.json"); try? Data("{\"t\":\(Date().timeIntervalSince1970)}".utf8).write(to: f)
            Log.w("AppGroup container OK \(u.lastPathComponent) wrote=\(FileManager.default.fileExists(atPath: f.path))")
        } else { Log.w("AppGroup container NIL (entitlement not effective)") }
        let st = SE.kcStore("shared-item", Data("x".utf8), group: kcGroup); Log.w("Keychain shared group add status=\(st) readback=\(SE.kcLoad("shared-item", group: kcGroup) != nil)")
    }
    static func remotePush() { Log.w("E9 registerForRemoteNotifications() called"); UIApplication.shared.registerForRemoteNotifications() }
    static func bg() {
        let r = BGAppRefreshTaskRequest(identifier: "vspike.refresh"); r.earliestBeginDate = Date(timeIntervalSinceNow: 60)
        do { try BGTaskScheduler.shared.submit(r); Log.w("E10 BGAppRefresh scheduled earliest +60s") } catch { Log.w("E10 BG submit failed \(error)") }
    }
}

final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(_ a: UIApplication, didFinishLaunchingWithOptions o: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: "vspike.refresh", using: nil) { t in Log.w("E10 BGAppRefresh FIRED"); Probes.bg(); t.setTaskCompleted(success: true) }
        UNUserNotificationCenter.current().delegate = Notif.delegate
        Log.w("launch; options=\(String(describing: o?.keys.map { $0.rawValue }))"); return true
    }
    func application(_ a: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken t: Data) { Log.w("E9 APNs device token OBTAINED len=\(t.count)") }
    func application(_ a: UIApplication, didFailToRegisterForRemoteNotificationsWithError e: Error) { Log.w("E9 APNs registration FAILED: \(e)") }
    func applicationDidBecomeActive(_ a: UIApplication) { Log.w("E10 didBecomeActive") }
    func applicationDidEnterBackground(_ a: UIApplication) { Log.w("E10 didEnterBackground") }
}

@main struct VectorSpikeApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @State var text = ""
    @Environment(\.scenePhase) var phase
    var body: some Scene { WindowGroup {
        ScrollView { VStack(alignment: .leading, spacing: 8) {
            Group {
                Button("E11 Secure Enclave (Face ID x3)") { Task { await SE.run() } }
                Button("E17 notif in 25s (lock phone)") { Task { await Notif.run() } }
                Button("E15 Live Activity") { Task { await LA.run() } }
                Button("E9 register APNs") { Probes.remotePush() }
                Button("App Group + Keychain group") { Probes.appGroup() }
                Button("E10 schedule BG refresh") { Probes.bg() }
                Button("NET health + signed deny") { Task { await Net.health(); await Net.deny() } }
                Button("Refresh log") { text = (try? String(contentsOf: Log.url, encoding: .utf8)) ?? "" }
            }.buttonStyle(.bordered)
            Text(text).font(.system(size: 9, design: .monospaced))
        }.padding() }
        .onChange(of: phase) { _, p in
            Log.w("E10 scenePhase -> \(p)")
            if p == .active { UIApplication.shared.isIdleTimerDisabled = true; Net.stream(seconds: nil, tag: "resume") } else if p == .background { Net.streamTask?.cancel() }
        }
        .task {
            let args = ProcessInfo.processInfo.arguments
            if let i = args.firstIndex(of: "--base"), i + 1 < args.count { UserDefaults.standard.set(args[i + 1], forKey: "base") }
            if let i = args.firstIndex(of: "--run"), i + 1 < args.count {
                for t in args[i + 1].split(separator: ",") {
                    switch t { case "se": await SE.run(); case "notif": await Notif.run(); case "la": await LA.run(); case "push": Probes.remotePush()
                    case "ag": Probes.appGroup(); case "bg": Probes.bg(); case "net": await Net.health(); await Net.deny(); case "sse": Net.stream(seconds: nil, tag: "run"); default: break }
                }
            }
        }
    } }
}

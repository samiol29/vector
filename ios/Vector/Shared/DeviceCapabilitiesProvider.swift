import ActivityKit
import UIKit
import UserNotifications
import VectorKit

/// Measures what this phone can do right now. Remote capabilities are reported only when the provisioning profile grants them AND the
/// system confirms them; on a free Personal Team they stay false.
enum DeviceCapabilitiesProvider {
    static func current() async -> DeviceCapabilities {
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        let authorized = settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional
        let profile = ProvisioningProfile.load()
        let activities = ActivityAuthorizationInfo()
        return DeviceCapabilities(notificationsAuthorized: authorized,
                                  timeSensitiveAllowed: profile.allowsTimeSensitive && settings.timeSensitiveSetting == .enabled,
                                  activitiesEnabled: activities.areActivitiesEnabled,
                                  frequentPushesEnabled: false,
                                  // The remote path (device-token registration, push-to-start, update tokens) is an interface only in this build:
                                  // the app never requests a token, so the daemon is told the truth and keeps route `foreground`. A paid profile
                                  // (`profile.allowsRemotePush`) is shown in Settings but does not flip these without that path being implemented.
                                  apnsRegistered: false,
                                  remoteActivityAvailable: false)
    }
}

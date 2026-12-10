import SwiftUI

/// AdGuardian iOS app entry point.
///
/// The dashboard (ContentView) is wired to the packet tunnel via
/// TunnelManager (NETunnelProviderManager). Filtering itself runs in
/// the Network Extension target (apps/ios/NetworkExtension). Requires
/// macOS + Xcode, the Network Extension entitlement and a real iPhone;
/// the tunnel has not been built or tested yet.
@main
struct AdGuardianApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

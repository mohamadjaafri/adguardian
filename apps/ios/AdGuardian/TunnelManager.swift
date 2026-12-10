import Foundation
import NetworkExtension

/// Manages the AdGuardian packet tunnel from the app: start/stop via
/// NETunnelProviderManager and read the statistics the extension
/// writes into the shared App Group defaults.
///
/// The tunnel itself lives in the AdGuardianNetworkExtension target
/// (PacketTunnelProvider). This manager only configures and controls
/// it — it does no filtering itself.
@MainActor
final class TunnelManager: ObservableObject {

    static let providerBundleIdentifier = "com.mohamadjaafri.adguardian.network-extension"
    static let appGroupIdentifier = "group.com.mohamadjaafri.adguardian"

    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var blockedToday: Int = 0
    @Published private(set) var forwardedToday: Int = 0
    @Published private(set) var lastError: String?

    private var statusObserver: NSObjectProtocol?

    init() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let manager = notification.object as? NETunnelProviderManager else { return }
            Task { @MainActor in
                self?.status = manager.connection.status
            }
        }
        Task { await refresh() }
    }

    // No deinit: the block-based status observer holds only a weak
    // reference to self and lives for the app's lifetime.

    var isRunning: Bool { status == .connected }

    /// Load the saved tunnel configuration and update status + stats.
    func refresh() async {
        let manager = await loadManager()
        status = manager?.connection.status ?? .invalid
        readStats()
    }

    func readStats() {
        let defaults = UserDefaults(suiteName: Self.appGroupIdentifier) ?? .standard
        blockedToday = defaults.integer(forKey: "adguardian_blocked")
        forwardedToday = defaults.integer(forKey: "adguardian_forwarded")
    }

    /// Start or stop protection. Creates the tunnel configuration on
    /// first use; iOS will ask the user to allow the VPN configuration.
    func setProtection(enabled: Bool) async {
        lastError = nil
        do {
            let manager = await loadManager() ?? makeManager()
            manager.isEnabled = true
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            if enabled {
                try manager.connection.startVPNTunnel()
            } else {
                manager.connection.stopVPNTunnel()
            }
            status = manager.connection.status
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func makeManager() -> NETunnelProviderManager {
        let manager = NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.providerBundleIdentifier
        proto.serverAddress = "AdGuardian"
        manager.protocolConfiguration = proto
        manager.localizedDescription = "AdGuardian"
        manager.isEnabled = true
        return manager
    }

    private func loadManager() async -> NETunnelProviderManager? {
        let managers = try? await NETunnelProviderManager.loadAllFromPreferences()
        return managers?.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                .providerBundleIdentifier == Self.providerBundleIdentifier
        })
    }
}

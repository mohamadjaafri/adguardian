import SwiftUI

/// AdGuardian dashboard: protection toggle wired to the real tunnel
/// (TunnelManager / NETunnelProviderManager) and statistics read from
/// the App Group defaults the extension writes.
///
/// Honest state: the toggle starts/stops the packet tunnel, and the
/// counts are real once the extension runs on a real iPhone. The
/// tunnel code itself is implemented but has never been built or run
/// (no macOS/Xcode here) — see docs/development.md.
struct ContentView: View {
    @StateObject private var tunnel = TunnelManager()
    @State private var isChanging = false

    var body: some View {
        NavigationStack {
            List {
                Section("Protection") {
                    Toggle("Block ads on this device", isOn: Binding(
                        get: { tunnel.isRunning },
                        set: { newValue in
                            isChanging = true
                            Task {
                                await tunnel.setProtection(enabled: newValue)
                                await tunnel.refresh()
                                isChanging = false
                            }
                        }
                    ))
                    .disabled(isChanging)
                    Text(statusText)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    if let error = tunnel.lastError {
                        Text(error)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }

                Section("Today") {
                    LabeledContent("Blocked requests", value: "\(tunnel.blockedToday)")
                    LabeledContent("Forwarded requests", value: "\(tunnel.forwardedToday)")
                    Text("Counts are written by the Network Extension and reset daily. They stay 0 until the tunnel has run on a real iPhone.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                Section("Allowlist") {
                    Text("Domains in filters/allowlist/allowlist.txt are never blocked, even if a blocklist rule would match them. Edit the file and rebuild the extension to change it.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                Section("About") {
                    Text("AdGuardian filters DNS requests on-device with a local Rust filter core. No account, no cloud backend, no DNS history stored.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("AdGuardian")
            .toolbar {
                Button("Refresh") {
                    Task { await tunnel.refresh() }
                }
            }
            .task {
                await tunnel.refresh()
            }
        }
    }

    private var statusText: String {
        switch tunnel.status {
        case .connected: return "Protection is on — DNS queries go through the AdGuardian tunnel."
        case .connecting: return "Connecting…"
        case .disconnecting: return "Disconnecting…"
        case .disconnected: return "Protection is off."
        case .invalid: return "Tunnel not configured yet. Turn protection on to create the VPN configuration (iOS will ask for permission)."
        case .reasserting: return "Reconnecting…"
        @unknown default: return "Unknown tunnel status."
        }
    }
}

#Preview {
    ContentView()
}

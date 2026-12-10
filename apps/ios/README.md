# AdGuardian iOS app

Status: **implemented, never built or tested** (no macOS/Xcode in this
environment). The code is complete; the first build must happen on a
Mac.

## What exists

- `AdGuardian/` — SwiftUI app: dashboard with a protection toggle
  wired to the tunnel via `TunnelManager` (NETunnelProviderManager)
  and statistics read from the App Group defaults.
- `NetworkExtension/` — `PacketTunnelProvider`, a real
  `NEPacketTunnelProvider`: reads packets from the tunnel, asks the
  Rust core for each DNS query, answers blocked domains locally and
  forwards the rest to 1.1.1.1.
- `AdGuardian.xcodeproj` — hand-written Xcode project (build not
  verified). It references the Swift sources, the entitlements and
  the blocklist/allowlist as extension resources.

## What is still missing (before this does anything real)

1. The Rust core built for iOS: run `scripts/build-ios-core.sh` on
   macOS and add the resulting `AdGuardianCore.xcframework` to the
   AdGuardianNetworkExtension target (see `docs/development.md`).
2. The Network Extension entitlement (`packet-tunnel`) and the App
   Group `group.com.mohamadjaafri.adguardian` in a paid Apple
   Developer account.
3. A real device to test on — the iOS Simulator cannot run Network
   Extensions the way a device does.

## Build

Requires macOS + Xcode. There is no Linux/Windows build for the app.
The Rust core alone builds and tests on Linux: see `core/engine`.

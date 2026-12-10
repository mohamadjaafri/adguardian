# AdGuardian architecture

## Goal

Device-level ad protection: block ad/tracker domains by filtering DNS
requests on the device itself. Local-first — no cloud backend for the
filtering itself in the MVP.

## Components

| Component | Technology | Status |
| --- | --- | --- |
| Filter engine core | Rust (`core/engine`) | Working: domain matching, blocklist, allowlist, 19 unit tests |
| DNS decision | Rust (`core/engine/src/dns.rs`) | Working: Blocked / Forward / Drop per query, 6 tests |
| C API (FFI) | Rust (`core/engine/src/ffi.rs`) | Working: engine + `adguardian_dns_decide`, 3 FFI tests |
| iOS packet tunnel | Swift (`apps/ios/NetworkExtension/PacketTunnelProvider.swift`) | Implemented, NOT built/tested (no macOS/Xcode here) |
| iOS app | Swift / SwiftUI (`apps/ios/AdGuardian`) | Implemented: toggle via NETunnelProviderManager, real stats |
| Swift FFI header | `core/bindings/swift/AdGuardianCore.h` | Done (documents the C API) |
| Android app | Kotlin + VpnService | Planned, after iOS MVP |
| Filter lists | `filters/` | Starter blocklist: 21 hand-picked ad-only domains |

## How filtering works

1. The user turns protection on in the app. The app saves a
   `NETunnelProviderManager` configuration and starts the tunnel.
2. The tunnel's DNS settings point the system resolver at the tunnel
   address (10.8.0.1), so DNS queries arrive in the tunnel as
   IPv4/UDP packets to port 53.
3. The tunnel calls the Rust core through the C API
   (`adguardian_dns_decide`) for each query.
4. Blocked domain → the core's local answer (0.0.0.0 / ::, TTL 60)
   is wrapped in an IP/UDP packet and written back into the tunnel.
5. Allowed domain → the query is sent to 1.1.1.1:53 over UDP and the
   answer is wrapped back to the client.
6. Malformed packet → dropped, never forwarded.
7. Blocked/forwarded/dropped counts are written to the App Group
   defaults and shown in the app.

## Honest limits

- **DNS blocking cannot remove every ad.** Ads served from the same
  domain as the content (first-party ads) usually cannot be blocked
  this way.
- **iOS is restrictive.** `NEPacketTunnelProvider` needs the Network
  Extension entitlement (`packet-tunnel`), a paid Apple Developer
  account, macOS + Xcode, and a real iPhone to test — the Simulator
  is not enough.
- **Nothing has been blocked on a real device yet.** The tunnel and
  the app wiring are implemented but unbuilt and untested. The first
  real test is on a Mac with a real iPhone.
- **No DNS history is stored.** The MVP keeps rule sets in memory
  only; statistics are counts, not logs.

## Privacy

- Filtering decisions happen on-device.
- No account, no tracking, no DNS query log in the MVP.
- Filter-list updates are plain file downloads; they do not send the
  user's DNS queries anywhere.

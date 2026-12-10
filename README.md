# AdGuardian

Device-level advertising protection for iOS — DNS filtering, local-first.
Public repository: https://github.com/mohamadjaafri/adguardian

> **Status (honest):** The Rust filter core and the DNS decision logic
> are finished and tested (`cargo test`: 19 tests). The iOS packet
> tunnel and the app wiring are implemented in Swift, but **never built
> or run** — there is no macOS/Xcode here. **No ad is blocked on a
> phone yet.** The first real test must happen on a Mac with a real
> iPhone. See `docs/development.md` for the exact next steps.

## What it is

- **Filter engine core (Rust), `core/engine`:** domain matching,
  blocklist, allowlist. Allowlist always wins. Case-insensitive,
  subdomain-aware. `cargo test` in `core/engine` — 19 unit tests.
- **DNS decision, `core/engine/src/dns.rs`:** parses one DNS query
  and returns Blocked (local 0.0.0.0 / :: answer, TTL 60), Forward
  or Drop (malformed packet).
- **C API, `core/engine/src/ffi.rs`:** `adguardian_engine_new`,
  `load_rules_text`, `should_block`, `adguardian_dns_decide`, and
  more. Header: `core/bindings/swift/AdGuardianCore.h`.
- **iOS packet tunnel, `apps/ios/NetworkExtension/PacketTunnelProvider.swift`:**
  `NEPacketTunnelProvider`. Reads packets from the tunnel, sends UDP
  port-53 queries to the Rust core, writes blocked answers back,
  forwards the rest to 1.1.1.1, drops malformed packets. Counts
  blocked/forwarded/dropped per day in the App Group defaults.
- **iOS app, `apps/ios/AdGuardian`:** SwiftUI dashboard. The toggle
  starts/stops the tunnel via `NETunnelProviderManager`
  (`TunnelManager.swift`); statistics come from the extension.
- **Filter list, `filters/default/blocklist.txt`:** small hand-picked
  starter list of ad-only domains (21 domains). No community list was
  copied.

## What it is not (yet)

- No ad has been blocked on a real device — the tunnel is untested.
- No filter-list update mechanism yet (pinned, checksummed downloads).
- No Android app yet (planned after the iOS MVP).
- No cloud backend in the MVP, by design.

## Quick start (Rust core)

```sh
cd core/engine
cargo test        # 19 tests
cargo fmt --check
cargo clippy -- -D warnings
```

## iOS

Requires macOS + Xcode and a real iPhone. The Rust core must first
be built for iOS — see `docs/development.md` and
`scripts/build-ios-core.sh`. Then open
`apps/ios/AdGuardian.xcodeproj` in Xcode. Signing needs a Team
(Apple ID / Developer Program); the project ships with
`CODE_SIGN_STYLE = Automatic` and no team set.

## Auf dem iPhone installieren (kostenlos, Sideloading)

Kein MacBook, kein bezahlter Apple Developer Account nötig:
GitHub Actions baut eine unsignierte `.ipa`
(`.github/workflows/build-ipa.yml`), die per
[AltStore](https://altstore.io) mit einer kostenlosen Apple ID
auf dem iPhone installiert wird. Genaue Anleitung:
[`docs/sideloading.md`](docs/sideloading.md).

> Ehrlich: Der `.ipa`-Build ist neu und **noch nie erfolgreich
> gelaufen**, und es ist nicht sicher, ob eine kostenlose Apple ID
> eine Network Extension mit Packet-Tunnel-Berechtigung signieren
> darf. Lies die Risiken in `docs/sideloading.md`, bevor du
> Zeit investierst.

## Project layout

```text
apps/ios/AdGuardian/       SwiftUI app (ContentView, TunnelManager)
apps/ios/NetworkExtension/  NEPacketTunnelProvider tunnel
apps/ios/AdGuardian.xcodeproj  Xcode project (hand-written, build not verified)
core/engine/               Rust filter engine + DNS decision + C API (tested)
core/bindings/swift/       C header for the Rust core (AdGuardianCore.h)
core/bindings/kotlin/      Kotlin/JNI bindings (planned, Android phase)
filters/default/           starter blocklist (21 ad-only domains)
filters/allowlist/         allowlist (never blocked)
filters/custom/            your own rules
docs/                      architecture, security, development
.github/workflows/        CI: cargo fmt/clippy/test
```

## Limits (honest)

DNS blocking cannot remove first-party ads — ads served from the same
domain as the content usually cannot be blocked this way. See
`docs/architecture.md`.

## Contributing

See `CONTRIBUTING.md`. License: MIT.

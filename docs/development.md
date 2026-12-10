# Development

## Rust core (works on Linux/macOS/Windows with WSL2)

```sh
cd core/engine
cargo test
cargo fmt --check
cargo clippy -- -D warnings
```

Requires a stable Rust toolchain (`rustup`). 19 tests: 10 filter
engine, 6 DNS decision, 3 FFI.

## iOS app

Requires macOS + Xcode and a real iPhone for Network Extension tests.
The iOS code has never been built — there is no macOS/Xcode in this
environment. Do not claim a successful build until Xcode says so.

### 1. Build the Rust core for iOS

```sh
scripts/build-ios-core.sh
```

This builds `libadguardian_core.a` for `aarch64-apple-ios` and packs
it into `AdGuardianCore.xcframework` (headers from
`core/bindings/swift/AdGuardianCore.h`). Requires `rustup target add
aarch64-apple-ios` and Xcode's `xcodebuild`.

### 2. Xcode-Projekt öffnen

1. Repo klonen und in Xcode `apps/ios/AdGuardian.xcodeproj` öffnen.
   (Das Projekt wurde von Hand angelegt — kein Xcode hier vorhanden,
   der Build wurde **nicht** verifiziert.)
2. Das `AdGuardianCore.xcframework` aus Schritt 1 ist bereits
   im Xcode-Projekt verlinkt (Target **AdGuardianNetworkExtension**,
   `FRAMEWORK_SEARCH_PATHS` zeigt auf das Repo-Root). Es muss
   nicht mehr von Hand in Xcode hinzugefügt werden — es muss nur
   vor dem Build erzeugt worden sein (Schritt 1). Die CI
   (`.github/workflows/build-ipa.yml`) macht genau das und baut
   danach die App unsigniert (`CODE_SIGNING_ALLOWED=NO`).
3. Im Target **AdGuardian**: unter *Signing & Capabilities* ein Team
   wählen (Apple ID / Developer Program) und *Automatically manage
   signing* aktivieren. Die Bundle-ID ist
   `com.mohamadjaafri.adguardian`.
4. Im Target **AdGuardianNetworkExtension**: dasselbe Team wählen.
   Die Bundle-ID ist
   `com.mohamadjaafri.adguardian.network-extension`.
5. Capability prüfen: Beide Targets brauchen die Capability
   **Network Extensions** mit `packet-tunnel`
   (siehe `AdGuardian.entitlements` und
   `NetworkExtension.entitlements`). Die App Group
   `group.com.mohamadjaafri.adguardian` ist nur ein Platzhalter:
   zuerst in der Apple Developer Console unter
   *Certificates, Identifiers & Profiles > Identifiers > App Groups*
   anlegen, dann in Xcode in beiden Targets unter
   *Signing & Capabilities > App Groups* aktivieren.
   Ohne die App Group sieht die App die Statistiken der Extension
   nicht (sie liest dann nur ihre eigenen Defaults).
6. iPhone per USB anschließen, als Run-Destination wählen und bauen
   (Cmd+R). Network Extensions laufen nicht im Simulator.
7. Auf dem iPhone: *Einstellungen > Allgemein > VPN & Geräteverwaltung*
   — AdGuardian als VPN erlauben, wenn iOS danach fragt. Danach den
   Schalter in der App einschalten.

### 3. Testen (erster echter Test)

1. Schalter in der App einschalten, Status muss "connected" werden.
2. Im Browser eine Seite mit Werbung öffnen, die eine geblockte
   Domain lädt (z. B. eine Seite mit DoubleClick-Anzeigen) — die
   Zähler in der App müssen steigen.
3. Eine normale Seite öffnen (z. B. example.com) — sie muss normal
   laden, der "Forwarded"-Zähler steigt.
4. Eine Domain aus `filters/allowlist/allowlist.txt` darf nie
   geblockt werden.

## Next steps (in order)

1. Mac-Build: `scripts/build-ios-core.sh`, Xcode-Projekt öffnen,
   auf einem echten iPhone bauen und testen. Alternativ ohne Mac:
   kostenloser Sideload-Weg — GitHub Actions baut die unsignierte
   `.ipa` (`.github/workflows/build-ipa.yml`), Installation per
   AltStore, siehe `docs/sideloading.md`. Achtung: Der
   `.ipa`-Workflow ist neu und noch nie erfolgreich gelaufen, und
   ob eine kostenlose Apple ID die Packet-Tunnel-Berechtigung
   signieren darf, ist ungetestet.
2. Erster Handy-Test (siehe oben) — erst dann darf behauptet werden,
   dass Werbung geblockt wird.
3. Filter-list update mechanism (pinned, checksummed downloads).
4. Android port (Kotlin + VpnService).

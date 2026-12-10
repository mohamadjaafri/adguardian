# Swift bindings

C API of the Rust core (`core/engine`, `staticlib`):
`core/engine/src/ffi.rs` exports `adguardian_engine_new`,
`adguardian_engine_load_rules_text`, `adguardian_engine_should_block`,
`adguardian_dns_decide` and more. The header
`core/bindings/swift/AdGuardianCore.h` documents them.

The iOS tunnel (`apps/ios/NetworkExtension/PacketTunnelProvider.swift`)
declares the same symbols with `@_silgen_name`, so no bridging header
is needed. Build the library for iOS first — see
`scripts/build-ios-core.sh` — and add the resulting
`AdGuardianCore.xcframework` to the AdGuardianNetworkExtension target.

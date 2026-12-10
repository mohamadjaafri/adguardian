#!/bin/sh
# Build the AdGuardian Rust core for iOS (device) and pack it into an
# .xcframework for the AdGuardianNetworkExtension target.
#
# Run on macOS with Xcode installed:
#   scripts/build-ios-core.sh
#
# Requires: rustup target aarch64-apple-ios, xcodebuild.
# Output: AdGuardianCore.xcframework (in the repo root).
# Then add it to the AdGuardianNetworkExtension target in Xcode
# (see docs/development.md). The extension declares the same symbols
# with @_silgen_name, so no bridging header is needed.
set -eu
cd "$(dirname "$0")/.."

rustup target add aarch64-apple-ios
cargo build --release --target aarch64-apple-ios --manifest-path core/engine/Cargo.toml

rm -rf AdGuardianCore.xcframework
xcodebuild -create-xcframework \
  -library core/engine/target/aarch64-apple-ios/release/libadguardian_core.a \
  -headers core/bindings/swift \
  -output AdGuardianCore.xcframework

echo "Built AdGuardianCore.xcframework"

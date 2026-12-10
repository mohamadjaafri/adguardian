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
#
# NOTE on the library path: core/engine is part of the Cargo workspace
# defined in core/Cargo.toml, so cargo puts build outputs in the
# WORKSPACE target dir core/target/ — NOT in core/engine/target/.
# A previous version of this script used core/engine/target/... and
# xcodebuild -create-xcframework failed with "the path does not point
# to a valid library". The path below is verified with test -f before
# the xcframework is created, so a missing .a fails here with a clear
# message instead of a cryptic xcodebuild error.
set -eu
cd "$(dirname "$0")/.."

rustup target add aarch64-apple-ios
cargo build --release --target aarch64-apple-ios --manifest-path core/engine/Cargo.toml

LIB="core/target/aarch64-apple-ios/release/libadguardian_core.a"
if [ ! -f "$LIB" ]; then
  echo "ERROR: Rust core library not found at $LIB" >&2
  echo "Checked the workspace target dir (core/Cargo.toml is the workspace root)." >&2
  echo "Search results for libadguardian_core.a under core/target:" >&2
  find core/target -name 'libadguardian_core.a' 2>/dev/null || true
  exit 1
fi

rm -rf AdGuardianCore.xcframework
xcodebuild -create-xcframework \
  -library "$LIB" \
  -headers core/bindings/swift \
  -output AdGuardianCore.xcframework

echo "Built AdGuardianCore.xcframework"

#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE="$ROOT/RustCore"
OUT="$ROOT/build"

if ! command -v xcodebuild >/dev/null 2>&1; then
  echo "xcodebuild is required. Install/select full Xcode first." >&2
  exit 1
fi

if ! command -v rustup >/dev/null 2>&1; then
  echo "rustup is required to install iOS Rust targets." >&2
  exit 1
fi

rustup target add aarch64-apple-ios aarch64-apple-ios-sim

cargo build --manifest-path "$CORE/Cargo.toml" --release --target aarch64-apple-ios
cargo build --manifest-path "$CORE/Cargo.toml" --release --target aarch64-apple-ios-sim

rm -rf "$OUT/RelayCore.xcframework"
mkdir -p "$OUT"

xcodebuild -create-xcframework \
  -library "$CORE/target/aarch64-apple-ios/release/librelay_core.a" \
  -headers "$CORE/include" \
  -library "$CORE/target/aarch64-apple-ios-sim/release/librelay_core.a" \
  -headers "$CORE/include" \
  -output "$OUT/RelayCore.xcframework"

echo "Built $OUT/RelayCore.xcframework"

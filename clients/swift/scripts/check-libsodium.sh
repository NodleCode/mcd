#!/bin/sh
# Fails unless every architecture of each iOS and macOS slice of swift-sodium's Clibsodium.xcframework
# exports every libsodium function the client calls. ionspin's Android libsodium was a minimal build
# without ristretto255, which only a device would catch. On iOS a missing
# symbol fails the link instead, but only the link of a device build, which no CI job runs, so this
# checks the device slice directly and guards a swift-sodium bump.
# Run after the package has resolved (`swift build` or `swift package resolve`).
set -eu
xcframework="${1:-.build/checkouts/swift-sodium/Clibsodium.xcframework}"
symbols="
crypto_core_ed25519_add
crypto_core_ristretto255_add
crypto_core_ristretto255_from_hash
crypto_core_ristretto255_is_valid_point
crypto_core_ristretto255_scalar_invert
crypto_core_ristretto255_scalar_mul
crypto_core_ristretto255_scalar_random
crypto_core_ristretto255_scalar_reduce
crypto_core_ristretto255_scalar_sub
crypto_scalarmult_ristretto255
crypto_scalarmult_ristretto255_base
"
failed=0
# ios-arm64_arm64e is the device slice. The others are what the simulator and macOS tests link.
for slice in ios-arm64_arm64e ios-arm64_arm64e_x86_64-simulator macos-arm64_arm64e_x86_64; do
  lib="$xcframework/$slice/libsodium.a"
  if [ ! -f "$lib" ]; then
    echo "missing slice: $lib"
    failed=1
    continue
  fi
  archs="$(lipo -archs "$lib" 2>/dev/null || true)"
  if [ -z "$archs" ]; then
    echo "$slice: lipo found no architectures in $lib"
    failed=1
    continue
  fi
  for arch in $archs; do
    exported="$(nm -gU -arch "$arch" "$lib" 2>/dev/null | awk '{ print $NF }')"
    missing=""
    for s in $symbols; do
      echo "$exported" | grep -qx "_$s" || missing="$missing $s"
    done
    count="$(echo "$exported" | grep -c ristretto255 || true)"
    if [ -n "$missing" ]; then
      echo "$slice $arch: missing$missing"
      failed=1
    else
      echo "$slice $arch: all $(echo $symbols | wc -w | tr -d ' ') functions ($count ristretto255 symbols)"
    fi
  done
done
exit "$failed"

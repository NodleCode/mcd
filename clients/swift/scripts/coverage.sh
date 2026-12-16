#!/bin/sh
# Fails unless the MCD library's line and region coverage both reach the threshold (default 80),
# the same bar as the Rust workspace. Run after `swift test --enable-code-coverage`.
set -eu
threshold="${1:-80}"
bin_path="$(swift build --show-bin-path)"
report="$(xcrun llvm-cov report "$bin_path/MCDPackageTests.xctest/Contents/MacOS/MCDPackageTests" \
  -instr-profile "$bin_path/codecov/default.profdata" \
  -ignore-filename-regex='(\.build|Tests)/')"
echo "$report"
echo "$report" | awk -v t="$threshold" '/^TOTAL/ {
  regions = $4; lines = $10; sub("%", "", regions); sub("%", "", lines)
  printf "regions %s%%, lines %s%%, threshold %s%%\n", regions, lines, t
  if (regions + 0 < t || lines + 0 < t) exit 1
}'

#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC="$SCRIPT_DIR/macos_nac_relay.m"
OUT="${2:-$SCRIPT_DIR/macos_nac_relay}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "[build_macos_nac_relay] ERROR: must be built on macOS (Darwin)." >&2
  exit 1
fi

ARCH_FLAGS=()
if [[ "${1:-}" == "--universal" ]]; then
  ARCH_FLAGS=(-arch x86_64 -arch arm64)
  OUT="${2:-$SCRIPT_DIR/macos_nac_relay}"
elif [[ -n "${1:-}" && "${1:-}" != "--universal" ]]; then
  OUT="$1"
fi

echo "[build_macos_nac_relay] compiling $SRC -> $OUT"
clang -fobjc-arc -O2 -Wall -Wextra -Werror \
  "${ARCH_FLAGS[@]}" \
  -framework Foundation -framework Security \
  "$SRC" -o "$OUT"

chmod 0755 "$OUT"
file "$OUT"
echo "[build_macos_nac_relay] OK. Run self-test with:"
echo "  \"$OUT\" --self-test"

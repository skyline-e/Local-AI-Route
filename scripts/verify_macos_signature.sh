#!/usr/bin/env bash
set -euo pipefail

APP="${1:-src-tauri/target/universal-apple-darwin/release/bundle/macos/Local-AI-Route.app}"
EXPECTED_ID="${2:-io.localairoute.launcher}"

test -f "$APP/Contents/_CodeSignature/CodeResources"
codesign --verify --deep --strict --verbose=2 "$APP"

for ARCH in arm64 x86_64; do
  echo "=== Verifying codesign metadata for slice: $ARCH ==="
  INFO="$(codesign -dv --arch="$ARCH" --verbose=4 "$APP" 2>&1)"
  echo "$INFO"
  grep -Fxq "Identifier=$EXPECTED_ID" <<<"$INFO"
  grep -Eq '^Sealed Resources version=[0-9]+' <<<"$INFO"
  ! grep -Fq "Sealed Resources=none" <<<"$INFO"
  ! grep -Fq "linker-signed" <<<"$INFO"
done

#!/usr/bin/env bash
# Cross-compile jsonsigner for 64-bit Windows and stage a portable bundle.
#
# Requirements:
#   rustup target add x86_64-pc-windows-gnu
#   mingw-w64-gcc (provides x86_64-w64-mingw32-gcc)
set -euo pipefail

cd "$(dirname "$0")/.."

TARGET=x86_64-pc-windows-gnu
DIST=dist/windows
NAME=jsonsigner-windows-x86_64

cargo build --release --target "$TARGET"

rm -rf "$DIST"
mkdir -p "$DIST"
cp "target/$TARGET/release/jsonsigner.exe" "$DIST/"
cp vendor/windows/eps2003csp1164.dll "$DIST/"
cp packaging/windows/README-WINDOWS.txt "$DIST/"

# The bundled test key is optional; set INCLUDE_KEYS=1 to ship it.
if [ "${INCLUDE_KEYS:-0}" = "1" ] && [ -d keys ]; then
    cp -r keys "$DIST/"
fi

mkdir -p dist
rm -f "dist/$NAME.zip"
( cd "$DIST" && zip -qr "../$NAME.zip" . )

sha256sum "$DIST/jsonsigner.exe" "$DIST/eps2003csp1164.dll"
echo "Built dist/$NAME.zip"

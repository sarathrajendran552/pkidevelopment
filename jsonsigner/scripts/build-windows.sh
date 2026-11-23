#!/usr/bin/env bash
# Cross-compile jsonsigner for 64-bit Windows and stage a portable bundle.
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
cp vendor/windows/HYP2003csp11IND64.dll "$DIST/"
if [ -f packaging/windows/README-WINDOWS.txt ]; then
    cp packaging/windows/README-WINDOWS.txt "$DIST/"
fi

# Always include test keys folder as 'keys'
if [ -d keys ]; then
    cp -r keys "$DIST/keys"
elif [ -d cert ]; then
    cp -r cert "$DIST/keys"
fi

mkdir -p dist
rm -f "dist/$NAME.zip"
( cd "$DIST" && zip -qr "../$NAME.zip" . )

sha256sum "$DIST/jsonsigner.exe" "$DIST/eps2003csp1164.dll" "$DIST/HYP2003csp11IND64.dll"
echo "Built dist/$NAME.zip"

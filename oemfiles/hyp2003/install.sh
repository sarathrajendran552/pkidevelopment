#!/usr/bin/env bash
# Install the Hypersecu HYP2003 PKCS#11 module system-wide.
# Run as: sudo ./install.sh
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="$here/libcastle_v2.so.1.0.0"
dst="/usr/lib/libcastle_v2.so.1.0.0"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run: sudo $0" >&2
  exit 1
fi
if [ ! -f "$src" ]; then
  echo "missing $src" >&2
  exit 1
fi

install -m 0644 "$src" "$dst"

mkdir -p /etc/pkcs11/modules
printf 'module: %s\n' "$dst" > /etc/pkcs11/modules/hyp2003.module

# Drop the user-level test registration (avoids exposing the same token twice).
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
  rm -f "/home/$SUDO_USER/.config/pkcs11/modules/hyp2003-local.module"
fi

echo "Installed:        $dst"
echo "p11-kit module:   /etc/pkcs11/modules/hyp2003.module"
echo
echo "Verify with:"
echo "  pkcs11-tool --module $dst -T"
echo "  pkcs11-tool --module $dst -O"

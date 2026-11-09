#!/usr/bin/env bash
# Register the HYP2003 PKCS#11 module in Chrome/Chromium's NSS database.
# Close Chrome before running. No sudo needed.
set -euo pipefail

MOD="${MOD:-/usr/lib/libcastle_v2.so.1.0.0}"
NAME="Hypersecu HYP2003"
db="$HOME/.pki/nssdb"

mkdir -p "$db"
if [ ! -f "$db/cert9.db" ]; then
  certutil -d "sql:$db" -N --empty-password
fi

if modutil -dbdir "sql:$db" -list "$NAME" >/dev/null 2>&1; then
  modutil -dbdir "sql:$db" -delete "$NAME" >/dev/null
fi

modutil -dbdir "sql:$db" -add "$NAME" -libfile "$MOD" -force
echo
modutil -dbdir "sql:$db" -list "$NAME"

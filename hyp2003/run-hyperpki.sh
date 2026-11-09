#!/bin/sh
# Launch the OEM Hypersecu HyperPKI Manager for HYP2003.
cd "$(dirname "$0")/redist" || exit 1
exec ./HyperPKIManger "$@"

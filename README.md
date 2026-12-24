# PKI Development — HYP2003 / ePass2003

This repository contains the Linux PKCS#11 command-line tool for the Feitian
ePass2003 / Hypersecu HYP2003 token, reference documentation, and the original
OEM packages and reverse-engineering evidence.

## Repository layout

| Path | Contents |
| --- | --- |
| [`qrsign-cli/`](qrsign-cli/) | Main Rust CLI project, including tests and vendored PKCS#11 modules. See [`qrsign-cli/README.md`](qrsign-cli/README.md). |
| [`docs/`](docs/) | Reference documentation and investigation notes. Start with [`docs/README.md`](docs/README.md). |
| [`oemfiles/`](oemfiles/) | Vendor installers, extracted payloads, updater images, driver/recovery scripts, tooling source, and reverse-engineering evidence. |

## Quick start

```bash
cd qrsign-cli
cargo build --release
./target/release/qrsign-cli --help
./target/release/qrsign-cli devices
./target/release/qrsign-cli info
```

## Documentation

- [`qrsign-cli/README.md`](qrsign-cli/README.md) — CLI commands, module
  discovery, build/test workflow, limitations, and troubleshooting.
- [`docs/pki-summary.md`](docs/pki-summary.md) — token setup, PKI workflows,
  storage capacity, recovery history, and tested behavior.
- [`docs/2mb-update-investigation.md`](docs/2mb-update-investigation.md) —
  HYP2003 2 MB virtual CD-ROM updater protocol investigation and evidence
  index.

## Safety notes

- Use the vendor PKCS#11 module (`libcastle_v2.so.1.0.0`), not OpenSC's
  PKCS#15 stack. OpenSC write/erase commands can damage the vendor
  filesystem.
- Do not run `init` or `pin change` on a token whose PIN or contents you cannot
  recover.
- Stop after a rejected PIN attempt and check `qrsign-cli pin info` before
  retrying; repeated failures can lock the token.

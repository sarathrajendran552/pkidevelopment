# Documentation

Reference documentation for the HYP2003 / ePass2003 token work in this
repository.

| Document | Description |
| --- | --- |
| [`pki-summary.md`](pki-summary.md) | Comprehensive token and PKI reference: environment, capabilities, storage model, key/certificate workflows, integrations, recovery history, troubleshooting, and artifact inventory. |
| [`2mb-update-investigation.md`](2mb-update-investigation.md) | HYP2003 2 MB virtual CD-ROM update investigation: artifact hashes, vendor protocol analysis, read-only USB/SCSI probe results, and links to durable evidence under `oemfiles/analysis/`. |
| [`../qrsign-cli/README.md`](../qrsign-cli/README.md) | User and operator guide for the main CLI project: build, commands, JSON output, PIN handling, and troubleshooting. |

Additional analysis notes live beside their evidence under `oemfiles/analysis/`:

- `oemfiles/analysis/hardware-probe-log.md`
- `oemfiles/analysis/static_scans/crc16_scan_notes.md`
- `oemfiles/analysis/wp_write_test/TEST-LOG.md`
- `oemfiles/hyp2003/README.md` — vendor PKCS#11 setup and recovery notes for the
  2026-11-05 token snapshot.

> Some documents preserve historical workspace paths (for example,
> `/home/user/playground/pki/...`) and describe the former web application or
> temporary test artifacts. Those reflect the original investigation record;
> the current repository layout is `qrsign-cli/`, `docs/`, and `oemfiles/`.

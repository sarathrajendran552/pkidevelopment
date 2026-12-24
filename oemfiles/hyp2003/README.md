# HYP2003 (Feitian ePass2003 Auto) on Linux

Working PKCS#11 setup for the token in this folder.

## What the token actually is

- USB ID: `096e:080a` (Feitian `ePass2003Auto`), ATR reports `epass2003`
- Model: **Hypersecu HYP2003** (HyperPKI / EnterSafe ESPK firmware)
- Serial: `2A2602248016801C`
- Token label: `HYP2003`
- Current contents: one RSA-2048 keypair labelled `Test User` (CKA_ID `01`)
  and a self-signed **Local Test (not a DSC)** certificate with the same ID.
  The private key is non-exportable.

The original eMudhra Class 3 Individual DSC was **expired** (2021-12-07 →
2023-12-07) and was erased during testing. It cannot be restored from the token.

> **Recovery note:** an accidental OpenSC `pkcs15-init -E -T` deleted the vendor
> master file. The token was recovered on 2026-11-05 with the vendor-only
> low-level initialization path. Do **not** use OpenSC write/erase commands on
> this token. See `../../docs/pki-summary.md` §2.5 and `recover-lowlevel.py`.

Stock OpenSC / `pkcs15-tool` / `opensc-pkcs11.so` do **not** work: the card holds a
Feitian `ENTERSAFE-ESPK` / `mscp` container filesystem, not PKCS#15.

## Working driver

`libcastle_v2.so.1.0.0` — Hypersecu **HyperPKI Manager for HYP2003 SDK for Linux**
(HYP2003 Standard + HYP2003 Auto), build dated 2023-02.

This is the module eMudhra emBridge expects on Linux (`/usr/lib/libcastle_v2.so.1.0.0`).

Vendor readme: `vendor-readme.txt`

## Install

```bash
sudo ./install.sh
pkcs11-tool --module /usr/lib/libcastle_v2.so.1.0.0 -T
pkcs11-tool --module /usr/lib/libcastle_v2.so.1.0.0 -O
```

`install.sh` copies the library to `/usr/lib/libcastle_v2.so.1.0.0` and registers it
with p11-kit (`/etc/pkcs11/modules/hyp2003.module`).

Device permissions: on a desktop session udev `uaccess` already grants the logged-in
user access to `/dev/bus/usb/...` (the node is `root:pcscd` with an ACL). For headless
/ SSH-only use, either add a udev rule or run the client as root:

```
SUBSYSTEM=="usb", ATTR{idVendor}=="096e", ATTR{idProduct}=="080a", TAG+="uaccess", MODE="0660", GROUP="pcscd"
```

## Test signing

```bash
./test-sign.sh                    # prompts for the PIN (hidden input)
TOKEN_PIN=12345678 ./test-sign.sh # or pass it via the environment
```

Prompts for the token PIN, signs a message with `SHA256-RSA-PKCS`, and verifies the
signature against the leaf certificate's public key.

> **PIN retries:** every wrong PIN consumes one retry. The recovered test token
> was initialized with 10 tries, but do not loop this script with guesses.

## Firefox

Settings → Privacy & Security → Certificates → **Security Devices** → **Load**

- Module name: `Hypersecu HYP2003`
- Module filename: `/usr/lib/libcastle_v2.so.1.0.0`

The token's certificates and keys then appear under **Your Certificates**.

## Chrome / Chromium

Close Chrome, then:

```bash
./chrome-nss.sh
```

This creates `~/.pki/nssdb` if needed and adds the module with `modutil`.

## SSH / git

`ssh-keygen -D` already lists the token's public keys:

```bash
ssh-keygen -D /usr/lib/libcastle_v2.so.1.0.0
```

The current token has one `ssh-rsa` key, labelled `Test User`. Add it to
GitHub/GitLab/`~/.ssh/authorized_keys` if you want to use it.

Agent usage:

```bash
eval "$(ssh-agent -s)"
ssh-add -s /usr/lib/libcastle_v2.so.1.0.0     # prompts for PIN
ssh-add -L
```

The key is non-extractable and every signature requires the PIN (and the token).

## emBridge

Once the library is at `/usr/lib/libcastle_v2.so.1.0.0`, eMudhra emBridge's Linux
provider table finds it automatically (provider "EnterSafe ePass2003 CSP v2.0").
It can also be pointed at it explicitly:

```bash
export EMBRIDGE_PKCS11_MODULE_PATH=/usr/lib/libcastle_v2.so.1.0.0
```

The emBridge `.deb` itself contains **no** token driver, only the .NET service.

## Caveats

- The vendor library talks to the token over **USB directly (libusb)**, not through
  PC/SC. Do not use `pcscd` / OpenSC's `opensc-pkcs11.so` against the same token at
  the same time — stop `pcscd` if the vendor module reports "no token".
- The token also exposes a read-only CD-ROM interface with the Windows installer;
  that is the interface used before (ISO `HyperPKI_210113`).
- The token currently holds a local self-signed test certificate, not a valid
  DSC. For real signing, generate a key on the token, obtain a CA-issued
  certificate, and import it under the same CKA_ID.

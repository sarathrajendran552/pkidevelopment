# Windows vendor PKCS#11 module

`eps2003csp1164.dll` is the 64-bit Windows PKCS#11 module for the
HyperPKI / Hypersecu ePass2003 middleware.

- Source: `HyperPKI_ePass2003_Setup.exe` (HyperPKI Middleware for ePass2003,
  v1.1.21.113, Hypersecu Information Systems Inc), payload path
  `$_2_/eps2003csp1164.dll`
- Architecture: PE32+ x86-64
- SHA-256: `9e15650420df329a9ece1a2e860ac88a712c2ff153fa3e3d4df59c2f5b930b37`
- Authenticode: signed by Hypersecu (Sectigo RSA Code Signing CA)

The module talks to the token over the Windows PC/SC stack (`WinSCard.dll`),
not directly over USB. The token must be visible to the Windows Smart Card
service (`SCardSvr`). The Windows 10/11 inbox CCID driver is sufficient; the
vendor middleware does not have to be installed. This was verified with a
HyperPKI ePass2003Auto token whose card reader appeared as
`feitian ePass2003 0`.

The EnterSafe `ePass2003-Setup.exe` installer (v1.1.25.1204) carries a
different, much larger `eps2003csp1164.dll` (SHA-256
`c86ba2c5cef3b051e92401ea25d9520047a368789d9dd74d6b2d6d8a7547522e`). That
module reports `CKR_TOKEN_NOT_PRESENT` for this HyperPKI-branded token, so it
is not bundled.

The same installer also carries the 32-bit and ARM64 builds. They are not
bundled here because the release build targets `x86_64-pc-windows-gnu`.

Check the vendor's redistribution terms before shipping this DLL.

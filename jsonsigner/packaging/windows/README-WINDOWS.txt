jsonsigner for Windows (x86-64)
===============================

Files
-----
  jsonsigner.exe          the service and popup UI
  eps2003csp1164.dll      HyperPKI ePass2003 PKCS#11 module (64-bit)

Run
---
Open a Command Prompt in this folder and start the service:

  jsonsigner.exe

Then open:

  http://127.0.0.1:5050/        service page
  http://127.0.0.1:5050/sign    signing popup

Useful options:

  jsonsigner.exe --bind 127.0.0.1:5050
  jsonsigner.exe --module "C:\path\to\eps2003csp1164.dll"
  jsonsigner.exe --slot 1
  jsonsigner.exe --keys-dir "C:\path\to\keys"
  jsonsigner.exe --list-slots

The bundled DLL is found automatically when it sits next to the executable.
If it is missing, the service falls back to
C:\Windows\System32\eps2003csp1164.dll or eps2003csp11.dll.

Token requirements
------------------
The Windows module talks to the token through the Windows Smart Card (PC/SC)
stack, unlike the Linux module which drives USB directly. Make sure:

  * the token is visible in Device Manager as a smart card / smart card reader;
  * the "Smart Card" service (SCardSvr) is running;
  * no other PKCS#11 or PC/SC client is holding the token.

The Windows 10/11 inbox CCID driver is sufficient. Installing the vendor
middleware is not required for the bundled HyperPKI module. Start the service
from your interactive desktop session; PKCS#11 calls can be much slower when
it runs in a non-interactive session (for example, over SSH or as a service).
If the token is not detected, run:

  jsonsigner.exe --list-slots

and check that the slot reports "token_present": true. If the card reader is
present but the token is not, reinsert the token or install the middleware
from the token's CD-ROM and pass its module explicitly:

  jsonsigner.exe --module "C:\Windows\System32\eps2003csp1164.dll"

Health check
------------
  curl http://127.0.0.1:5050/api/health
  curl http://127.0.0.1:5050/api/status
  curl http://127.0.0.1:5050/api/slots
  curl http://127.0.0.1:5050/api/keys

A running service with a loaded module reports "module_loaded": true. When the
token is absent, /api/keys still returns file-based keys and adds a warning
instead of failing the request.

Security
--------
The service binds to 127.0.0.1 by default. Do not expose it on a network
interface: anyone who can reach it and supply a PIN can sign with the token.
Check Hypersecu's redistribution terms before shipping the vendor DLL.

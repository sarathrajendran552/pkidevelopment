#!/usr/bin/env python3
"""Recover the HYP2003 vendor file system via E_LowLevelPKIInitToken.

The OpenSC erase removed the vendor master file (MF).  The vendor module's
C_InitToken path first calls Slot::CheckUpdate(), which fails with
0x80100026 because the file system is gone.  The auxiliary function
E_LowLevelPKIInitToken() goes straight to CToken2003::PkiInit() and recreates
MF, ADF, PIN files, and token-info, so it is the recovery path.

WARNING: this is destructive.  It creates a fresh vendor file system and may
destroy existing keys/objects.  The script refuses to run when C_GetTokenInfo
already succeeds; pass --force only if you deliberately want to reinitialize a
healthy token.

The structure layout below was recovered from CToken2003::PkiInit:
  +0x02  char*   token label
  +0x12  char*   SO PIN
  +0x1a  char*   user PIN
  +0x22  uint8   SO PIN max tries
  +0x23  uint8   user PIN max tries
  +0x3f  uint64  extra token-info qword (0 is the neutral/default value)
"""
import argparse
import ctypes
import struct
import sys

MODULE = "/usr/lib/libcastle_v2.so.1.0.0"
SLOT = 1
LABEL = b"HYP2003"
SO_PIN = b"12345678"
USER_PIN = b"12345678"
SO_TRIES = 10
USER_TRIES = 10

CK_ULONG = ctypes.c_ulong

lib = ctypes.CDLL(MODULE)
lib.C_Initialize.argtypes = [ctypes.c_void_p]
lib.C_Initialize.restype = CK_ULONG
lib.C_Finalize.argtypes = [ctypes.c_void_p]
lib.C_Finalize.restype = CK_ULONG
lib.C_GetTokenInfo.argtypes = [CK_ULONG, ctypes.c_void_p]
lib.C_GetTokenInfo.restype = CK_ULONG
lib.E_GetAuxFunctionList.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
lib.E_GetAuxFunctionList.restype = CK_ULONG


def show(name, value):
    print(f"{name}: 0x{value:08x}")
    return value


def main():
    parser = argparse.ArgumentParser(description="Recover an erased HYP2003 token.")
    parser.add_argument(
        "--force",
        action="store_true",
        help="run even if the token already looks readable (destructive!)",
    )
    args = parser.parse_args()

    rv = show("C_Initialize", lib.C_Initialize(None))
    if rv != 0:
        return rv

    try:
        token_info = ctypes.create_string_buffer(0x200)
        info_rv = lib.C_GetTokenInfo(SLOT, token_info)
        print(f"C_GetTokenInfo (health check): 0x{info_rv:08x}")
        if info_rv == 0 and not args.force:
            print(
                "ERROR: the token already responds to C_GetTokenInfo.\n"
                "Refusing to reinitialize it and destroy existing objects.\n"
                "Use --force only if you really want to wipe and recreate it.",
                file=sys.stderr,
            )
            return 2

        aux = ctypes.c_void_p()
        rv = show("E_GetAuxFunctionList", lib.E_GetAuxFunctionList(ctypes.byref(aux)))
        if rv != 0 or not aux.value:
            return rv or 0x5
        print(f"aux table: 0x{aux.value:x}")

        # The table stores each function pointer at byte offsets.  The entry for
        # E_LowLevelPKIInitToken lives at +0x02 and is unaligned.
        raw = ctypes.string_at(aux.value + 0x02, 8)
        fn_addr = struct.unpack("<Q", raw)[0]
        print(f"E_LowLevelPKIInitToken: 0x{fn_addr:x}")
        proto = ctypes.CFUNCTYPE(CK_ULONG, CK_ULONG, ctypes.c_void_p)
        low_level_init = proto(fn_addr)

        label_buf = ctypes.create_string_buffer(LABEL)
        so_buf = ctypes.create_string_buffer(SO_PIN)
        user_buf = ctypes.create_string_buffer(USER_PIN)

        info = ctypes.create_string_buffer(0x60)
        struct.pack_into(
            "<Q", info, 0x02, ctypes.addressof(label_buf)
        )
        struct.pack_into("<Q", info, 0x12, ctypes.addressof(so_buf))
        struct.pack_into("<Q", info, 0x1a, ctypes.addressof(user_buf))
        struct.pack_into("<B", info, 0x22, SO_TRIES)
        struct.pack_into("<B", info, 0x23, USER_TRIES)
        struct.pack_into("<Q", info, 0x3f, 0)

        print(
            f"calling E_LowLevelPKIInitToken(slot={SLOT}, label={LABEL!r}, "
            f"so_tries={SO_TRIES}, user_tries={USER_TRIES})"
        )
        rv = show("E_LowLevelPKIInitToken", low_level_init(SLOT, info))
        if rv != 0:
            return rv

        # 0x30-byte opaque token-info buffer is enough for this probe.
        token_info = ctypes.create_string_buffer(0x100)
        show("C_GetTokenInfo", lib.C_GetTokenInfo(SLOT, token_info))
        return 0
    finally:
        lib.C_Finalize(None)


if __name__ == "__main__":
    sys.exit(0 if main() == 0 else 1)

// rea decompile_all
// name: FUN_00401330
// address: 0x401330
// body: available
// range: 0x401330-0x4013da inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 __fastcall FUN_00401330(void *param_1)

{
  HANDLE pvVar1;
  HMODULE hModule;
  FARPROC pFVar2;
  
  if (*(int *)((int)param_1 + 0x48) != 0) {
    return 1;
  }
  if (*(int *)((int)param_1 + 0xc) == 0) {
    pvVar1 = CreateEventA((LPSECURITY_ATTRIBUTES)0x0,0,0,(LPCSTR)0x0);
    *(HANDLE *)((int)param_1 + 0xc) = pvVar1;
    if (pvVar1 == (HANDLE)0x0) {
      return 0;
    }
  }
  if (*(int *)((int)param_1 + 4) == 0) {
    hModule = LoadLibraryA(s_user32_dll_0040a05c);
    *(HMODULE *)((int)param_1 + 4) = hModule;
    if (hModule == (HMODULE)0x0) {
      return 0;
    }
    pFVar2 = GetProcAddress(hModule,s_RegisterDeviceNotificationA_0040a040);
    *(FARPROC *)((int)param_1 + 0x14) = pFVar2;
    pFVar2 = GetProcAddress(*(HMODULE *)((int)param_1 + 4),s_UnregisterDeviceNotification_0040a020);
    *(FARPROC *)((int)param_1 + 0x10) = pFVar2;
    if ((*(int *)((int)param_1 + 0x14) == 0) || (pFVar2 == (FARPROC)0x0)) {
      FreeLibrary(*(HMODULE *)((int)param_1 + 4));
      *(undefined4 *)((int)param_1 + 4) = 0;
      return 0;
    }
  }
  FUN_00401b20(param_1,(GUID *)&DAT_00408678);
  *(undefined4 *)((int)param_1 + 0x48) = 1;
  return 1;
}


// rea decompile_all
// name: FUN_00401910
// address: 0x401910
// body: available
// range: 0x401910-0x40199b inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


void __fastcall FUN_00401910(int param_1)

{
  BOOL BVar1;
  int local_4;
  
  if (*(int *)(param_1 + 0x38) != 0) {
    *(undefined4 *)(param_1 + 0x44) = 1;
    SetEvent(*(HANDLE *)(param_1 + 0xc));
    if (*(HWND *)(param_1 + 0x3c) != (HWND)0x0) {
      PostMessageA(*(HWND *)(param_1 + 0x3c),0x12,0,0);
    }
    local_4 = 10;
    do {
      if (*(int *)(param_1 + 0x38) == 0) {
        CloseHandle(*(HANDLE *)(param_1 + 0x40));
        *(undefined4 *)(param_1 + 0x40) = 0;
      }
      else {
        Sleep(100);
      }
      local_4 = local_4 + -1;
    } while (local_4 != 0);
    if (*(int *)(param_1 + 0x38) != 0) {
      BVar1 = TerminateThread(*(HANDLE *)(param_1 + 0x40),0);
      if (BVar1 != 0) {
        CloseHandle(*(HANDLE *)(param_1 + 0x40));
        *(undefined4 *)(param_1 + 0x40) = 0;
        *(undefined4 *)(param_1 + 0x38) = 0;
      }
    }
  }
  return;
}


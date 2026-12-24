// rea decompile_all
// name: FUN_00401890
// address: 0x401890
// body: available
// range: 0x401890-0x40190b inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined1 __thiscall FUN_00401890(void *this,HANDLE param_1)

{
  int iVar1;
  int iVar2;
  BOOL BVar3;
  int iVar4;
  
  if (param_1 != (HANDLE)0xffffffff) {
    iVar2 = *(int *)(*(int *)((int)this + 0x18) + 8);
    while (iVar2 != *(int *)((int)this + 0x18)) {
      if (*(HANDLE *)(iVar2 + 0x44) == param_1) {
        BVar3 = CloseHandle(param_1);
        *(undefined4 *)(iVar2 + 0x44) = 0xffffffff;
        return BVar3 == 0;
      }
      iVar4 = *(int *)(iVar2 + 0xc);
      if (iVar4 == 0) {
        iVar4 = *(int *)(iVar2 + 4);
        if (iVar2 == *(int *)(iVar4 + 0xc)) {
          do {
            iVar2 = iVar4;
            iVar4 = *(int *)(iVar2 + 4);
          } while (iVar2 == *(int *)(iVar4 + 0xc));
        }
        if (*(int *)(iVar2 + 0xc) != iVar4) {
          iVar2 = iVar4;
        }
      }
      else {
        for (iVar1 = *(int *)(iVar4 + 8); iVar2 = iVar4, iVar1 != 0; iVar1 = *(int *)(iVar1 + 8)) {
          iVar4 = iVar1;
        }
      }
    }
  }
  return 3;
}


// rea decompile_all
// name: FUN_00404480
// address: 0x404480
// body: available
// range: 0x404480-0x4044bf inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


int __cdecl FUN_00404480(char *param_1)

{
  int iVar1;
  int iVar2;
  bool bVar3;
  
  if ((*param_1 == '\0') && (*(char **)(*(int *)(param_1 + 4) + 4) == param_1)) {
    return *(int *)(param_1 + 0xc);
  }
  iVar1 = *(int *)(param_1 + 8);
  if (iVar1 == 0) {
    iVar1 = *(int *)(param_1 + 4);
    iVar2 = iVar1;
    if (param_1 == *(char **)(iVar1 + 8)) {
      do {
        iVar1 = *(int *)(iVar2 + 4);
        bVar3 = iVar2 == *(int *)(iVar1 + 8);
        iVar2 = iVar1;
      } while (bVar3);
    }
  }
  else {
    iVar2 = *(int *)(iVar1 + 0xc);
    if (iVar2 != 0) {
      do {
        iVar1 = iVar2;
        iVar2 = *(int *)(iVar2 + 0xc);
      } while (iVar2 != 0);
      return iVar1;
    }
  }
  return iVar1;
}


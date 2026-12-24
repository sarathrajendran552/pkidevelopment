// rea decompile_all
// name: FUN_004013e0
// address: 0x4013e0
// body: available
// range: 0x4013e0-0x40149e inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


void __fastcall FUN_004013e0(int param_1)

{
  int *piVar1;
  void *pvVar2;
  void *pvVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  
  *(undefined4 *)(param_1 + 0x48) = 0;
  FUN_00401910(param_1);
  piVar1 = (int *)(param_1 + 0x18);
  iVar5 = *(int *)(*(int *)(param_1 + 0x18) + 8);
  if (iVar5 != *(int *)(param_1 + 0x18)) {
    do {
      CloseHandle(*(HANDLE *)(iVar5 + 0x44));
      iVar6 = *(int *)(iVar5 + 0xc);
      if (iVar6 == 0) {
        iVar6 = *(int *)(iVar5 + 4);
        if (iVar5 == *(int *)(iVar6 + 0xc)) {
          do {
            iVar5 = iVar6;
            iVar6 = *(int *)(iVar5 + 4);
          } while (iVar5 == *(int *)(iVar6 + 0xc));
        }
        if (*(int *)(iVar5 + 0xc) != iVar6) {
          iVar5 = iVar6;
        }
      }
      else {
        for (iVar4 = *(int *)(iVar6 + 8); iVar5 = iVar6, iVar4 != 0; iVar4 = *(int *)(iVar4 + 8)) {
          iVar6 = iVar4;
        }
      }
    } while (iVar5 != *piVar1);
  }
  if (*(int *)(param_1 + 0x1c) != 0) {
    pvVar2 = *(void **)(*piVar1 + 4);
    while (pvVar3 = pvVar2, pvVar3 != (void *)0x0) {
      FUN_00403610(*(void **)((int)pvVar3 + 0xc));
      pvVar2 = *(void **)((int)pvVar3 + 8);
      FUN_00401a80((undefined4 *)((int)pvVar3 + 0x10));
      if (pvVar3 != (void *)0x0) {
        operator_delete(pvVar3);
      }
    }
    *(int *)(*piVar1 + 8) = *piVar1;
    *(undefined4 *)(*piVar1 + 4) = 0;
    *(int *)(*piVar1 + 0xc) = *piVar1;
    *(undefined4 *)(param_1 + 0x1c) = 0;
  }
  return;
}


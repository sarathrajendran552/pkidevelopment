// rea decompile_all
// name: FUN_004011d0
// address: 0x4011d0
// body: available
// range: 0x4011d0-0x40126c inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


void __fastcall FUN_004011d0(int *param_1)

{
  void *pvVar1;
  void *pvVar2;
  void **ppvVar3;
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  puStack_8 = &LAB_00406cc8;
  local_c = ExceptionList;
  local_4 = 0;
  ppvVar3 = &local_c;
  if (param_1[1] != 0) {
    pvVar1 = *(void **)(*param_1 + 4);
    ExceptionList = &local_c;
    while (pvVar2 = pvVar1, pvVar2 != (void *)0x0) {
      FUN_00403610(*(void **)((int)pvVar2 + 0xc));
      pvVar1 = *(void **)((int)pvVar2 + 8);
      FUN_00404000((void *)((int)pvVar2 + 0x10),0);
      if (pvVar2 != (void *)0x0) {
        operator_delete(pvVar2);
      }
    }
    *(int *)(*param_1 + 8) = *param_1;
    *(undefined4 *)(*param_1 + 4) = 0;
    *(int *)(*param_1 + 0xc) = *param_1;
    param_1[1] = 0;
    ppvVar3 = ExceptionList;
  }
  ExceptionList = ppvVar3;
  if ((void *)*param_1 != (void *)0x0) {
    operator_delete((void *)*param_1);
  }
  ExceptionList = local_c;
  return;
}


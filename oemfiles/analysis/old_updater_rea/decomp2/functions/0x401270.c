// rea decompile_all
// name: FUN_00401270
// address: 0x401270
// body: available
// range: 0x401270-0x401322 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


void __fastcall FUN_00401270(undefined4 *param_1)

{
  int *piVar1;
  void *pvVar2;
  void *pvVar3;
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  local_4 = 0xffffffff;
  puStack_8 = &LAB_00406cf8;
  local_c = ExceptionList;
  ExceptionList = &local_c;
  *param_1 = &PTR_FUN_004082c8;
  if ((void *)param_1[9] != (void *)0x0) {
    operator_delete((void *)param_1[9]);
  }
  piVar1 = param_1 + 6;
  local_4 = 0;
  if (param_1[7] != 0) {
    pvVar3 = *(void **)(*piVar1 + 4);
    while (pvVar3 != (void *)0x0) {
      FUN_00403620(*(void **)((int)pvVar3 + 0xc));
      pvVar2 = *(void **)((int)pvVar3 + 8);
      FUN_00404010((void *)((int)pvVar3 + 0x10),0);
      FUN_00403290(pvVar3);
      pvVar3 = pvVar2;
    }
    *(int *)(*piVar1 + 8) = *piVar1;
    *(undefined4 *)(*piVar1 + 4) = 0;
    *(int *)(*piVar1 + 0xc) = *piVar1;
    param_1[7] = 0;
  }
  if ((void *)*piVar1 != (void *)0x0) {
    operator_delete((void *)*piVar1);
  }
  ExceptionList = local_c;
  return;
}


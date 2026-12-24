// rea decompile_all
// name: FUN_004029b0
// address: 0x4029b0
// body: available
// range: 0x4029b0-0x402ab0 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 __cdecl
FUN_004029b0(undefined4 *param_1,int param_2,undefined4 param_3,undefined4 *param_4,uint *param_5)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  undefined4 *puVar4;
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  puStack_8 = &LAB_00406f90;
  local_c = ExceptionList;
  uVar3 = param_2 - (int)param_1;
  local_4 = 0;
  uVar2 = uVar3 + 1;
  if (param_4 == (undefined4 *)0x0) {
    if (param_5 != (uint *)0x0) {
      ExceptionList = &local_c;
      *param_5 = uVar2;
      local_4 = 1;
      FUN_00403270(param_1);
      ExceptionList = local_c;
      return 1;
    }
    local_4 = 2;
    ExceptionList = &local_c;
  }
  else {
    if ((param_5 != (uint *)0x0) && (uVar2 <= *param_5)) {
      puVar4 = param_4;
      ExceptionList = &local_c;
      for (uVar1 = (uVar2 & 0x7fffffff) >> 1; uVar1 != 0; uVar1 = uVar1 - 1) {
        *puVar4 = 0;
        puVar4 = puVar4 + 1;
      }
      for (uVar2 = uVar2 * 2 & 3; uVar2 != 0; uVar2 = uVar2 - 1) {
        *(undefined1 *)puVar4 = 0;
        puVar4 = (undefined4 *)((int)puVar4 + 1);
      }
      puVar4 = param_1;
      for (uVar2 = uVar3 >> 2; uVar2 != 0; uVar2 = uVar2 - 1) {
        *param_4 = *puVar4;
        puVar4 = puVar4 + 1;
        param_4 = param_4 + 1;
      }
      for (uVar3 = uVar3 & 3; uVar3 != 0; uVar3 = uVar3 - 1) {
        *(undefined1 *)param_4 = *(undefined1 *)puVar4;
        puVar4 = (undefined4 *)((int)puVar4 + 1);
        param_4 = (undefined4 *)((int)param_4 + 1);
      }
      if (param_1 != (undefined4 *)0x0) {
        operator_delete(param_1);
      }
      ExceptionList = local_c;
      return 1;
    }
    ExceptionList = &local_c;
    *param_5 = uVar2;
    local_4 = 3;
  }
  FUN_00403270(param_1);
  ExceptionList = local_c;
  return 0;
}


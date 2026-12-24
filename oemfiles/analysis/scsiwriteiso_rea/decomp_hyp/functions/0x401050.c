// rea decompile_all
// name: FUN_00401050
// address: 0x401050
// body: available
// range: 0x401050-0x401185 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 * __fastcall FUN_00401050(undefined4 *param_1)

{
  int *this;
  undefined4 *puVar1;
  int *piVar2;
  void *pvVar3;
  undefined1 *puVar4;
  undefined1 local_19;
  int *local_18;
  undefined4 *local_14;
  undefined4 *local_10;
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  puStack_8 = &LAB_00406cae;
  local_c = ExceptionList;
  this = param_1 + 6;
  local_4 = 0;
  ExceptionList = &local_c;
  local_18 = this;
  local_14 = param_1;
  FUN_00403290(this,&local_19,0);
  local_4._0_1_ = 1;
  pvVar3 = operator_new(0x50);
  *this = (int)pvVar3;
  local_4 = CONCAT31(local_4._1_3_,2);
  *(undefined1 *)(param_1 + 8) = local_19;
  param_1[7] = 0;
  FUN_00403190(this);
  puVar1 = param_1 + 9;
  local_18 = param_1 + 0xb;
  local_4 = 4;
  *puVar1 = 0;
  param_1[10] = 0;
  local_10 = puVar1;
  FUN_00403290(local_18,&local_19,0);
  local_4._0_1_ = 6;
  puVar4 = operator_new(8);
  *puVar1 = puVar4;
  param_1[10] = puVar4;
  *local_18 = (int)(puVar4 + 8);
  *puVar4 = 0;
  *param_1 = &PTR_FUN_004082d0;
  param_1[1] = 0;
  param_1[2] = 0;
  param_1[3] = 0;
  param_1[0xd] = 0;
  param_1[0xe] = 0;
  param_1[0x11] = 0;
  param_1[0x12] = 0;
  local_4 = CONCAT31(local_4._1_3_,7);
  if (param_1[7] != 0) {
    piVar2 = *(undefined4 **)(*this + 4);
    while (puVar1 = piVar2, puVar1 != (undefined4 *)0x0) {
      FUN_00403610((void *)puVar1[3]);
      local_18 = (int *)puVar1[2];
      FUN_00404000(puVar1 + 4,0);
      piVar2 = local_18;
      if (puVar1 != (undefined4 *)0x0) {
        operator_delete(puVar1);
        piVar2 = local_18;
      }
    }
    *(int *)(*this + 8) = *this;
    *(undefined4 *)(*this + 4) = 0;
    *(int *)(*this + 0xc) = *this;
    param_1[7] = 0;
  }
  ExceptionList = local_c;
  return param_1;
}


// rea decompile_all
// name: FUN_004043a0
// address: 0x4043a0
// body: available
// range: 0x4043a0-0x404462 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 * __cdecl FUN_004043a0(undefined4 *param_1)

{
  undefined4 *puVar1;
  undefined1 *puVar2;
  undefined1 local_12;
  undefined1 local_11;
  undefined4 *local_10;
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  local_4 = 0xffffffff;
  puStack_8 = &LAB_00407168;
  local_c = ExceptionList;
  local_10 = (undefined4 *)0x0;
  ExceptionList = &local_c;
  *param_1 = 0;
  param_1[1] = 0;
  FUN_00403290(param_1 + 2,&local_12,0);
  local_4 = 0;
  puVar2 = operator_new(8);
  *param_1 = puVar2;
  param_1[1] = puVar2;
  param_1[2] = puVar2 + 8;
  *puVar2 = 0;
  puVar1 = param_1 + 3;
  local_4 = 1;
  *puVar1 = 0;
  param_1[4] = 0;
  local_10 = puVar1;
  FUN_00403290(param_1 + 5,&local_11,0);
  local_4 = CONCAT31(local_4._1_3_,2);
  puVar2 = operator_new(8);
  *puVar1 = puVar2;
  param_1[4] = puVar2;
  param_1[5] = puVar2 + 8;
  *puVar2 = 0;
  param_1[6] = 0xffffffff;
  param_1[7] = 0;
  param_1[8] = 0;
  param_1[9] = 0;
  param_1[10] = 0xffffffff;
  *(undefined2 *)(param_1 + 0xb) = 0;
  param_1[0xc] = 0;
  ExceptionList = local_c;
  return param_1;
}


// rea decompile_all
// name: FUN_004022a0
// address: 0x4022a0
// body: available
// range: 0x4022a0-0x4024c6 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 FUN_004022a0(uint param_1,undefined4 param_2,undefined4 *param_3,uint *param_4)

{
  uint *puVar1;
  DWORD DVar2;
  uint uVar3;
  undefined4 *puVar4;
  uint local_30;
  undefined1 local_2c;
  undefined1 local_2b;
  undefined1 local_2a;
  undefined1 local_29;
  undefined1 local_28 [4];
  void *local_24;
  int local_20;
  undefined4 *local_18;
  undefined1 *local_14;
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  puVar1 = param_4;
  uVar3 = param_1;
  puStack_8 = &LAB_00406f58;
  local_c = ExceptionList;
  if ((param_1 == 0xffffffff) || (param_4 == (uint *)0x0)) {
    return 2;
  }
  local_30 = 0x40;
  local_4 = 0;
  ExceptionList = &local_c;
  FUN_00402b20(&local_18,0x40);
  local_4 = CONCAT31(local_4._1_3_,2);
  param_1 = param_1 & 0xffffff00;
  local_14 = FUN_00404580((undefined1 *)local_18,0x40,(undefined1 *)&param_1);
  local_2c = 0x57;
  local_2b = 0x52;
  local_2a = 0x53;
  local_29 = 0x54;
  local_28[0] = 0;
  local_4 = 4;
  FUN_00404080(&local_24);
  param_4 = (uint *)CONCAT31(param_4._1_3_,(undefined1)param_1);
  local_4._0_1_ = 6;
  FUN_004048d0(&local_24,&local_2c,(int)local_28);
  local_4._0_1_ = 7;
  DVar2 = FUN_004024d0(uVar3,(DWORD)local_24,local_20 - (int)local_24,(char)local_18,(char)&local_30
                      );
  if (DVar2 != 0) {
    local_4 = CONCAT31(local_4._1_3_,3);
    FUN_00402af0(&local_24);
    local_4 = 0xffffffff;
    FUN_00402af0(&local_18);
    ExceptionList = local_c;
    return 8;
  }
  if (param_3 == (undefined4 *)0x0) {
    *puVar1 = local_30;
    local_4 = CONCAT31(local_4._1_3_,3);
    FUN_00402af0(&local_24);
    local_4 = 0xffffffff;
    FUN_00402af0(&local_18);
    ExceptionList = local_c;
    return 0;
  }
  uVar3 = *puVar1;
  *puVar1 = local_30;
  if (uVar3 < local_30) {
    local_4 = CONCAT31(local_4._1_3_,3);
    FUN_00402af0(&local_24);
    local_4 = 0xffffffff;
    FUN_00402af0(&local_18);
    ExceptionList = local_c;
    return 4;
  }
  puVar4 = param_3;
  for (uVar3 = local_30 >> 2; uVar3 != 0; uVar3 = uVar3 - 1) {
    *puVar4 = *local_18;
    local_18 = local_18 + 1;
    puVar4 = puVar4 + 1;
  }
  for (uVar3 = local_30 & 3; uVar3 != 0; uVar3 = uVar3 - 1) {
    *(undefined1 *)puVar4 = *(undefined1 *)local_18;
    local_18 = (undefined4 *)((int)local_18 + 1);
    puVar4 = (undefined4 *)((int)puVar4 + 1);
  }
  local_4 = CONCAT31(local_4._1_3_,8);
  if (local_24 != (void *)0x0) {
    FUN_00403270(local_24);
  }
  local_4 = 0xffffffff;
  FUN_00402af0(&local_18);
  ExceptionList = local_c;
  return 0;
}


// rea decompile_all
// name: FUN_00405150
// address: 0x405150
// body: available
// range: 0x405150-0x40536f inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 __fastcall FUN_00405150(void *param_1)

{
  uint uVar1;
  int iVar2;
  char *extraout_ECX;
  char *extraout_ECX_00;
  char *extraout_ECX_01;
  char *extraout_ECX_02;
  undefined4 uVar3;
  CString aCStackY_bc [128];
  char *pcVar4;
  undefined1 local_22;
  undefined1 local_21;
  uint local_20;
  CString *local_1c;
  char *local_18;
  char *local_14;
  char *local_10;
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  local_4 = 0xffffffff;
  puStack_8 = &LAB_00407298;
  local_c = ExceptionList;
  local_20 = 0;
  ExceptionList = &local_c;
  iVar2 = FUN_00401330(*(void **)((int)param_1 + 0xc));
  if (iVar2 == 0) {
    uVar3 = 2;
    pcVar4 = extraout_ECX;
  }
  else {
    iVar2 = FUN_004014a0(*(void **)((int)param_1 + 0xc),(undefined4 *)0x0,&local_20);
    uVar1 = local_20;
    if ((iVar2 == 0) && (local_20 != 1)) {
      local_4 = 0;
      local_18 = (char *)0x0;
      local_14 = (char *)0x0;
      FUN_00403100(&local_10,&local_21,0);
      local_4._0_1_ = 1;
      if (uVar1 == 0) {
        local_18 = (char *)0x0;
      }
      else {
        local_18 = operator_new(uVar1);
      }
      local_10 = local_18 + uVar1;
      local_4 = CONCAT31(local_4._1_3_,3);
      local_22 = 0;
      local_14 = local_18;
      local_14 = (char *)FUN_00403f10(local_18,uVar1,&local_22);
      local_4 = 4;
      iVar2 = FUN_004014a0(*(void **)((int)param_1 + 0xc),(undefined4 *)local_18,&local_20);
      if (iVar2 != 0) {
        local_1c = aCStackY_bc + 0x88;
        pcVar4 = extraout_ECX_01;
        CString::CString(aCStackY_bc + 0x88,s_Device_Connect_Err__0040a18c);
        FUN_004053a0(param_1,pcVar4);
        local_4 = 5;
        if (local_18 != (char *)0x0) {
          FUN_00403290(local_18);
        }
        local_4 = 0xffffffff;
        FUN_004013e0(*(int *)((int)param_1 + 0xc));
        ExceptionList = local_c;
        return 4;
      }
      iVar2 = FUN_004015c0(*(void **)((int)param_1 + 0xc),local_18,(int *)((int)param_1 + 0x14));
      if ((iVar2 == 0) && (*(int *)((int)param_1 + 0x14) != 0)) {
        if (local_18 != (char *)0x0) {
          operator_delete(local_18);
        }
        ExceptionList = local_c;
        return 0;
      }
      local_1c = aCStackY_bc + 0x88;
      uVar3 = 5;
      pcVar4 = extraout_ECX_02;
      CString::CString(aCStackY_bc + 0x88,s_Device_Connect_Err__0040a18c);
      FUN_004053a0(param_1,pcVar4);
      local_4 = 0xffffffff;
      if (local_18 != (char *)0x0) {
        operator_delete(local_18);
        FUN_004013e0(*(int *)((int)param_1 + 0xc));
        ExceptionList = local_c;
        return 5;
      }
      goto LAB_00405352;
    }
    uVar3 = 3;
    pcVar4 = extraout_ECX_00;
  }
  local_1c = aCStackY_bc + 0x88;
  CString::CString(local_1c,s_Device_Connect_Err__0040a18c);
  FUN_004053a0(param_1,pcVar4);
LAB_00405352:
  FUN_004013e0(*(int *)((int)param_1 + 0xc));
  ExceptionList = local_c;
  return uVar3;
}


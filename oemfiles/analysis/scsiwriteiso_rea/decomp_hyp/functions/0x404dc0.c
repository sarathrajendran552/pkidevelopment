// rea decompile_all
// name: FUN_00404dc0
// address: 0x404dc0
// body: available
// range: 0x404dc0-0x405135 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined1 * __fastcall FUN_00404dc0(char *param_1)

{
  int iVar1;
  char *pcVar2;
  undefined4 uVar3;
  char *extraout_ECX;
  char *extraout_ECX_00;
  char *extraout_ECX_01;
  char *extraout_ECX_02;
  char *extraout_ECX_03;
  WPARAM WVar4;
  char cVar5;
  uint uVar6;
  CString aCStackY_d0 [128];
  HANDLE pvVar7;
  uint local_30;
  void *local_2c;
  char *local_28;
  char *local_24;
  void *local_20;
  char *local_1c;
  undefined1 *local_18;
  undefined1 *local_14;
  undefined1 *local_10;
  void *local_c;
  undefined1 *puStack_8;
  uint local_4;
  
  local_4 = 0xffffffff;
  puStack_8 = &LAB_00407250;
  local_c = ExceptionList;
  local_14 = aCStackY_d0 + 0x8c;
  ExceptionList = &local_c;
  pcVar2 = param_1;
  CString::CString(aCStackY_d0 + 0x8c,s_____________________0040a1b4);
  FUN_00405390(param_1,pcVar2);
  WVar4 = 0;
  local_18 = (undefined1 *)FUN_00405140(param_1);
  if (local_18 != (undefined1 *)0x0) {
    local_18 = aCStackY_d0 + 0x8c;
    pcVar2 = extraout_ECX;
    CString::CString(aCStackY_d0 + 0x8c,s_Device_Connect_Err__0040a1a0);
    FUN_00405390(param_1,pcVar2);
    FUN_00405e10((int)param_1);
    ExceptionList = local_c;
    return (undefined1 *)0x1;
  }
  FUN_00405e30(&local_24,*(char **)(param_1 + 0x18));
  local_4 = 0;
  FUN_00405e30(&local_28,*(char **)(param_1 + 0x1c));
  local_4 = CONCAT31(local_4._1_3_,1);
  local_2c = (void *)0x0;
  local_20 = (void *)0x0;
  local_30 = 0;
  local_14 = (undefined1 *)0x0;
  cVar5 = '\0';
  local_1c = (char *)0x0;
  iVar1 = FUN_00405c00(local_24,&local_2c,&local_30);
  if (((iVar1 == 0) && (local_2c != (void *)0x0)) && (local_30 != 0)) {
    iVar1 = FUN_00405c00(local_28,&local_20,(uint *)&local_14);
    if (((iVar1 == 0) && (local_20 != (void *)0x0)) && (local_14 != (undefined1 *)0x0)) {
      pcVar2 = FUN_00405520(*(undefined4 *)(param_1 + 0x14),local_20,'\0');
      if ((ushort)pcVar2 != 0) {
        if ((ushort)pcVar2 < 0x14) {
          local_18 = aCStackY_d0 + 0x8c;
          pcVar2 = extraout_ECX_00;
          CString::CString(aCStackY_d0 + 0x8c,s_Write_ISO_sig_Err__0040a18c);
          FUN_00405390(param_1,pcVar2);
        }
        local_4 = local_4 & 0xffffff00;
        FUN_00405ea0(&local_28);
        local_4 = 0xffffffff;
        FUN_00405ea0(&local_24);
        ExceptionList = local_c;
        return (undefined1 *)0x3;
      }
      FUN_00405460(param_1,local_30 - (local_30 & 0x7ff) >> 0xb);
      do {
        if (local_30 == 0) {
          pcVar2 = FUN_004059b0(*(undefined4 *)(param_1 + 0x14),0,cVar5);
          if ((ushort)pcVar2 == 0) {
            local_10 = aCStackY_d0 + 0x8c;
            pcVar2 = extraout_ECX_02;
            CString::CString(aCStackY_d0 + 0x8c,s_Write_iso_successfully__0040a130);
            FUN_00405390(param_1,pcVar2);
          }
          else {
            if ((ushort)pcVar2 < 0x14) {
              local_10 = aCStackY_d0 + 0x8c;
              pcVar2 = extraout_ECX_02;
              CString::CString(aCStackY_d0 + 0x8c,s_Write_ISO_end_Err__0040a16c);
              FUN_00405390(param_1,pcVar2);
            }
            local_18 = (undefined1 *)0x5;
          }
LAB_00405068:
          free(local_2c);
          local_2c = (void *)0x0;
          free(local_20);
          local_20 = (void *)0x0;
          FUN_00401890(*(void **)(param_1 + 0xc),*(HANDLE *)(param_1 + 0x14));
          param_1[0x14] = '\0';
          param_1[0x15] = '\0';
          param_1[0x16] = '\0';
          param_1[0x17] = '\0';
          FUN_004013e0(*(int *)(param_1 + 0xc));
          FUN_00405e10((int)param_1);
          local_4 = local_4 & 0xffffff00;
          FUN_00405ea0(&local_28);
          local_4 = 0xffffffff;
          FUN_00405ea0(&local_24);
          ExceptionList = local_c;
          return local_18;
        }
        uVar6 = local_30;
        if (0x7ff < local_30) {
          uVar6 = 0x800;
        }
        uVar3 = FUN_00405770();
        if ((ushort)uVar3 != 0) {
          pcVar2 = extraout_ECX_01;
          if ((ushort)uVar3 < 0x14) {
            local_10 = aCStackY_d0 + 0x8c;
            CString::CString(aCStackY_d0 + 0x8c,s_Write_ISO_Err__0040a15c);
            FUN_00405390(param_1,pcVar2);
            pcVar2 = extraout_ECX_03;
          }
          local_10 = aCStackY_d0 + 0x8c;
          CString::CString(aCStackY_d0 + 0x8c,s_Write_iso_failed__0040a148);
          FUN_00405390(param_1,pcVar2);
          local_18 = (undefined1 *)0x4;
          goto LAB_00405068;
        }
        pcVar2 = local_1c + uVar6;
        local_30 = local_30 - uVar6;
        local_10 = aCStackY_d0 + 0x8c;
        cVar5 = cVar5 + '\x01';
        local_1c = pcVar2;
        CString::CString(aCStackY_d0 + 0x8c,s_Updating____0040a180);
        FUN_00405390(param_1,pcVar2);
        FUN_004054a0(param_1,WVar4);
        WVar4 = WVar4 + 1;
      } while( true );
    }
    pvVar7 = *(HANDLE *)(param_1 + 0x14);
  }
  else {
    pvVar7 = *(HANDLE *)(param_1 + 0x14);
  }
  FUN_00401890(*(void **)(param_1 + 0xc),pvVar7);
  param_1[0x14] = '\0';
  param_1[0x15] = '\0';
  param_1[0x16] = '\0';
  param_1[0x17] = '\0';
  FUN_004013e0(*(int *)(param_1 + 0xc));
  FUN_00405e10((int)param_1);
  local_4 = local_4 & 0xffffff00;
  FUN_00405ea0(&local_28);
  local_4 = 0xffffffff;
  FUN_00405ea0(&local_24);
  ExceptionList = local_c;
  return (undefined1 *)0x2;
}


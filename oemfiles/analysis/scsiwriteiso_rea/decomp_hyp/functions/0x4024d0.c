// rea decompile_all
// name: FUN_004024d0
// address: 0x4024d0
// body: available
// range: 0x4024d0-0x402850 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


DWORD FUN_004024d0(uint param_1,DWORD param_2,undefined4 param_3,char param_4,char param_5)

{
  BOOL BVar1;
  DWORD DVar2;
  int iVar3;
  uint uVar4;
  undefined4 *puVar5;
  char *pcVar6;
  undefined4 *puVar7;
  char *pcVar8;
  undefined1 unaff_retaddr;
  uint uVar9;
  undefined1 uStack00000011;
  undefined1 uStack00000012;
  undefined1 uStack00000013;
  undefined4 uStack00000015;
  undefined4 uStack00000038;
  undefined1 uStack0000003c;
  undefined1 uStack0000003d;
  undefined1 uStack0000003e;
  undefined1 uStack0000003f;
  undefined1 uStack00000040;
  uint uStack00000044;
  undefined4 uStack00000048;
  undefined4 uStack0000004c;
  undefined4 uStack00000050;
  undefined1 uStack00000054;
  undefined1 uStack00000055;
  undefined1 uStack00000056;
  undefined1 uStack00000057;
  undefined1 uStack00000058;
  undefined1 uStack00000059;
  undefined1 uStack0000005d;
  undefined4 uStack00000088;
  HANDLE in_stack_0000428c;
  HANDLE pvVar10;
  undefined4 *in_stack_00004290;
  uint in_stack_00004294;
  char *in_stack_00004298;
  uint *in_stack_0000429c;
  
  FUN_00406780(unaff_retaddr);
  param_2 = 0;
  uVar9 = 0;
  param_1 = 0;
  if (in_stack_00004294 == 0) {
    pvVar10 = in_stack_0000428c;
  }
  else {
    while( true ) {
      puVar5 = &uStack00000038;
      for (iVar3 = 0x1094; iVar3 != 0; iVar3 = iVar3 + -1) {
        *puVar5 = 0;
        puVar5 = puVar5 + 1;
      }
      uStack00000038._0_2_ = 0x2c;
      uStack00000038._3_1_ = 0;
      uStack0000003c = 1;
      uStack0000003d = 0;
      uStack0000003e = 10;
      uStack0000003f = 0x18;
      uStack00000040 = 0;
      uStack00000048 = 2;
      uStack0000004c = 0x50;
      uStack00000050 = 0x30;
      uStack00000054 = 0xff;
      uStack00000055 = 0x45;
      uStack00000056 = 0x50;
      uStack00000057 = 0x41;
      uStack00000058 = 0x53;
      uStack00000059 = 0x53;
      uStack0000005d = 0x55;
      if (in_stack_00004290 != (undefined4 *)0x0) {
        puVar5 = in_stack_00004290;
        puVar7 = &uStack00000088;
        for (uVar4 = in_stack_00004294 >> 2; uVar4 != 0; uVar4 = uVar4 - 1) {
          *puVar7 = *puVar5;
          puVar5 = puVar5 + 1;
          puVar7 = puVar7 + 1;
        }
        for (uVar4 = in_stack_00004294 & 3; uVar4 != 0; uVar4 = uVar4 - 1) {
          *(undefined1 *)puVar7 = *(undefined1 *)puVar5;
          puVar5 = (undefined4 *)((int)puVar5 + 1);
          puVar7 = (undefined4 *)((int)puVar7 + 1);
        }
      }
      pvVar10 = in_stack_0000428c;
      BVar1 = DeviceIoControl(in_stack_0000428c,0x4d004,&uStack00000038,in_stack_00004294 + 0x50,
                              &uStack00000038,in_stack_00004294 + 0x50,&param_2,(LPOVERLAPPED)0x0);
      if (BVar1 != 0) break;
      uVar9 = uVar9 + 1;
      if (4 < uVar9) {
        DVar2 = GetLastError();
        return DVar2;
      }
      Sleep(200);
      in_stack_0000428c = pvVar10;
    }
  }
  uVar9 = 0;
  while( true ) {
    while( true ) {
      puVar5 = &uStack00000038;
      for (iVar3 = 0x1094; iVar3 != 0; iVar3 = iVar3 + -1) {
        *puVar5 = 0;
        puVar5 = puVar5 + 1;
      }
      uStack00000038._0_2_ = 0x2c;
      uStack00000038._3_1_ = 0;
      uStack0000003c = 1;
      uStack0000003d = 0;
      uStack0000003e = 10;
      uStack0000003f = 0x18;
      uStack00000040 = 1;
      uStack00000044 = 0x1040;
      uStack00000048 = 100;
      uStack0000004c = 0x50;
      uStack00000050 = 0x30;
      uStack00000054 = 0xff;
      uStack00000055 = 0x45;
      uStack00000056 = 0x50;
      uStack00000057 = 0x41;
      uStack00000058 = 0x53;
      uStack00000059 = 0x53;
      uStack0000005d = 0x55;
      BVar1 = DeviceIoControl(in_stack_0000428c,0x4d004,&uStack00000038,0x1090,&uStack00000038,
                              0x1090,&param_2,(LPOVERLAPPED)0x0);
      if (BVar1 != 0) break;
      uVar9 = uVar9 + 1;
      if (0x13 < uVar9) {
        param_4 = '\0';
        puVar5 = (undefined4 *)&stack0x00000011;
        for (iVar3 = 9; iVar3 != 0; iVar3 = iVar3 + -1) {
          *puVar5 = 0;
          puVar5 = puVar5 + 1;
        }
        *(undefined2 *)puVar5 = 0;
        *(undefined1 *)((int)puVar5 + 2) = 0;
        DVar2 = GetLastError();
        sprintf(&param_4,s_apdu_ret_err_0x_08x_0040a088,DVar2);
        MessageBoxA((HWND)0x0,&param_4,s_InitLib_SCSI_0040a078,0);
        DVar2 = GetLastError();
        return DVar2;
      }
      Sleep(1);
    }
    if (in_stack_00004298 != (char *)0x0) break;
    if (in_stack_0000429c == (uint *)0x0) {
      return 2;
    }
    *in_stack_0000429c = uStack00000044;
  }
  if (in_stack_0000429c == (uint *)0x0) {
    return 2;
  }
  if (*in_stack_0000429c < uStack00000044) {
    *in_stack_0000429c = uStack00000044;
    return 4;
  }
  pcVar6 = (char *)&uStack00000088;
  pcVar8 = in_stack_00004298;
  for (uVar9 = uStack00000044 >> 2; uVar9 != 0; uVar9 = uVar9 - 1) {
    *(undefined4 *)pcVar8 = *(undefined4 *)pcVar6;
    pcVar6 = pcVar6 + 4;
    pcVar8 = pcVar8 + 4;
  }
  for (uVar9 = uStack00000044 & 3; uVar9 != 0; uVar9 = uVar9 - 1) {
    *pcVar8 = *pcVar6;
    pcVar6 = pcVar6 + 1;
    pcVar8 = pcVar8 + 1;
  }
  if ((uStack00000044 != 2) || (*in_stack_00004298 != 'a')) {
    *in_stack_0000429c = uStack00000044;
    return 0;
  }
  param_4 = '\0';
  uStack00000011 = 0xc0;
  uStack00000012 = 0;
  uStack00000013 = 0;
  puVar5 = &uStack00000015;
  for (iVar3 = 6; iVar3 != 0; iVar3 = iVar3 + -1) {
    *puVar5 = 0;
    puVar5 = puVar5 + 1;
  }
  *(undefined2 *)puVar5 = 0;
  *(undefined1 *)((int)puVar5 + 2) = 0;
  param_5 = in_stack_00004298[1];
  if (param_5 == '\0') {
    param_5 = -0x80;
  }
  param_1 = *in_stack_0000429c;
  DVar2 = FUN_004024d0((uint)pvVar10,(DWORD)&param_4,5,(char)in_stack_00004298,(char)&param_1);
  if (DVar2 == 0) {
    *in_stack_0000429c = param_1;
    return 0;
  }
  return 8;
}


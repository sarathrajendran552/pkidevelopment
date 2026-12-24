// rea decompile_all
// name: FUN_004015c0
// address: 0x4015c0
// body: available
// range: 0x4015c0-0x401883 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 __thiscall FUN_004015c0(void *this,char *param_1,int *param_2)

{
  char cVar1;
  undefined1 *puVar2;
  int iVar3;
  bool bVar4;
  undefined4 *puVar5;
  char *pcVar6;
  HANDLE pvVar7;
  uint uVar8;
  undefined4 extraout_ECX;
  int *piVar9;
  undefined4 *unaff_EDI;
  undefined1 auStackY_154 [128];
  undefined4 *in_stack_ffffff34;
  int iVar10;
  undefined1 **ppuVar11;
  undefined4 uVar12;
  undefined4 *puVar13;
  undefined1 **ppuVar14;
  undefined1 local_aa;
  undefined1 local_a9;
  undefined1 *local_a8;
  int local_a4 [2];
  undefined4 local_9c [3];
  undefined1 *local_90;
  LPCSTR local_8c;
  undefined4 local_88;
  undefined4 local_80 [13];
  undefined4 local_4c [16];
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  puStack_8 = &LAB_00406d78;
  local_c = ExceptionList;
  local_4 = 0;
  ExceptionList = &local_c;
  FUN_00402f00(local_9c);
  uVar8 = 0xffffffff;
  pcVar6 = param_1;
  do {
    if (uVar8 == 0) break;
    uVar8 = uVar8 - 1;
    cVar1 = *pcVar6;
    pcVar6 = pcVar6 + 1;
  } while (cVar1 != '\0');
  local_4._0_1_ = 1;
  local_aa = local_a9;
  iVar10 = 0x40162e;
  FUN_00404690(local_9c,param_1,(int)(param_1 + (~uVar8 - 1)),&local_aa);
  piVar9 = (int *)((int)this + 0x18);
  local_4 = CONCAT31(local_4._1_3_,3);
  FUN_004031d0(piVar9,local_a4,local_9c);
  if (local_a4[0] == *piVar9) {
LAB_00401669:
    puVar5 = FUN_00403f30(local_80);
    local_4._0_1_ = 4;
    pcVar6 = (char *)FUN_00402bd0(local_4c,local_9c,puVar5,unaff_EDI);
    local_a8 = auStackY_154 + 0x94;
    local_4._0_1_ = 5;
    uVar12 = extraout_ECX;
    FUN_00402b00(auStackY_154 + 0x94,local_a4);
    ppuVar11 = &local_90;
    iVar10 = 0x4016b5;
    piVar9 = FUN_00402b80(piVar9,ppuVar11,uVar12,pcVar6);
    local_a4[0] = *piVar9;
    local_4._0_1_ = 4;
    FUN_00401a80(local_4c);
    local_4 = CONCAT31(local_4._1_3_,3);
    FUN_004019a0(local_80);
  }
  else {
    ppuVar11 = (undefined1 **)0x401662;
    bVar4 = FUN_00403fa0(local_9c,(undefined4 *)(local_a4[0] + 0x10));
    if (bVar4) goto LAB_00401669;
  }
  iVar3 = local_a4[0];
  if (*(int *)(local_a4[0] + 0x44) == -1) {
    ppuVar14 = &local_a8;
    puVar5 = (undefined4 *)(local_a4[0] + 0x28);
    puVar13 = (undefined4 *)0x0;
    local_90 = auStackY_154 + 0x88;
    local_a8 = (undefined1 *)0x0;
    FUN_004032b0(auStackY_154 + 0x88,puVar5);
    iVar10 = FUN_004029b0(in_stack_ffffff34,iVar10,ppuVar11,puVar13,(uint *)ppuVar14);
    puVar2 = local_a8;
    if ((iVar10 == 0) || (local_a8 == (undefined1 *)0x0)) {
      local_4 = 0xffffffff;
      FUN_00402af0(local_9c);
      ExceptionList = local_c;
      return 1;
    }
    local_4._0_1_ = 6;
    FUN_00402f10(&local_8c,(uint)local_a8);
    local_4._0_1_ = 8;
    local_aa = 0;
    iVar10 = 0x401762;
    local_88 = FUN_00403f10(local_8c,(int)puVar2,&local_aa);
    ppuVar11 = &local_a8;
    local_4._0_1_ = 9;
    uVar12 = 0x401781;
    puVar13 = (undefined4 *)FUN_00402b10(&local_8c,0);
    local_90 = auStackY_154 + 0x88;
    FUN_004032b0(auStackY_154 + 0x88,puVar5);
    iVar10 = FUN_004029b0(in_stack_ffffff34,iVar10,uVar12,puVar13,(uint *)ppuVar11);
    if (iVar10 == 0) {
      local_4 = CONCAT31(local_4._1_3_,3);
      FUN_00402af0(&local_8c);
      local_4 = 10;
    }
    else {
      pvVar7 = CreateFileA(local_8c,0xc0000000,3,(LPSECURITY_ATTRIBUTES)0x0,3,0,(HANDLE)0x0);
      *(HANDLE *)(iVar3 + 0x44) = pvVar7;
      if (pvVar7 != (HANDLE)0xffffffff) {
        if (param_2 != (int *)0x0) {
          *param_2 = (int)pvVar7;
        }
        local_4 = CONCAT31(local_4._1_3_,3);
        FUN_00402af0(&local_8c);
        goto LAB_0040185f;
      }
      local_4 = CONCAT31(local_4._1_3_,3);
      FUN_00402af0(&local_8c);
      local_4 = 0xb;
    }
    FUN_00402af0(local_9c);
    uVar12 = 1;
  }
  else {
    if (param_2 != (int *)0x0) {
      *param_2 = *(int *)(local_a4[0] + 0x44);
    }
LAB_0040185f:
    local_4 = 0xffffffff;
    FUN_00402af0(local_9c);
    uVar12 = 0;
  }
  ExceptionList = local_c;
  return uVar12;
}


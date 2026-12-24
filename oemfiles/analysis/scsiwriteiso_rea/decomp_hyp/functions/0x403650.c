// rea decompile_all
// name: FUN_00403650
// address: 0x403650
// body: available
// range: 0x403650-0x403be5 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 * __thiscall FUN_00403650(void *this,undefined4 *param_1,char *param_2,char *param_3)

{
  bool bVar1;
  int *piVar2;
  char **ppcVar3;
  char *pcVar4;
  char *pcVar5;
  undefined4 *puVar6;
  char *pcVar7;
  char cVar8;
  char *pcVar9;
  char **ppcVar10;
  char *pcVar11;
  undefined1 local_19;
  char *local_18;
  undefined4 local_14;
  undefined4 local_10;
  undefined4 local_c;
  undefined4 local_8 [2];
  
  pcVar4 = param_3;
  pcVar9 = param_2;
  pcVar5 = *(char **)this;
  if (param_2 == *(char **)(pcVar5 + 8)) {
    if (*(int *)((int)this + 4) == 0) {
      bVar1 = true;
      pcVar9 = *(char **)(pcVar5 + 4);
      while (pcVar9 != (char *)0x0) {
        bVar1 = FUN_00403f90((undefined4 *)pcVar4,(undefined4 *)(pcVar9 + 0x10));
        pcVar5 = pcVar9;
        if (bVar1) {
          pcVar9 = *(char **)(pcVar9 + 8);
        }
        else {
          pcVar9 = *(char **)(pcVar9 + 0xc);
        }
      }
      local_18 = pcVar5;
      if (bVar1 != false) {
        piVar2 = (int *)FUN_00402bb0(this,&local_14);
        if (local_18 == (char *)*piVar2) {
          ppcVar10 = &param_3;
          param_3 = (char *)CONCAT31(param_3._1_3_,1);
          ppcVar3 = (char **)FUN_00404180(this,&local_10,(int)pcVar5,(int)pcVar5,
                                          (undefined4 *)pcVar4,0);
          goto LAB_0040372a;
        }
        local_18 = (char *)FUN_00404470(local_18);
      }
      bVar1 = FUN_00403f90((undefined4 *)(local_18 + 0x10),(undefined4 *)pcVar4);
      if (bVar1) {
        ppcVar10 = &param_2;
        param_2 = (char *)CONCAT31(param_2._1_3_,1);
        ppcVar3 = (char **)FUN_00404180(this,&local_c,0,(int)pcVar5,(undefined4 *)pcVar4,0);
      }
      else {
        ppcVar10 = (char **)&local_19;
        ppcVar3 = &local_18;
        local_19 = 0;
      }
LAB_0040372a:
      FUN_00404090(local_8,ppcVar3,(undefined1 *)ppcVar10);
      *param_1 = local_8[0];
      return param_1;
    }
    pcVar5 = param_2 + 0x10;
    bVar1 = FUN_00403f90((undefined4 *)param_3,(undefined4 *)pcVar5);
    if (bVar1) {
      if (((pcVar9 == *(char **)this) || (pcVar9 != (char *)0x0)) ||
         (bVar1 = FUN_00403f90((undefined4 *)pcVar4,(undefined4 *)0x10), bVar1)) {
        pcVar4 = FUN_004045a0((undefined4 *)pcVar4);
        *(char **)(pcVar9 + 8) = pcVar4;
        pcVar5 = *(char **)this;
        if (pcVar9 == pcVar5) {
          *(char **)(pcVar5 + 4) = pcVar4;
          *(char **)(*(int *)this + 0xc) = pcVar4;
        }
        else if (pcVar9 == *(char **)(pcVar5 + 8)) {
          *(char **)(pcVar5 + 8) = pcVar4;
        }
      }
      else {
        pcVar4 = FUN_004045a0((undefined4 *)pcVar4);
        _DAT_0000000c = pcVar4;
        if (*(int *)(*(int *)this + 0xc) == 0) {
          *(char **)(*(int *)this + 0xc) = pcVar4;
        }
      }
      *(char **)(pcVar4 + 4) = pcVar9;
      pcVar4[8] = '\0';
      pcVar4[9] = '\0';
      pcVar4[10] = '\0';
      pcVar4[0xb] = '\0';
      pcVar4[0xc] = '\0';
      pcVar4[0xd] = '\0';
      pcVar4[0xe] = '\0';
      pcVar4[0xf] = '\0';
      FUN_00404720(pcVar4,(int *)(*(int *)this + 4));
      *(int *)((int)this + 4) = *(int *)((int)this + 4) + 1;
      *param_1 = pcVar4;
      return param_1;
    }
    bVar1 = FUN_00403f90((undefined4 *)pcVar5,(undefined4 *)pcVar4);
    if (!bVar1) {
      *param_1 = pcVar9;
      return param_1;
    }
    pcVar5 = (char *)FUN_00403f30((int)pcVar9);
    if (pcVar5 == *(char **)this) {
      if ((pcVar9 == *(char **)this) ||
         ((pcVar9 == (char *)0x0 &&
          (bVar1 = FUN_00403f90((undefined4 *)pcVar4,(undefined4 *)0x10), bVar1)))) {
        pcVar4 = FUN_004045a0((undefined4 *)pcVar4);
        *(char **)(pcVar9 + 8) = pcVar4;
        pcVar5 = *(char **)this;
        if (pcVar9 == pcVar5) {
          *(char **)(pcVar5 + 4) = pcVar4;
          *(char **)(*(int *)this + 0xc) = pcVar4;
        }
        else if (pcVar9 == *(char **)(pcVar5 + 8)) {
          *(char **)(pcVar5 + 8) = pcVar4;
        }
      }
      else {
        pcVar4 = FUN_004045a0((undefined4 *)pcVar4);
        *(char **)(pcVar9 + 0xc) = pcVar4;
        if (pcVar9 == *(char **)(*(int *)this + 0xc)) {
          *(char **)(*(int *)this + 0xc) = pcVar4;
        }
      }
      *(char **)(pcVar4 + 4) = pcVar9;
      pcVar4[8] = '\0';
      pcVar4[9] = '\0';
      pcVar4[10] = '\0';
      pcVar4[0xb] = '\0';
      pcVar4[0xc] = '\0';
      pcVar4[0xd] = '\0';
      pcVar4[0xe] = '\0';
      pcVar4[0xf] = '\0';
      FUN_00404720(pcVar4,(int *)(*(int *)this + 4));
      *(int *)((int)this + 4) = *(int *)((int)this + 4) + 1;
      *param_1 = pcVar4;
      return param_1;
    }
    bVar1 = FUN_00403f90((undefined4 *)pcVar4,(undefined4 *)(pcVar5 + 0x10));
    if (bVar1) {
      if (*(int *)(pcVar9 + 0xc) == 0) {
        if ((pcVar9 == *(char **)this) ||
           ((pcVar9 == (char *)0x0 &&
            (bVar1 = FUN_00403f90((undefined4 *)pcVar4,(undefined4 *)0x10), bVar1)))) {
          pcVar4 = FUN_004045a0((undefined4 *)pcVar4);
          *(char **)(pcVar9 + 8) = pcVar4;
          pcVar5 = *(char **)this;
          if (pcVar9 == pcVar5) {
            *(char **)(pcVar5 + 4) = pcVar4;
            *(char **)(*(int *)this + 0xc) = pcVar4;
          }
          else if (pcVar9 == *(char **)(pcVar5 + 8)) {
            *(char **)(pcVar5 + 8) = pcVar4;
          }
        }
        else {
          pcVar4 = FUN_004045a0((undefined4 *)pcVar4);
          *(char **)(pcVar9 + 0xc) = pcVar4;
          if (pcVar9 == *(char **)(*(int *)this + 0xc)) {
            *(char **)(*(int *)this + 0xc) = pcVar4;
          }
        }
        *(char **)(pcVar4 + 4) = pcVar9;
        pcVar4[8] = '\0';
        pcVar4[9] = '\0';
        pcVar4[10] = '\0';
        pcVar4[0xb] = '\0';
        pcVar4[0xc] = '\0';
        pcVar4[0xd] = '\0';
        pcVar4[0xe] = '\0';
        pcVar4[0xf] = '\0';
        FUN_00404720(pcVar4,(int *)(*(int *)this + 4));
        *(int *)((int)this + 4) = *(int *)((int)this + 4) + 1;
        *param_1 = pcVar4;
        return param_1;
      }
      if (((pcVar5 == *(char **)this) || (pcVar5 != (char *)0x0)) ||
         (bVar1 = FUN_00403f90((undefined4 *)pcVar4,(undefined4 *)0x10), bVar1)) {
        pcVar4 = FUN_004045a0((undefined4 *)pcVar4);
        *(char **)(pcVar5 + 8) = pcVar4;
        pcVar9 = *(char **)this;
        if (pcVar5 == pcVar9) {
          *(char **)(pcVar9 + 4) = pcVar4;
          *(char **)(*(int *)this + 0xc) = pcVar4;
        }
        else if (pcVar5 == *(char **)(pcVar9 + 8)) {
          *(char **)(pcVar9 + 8) = pcVar4;
        }
      }
      else {
        pcVar4 = FUN_004045a0((undefined4 *)pcVar4);
        _DAT_0000000c = pcVar4;
        if (*(int *)(*(int *)this + 0xc) == 0) {
          *(char **)(*(int *)this + 0xc) = pcVar4;
        }
      }
      *(char **)(pcVar4 + 4) = pcVar5;
      pcVar4[8] = '\0';
      pcVar4[9] = '\0';
      pcVar4[10] = '\0';
      pcVar4[0xb] = '\0';
      pcVar4[0xc] = '\0';
      pcVar4[0xd] = '\0';
      pcVar4[0xe] = '\0';
      pcVar4[0xf] = '\0';
      FUN_00404720(pcVar4,(int *)(*(int *)this + 4));
      *(int *)((int)this + 4) = *(int *)((int)this + 4) + 1;
      *param_1 = pcVar4;
      return param_1;
    }
    bVar1 = true;
    pcVar5 = *(char **)this;
    pcVar9 = *(char **)(*(char **)this + 4);
    while (pcVar9 != (char *)0x0) {
      bVar1 = FUN_00403f90((undefined4 *)pcVar4,(undefined4 *)(pcVar9 + 0x10));
      pcVar5 = pcVar9;
      if (bVar1) {
        pcVar9 = *(char **)(pcVar9 + 8);
      }
      else {
        pcVar9 = *(char **)(pcVar9 + 0xc);
      }
    }
    local_18 = pcVar5;
    if (bVar1 != false) {
      piVar2 = (int *)FUN_00402bb0(this,&local_c);
      if (local_18 == (char *)*piVar2) {
        ppcVar10 = &param_3;
        param_3 = (char *)CONCAT31(param_3._1_3_,1);
        ppcVar3 = (char **)FUN_00404180(this,&local_10,(int)pcVar5,(int)pcVar5,(undefined4 *)pcVar4,
                                        0);
        goto LAB_00403a91;
      }
      local_18 = (char *)FUN_00404470(local_18);
    }
    bVar1 = FUN_00403f90((undefined4 *)(local_18 + 0x10),(undefined4 *)pcVar4);
    if (bVar1) {
      ppcVar10 = &param_2;
      param_2 = (char *)CONCAT31(param_2._1_3_,1);
      ppcVar3 = (char **)FUN_00404180(this,&local_14,0,(int)pcVar5,(undefined4 *)pcVar4,0);
    }
    else {
      ppcVar10 = (char **)&local_19;
      ppcVar3 = &local_18;
      local_19 = 0;
    }
LAB_00403a91:
    FUN_00404090(local_8,ppcVar3,(undefined1 *)ppcVar10);
    *param_1 = local_8[0];
    return param_1;
  }
  pcVar11 = pcVar9;
  if (param_2 == pcVar5) {
    bVar1 = FUN_00403f90((undefined4 *)(*(int *)(pcVar5 + 0xc) + 0x10),(undefined4 *)param_3);
    if (!bVar1) {
      puVar6 = (undefined4 *)FUN_00403bf0(this,local_8,pcVar4);
      *param_1 = *puVar6;
      return param_1;
    }
    pcVar5 = *(char **)(*(int *)this + 0xc);
  }
  else {
    pcVar5 = (char *)FUN_00404470(param_2);
    pcVar4 = param_3;
    bVar1 = FUN_00403f90((undefined4 *)param_3,(undefined4 *)(pcVar9 + 0x10));
    param_3 = (char *)CONCAT31(param_3._1_3_,bVar1);
    if ((!bVar1) ||
       (bVar1 = FUN_00403f90((undefined4 *)(pcVar5 + 0x10),(undefined4 *)pcVar4), !bVar1)) {
      pcVar7 = (char *)FUN_00403f30((int)pcVar9);
      cVar8 = (char)param_3 == '\0';
      if ((char)param_3 == '\0') {
        bVar1 = FUN_00403f90((undefined4 *)(pcVar9 + 0x10),(undefined4 *)pcVar4);
        param_2 = (char *)CONCAT31(param_2._1_3_,bVar1);
        if (!bVar1) goto LAB_00403bb7;
        if ((pcVar7 == *(char **)this) ||
           (bVar1 = FUN_00403f90((undefined4 *)pcVar4,(undefined4 *)(pcVar7 + 0x10)), bVar1)) {
          if (*(int *)(pcVar9 + 0xc) != 0) {
            pcVar11 = (char *)0x0;
            pcVar9 = pcVar7;
            goto LAB_00403ad4;
          }
          pcVar5 = pcVar9;
          goto LAB_00403ad2;
        }
        cVar8 = (char)param_2;
      }
      if ((char)param_3 != cVar8) {
        puVar6 = (undefined4 *)FUN_00403bf0(this,local_8,pcVar4);
        *param_1 = *puVar6;
        return param_1;
      }
LAB_00403bb7:
      *param_1 = pcVar9;
      return param_1;
    }
    if (*(int *)(pcVar5 + 0xc) != 0) {
      pcVar11 = (char *)0x0;
      pcVar7 = pcVar9;
      goto LAB_00403ad4;
    }
    pcVar11 = pcVar5;
  }
LAB_00403ad2:
  pcVar7 = (char *)0x0;
  pcVar9 = pcVar5;
LAB_00403ad4:
  FUN_00404180(this,param_1,(int)pcVar7,(int)pcVar9,(undefined4 *)pcVar4,(int)pcVar11);
  return param_1;
}


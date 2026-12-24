// rea decompile_all
// name: FUN_00403430
// address: 0x403430
// body: available
// range: 0x403430-0x40360f inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


void __thiscall FUN_00403430(void *this,undefined4 *param_1,undefined1 *param_2,undefined1 *param_3)

{
  undefined1 uVar1;
  int iVar2;
  undefined4 *puVar3;
  undefined4 *puVar4;
  undefined1 **ppuVar5;
  void *pvVar6;
  undefined1 *puVar7;
  uint uVar8;
  uint uVar9;
  undefined1 *puVar10;
  size_t _Size;
  undefined1 *local_4;
  
  puVar10 = param_2;
  if (param_2 != (undefined1 *)0x0) {
    iVar2 = *(int *)((int)this + 4);
    if (param_2 <= (undefined1 *)(*(int *)((int)this + 8) - iVar2)) {
      puVar3 = *(undefined4 **)((int)this + 4);
      puVar7 = (undefined1 *)(iVar2 - (int)param_1);
      uVar1 = *param_3;
      local_4 = (undefined1 *)CONCAT31((int3)((uint)this >> 8),uVar1);
      param_3 = puVar7;
      if (param_2 < puVar7) {
        puVar4 = (undefined4 *)((int)puVar3 - (int)param_2);
        if (puVar3 != puVar4) {
          memmove(puVar3,puVar4,(int)puVar3 - (int)puVar4);
        }
        *(undefined1 **)((int)this + 4) = puVar10 + *(int *)((int)this + 4);
        puVar7 = (undefined1 *)((int)puVar3 + (-(int)puVar10 - (int)param_1));
        if (0 < (int)puVar7) {
          memmove((void *)((int)puVar3 - (int)puVar7),param_1,(size_t)puVar7);
        }
        uVar1 = SUB41(local_4,0);
        for (uVar8 = (uint)puVar10 >> 2; uVar8 != 0; uVar8 = uVar8 - 1) {
          *param_1 = CONCAT22(CONCAT11(uVar1,uVar1),CONCAT11(uVar1,uVar1));
          param_1 = param_1 + 1;
        }
        for (uVar8 = (uint)puVar10 & 3; uVar8 != 0; uVar8 = uVar8 - 1) {
          *(undefined1 *)param_1 = uVar1;
          param_1 = (undefined4 *)((int)param_1 + 1);
        }
        return;
      }
      uVar8 = (int)param_2 - (int)puVar7;
      if (uVar8 != 0) {
        puVar4 = puVar3;
        for (uVar9 = uVar8 >> 2; uVar9 != 0; uVar9 = uVar9 - 1) {
          *puVar4 = CONCAT22(CONCAT11(uVar1,uVar1),CONCAT11(uVar1,uVar1));
          puVar4 = puVar4 + 1;
        }
        for (uVar8 = uVar8 & 3; uVar8 != 0; uVar8 = uVar8 - 1) {
          *(undefined1 *)puVar4 = uVar1;
          puVar4 = (undefined4 *)((int)puVar4 + 1);
        }
      }
      iVar2 = *(int *)((int)this + 4);
      *(undefined1 **)((int)this + 4) = param_2 + (iVar2 - (int)puVar7);
      if (puVar3 != param_1) {
        memmove(param_2 + (iVar2 - (int)puVar7),param_1,(int)puVar3 - (int)param_1);
      }
      *(undefined1 **)((int)this + 4) = param_3 + *(int *)((int)this + 4);
      uVar1 = SUB41(local_4,0);
      puVar4 = param_1;
      for (uVar8 = (uint)((int)puVar3 - (int)param_1) >> 2; uVar8 != 0; uVar8 = uVar8 - 1) {
        *puVar4 = CONCAT22(CONCAT11(uVar1,uVar1),CONCAT11(uVar1,uVar1));
        puVar4 = puVar4 + 1;
      }
      for (uVar8 = (int)puVar3 - (int)param_1 & 3; uVar8 != 0; uVar8 = uVar8 - 1) {
        *(undefined1 *)puVar4 = uVar1;
        puVar4 = (undefined4 *)((int)puVar4 + 1);
      }
      return;
    }
    local_4 = (undefined1 *)(iVar2 - *(int *)this);
    ppuVar5 = &param_2;
    if (param_2 <= local_4) {
      ppuVar5 = &local_4;
    }
    local_4 = *ppuVar5 + (int)local_4;
    if (local_4 == (undefined1 *)0x0) {
      param_2 = (undefined1 *)0x0;
    }
    else {
      param_2 = operator_new((uint)local_4);
    }
    puVar3 = *(undefined4 **)this;
    puVar7 = param_2;
    if (param_1 != puVar3) {
      pvVar6 = memmove(param_2,puVar3,(int)param_1 - (int)puVar3);
      puVar7 = (undefined1 *)((int)pvVar6 + ((int)param_1 - (int)puVar3));
    }
    for (; puVar10 != (undefined1 *)0x0; puVar10 = puVar10 + -1) {
      *puVar7 = *param_3;
      puVar7 = puVar7 + 1;
    }
    if (*(undefined4 **)((int)this + 4) != param_1) {
      _Size = (int)*(undefined4 **)((int)this + 4) - (int)param_1;
      pvVar6 = memmove(puVar7,param_1,_Size);
      puVar7 = (undefined1 *)((int)pvVar6 + _Size);
    }
    FUN_00403270(*(void **)this);
    *(undefined1 **)this = param_2;
    *(undefined1 **)((int)this + 4) = puVar7;
    *(undefined1 **)((int)this + 8) = param_2 + (int)local_4;
  }
  return;
}


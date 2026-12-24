// rea decompile_all
// name: FUN_00402d10
// address: 0x402d10
// body: available
// range: 0x402d10-0x402ee7 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


/* WARNING: Removing unreachable block (ram,0x00402d30) */

void __thiscall FUN_00402d10(void *this,undefined4 *param_1,undefined1 param_2)

{
  int iVar1;
  int iVar2;
  undefined4 *puVar3;
  undefined1 uVar4;
  size_t _Size;
  void *pvVar5;
  undefined4 **ppuVar6;
  undefined1 *puVar7;
  void *pvVar8;
  uint uVar9;
  uint uVar10;
  undefined4 *puVar11;
  undefined4 *_Src;
  undefined4 *puVar12;
  undefined4 *local_4;
  
  uVar4 = param_2;
  _Src = *(undefined4 **)((int)this + 4);
  iVar1 = *(int *)this;
  if (param_1 < (undefined4 *)((int)_Src - iVar1)) {
    *(int *)((int)this + 4) = iVar1 + (int)param_1;
    return;
  }
  puVar11 = (undefined4 *)((iVar1 - (int)_Src) + (int)param_1);
  if (puVar11 != (undefined4 *)0x0) {
    iVar2 = *(int *)((int)this + 4);
    if (puVar11 <= (undefined4 *)(*(int *)((int)this + 8) - iVar2)) {
      puVar3 = *(undefined4 **)((int)this + 4);
      param_1 = (undefined4 *)(iVar2 - (int)_Src);
      local_4 = puVar3;
      if (puVar11 < param_1) {
        param_1 = (undefined4 *)((int)puVar3 - (int)puVar11);
        FUN_00404550(param_1,puVar3,puVar3);
        *(int *)((int)this + 4) = *(int *)((int)this + 4) + (int)puVar11;
        _Size = (int)param_1 - (int)_Src;
        if (0 < (int)_Size) {
          memmove((void *)((int)puVar3 - _Size),_Src,_Size);
        }
        for (uVar9 = (uint)puVar11 >> 2; uVar9 != 0; uVar9 = uVar9 - 1) {
          *_Src = CONCAT22(CONCAT11(uVar4,uVar4),CONCAT11(uVar4,uVar4));
          _Src = _Src + 1;
        }
        for (uVar9 = (uint)puVar11 & 3; uVar9 != 0; uVar9 = uVar9 - 1) {
          *(undefined1 *)_Src = uVar4;
          _Src = (undefined4 *)((int)_Src + 1);
        }
        return;
      }
      uVar9 = (int)puVar11 - (int)param_1;
      if (uVar9 != 0) {
        puVar12 = puVar3;
        for (uVar10 = uVar9 >> 2; uVar10 != 0; uVar10 = uVar10 - 1) {
          *puVar12 = CONCAT22(CONCAT11(param_2,param_2),CONCAT11(param_2,param_2));
          puVar12 = puVar12 + 1;
        }
        for (uVar9 = uVar9 & 3; uVar9 != 0; uVar9 = uVar9 - 1) {
          *(undefined1 *)puVar12 = param_2;
          puVar12 = (undefined4 *)((int)puVar12 + 1);
        }
      }
      pvVar5 = (void *)((int)puVar11 + (*(int *)((int)this + 4) - (int)param_1));
      *(void **)((int)this + 4) = pvVar5;
      if (puVar3 != _Src) {
        memmove(pvVar5,_Src,(int)puVar3 - (int)_Src);
      }
      *(int *)((int)this + 4) = *(int *)((int)this + 4) + (int)param_1;
      puVar11 = _Src;
      for (uVar9 = (uint)((int)puVar3 - (int)_Src) >> 2; uVar9 != 0; uVar9 = uVar9 - 1) {
        *puVar11 = CONCAT22(CONCAT11(uVar4,uVar4),CONCAT11(uVar4,uVar4));
        puVar11 = puVar11 + 1;
      }
      for (uVar9 = (int)puVar3 - (int)_Src & 3; uVar9 != 0; uVar9 = uVar9 - 1) {
        *(undefined1 *)puVar11 = uVar4;
        puVar11 = (undefined4 *)((int)puVar11 + 1);
      }
      return;
    }
    local_4 = (undefined4 *)(iVar2 - iVar1);
    ppuVar6 = &param_1;
    if (puVar11 <= local_4) {
      ppuVar6 = &local_4;
    }
    param_1 = (undefined4 *)((int)local_4 + (int)*ppuVar6);
    if (param_1 == (undefined4 *)0x0) {
      pvVar5 = (void *)0x0;
    }
    else {
      pvVar5 = operator_new((uint)param_1);
    }
    puVar7 = FUN_00404550(*(void **)this,_Src,pvVar5);
    puVar7 = FUN_00404580(puVar7,(int)puVar11,&param_2);
    pvVar8 = FUN_00404550(_Src,*(void **)((int)this + 4),puVar7);
    FUN_00402af0(this);
    FUN_004040b0(this,pvVar5,pvVar8,(int)pvVar5 + (int)param_1);
  }
  return;
}


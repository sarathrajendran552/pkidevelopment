// rea decompile_all
// name: FUN_004014a0
// address: 0x4014a0
// body: available
// range: 0x4014a0-0x4015b4 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 __thiscall FUN_004014a0(void *this,undefined4 *param_1,uint *param_2)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  undefined1 *puVar6;
  undefined4 *puVar7;
  undefined4 *puVar8;
  
  if (DAT_0040a31c == 0) {
    DAT_0040a31c = 1;
    iVar2 = *(int *)(*(int *)((int)this + 0x18) + 8);
    if (iVar2 != *(int *)((int)this + 0x18)) {
      do {
        DAT_0040a320 = DAT_0040a320 + 1 + (*(int *)(iVar2 + 0x14) - *(int *)(iVar2 + 0x10));
        iVar2 = FUN_00403f30(iVar2);
      } while (iVar2 != *(int *)((int)this + 0x18));
    }
    DAT_0040a320 = DAT_0040a320 + 1;
  }
  if (param_2 == (uint *)0x0) {
    return 2;
  }
  if (param_1 != (undefined4 *)0x0) {
    if (*param_2 < DAT_0040a320) {
      *param_2 = DAT_0040a320;
      return 4;
    }
    iVar2 = *(int *)(*(int *)((int)this + 0x18) + 8);
    if (iVar2 != *(int *)((int)this + 0x18)) {
      do {
        uVar5 = *(int *)(iVar2 + 0x14) - *(int *)(iVar2 + 0x10);
        puVar6 = (undefined1 *)((int)param_1 + uVar5);
        puVar7 = *(undefined4 **)(iVar2 + 0x10);
        puVar8 = param_1;
        for (uVar3 = uVar5 >> 2; uVar3 != 0; uVar3 = uVar3 - 1) {
          *puVar8 = *puVar7;
          puVar7 = puVar7 + 1;
          puVar8 = puVar8 + 1;
        }
        param_1 = (undefined4 *)(puVar6 + 1);
        for (uVar5 = uVar5 & 3; uVar5 != 0; uVar5 = uVar5 - 1) {
          *(undefined1 *)puVar8 = *(undefined1 *)puVar7;
          puVar7 = (undefined4 *)((int)puVar7 + 1);
          puVar8 = (undefined4 *)((int)puVar8 + 1);
        }
        *puVar6 = 0;
        iVar4 = *(int *)(iVar2 + 0xc);
        if (iVar4 == 0) {
          iVar4 = *(int *)(iVar2 + 4);
          if (iVar2 == *(int *)(iVar4 + 0xc)) {
            do {
              iVar2 = iVar4;
              iVar4 = *(int *)(iVar2 + 4);
            } while (iVar2 == *(int *)(iVar4 + 0xc));
          }
          if (*(int *)(iVar2 + 0xc) != iVar4) {
            iVar2 = iVar4;
          }
        }
        else {
          for (iVar1 = *(int *)(iVar4 + 8); iVar2 = iVar4, iVar1 != 0; iVar1 = *(int *)(iVar1 + 8))
          {
            iVar4 = iVar1;
          }
        }
      } while (iVar2 != *(int *)((int)this + 0x18));
    }
    *(undefined1 *)param_1 = 0;
  }
  *param_2 = DAT_0040a320;
  return 0;
}


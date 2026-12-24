// rea decompile_all
// name: FUN_00402860
// address: 0x402860
// body: available
// range: 0x402860-0x4029af inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


/* WARNING: Removing unreachable block (ram,0x00402963) */

void __thiscall FUN_00402860(void *this,void *param_1,uint param_2)

{
  undefined4 *puVar1;
  void *pvVar2;
  int iVar3;
  undefined4 *puVar4;
  undefined4 *puVar5;
  void *pvVar6;
  void *pvVar7;
  uint uVar8;
  uint uVar9;
  
  uVar9 = param_2;
  pvVar7 = param_1;
  if ((param_1 == (void *)0x0) || (param_2 == 0)) {
    puVar1 = (undefined4 *)((int)this + 0x1c);
    puVar4 = (undefined4 *)*puVar1;
    *(undefined4 **)((int)this + 0x20) = puVar4;
    puVar5 = (undefined4 *)*puVar1;
    param_1 = (void *)((uint)param_1._1_3_ << 8);
    if (puVar4 == puVar5) {
      FUN_00403440(puVar1,puVar4,(undefined1 *)((int)puVar5 - (int)puVar4),(undefined1 *)&param_1);
      return;
    }
    pvVar7 = FUN_00404930(puVar4,puVar4,puVar5);
    *(void **)((int)this + 0x20) = pvVar7;
    return;
  }
  iVar3 = *(int *)((int)this + 0x1c);
  puVar1 = (undefined4 *)((int)this + 0x1c);
  param_1 = (void *)((uint)param_1._1_3_ << 8);
  puVar4 = *(undefined4 **)((int)this + 0x20);
  if (param_2 < (uint)((int)puVar4 - iVar3)) {
    pvVar6 = FUN_00404930(puVar4,puVar4,(void *)(iVar3 + param_2));
    *(void **)((int)this + 0x20) = pvVar6;
  }
  else {
    FUN_00403440(puVar1,puVar4,(undefined1 *)((iVar3 - (int)puVar4) + param_2),
                 (undefined1 *)&param_1);
  }
  pvVar6 = (void *)*puVar1;
  param_1 = (void *)(uVar9 + (int)pvVar7);
  uVar9 = (int)param_1 - (int)pvVar7;
  if ((uint)(*(int *)((int)this + 0x24) - (int)pvVar6) < uVar9) {
    pvVar7 = FUN_00404140(uVar9,pvVar7,param_1);
    FUN_00403290((void *)*puVar1);
    *puVar1 = pvVar7;
    *(uint *)((int)this + 0x20) = uVar9 + (int)pvVar7;
    *(uint *)((int)this + 0x24) = uVar9 + (int)pvVar7;
    return;
  }
  uVar8 = *(int *)((int)this + 0x20) - (int)pvVar6;
  if (uVar8 < uVar9) {
    pvVar2 = (void *)(uVar8 + (int)pvVar7);
    FUN_00404930(pvVar7,pvVar2,pvVar6);
    pvVar7 = FUN_00404930(pvVar2,param_1,*(void **)((int)this + 0x20));
    *(void **)((int)this + 0x20) = pvVar7;
    return;
  }
  pvVar7 = FUN_00404930(pvVar7,param_1,pvVar6);
  *(void **)((int)this + 0x20) = pvVar7;
  return;
}


// rea decompile_all
// name: FUN_00404950
// address: 0x404950
// body: available
// range: 0x404950-0x404a36 inclusive
// range: 0x404a50-0x404a90 inclusive
// non_contiguous: true
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


int * __thiscall FUN_00404950(void *this,undefined1 *param_1,undefined1 *param_2)

{
  undefined1 *puVar1;
  undefined1 **ppuVar2;
  void *pvVar3;
  undefined1 *puVar4;
  undefined1 *puVar5;
  undefined1 auStackY_b0 [128];
  undefined1 *local_1c;
  undefined1 *local_18;
  undefined1 *local_14;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_004071c0;
  local_10 = ExceptionList;
  local_14 = auStackY_b0 + 0x88;
  if (param_1 != param_2) {
    puVar5 = param_2 + -(int)param_1;
    puVar4 = (undefined1 *)(*(int *)((int)this + 4) - *(int *)this);
    local_1c = puVar4;
    if ((puVar5 == (undefined1 *)0xffffffff) ||
       (ExceptionList = &local_10, puVar1 = auStackY_b0 + 0x88,
       (undefined1 *)(-(int)puVar5 - 2U) < puVar4)) {
      ExceptionList = &local_10;
      FUN_00404b90(s_basic_string_0040a09c);
      puVar1 = local_14;
    }
    local_14 = puVar1;
    if ((undefined1 *)((*(int *)((int)this + 8) - *(int *)this) - 1U) < puVar5 + (int)puVar4) {
      local_18 = puVar5;
      ppuVar2 = &local_18;
      if (puVar5 <= puVar4) {
        ppuVar2 = &local_1c;
      }
      local_1c = puVar4 + (int)(*ppuVar2 + 1);
      if (local_1c == (undefined1 *)0x0) {
        puVar4 = (undefined1 *)0x0;
      }
      else {
        puVar4 = operator_new((uint)local_1c);
      }
      local_8 = 0;
      local_18 = puVar4;
      pvVar3 = FUN_00404550(*(void **)this,*(void **)((int)this + 4),puVar4);
      puVar5 = FUN_00404550(param_1,param_2,pvVar3);
      *puVar5 = 0;
      if (*(void **)this != (void *)0x0) {
        operator_delete(*(void **)this);
      }
      *(undefined1 **)this = puVar4;
      *(undefined1 **)((int)this + 4) = puVar5;
      *(undefined1 **)((int)this + 8) = puVar4 + (int)local_1c;
    }
    else {
      FUN_00404550(param_1 + 1,param_2,(void *)(*(int *)((int)this + 4) + 1));
      puVar5[*(int *)((int)this + 4)] = 0;
      **(undefined1 **)((int)this + 4) = *param_1;
      *(undefined1 **)((int)this + 4) = puVar5 + *(int *)((int)this + 4);
    }
  }
  ExceptionList = local_10;
  return this;
}


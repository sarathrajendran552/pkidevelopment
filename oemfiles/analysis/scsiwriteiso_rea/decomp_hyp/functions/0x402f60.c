// rea decompile_all
// name: FUN_00402f60
// address: 0x402f60
// body: available
// range: 0x402f60-0x4030eb inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 * __thiscall FUN_00402f60(void *this,undefined4 *param_1)

{
  undefined4 *puVar1;
  undefined4 *puVar2;
  undefined4 uVar3;
  undefined1 *puVar4;
  void *pvVar5;
  undefined1 local_17;
  undefined1 local_16;
  undefined1 local_15;
  void *local_14;
  undefined4 *local_10;
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  puVar2 = param_1;
  local_4 = 0xffffffff;
  puStack_8 = &LAB_00407076;
  local_c = ExceptionList;
  ExceptionList = &local_c;
  local_14 = this;
  FUN_00403250(&local_17);
  *(undefined4 *)this = 0;
  *(undefined4 *)((int)this + 4) = 0;
  *(undefined4 *)((int)this + 8) = 0;
  local_4 = 0;
  FUN_004046b0(this,(void *)*puVar2,puVar2[1],&param_1);
  puVar1 = (undefined4 *)((int)this + 0xc);
  local_4 = 1;
  local_10 = puVar1;
  uVar3 = FUN_00403250(&local_16);
  local_4._0_1_ = 2;
  *puVar1 = 0;
  *(undefined4 *)((int)this + 0x10) = 0;
  FUN_00403290((void *)((int)this + 0x14),uVar3,0);
  param_1 = (undefined4 *)puVar2[4];
  pvVar5 = (void *)puVar2[3];
  local_4._0_1_ = 4;
  FUN_00404910(puVar1,(int)param_1 + (1 - (int)pvVar5));
  puVar4 = FUN_00404550(pvVar5,param_1,(void *)*puVar1);
  *(undefined1 **)((int)this + 0x10) = puVar4;
  *puVar4 = 0;
  puVar1 = (undefined4 *)((int)this + 0x1c);
  local_4._0_1_ = 5;
  *(undefined4 *)((int)this + 0x18) = puVar2[6];
  local_10 = puVar1;
  uVar3 = FUN_00403250(&local_15);
  param_1 = (undefined4 *)(puVar2[8] - puVar2[7]);
  local_4._0_1_ = 6;
  *puVar1 = 0;
  *(undefined4 *)((int)this + 0x20) = 0;
  FUN_00403290((void *)((int)this + 0x24),uVar3,0);
  local_4._0_1_ = 7;
  if (param_1 == (undefined4 *)0x0) {
    pvVar5 = (void *)0x0;
  }
  else {
    pvVar5 = operator_new((uint)param_1);
  }
  *puVar1 = pvVar5;
  *(void **)((int)this + 0x20) = pvVar5;
  *(int *)((int)this + 0x24) = (int)pvVar5 + (int)param_1;
  local_4 = CONCAT31(local_4._1_3_,9);
  pvVar5 = FUN_00404550((void *)puVar2[7],(void *)puVar2[8],pvVar5);
  *(void **)((int)this + 0x20) = pvVar5;
  *(undefined4 *)((int)this + 0x28) = puVar2[10];
  *(undefined2 *)((int)this + 0x2c) = *(undefined2 *)(puVar2 + 0xb);
  *(undefined4 *)((int)this + 0x30) = puVar2[0xc];
  ExceptionList = local_c;
  return this;
}


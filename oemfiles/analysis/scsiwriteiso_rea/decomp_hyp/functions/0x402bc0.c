// rea decompile_all
// name: FUN_00402bc0
// address: 0x402bc0
// body: available
// range: 0x402bc0-0x402d0c inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 * __thiscall
FUN_00402bc0(void *this,undefined4 *param_1,undefined4 *param_2,undefined4 *param_3)

{
  uint uVar1;
  undefined4 *puVar2;
  void *pvVar3;
  void *pvVar4;
  undefined4 *puVar5;
  void *pvVar6;
  undefined1 *puVar7;
  void *unaff_ESI;
  undefined4 local_14;
  undefined4 *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  puVar2 = param_1;
  local_4 = 0xffffffff;
  puStack_8 = &LAB_00407003;
  local_c = ExceptionList;
  ExceptionList = &local_c;
  local_14 = this;
  FUN_00403250(&param_1);
  *(undefined4 *)this = 0;
  *(undefined4 *)((int)this + 4) = 0;
  *(undefined4 *)((int)this + 8) = 0;
  pvVar3 = (void *)puVar2[1];
  pvVar4 = (void *)*puVar2;
  local_4 = 0;
  uVar1 = (int)pvVar3 + (1 - (int)pvVar4);
  if (uVar1 == 0) {
    FUN_00404b90(s_basic_string_0040a09c);
  }
  else {
    pvVar6 = operator_new(uVar1);
    *(void **)this = pvVar6;
    *(void **)((int)this + 4) = pvVar6;
    *(uint *)((int)this + 8) = (int)pvVar6 + uVar1;
  }
  puVar7 = FUN_00404550(pvVar4,pvVar3,*(void **)this);
  puVar5 = param_3;
  *(undefined1 **)((int)this + 4) = puVar7;
  *puVar7 = 0;
  puVar2 = (undefined4 *)((int)this + 0xc);
  local_c = puVar2;
  FUN_00403250(&param_3);
  FUN_00404080(puVar2);
  FUN_004040d0(puVar2,(void *)*puVar5,puVar5[1],unaff_ESI);
  param_2 = (undefined4 *)((int)this + 0x18);
  FUN_00403250((int)&local_14 + 3);
  FUN_00404080(param_2);
  FUN_004040d0(param_2,(void *)puVar5[3],puVar5[4],unaff_ESI);
  *(undefined4 *)((int)this + 0x24) = puVar5[6];
  FUN_004030f0((void *)((int)this + 0x28),puVar5 + 7);
  *(undefined4 *)((int)this + 0x34) = puVar5[10];
  *(undefined2 *)((int)this + 0x38) = *(undefined2 *)(puVar5 + 0xb);
  *(undefined4 *)((int)this + 0x3c) = puVar5[0xc];
  ExceptionList = puStack_8;
  return this;
}


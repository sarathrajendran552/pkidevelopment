// rea decompile_all
// name: FUN_00403dc0
// address: 0x403dc0
// body: available
// range: 0x403dc0-0x403f0c inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


int * __cdecl FUN_00403dc0(int *param_1,undefined4 *param_2,undefined4 param_3,undefined4 *param_4)

{
  uint uVar1;
  int *this;
  void *pvVar2;
  void *pvVar3;
  undefined4 *puVar4;
  int iVar5;
  undefined1 *puVar6;
  void *unaff_ESI;
  undefined4 local_14;
  int *local_10;
  int *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  puVar4 = param_2;
  local_4 = 0xffffffff;
  puStack_8 = &LAB_00407153;
  local_c = ExceptionList;
  local_14 = 0;
  ExceptionList = &local_c;
  FUN_00403270(&param_2);
  *param_1 = 0;
  param_1[1] = 0;
  param_1[2] = 0;
  local_4 = 0;
  pvVar2 = (void *)puVar4[1];
  pvVar3 = (void *)*puVar4;
  uVar1 = (int)pvVar2 + (1 - (int)pvVar3);
  if (uVar1 == 0) {
    FUN_00404ba0(s_basic_string_0040a09c);
  }
  else {
    iVar5 = FUN_00404ab0(uVar1);
    *param_1 = iVar5;
    param_1[1] = iVar5;
    param_1[2] = iVar5 + uVar1;
  }
  puVar6 = FUN_00404930(pvVar3,pvVar2,(void *)*param_1);
  puVar4 = param_4;
  param_1[1] = (int)puVar6;
  *puVar6 = 0;
  this = param_1 + 3;
  local_c = this;
  FUN_00403270(&param_4);
  FUN_00402f00(this);
  FUN_004040d0(this,(void *)*puVar4,puVar4[1],unaff_ESI);
  local_10 = param_1 + 6;
  FUN_00403270((int)&local_14 + 3);
  FUN_00402f00(local_10);
  FUN_004040d0(local_10,(void *)puVar4[3],puVar4[4],unaff_ESI);
  param_1[9] = puVar4[6];
  FUN_00403110(param_1 + 10,puVar4 + 7);
  param_1[0xd] = puVar4[10];
  *(undefined2 *)(param_1 + 0xe) = *(undefined2 *)(puVar4 + 0xb);
  param_1[0xf] = puVar4[0xc];
  ExceptionList = puStack_8;
  return param_1;
}


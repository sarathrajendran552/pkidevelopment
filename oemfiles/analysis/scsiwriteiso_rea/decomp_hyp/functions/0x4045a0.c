// rea decompile_all
// name: FUN_004045a0
// address: 0x4045a0
// body: available
// range: 0x4045a0-0x404687 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


void * FUN_004045a0(undefined4 *param_1)

{
  undefined4 *this;
  undefined4 *puVar1;
  void *pvVar2;
  undefined4 uVar3;
  void *unaff_EDI;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_004071b4;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  pvVar2 = operator_new(0x50);
  puVar1 = param_1;
  this = (undefined4 *)((int)pvVar2 + 0x10);
  local_8 = 1;
  if (this != (undefined4 *)0x0) {
    uVar3 = FUN_00403250((int)&param_1 + 3);
    *this = 0;
    *(undefined4 *)((int)pvVar2 + 0x14) = 0;
    FUN_00403290((void *)((int)pvVar2 + 0x18),uVar3,0);
    local_8._0_1_ = 2;
    FUN_004040d0(this,(void *)*puVar1,puVar1[1],unaff_EDI);
    local_8._0_1_ = 3;
    FUN_004032a0((void *)((int)pvVar2 + 0x1c),puVar1 + 3);
    local_8._0_1_ = 4;
    FUN_004032a0((void *)((int)pvVar2 + 0x28),puVar1 + 6);
    *(undefined4 *)((int)pvVar2 + 0x34) = puVar1[9];
    local_8 = CONCAT31(local_8._1_3_,5);
    FUN_004030f0((void *)((int)pvVar2 + 0x38),puVar1 + 10);
    *(undefined4 *)((int)pvVar2 + 0x44) = puVar1[0xd];
    *(undefined2 *)((int)pvVar2 + 0x48) = *(undefined2 *)(puVar1 + 0xe);
    *(undefined4 *)((int)pvVar2 + 0x4c) = puVar1[0xf];
  }
  ExceptionList = local_10;
  return pvVar2;
}


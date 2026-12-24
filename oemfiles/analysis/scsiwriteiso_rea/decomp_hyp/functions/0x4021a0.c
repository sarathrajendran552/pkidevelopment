// rea decompile_all
// name: FUN_004021a0
// address: 0x4021a0
// body: available
// range: 0x4021a0-0x402298 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 * FUN_004021a0(undefined4 *param_1,char *param_2)

{
  char cVar1;
  char *pcVar2;
  void *pvVar3;
  undefined1 *puVar4;
  uint uVar5;
  char *pcVar6;
  undefined1 local_1d;
  undefined4 local_1c;
  void *local_18;
  undefined1 *local_14;
  undefined1 local_10 [4];
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  puStack_8 = &LAB_00406f10;
  local_c = ExceptionList;
  local_1c = 0;
  local_4 = 0;
  local_18 = (void *)0x0;
  local_14 = (undefined1 *)0x0;
  ExceptionList = &local_c;
  FUN_00403290(local_10,&local_1d,0);
  pcVar2 = param_2;
  uVar5 = 0xffffffff;
  pcVar6 = param_2;
  do {
    if (uVar5 == 0) break;
    uVar5 = uVar5 - 1;
    cVar1 = *pcVar6;
    pcVar6 = pcVar6 + 1;
  } while (cVar1 != '\0');
  local_4._0_1_ = 1;
  pcVar6 = param_2 + (~uVar5 - 1);
  FUN_00404910(&local_18,(uint)(pcVar6 + (1 - (int)param_2)));
  local_14 = FUN_00404550(pcVar2,pcVar6,local_18);
  *local_14 = 0;
  local_4._0_1_ = 3;
  FUN_00402ac0(&local_18);
  FUN_00403250(&param_2);
  puVar4 = local_14;
  pvVar3 = local_18;
  *param_1 = 0;
  param_1[1] = 0;
  param_1[2] = 0;
  local_4 = CONCAT31(local_4._1_3_,4);
  FUN_00404910(param_1,(uint)(local_14 + (1 - (int)local_18)));
  puVar4 = FUN_00404550(pvVar3,puVar4,(void *)*param_1);
  param_1[1] = puVar4;
  *puVar4 = 0;
  if (local_18 != (void *)0x0) {
    operator_delete(local_18);
  }
  ExceptionList = local_c;
  return param_1;
}


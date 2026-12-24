// rea decompile_all
// name: FUN_004066d0
// address: 0x4066d0
// body: available
// range: 0x4066d0-0x40676b inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 FUN_004066d0(int param_1)

{
  CString extraout_CL;
  CString aCStackY_b8 [128];
  CString CVar1;
  char local_2c [32];
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  local_4 = 0xffffffff;
  puStack_8 = &LAB_004073c8;
  local_c = ExceptionList;
  ExceptionList = &local_c;
  FUN_00404cb0((undefined4 *)local_2c);
  local_4 = 0;
  CVar1 = extraout_CL;
  CString::CString(aCStackY_b8 + 0x84,(CString *)(param_1 + 0x78));
  FUN_00405d10((int)local_2c,CVar1);
  FUN_00405450(local_2c,*(int *)(param_1 + 100));
  FUN_00405370(local_2c,*(CWnd **)(param_1 + 0x68));
  FUN_00405e00(local_2c,*(int *)(param_1 + 0x6c));
  FUN_00404dd0(local_2c);
  local_4 = 0xffffffff;
  FUN_00404d60((undefined4 *)local_2c);
  ExceptionList = local_c;
  return 0;
}


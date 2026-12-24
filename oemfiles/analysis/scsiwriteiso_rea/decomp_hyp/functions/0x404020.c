// rea decompile_all
// name: FUN_00404020
// address: 0x404020
// body: available
// range: 0x404020-0x404071 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


uint __cdecl FUN_00404020(byte *param_1,int param_2,byte *param_3,int param_4)

{
  byte **ppbVar1;
  uint uVar2;
  byte *pbVar3;
  byte *pbVar4;
  bool bVar5;
  bool bVar6;
  
  pbVar4 = param_1;
  param_1 = (byte *)(param_2 - (int)param_1);
  param_2 = param_4 - (int)param_3;
  ppbVar1 = (byte **)&param_2;
  if ((int)param_1 <= param_2) {
    ppbVar1 = &param_1;
  }
  pbVar3 = *ppbVar1;
  bVar5 = false;
  uVar2 = 0;
  bVar6 = true;
  do {
    if (pbVar3 == (byte *)0x0) break;
    pbVar3 = pbVar3 + -1;
    bVar5 = *pbVar4 < *param_3;
    bVar6 = *pbVar4 == *param_3;
    pbVar4 = pbVar4 + 1;
    param_3 = param_3 + 1;
  } while (bVar6);
  if (!bVar6) {
    uVar2 = (1 - (uint)bVar5) - (uint)(bVar5 != 0);
  }
  if (uVar2 == 0) {
    if ((int)param_1 < param_2) {
      return 0xffffffff;
    }
    uVar2 = (uint)(param_2 < (int)param_1);
  }
  return uVar2;
}


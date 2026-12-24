// rea decompile_all
// name: FUN_00403f90
// address: 0x403f90
// body: available
// range: 0x403f90-0x403ff1 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


bool __cdecl FUN_00403f90(undefined4 *param_1,undefined4 *param_2)

{
  undefined4 **ppuVar1;
  undefined4 *puVar2;
  uint uVar3;
  byte *pbVar4;
  byte *pbVar5;
  bool bVar6;
  bool bVar7;
  
  pbVar4 = (byte *)*param_1;
  pbVar5 = (byte *)*param_2;
  param_1 = (undefined4 *)(param_1[1] - (int)pbVar4);
  param_2 = (undefined4 *)(param_2[1] - (int)pbVar5);
  ppuVar1 = &param_2;
  if ((int)param_1 <= (int)param_2) {
    ppuVar1 = &param_1;
  }
  puVar2 = *ppuVar1;
  bVar6 = false;
  uVar3 = 0;
  bVar7 = true;
  do {
    if (puVar2 == (undefined4 *)0x0) break;
    puVar2 = (undefined4 *)((int)puVar2 + -1);
    bVar6 = *pbVar4 < *pbVar5;
    bVar7 = *pbVar4 == *pbVar5;
    pbVar4 = pbVar4 + 1;
    pbVar5 = pbVar5 + 1;
  } while (bVar7);
  if (!bVar7) {
    uVar3 = (1 - (uint)bVar6) - (uint)(bVar6 != 0);
  }
  if (uVar3 == 0) {
    if ((int)param_1 < (int)param_2) {
      return true;
    }
    uVar3 = (uint)((int)param_2 < (int)param_1);
  }
  return (int)uVar3 < 0;
}


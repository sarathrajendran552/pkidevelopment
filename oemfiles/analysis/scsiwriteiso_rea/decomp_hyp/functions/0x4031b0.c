// rea decompile_all
// name: FUN_004031b0
// address: 0x4031b0
// body: available
// range: 0x4031b0-0x403243 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


void __thiscall FUN_004031b0(void *this,int *param_1,undefined4 *param_2)

{
  int *piVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  byte *pbVar5;
  byte *pbVar6;
  bool bVar7;
  bool bVar8;
  int local_c;
  int local_8;
  int local_4;
  
  local_c = *(int *)this;
  if (*(int *)(local_c + 4) == 0) {
    *param_1 = local_c;
    return;
  }
  local_8 = param_2[1] - (int)*param_2;
  iVar4 = *(int *)(local_c + 4);
  do {
    local_4 = *(int *)(iVar4 + 0x14) - (int)*(byte **)(iVar4 + 0x10);
    piVar1 = &local_8;
    if (local_4 <= local_8) {
      piVar1 = &local_4;
    }
    iVar2 = *piVar1;
    bVar7 = false;
    iVar3 = 0;
    bVar8 = true;
    pbVar5 = *(byte **)(iVar4 + 0x10);
    pbVar6 = (byte *)*param_2;
    do {
      if (iVar2 == 0) break;
      iVar2 = iVar2 + -1;
      bVar7 = *pbVar5 < *pbVar6;
      bVar8 = *pbVar5 == *pbVar6;
      pbVar5 = pbVar5 + 1;
      pbVar6 = pbVar6 + 1;
    } while (bVar8);
    if (!bVar8) {
      iVar3 = (1 - (uint)bVar7) - (uint)(bVar7 != 0);
    }
    if (((iVar3 == 0) && (local_4 < local_8)) || (iVar3 < 0)) {
      iVar2 = *(int *)(iVar4 + 0xc);
    }
    else {
      iVar2 = *(int *)(iVar4 + 8);
      local_c = iVar4;
    }
    iVar4 = iVar2;
    if (iVar2 == 0) {
      *param_1 = local_c;
      return;
    }
  } while( true );
}


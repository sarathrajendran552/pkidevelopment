// rea decompile_all
// name: FUN_00404b90
// address: 0x404b90
// body: available
// range: 0x404b90-0x404c61 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Ghidra Listing reports a terminal call at 0x404c5d to 0x406822 MSVCRT.DLL::_CxxThrowException (external=false, thunk=true, hasNoReturn=true); fallthrough is excluded by Ghidra's flow model. This records Ghidra's FunctionManager flag, not an independent verification that the callee cannot return.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


void FUN_00404b90(char *param_1)

{
  char cVar1;
  uint uVar2;
  char *pcVar3;
  undefined4 *unaff_FS_OFFSET;
  undefined1 local_125;
  char *local_124;
  undefined1 *local_120;
  undefined1 local_11c [4];
  undefined **local_118 [3];
  char local_10c [255];
  undefined1 local_d;
  undefined4 uStack_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  puStack_8 = &LAB_004071f1;
  uStack_c = *unaff_FS_OFFSET;
  *unaff_FS_OFFSET = &uStack_c;
  local_4 = 0;
  local_124 = (char *)0x0;
  local_120 = (undefined1 *)0x0;
  FUN_00403290(local_11c,&local_125,0);
  uVar2 = 0xffffffff;
  pcVar3 = param_1;
  do {
    if (uVar2 == 0) break;
    uVar2 = uVar2 - 1;
    cVar1 = *pcVar3;
    pcVar3 = pcVar3 + 1;
  } while (cVar1 != '\0');
  local_4._0_1_ = 1;
  FUN_00404910(&local_124,(uint)(param_1 + (~uVar2 - 1) + (1 - (int)param_1)));
  local_120 = FUN_00404550(param_1,param_1 + (~uVar2 - 1),local_124);
  *local_120 = 0;
  local_4 = CONCAT31(local_4._1_3_,2);
  exception::exception((exception *)local_118);
  local_118[0] = &PTR_FUN_004082ec;
  strncpy(local_10c,local_124,0x100);
  local_d = 0;
  local_118[0] = &PTR_FUN_004082e4;
                    /* WARNING: Subroutine does not return */
  _CxxThrowException(local_118,(ThrowInfo *)&DAT_00408c78);
}


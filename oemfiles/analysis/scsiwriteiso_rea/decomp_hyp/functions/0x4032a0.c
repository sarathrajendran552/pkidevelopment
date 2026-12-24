// rea decompile_all
// name: FUN_004032a0
// address: 0x4032a0
// body: available
// range: 0x4032a0-0x4033b5 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Ghidra Listing reports a terminal call at 0x4033b1 to 0x406822 MSVCRT.DLL::_CxxThrowException (external=false, thunk=true, hasNoReturn=true); fallthrough is excluded by Ghidra's flow model. This records Ghidra's FunctionManager flag, not an independent verification that the callee cannot return.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 * __thiscall FUN_004032a0(void *this,undefined4 *param_1)

{
  char cVar1;
  undefined1 *_Dst;
  void *pvVar2;
  uint uVar3;
  void *unaff_EDI;
  size_t _Size;
  char *pcVar4;
  undefined1 local_12e [2];
  void *local_12c;
  undefined4 local_128 [3];
  void *local_11c;
  undefined1 local_118 [268];
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  local_4 = 0xffffffff;
  puStack_8 = &LAB_004070cc;
  local_c = ExceptionList;
  ExceptionList = &local_c;
  local_11c = this;
  FUN_00403250(local_12e);
  *(undefined4 *)this = 0;
  *(undefined4 *)((int)this + 4) = 0;
  *(undefined4 *)((int)this + 8) = 0;
  local_12c = (void *)param_1[1];
  pvVar2 = (void *)*param_1;
  local_4 = 0;
  _Size = (int)local_12c - (int)pvVar2;
  uVar3 = _Size + 1;
  if (uVar3 != 0) {
    _Dst = operator_new(uVar3);
    *(undefined1 **)((int)this + 8) = _Dst + uVar3;
    *(undefined1 **)this = _Dst;
    *(undefined1 **)((int)this + 4) = _Dst;
    if (local_12c != pvVar2) {
      pvVar2 = memmove(_Dst,pvVar2,_Size);
      _Dst = (undefined1 *)((int)pvVar2 + _Size);
    }
    *(undefined1 **)((int)this + 4) = _Dst;
    *_Dst = 0;
    ExceptionList = local_c;
    return this;
  }
  local_4 = 1;
  FUN_00404080(local_128);
  uVar3 = 0xffffffff;
  local_4._0_1_ = 2;
  pcVar4 = s_basic_string_0040a09c;
  do {
    if (uVar3 == 0) break;
    uVar3 = uVar3 - 1;
    cVar1 = *pcVar4;
    pcVar4 = pcVar4 + 1;
  } while (cVar1 != '\0');
  FUN_004040d0(local_128,s_basic_string_0040a09c,
               (int)(s_apdu_ret_err_0x_08x_0040a088 + ~uVar3 + 0x13),unaff_EDI);
  local_4 = CONCAT31(local_4._1_3_,3);
  FUN_00404ab0(local_118,local_128);
                    /* WARNING: Subroutine does not return */
  _CxxThrowException(local_118,(ThrowInfo *)&DAT_00408c78);
}


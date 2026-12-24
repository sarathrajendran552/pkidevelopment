// rea decompile_all
// name: FUN_00404330
// address: 0x404330
// body: available
// range: 0x404330-0x40439f inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 * __thiscall FUN_00404330(void *this,undefined1 *param_1,undefined1 *param_2)

{
  undefined1 uVar1;
  undefined1 *_Src;
  undefined1 *_Dst;
  
  _Dst = *(undefined1 **)this;
  do {
    if (param_1 == param_2) {
LAB_00404358:
      _Src = *(undefined1 **)((int)this + 4);
      if (_Dst == _Src) {
        return this;
      }
      memmove(_Dst,_Src,1);
      *(undefined1 **)((int)this + 4) = _Dst + (*(int *)((int)this + 4) - (int)_Src);
      return this;
    }
    if (_Dst == *(undefined1 **)((int)this + 4)) {
      if (param_1 != param_2) {
        FUN_00404950(this,param_1,param_2);
        return this;
      }
      goto LAB_00404358;
    }
    uVar1 = *param_1;
    param_1 = param_1 + 1;
    *_Dst = uVar1;
    _Dst = _Dst + 1;
  } while( true );
}


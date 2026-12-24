// rea decompile_all
// name: FUN_004040d0
// address: 0x4040d0
// body: available
// range: 0x4040d0-0x404132 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


void __thiscall FUN_004040d0(void *this,void *param_1,int param_2,void *param_3)

{
  uint uVar1;
  void *pvVar2;
  undefined1 *_Dst;
  size_t _Size;
  
  _Size = param_2 - (int)param_1;
  uVar1 = _Size + 1;
  if (uVar1 == 0) {
    FUN_00404b90(s_basic_string_0040a09c);
  }
  else {
    pvVar2 = operator_new(uVar1);
    *(void **)this = pvVar2;
    *(void **)((int)this + 4) = pvVar2;
    *(uint *)((int)this + 8) = (int)pvVar2 + uVar1;
  }
  _Dst = *(undefined1 **)this;
  if (param_3 != param_1) {
    pvVar2 = memmove(_Dst,param_1,_Size);
    _Dst = (undefined1 *)((int)pvVar2 + _Size);
  }
  *(undefined1 **)((int)this + 4) = _Dst;
  *_Dst = 0;
  return;
}


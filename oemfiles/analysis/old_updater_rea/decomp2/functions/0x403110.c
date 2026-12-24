// rea decompile_all
// name: FUN_00403110
// address: 0x403110
// body: available
// range: 0x403110-0x4031a0 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 * __thiscall FUN_00403110(void *this,int *param_1)

{
  void *_Src;
  int *piVar1;
  void *pvVar2;
  uint uVar3;
  size_t _Size;
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  piVar1 = param_1;
  local_4 = 0xffffffff;
  puStack_8 = &LAB_004070a3;
  local_c = ExceptionList;
  ExceptionList = &local_c;
  FUN_00403270(&param_1);
  pvVar2 = (void *)0x0;
  uVar3 = piVar1[1] - *piVar1;
  *(undefined4 *)this = 0;
  *(undefined4 *)((int)this + 4) = 0;
  *(undefined4 *)((int)this + 8) = 0;
  local_4 = 1;
  if (uVar3 != 0) {
    pvVar2 = operator_new(uVar3);
  }
  *(void **)this = pvVar2;
  *(void **)((int)this + 4) = pvVar2;
  *(uint *)((int)this + 8) = (int)pvVar2 + uVar3;
  _Src = (void *)*piVar1;
  if ((void *)piVar1[1] != _Src) {
    _Size = piVar1[1] - (int)_Src;
    pvVar2 = memmove(pvVar2,_Src,_Size);
    pvVar2 = (void *)((int)pvVar2 + _Size);
  }
  *(void **)((int)this + 4) = pvVar2;
  ExceptionList = local_c;
  return this;
}


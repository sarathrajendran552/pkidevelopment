// rea decompile_all
// name: FUN_00405390
// address: 0x405390
// body: available
// range: 0x405390-0x405435 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 __thiscall FUN_00405390(void *this,char *param_1)

{
  undefined4 uVar1;
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  puStack_8 = &LAB_004072a8;
  local_c = ExceptionList;
  local_4 = 0;
  if (*(int *)(param_1 + -8) == 0) {
    local_4 = 0xffffffff;
    ExceptionList = &local_c;
    CString::~CString((CString *)&param_1);
    ExceptionList = local_c;
    return 1;
  }
  if (*(CWnd **)((int)this + 8) == (CWnd *)0x0) {
    uVar1 = 2;
    ExceptionList = &local_c;
  }
  else {
    ExceptionList = &local_c;
    CWnd::ShowWindow(*(CWnd **)((int)this + 8),0);
    CWnd::SetWindowTextA(*(CWnd **)((int)this + 8),param_1);
    CWnd::ShowWindow(*(CWnd **)((int)this + 8),5);
    uVar1 = 0;
  }
  local_4 = 0xffffffff;
  CString::~CString((CString *)&param_1);
  ExceptionList = local_c;
  return uVar1;
}


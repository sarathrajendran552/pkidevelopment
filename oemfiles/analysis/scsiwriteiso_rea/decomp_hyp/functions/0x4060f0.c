// rea decompile_all
// name: FUN_004060f0
// address: 0x4060f0
// body: available
// range: 0x4060f0-0x4061a7 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


CDialog * __thiscall FUN_004060f0(void *this,CWnd *param_1)

{
  HINSTANCE__ *hInstance;
  HICON pHVar1;
  LPCSTR lpIconName;
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  local_4 = 0xffffffff;
  puStack_8 = &LAB_0040735e;
  local_c = ExceptionList;
  ExceptionList = &local_c;
  CDialog::CDialog(this,0x66,param_1);
  local_4 = 0;
  CString::CString((CString *)((int)this + 0x74));
  local_4._0_1_ = 1;
  CString::CString((CString *)((int)this + 0x78));
  local_4 = CONCAT31(local_4._1_3_,2);
  *(undefined ***)this = &PTR_LAB_004085a0;
  AfxGetModuleState();
  lpIconName = (LPCSTR)0x86;
  hInstance = AfxFindResourceHandle((char *)0x86,(char *)0xe);
  pHVar1 = LoadIconA(hInstance,lpIconName);
  *(HICON *)((int)this + 0x60) = pHVar1;
  *(undefined4 *)((int)this + 0x70) = 0;
  CString::operator=((CString *)((int)this + 0x78),&DAT_0040a328);
  CString::operator=((CString *)((int)this + 0x74),&DAT_0040a328);
  *(undefined4 *)((int)this + 100) = 0;
  *(undefined4 *)((int)this + 0x68) = 0;
  *(undefined4 *)((int)this + 0x6c) = 0;
  *(undefined4 *)((int)this + 0x7c) = 1;
  ExceptionList = local_c;
  return this;
}


// rea decompile_all
// name: FUN_00405f60
// address: 0x405f60
// body: available
// range: 0x405f60-0x406005 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 __fastcall FUN_00405f60(CWinApp *param_1)

{
  CDialog local_8c [116];
  CString local_18 [4];
  CString local_14 [8];
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  local_4 = 0xffffffff;
  puStack_8 = &LAB_0040730e;
  local_c = ExceptionList;
  ExceptionList = &local_c;
  AfxEnableControlContainer((COccManager *)0x0);
  CWinApp::Enable3dControls(param_1);
  FUN_004060f0(local_8c,(CWnd *)0x0);
  local_4 = 0;
  *(CDialog **)(param_1 + 0x20) = local_8c;
  CDialog::DoModal(local_8c);
  local_4 = 2;
  CString::~CString(local_14);
  local_4 = CONCAT31(local_4._1_3_,1);
  CString::~CString(local_18);
  local_4 = 0xffffffff;
  CDialog::~CDialog(local_8c);
  ExceptionList = local_c;
  return 0;
}


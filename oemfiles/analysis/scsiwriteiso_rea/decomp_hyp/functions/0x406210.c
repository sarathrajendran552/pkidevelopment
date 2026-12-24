// rea decompile_all
// name: FUN_00406210
// address: 0x406210
// body: available
// range: 0x406210-0x4062e2 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 __fastcall FUN_00406210(CDialog *param_1)

{
  HMENU pHVar1;
  CMenu *pCVar2;
  CDialog *local_10;
  void *local_c;
  undefined1 *puStack_8;
  undefined4 local_4;
  
  local_4 = 0xffffffff;
  puStack_8 = &LAB_00407378;
  local_c = ExceptionList;
  ExceptionList = &local_c;
  local_10 = param_1;
  CDialog::OnInitDialog(param_1);
  pHVar1 = GetSystemMenu(*(HWND *)(param_1 + 0x20),0);
  pCVar2 = CMenu::FromHandle(pHVar1);
  if (pCVar2 != (CMenu *)0x0) {
    CString::CString((CString *)&local_10);
    local_4 = 0;
    CString::LoadStringA((CString *)&local_10,0x65);
    if (*(int *)(local_10 + -8) != 0) {
      AppendMenuA(*(HMENU *)(pCVar2 + 4),0x800,0,(LPCSTR)0x0);
      AppendMenuA(*(HMENU *)(pCVar2 + 4),0,0x10,(LPCSTR)local_10);
    }
    local_4 = 0xffffffff;
    CString::~CString((CString *)&local_10);
  }
  SendMessageA(*(HWND *)(param_1 + 0x20),0x80,1,*(LPARAM *)(param_1 + 0x60));
  SendMessageA(*(HWND *)(param_1 + 0x20),0x80,0,*(LPARAM *)(param_1 + 0x60));
  ExceptionList = local_c;
  return 1;
}


// rea decompile_all
// name: FUN_00405d10
// address: 0x405d10
// body: available
// range: 0x405d10-0x405df6 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 __thiscall FUN_00405d10(int param_1,CString param_2)

{
  int iVar1;
  CString *pCVar2;
  void *unaff_ESI;
  CString *this;
  undefined4 local_10;
  void *local_c;
  undefined1 *local_8;
  undefined4 local_4;
  
  local_8 = &LAB_004072e8;
  local_c = ExceptionList;
  local_4 = 0;
  ExceptionList = &local_c;
  local_10 = param_1;
  CString::operator=((CString *)(param_1 + 0x18),&param_2);
  this = (CString *)(param_1 + 0x1c);
  CString::operator=(this,(CString *)(param_1 + 0x18));
  iVar1 = CString::ReverseFind(this,'.');
  if (iVar1 == -1) {
    local_4 = 0xffffffff;
    CString::~CString(&param_2);
    ExceptionList = local_c;
    return 1;
  }
  pCVar2 = (CString *)CString::Left(this,(int)&local_10);
  local_8._0_1_ = 1;
  CString::operator=(this,pCVar2);
  local_8 = (undefined1 *)((uint)local_8._1_3_ << 8);
  CString::~CString((CString *)((int)register0x00000010 + -0x14));
  pCVar2 = (CString *)operator+((CString *)((int)register0x00000010 + -0x14),(char *)this);
  local_c._0_1_ = 2;
  CString::operator=(this,pCVar2);
  local_c = (void *)((uint)local_c._1_3_ << 8);
  CString::~CString((CString *)((int)register0x00000010 + -0x18));
  local_c = (void *)0xffffffff;
  CString::~CString((CString *)&local_4);
  ExceptionList = unaff_ESI;
  return 0;
}


// rea decompile_all
// name: FUN_004059c0
// address: 0x4059c0
// body: available
// range: 0x4059c0-0x405c07 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


char * FUN_004059c0(undefined4 param_1,undefined4 param_2,char param_3)

{
  BOOL BVar1;
  void *this;
  int iVar2;
  char *pcVar3;
  undefined4 *puVar4;
  undefined1 local_res0;
  undefined4 uStack0000000d;
  undefined4 uStack00000040;
  undefined1 uStack00000044;
  undefined1 uStack00000045;
  undefined1 uStack00000046;
  undefined1 uStack00000047;
  undefined1 uStack00000048;
  int iStack0000004c;
  undefined4 uStack00000050;
  undefined4 uStack00000054;
  undefined4 uStack00000058;
  undefined1 uStack0000005c;
  undefined1 uStack0000005d;
  undefined1 uStack0000005e;
  undefined1 uStack0000005f;
  undefined1 uStack00000060;
  undefined1 uStack00000061;
  undefined4 uStack00000090;
  HANDLE in_stack_00004294;
  undefined4 *in_stack_00004298;
  CString aCStack_b0 [128];
  char *pcVar5;
  
  FUN_00406790(local_res0);
  puVar4 = &uStack00000040;
  for (iVar2 = 0x14; iVar2 != 0; iVar2 = iVar2 + -1) {
    *puVar4 = 0;
    puVar4 = puVar4 + 1;
  }
  uStack00000040._0_2_ = 0x2c;
  uStack00000040._3_1_ = 0;
  uStack00000044 = 1;
  uStack00000045 = 0;
  uStack00000046 = 10;
  uStack00000047 = 0x18;
  uStack00000048 = 0;
  iStack0000004c = 0;
  uStack00000050 = 100;
  uStack00000054 = 0x50;
  uStack00000058 = 0x30;
  uStack0000005c = 0xfe;
  uStack0000005d = 0x45;
  uStack0000005e = 0x50;
  uStack0000005f = 0x41;
  uStack00000060 = 0x53;
  uStack00000061 = 2;
  if (in_stack_00004298 != (undefined4 *)0x0) {
    puVar4 = &uStack00000090;
    for (iVar2 = 0x200; iVar2 != 0; iVar2 = iVar2 + -1) {
      *puVar4 = *in_stack_00004298;
      in_stack_00004298 = in_stack_00004298 + 1;
      puVar4 = puVar4 + 1;
    }
  }
  BVar1 = DeviceIoControl(in_stack_00004294,0x4d004,&uStack00000040,0x50,&uStack00000040,0x50,
                          (LPDWORD)&local_res0,(LPOVERLAPPED)0x0);
  if (BVar1 == 0) {
    return (char *)0xa;
  }
  puVar4 = &uStack00000040;
  for (iVar2 = 0x14; iVar2 != 0; iVar2 = iVar2 + -1) {
    *puVar4 = 0;
    puVar4 = puVar4 + 1;
  }
  uStack00000040._0_2_ = 0x2c;
  uStack00000040._3_1_ = 0;
  uStack00000044 = 1;
  uStack00000045 = 0;
  uStack00000046 = 10;
  uStack00000047 = 0x18;
  uStack00000048 = 1;
  iStack0000004c = 0x800;
  uStack00000050 = 100;
  uStack00000054 = 0x50;
  uStack00000058 = 0x30;
  uStack0000005c = 0xfe;
  uStack0000005d = 0x45;
  uStack0000005e = 0x50;
  uStack0000005f = 0x41;
  uStack00000060 = 0x53;
  uStack00000061 = 2;
  puVar4 = &uStack00000090;
  for (iVar2 = 0x200; iVar2 != 0; iVar2 = iVar2 + -1) {
    *puVar4 = 0x4d4d4d4d;
    puVar4 = puVar4 + 1;
  }
  BVar1 = DeviceIoControl(in_stack_00004294,0x4d004,&uStack00000040,0x850,&uStack00000040,0x850,
                          (LPDWORD)&local_res0,(LPOVERLAPPED)0x0);
  if (BVar1 == 0) {
    return (char *)0xb;
  }
  if (iStack0000004c != 2) {
    return (char *)0x1;
  }
  if (((char)uStack00000090 == -0x70) && (uStack00000090._1_1_ == 0)) {
    OutputDebugStringA(s_ISO_write_end_ok__0040a1f0);
    return (char *)0x0;
  }
  pcVar3 = (char *)((CONCAT11(uStack00000090._1_1_,(char)uStack00000090) & 0xff) * 0x100 +
                   (uint)uStack00000090._1_1_);
  param_3 = '\0';
  puVar4 = &uStack0000000d;
  for (iVar2 = 0xc; iVar2 != 0; iVar2 = iVar2 + -1) {
    *puVar4 = 0;
    puVar4 = puVar4 + 1;
  }
  *(undefined1 *)puVar4 = 0;
  pcVar5 = pcVar3;
  sprintf(&param_3,s_Write_sig_Err__ErrCode___0x_04x_0040a1b4);
  CString::CString(aCStack_b0 + 0x9c,&param_3);
  FUN_004053a0(this,pcVar5);
  return pcVar3;
}


// rea decompile_all
// name: FUN_00405780
// address: 0x405780
// body: available
// range: 0x405780-0x4059b8 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 FUN_00405780(void)

{
  BOOL BVar1;
  int iVar2;
  int *piVar3;
  int *piVar4;
  undefined4 *puVar5;
  char *pcVar6;
  bool bVar7;
  undefined1 local_res0;
  undefined1 uStack00000004;
  undefined1 uStack00000008;
  undefined1 uStack0000000c;
  undefined4 uStack00000010;
  undefined1 uStack00000014;
  undefined1 uStack00000015;
  undefined1 uStack00000016;
  undefined1 uStack00000017;
  undefined1 uStack00000018;
  undefined4 uStack00000020;
  undefined4 uStack00000024;
  undefined4 uStack00000028;
  undefined1 uStack0000002c;
  undefined1 uStack0000002d;
  undefined1 uStack0000002e;
  undefined1 uStack0000002f;
  undefined1 uStack00000030;
  undefined1 uStack00000031;
  undefined1 uStack00000032;
  undefined1 uStack00000033;
  undefined1 uStack00000034;
  undefined1 uStack00000035;
  int iStack00000060;
  HANDLE in_stack_00004264;
  int *in_stack_00004268;
  int in_stack_0000426c;
  int in_stack_00004270;
  
  FUN_00406790(local_res0);
  puVar5 = &uStack00000010;
  for (iVar2 = 0x14; iVar2 != 0; iVar2 = iVar2 + -1) {
    *puVar5 = 0;
    puVar5 = puVar5 + 1;
  }
  uStack00000010._3_1_ = 0;
  uStack00000015 = 0;
  uStack00000018 = 0;
  _uStack0000000c = in_stack_0000426c >> 0x18;
  uStack00000032 = (undefined1)((uint)in_stack_0000426c >> 0x18);
  _uStack00000004 = in_stack_0000426c >> 0x10;
  uStack00000033 = (undefined1)((uint)in_stack_0000426c >> 0x10);
  uStack00000010._0_2_ = 0x2c;
  _uStack00000008 = in_stack_0000426c >> 8;
  uStack00000014 = 1;
  uStack00000016 = 10;
  uStack00000017 = 0x18;
  uStack00000020 = 100;
  uStack00000024 = 0x50;
  uStack00000028 = 0x30;
  uStack0000002c = 0xfe;
  uStack0000002d = 0x45;
  uStack0000002e = 0x50;
  uStack0000002f = 0x41;
  uStack00000030 = 0x53;
  uStack00000031 = 1;
  uStack00000034 = (undefined1)((uint)in_stack_0000426c >> 8);
  if (in_stack_00004268 != (int *)0x0) {
    piVar3 = in_stack_00004268;
    piVar4 = &iStack00000060;
    for (iVar2 = 0x200; iVar2 != 0; iVar2 = iVar2 + -1) {
      *piVar4 = *piVar3;
      piVar3 = piVar3 + 1;
      piVar4 = piVar4 + 1;
    }
  }
  uStack00000035 = (char)in_stack_0000426c;
  BVar1 = DeviceIoControl(in_stack_00004264,0x4d004,&uStack00000010,in_stack_00004270 + 0x50U,
                          &uStack00000010,in_stack_00004270 + 0x50U,(LPDWORD)&local_res0,
                          (LPOVERLAPPED)0x0);
  if (BVar1 == 0) {
    return 10;
  }
  puVar5 = &uStack00000010;
  for (iVar2 = 0x14; iVar2 != 0; iVar2 = iVar2 + -1) {
    *puVar5 = 0;
    puVar5 = puVar5 + 1;
  }
  uStack00000010._3_1_ = 0;
  uStack00000015 = 0;
  uStack00000032 = uStack0000000c;
  uStack00000034 = uStack00000008;
  uStack00000010._0_2_ = 0x2c;
  uStack00000014 = 1;
  uStack00000016 = 10;
  uStack00000017 = 0x18;
  uStack00000018 = 1;
  uStack00000020 = 100;
  uStack00000024 = 0x50;
  uStack00000028 = 0x30;
  uStack0000002c = 0xfe;
  uStack0000002d = 0x45;
  uStack0000002e = 0x50;
  uStack0000002f = 0x41;
  uStack00000030 = 0x53;
  uStack00000031 = 1;
  uStack00000033 = uStack00000004;
  puVar5 = &iStack00000060;
  for (iVar2 = 0x200; iVar2 != 0; iVar2 = iVar2 + -1) {
    *puVar5 = 0x4d4d4d4d;
    puVar5 = puVar5 + 1;
  }
  uStack00000035 = (char)in_stack_0000426c;
  BVar1 = DeviceIoControl(in_stack_00004264,0x4d004,&uStack00000010,in_stack_00004270 + 0x50U,
                          &uStack00000010,in_stack_00004270 + 0x50U,(LPDWORD)&local_res0,
                          (LPOVERLAPPED)0x0);
  if (BVar1 == 0) {
    return 0xb;
  }
  if (in_stack_00004268 != (int *)0x0) {
    if (in_stack_00004270 == 0x800) {
      iVar2 = 0x200;
      bVar7 = true;
      piVar3 = &iStack00000060;
      do {
        if (iVar2 == 0) break;
        iVar2 = iVar2 + -1;
        bVar7 = *in_stack_00004268 == *piVar3;
        in_stack_00004268 = in_stack_00004268 + 1;
        piVar3 = piVar3 + 1;
      } while (bVar7);
    }
    else {
      bVar7 = true;
      pcVar6 = (char *)&iStack00000060;
      do {
        if (in_stack_00004270 == 0) break;
        in_stack_00004270 = in_stack_00004270 + -1;
        bVar7 = (char)*in_stack_00004268 == *pcVar6;
        in_stack_00004268 = (int *)((int)in_stack_00004268 + 1);
        pcVar6 = pcVar6 + 1;
      } while (bVar7);
    }
    if (!bVar7) {
      OutputDebugStringA(s_Write_ISO___Verify_error__0040a1d4);
      return 1;
    }
  }
  return 0;
}


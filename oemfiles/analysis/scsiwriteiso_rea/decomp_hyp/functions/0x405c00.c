// rea decompile_all
// name: FUN_00405c00
// address: 0x405c00
// body: available
// range: 0x405c00-0x405cff inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


undefined4 FUN_00405c00(char *param_1,undefined4 *param_2,uint *param_3)

{
  uint uVar1;
  FILE *_File;
  uint _Size;
  undefined4 *_Memory;
  int iVar2;
  uint uVar3;
  undefined4 *puVar4;
  size_t _Count;
  int local_4;
  
  local_4 = 0;
  _File = fopen(param_1,&DAT_0040a218);
  if (_File == (FILE *)0x0) {
    return 1;
  }
  fseek(_File,0,2);
  _Size = ftell(_File);
  fseek(_File,0,0);
  _Memory = malloc(_Size);
  if (_Memory == (undefined4 *)0x0) {
    return 1;
  }
  puVar4 = _Memory;
  for (uVar3 = _Size >> 2; uVar3 != 0; uVar3 = uVar3 - 1) {
    *puVar4 = 0;
    puVar4 = puVar4 + 1;
  }
  for (uVar3 = _Size & 3; uVar1 = _Size, uVar3 != 0; uVar3 = uVar3 - 1) {
    *(undefined1 *)puVar4 = 0;
    puVar4 = (undefined4 *)((int)puVar4 + 1);
  }
  while( true ) {
    if (uVar1 == 0) {
      fclose(_File);
      *param_2 = _Memory;
      *param_3 = _Size;
      return 0;
    }
    _Count = 0x19000;
    if ((int)uVar1 < 0x19000) {
      _Count = uVar1;
    }
    fread((undefined1 *)(local_4 + (int)_Memory),1,_Count,_File);
    iVar2 = ferror(_File);
    if (iVar2 != 0) break;
    local_4 = local_4 + _Count;
    uVar1 = uVar1 - _Count;
  }
  free(_Memory);
  return 1;
}


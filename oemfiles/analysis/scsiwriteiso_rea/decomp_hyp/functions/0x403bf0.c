// rea decompile_all
// name: FUN_00403bf0
// address: 0x403bf0
// body: available
// range: 0x403bf0-0x403dae inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void __thiscall FUN_00403bf0(void *this,undefined4 *param_1,char *param_2)

{
  char *pcVar1;
  uint uVar2;
  char *pcVar3;
  char *pcVar4;
  bool bVar5;
  
  pcVar3 = param_2;
  bVar5 = true;
  pcVar1 = *(char **)this;
  pcVar4 = *(char **)(*(char **)this + 4);
  while (pcVar4 != (char *)0x0) {
    uVar2 = FUN_00404020(*(byte **)param_2,*(int *)(param_2 + 4),*(byte **)(pcVar4 + 0x10),
                         *(int *)(pcVar4 + 0x14));
    bVar5 = (int)uVar2 < 0;
    pcVar1 = pcVar4;
    if (bVar5) {
      pcVar4 = *(char **)(pcVar4 + 8);
    }
    else {
      pcVar4 = *(char **)(pcVar4 + 0xc);
    }
  }
  pcVar4 = pcVar1;
  if (bVar5) {
    if (pcVar1 == *(char **)(*(char **)this + 8)) {
      if (((pcVar1 == *(char **)this) || (pcVar1 != (char *)0x0)) ||
         (bVar5 = FUN_00403f90((undefined4 *)param_2,(undefined4 *)0x10), bVar5)) {
        pcVar3 = FUN_004045a0((undefined4 *)param_2);
        *(char **)(pcVar1 + 8) = pcVar3;
        pcVar4 = *(char **)this;
        if (pcVar1 == pcVar4) {
          *(char **)(pcVar4 + 4) = pcVar3;
          *(char **)(*(int *)this + 0xc) = pcVar3;
        }
        else if (pcVar1 == *(char **)(pcVar4 + 8)) {
          *(char **)(pcVar4 + 8) = pcVar3;
        }
      }
      else {
        pcVar3 = FUN_004045a0((undefined4 *)param_2);
        _DAT_0000000c = pcVar3;
        if (*(int *)(*(int *)this + 0xc) == 0) {
          *(char **)(*(int *)this + 0xc) = pcVar3;
        }
      }
      *(char **)(pcVar3 + 4) = pcVar1;
      pcVar3[8] = '\0';
      pcVar3[9] = '\0';
      pcVar3[10] = '\0';
      pcVar3[0xb] = '\0';
      pcVar3[0xc] = '\0';
      pcVar3[0xd] = '\0';
      pcVar3[0xe] = '\0';
      pcVar3[0xf] = '\0';
      FUN_00404720(pcVar3,(int *)(*(int *)this + 4));
      *(int *)((int)this + 4) = *(int *)((int)this + 4) + 1;
      *param_1 = pcVar3;
      *(undefined1 *)(param_1 + 1) = 1;
      return;
    }
    pcVar4 = (char *)FUN_00404470(pcVar1);
  }
  param_2 = pcVar4;
  uVar2 = FUN_00404020(*(byte **)(param_2 + 0x10),*(int *)(param_2 + 0x14),*(byte **)pcVar3,
                       *(int *)(pcVar3 + 4));
  if (-1 < (int)uVar2) {
    *param_1 = param_2;
    *(undefined1 *)(param_1 + 1) = 0;
    return;
  }
  if ((pcVar1 == *(char **)this) ||
     (bVar5 = FUN_00403f90((undefined4 *)pcVar3,(undefined4 *)(pcVar1 + 0x10)), bVar5)) {
    pcVar3 = FUN_004045a0((undefined4 *)pcVar3);
    *(char **)(pcVar1 + 8) = pcVar3;
    pcVar4 = *(char **)this;
    if (pcVar1 == pcVar4) {
      *(char **)(pcVar4 + 4) = pcVar3;
      *(char **)(*(int *)this + 0xc) = pcVar3;
    }
    else if (pcVar1 == *(char **)(pcVar4 + 8)) {
      *(char **)(pcVar4 + 8) = pcVar3;
    }
  }
  else {
    pcVar3 = FUN_004045a0((undefined4 *)pcVar3);
    *(char **)(pcVar1 + 0xc) = pcVar3;
    if (pcVar1 == *(char **)(*(int *)this + 0xc)) {
      *(char **)(*(int *)this + 0xc) = pcVar3;
    }
  }
  *(char **)(pcVar3 + 4) = pcVar1;
  pcVar3[8] = '\0';
  pcVar3[9] = '\0';
  pcVar3[10] = '\0';
  pcVar3[0xb] = '\0';
  pcVar3[0xc] = '\0';
  pcVar3[0xd] = '\0';
  pcVar3[0xe] = '\0';
  pcVar3[0xf] = '\0';
  FUN_00404720(pcVar3,(int *)(*(int *)this + 4));
  *(int *)((int)this + 4) = *(int *)((int)this + 4) + 1;
  *param_1 = pcVar3;
  *(undefined1 *)(param_1 + 1) = 1;
  return;
}


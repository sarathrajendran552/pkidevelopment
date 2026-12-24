// rea decompile_all
// name: FUN_00404180
// address: 0x404180
// body: available
// range: 0x404180-0x404328 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


void __thiscall
FUN_00404180(void *this,undefined4 *param_1,int param_2,int param_3,undefined4 *param_4,int param_5)

{
  int iVar1;
  char *pcVar2;
  char *pcVar3;
  int iVar4;
  uint uVar5;
  char *pcVar6;
  char *pcVar7;
  int *piVar8;
  
  if ((param_3 == *(int *)this) ||
     ((param_5 == 0 &&
      ((param_2 != 0 ||
       (uVar5 = FUN_00404020((byte *)*param_4,param_4[1],*(byte **)(param_3 + 0x10),
                             *(int *)(param_3 + 0x14)), (int)uVar5 < 0)))))) {
    pcVar6 = FUN_004045a0(param_4);
    *(char **)(param_3 + 8) = pcVar6;
    iVar1 = *(int *)this;
    if (param_3 == iVar1) {
      *(char **)(iVar1 + 4) = pcVar6;
      *(char **)(*(int *)this + 0xc) = pcVar6;
    }
    else if (param_3 == *(int *)(iVar1 + 8)) {
      *(char **)(iVar1 + 8) = pcVar6;
    }
  }
  else {
    pcVar6 = FUN_004045a0(param_4);
    *(char **)(param_3 + 0xc) = pcVar6;
    if (param_3 == *(int *)(*(int *)this + 0xc)) {
      *(char **)(*(int *)this + 0xc) = pcVar6;
    }
  }
  *(int *)(pcVar6 + 4) = param_3;
  pcVar6[8] = '\0';
  pcVar6[9] = '\0';
  pcVar6[10] = '\0';
  pcVar6[0xb] = '\0';
  pcVar6[0xc] = '\0';
  pcVar6[0xd] = '\0';
  pcVar6[0xe] = '\0';
  pcVar6[0xf] = '\0';
  iVar1 = *(int *)this;
  *pcVar6 = '\0';
  piVar8 = (int *)(iVar1 + 4);
  pcVar7 = pcVar6;
  if (pcVar6 != (char *)*piVar8) {
    do {
      pcVar2 = *(char **)(pcVar7 + 4);
      if (*pcVar2 != '\0') break;
      pcVar3 = *(char **)(*(int *)(pcVar2 + 4) + 8);
      if (pcVar2 == pcVar3) {
        pcVar3 = *(char **)(*(int *)(pcVar2 + 4) + 0xc);
        if ((pcVar3 == (char *)0x0) || (*pcVar3 != '\0')) {
          if (pcVar7 == *(char **)(pcVar2 + 0xc)) {
            iVar1 = *(int *)(pcVar2 + 0xc);
            *(undefined4 *)(pcVar2 + 0xc) = *(undefined4 *)(iVar1 + 8);
            if (*(int *)(iVar1 + 8) != 0) {
              *(char **)(*(int *)(iVar1 + 8) + 4) = pcVar2;
            }
            *(undefined4 *)(iVar1 + 4) = *(undefined4 *)(pcVar2 + 4);
            if (pcVar2 == (char *)*piVar8) {
              *piVar8 = iVar1;
            }
            else {
              iVar4 = *(int *)(pcVar2 + 4);
              if (pcVar2 == *(char **)(iVar4 + 8)) {
                *(int *)(iVar4 + 8) = iVar1;
              }
              else {
                *(int *)(iVar4 + 0xc) = iVar1;
              }
            }
            *(char **)(iVar1 + 8) = pcVar2;
            *(int *)(pcVar2 + 4) = iVar1;
            pcVar7 = pcVar2;
          }
          **(undefined1 **)(pcVar7 + 4) = 1;
          **(undefined1 **)(*(int *)(pcVar7 + 4) + 4) = 0;
          FUN_00404500(*(int *)(*(int *)(pcVar7 + 4) + 4),piVar8);
        }
        else {
          *pcVar2 = '\x01';
          *pcVar3 = '\x01';
          **(undefined1 **)(*(int *)(pcVar7 + 4) + 4) = 0;
          pcVar7 = *(char **)(*(int *)(pcVar7 + 4) + 4);
        }
      }
      else if ((pcVar3 == (char *)0x0) || (*pcVar3 != '\0')) {
        if (pcVar7 == *(char **)(pcVar2 + 8)) {
          FUN_00404500((int)pcVar2,piVar8);
          pcVar7 = pcVar2;
        }
        **(undefined1 **)(pcVar7 + 4) = 1;
        **(undefined1 **)(*(int *)(pcVar7 + 4) + 4) = 0;
        FUN_004044b0(*(int *)(*(int *)(pcVar7 + 4) + 4),piVar8);
      }
      else {
        *pcVar2 = '\x01';
        *pcVar3 = '\x01';
        **(undefined1 **)(*(int *)(pcVar7 + 4) + 4) = 0;
        pcVar7 = *(char **)(*(int *)(pcVar7 + 4) + 4);
      }
    } while (pcVar7 != (char *)*piVar8);
  }
  *(undefined1 *)*piVar8 = 1;
  *(int *)((int)this + 4) = *(int *)((int)this + 4) + 1;
  *param_1 = pcVar6;
  return;
}


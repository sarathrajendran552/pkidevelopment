// rea decompile_all
// name: FUN_00404700
// address: 0x404700
// body: available
// range: 0x404700-0x4048ad inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


void __cdecl FUN_00404700(char *param_1,int *param_2)

{
  char *pcVar1;
  int iVar2;
  int iVar3;
  char *pcVar4;
  int iVar5;
  
  *param_1 = '\0';
  if (param_1 == (char *)*param_2) {
    *(undefined1 *)*param_2 = 1;
    return;
  }
  do {
    pcVar1 = *(char **)(param_1 + 4);
    if (*pcVar1 != '\0') {
      *(undefined1 *)*param_2 = 1;
      return;
    }
    pcVar4 = *(char **)(*(int *)(pcVar1 + 4) + 8);
    if (pcVar1 == pcVar4) {
      pcVar4 = *(char **)(*(int *)(pcVar1 + 4) + 0xc);
      if ((pcVar4 != (char *)0x0) && (*pcVar4 == '\0')) goto LAB_0040473b;
      if (param_1 == *(char **)(pcVar1 + 0xc)) {
        iVar3 = *(int *)(pcVar1 + 0xc);
        *(undefined4 *)(pcVar1 + 0xc) = *(undefined4 *)(iVar3 + 8);
        if (*(int *)(iVar3 + 8) != 0) {
          *(char **)(*(int *)(iVar3 + 8) + 4) = pcVar1;
        }
        *(undefined4 *)(iVar3 + 4) = *(undefined4 *)(pcVar1 + 4);
        if (pcVar1 == (char *)*param_2) {
          *param_2 = iVar3;
        }
        else {
          iVar5 = *(int *)(pcVar1 + 4);
          if (pcVar1 == *(char **)(iVar5 + 8)) {
            *(int *)(iVar5 + 8) = iVar3;
          }
          else {
            *(int *)(iVar5 + 0xc) = iVar3;
          }
        }
        *(char **)(iVar3 + 8) = pcVar1;
        *(int *)(pcVar1 + 4) = iVar3;
        param_1 = pcVar1;
      }
      **(undefined1 **)(param_1 + 4) = 1;
      **(undefined1 **)(*(int *)(param_1 + 4) + 4) = 0;
      iVar3 = *(int *)(*(int *)(param_1 + 4) + 4);
      iVar5 = *(int *)(iVar3 + 8);
      *(undefined4 *)(iVar3 + 8) = *(undefined4 *)(iVar5 + 0xc);
      if (*(int *)(iVar5 + 0xc) != 0) {
        *(int *)(*(int *)(iVar5 + 0xc) + 4) = iVar3;
      }
      *(undefined4 *)(iVar5 + 4) = *(undefined4 *)(iVar3 + 4);
      if (iVar3 == *param_2) {
        *param_2 = iVar5;
        *(int *)(iVar5 + 0xc) = iVar3;
      }
      else {
        iVar2 = *(int *)(iVar3 + 4);
        if (iVar3 == *(int *)(iVar2 + 0xc)) {
          *(int *)(iVar2 + 0xc) = iVar5;
          *(int *)(iVar5 + 0xc) = iVar3;
        }
        else {
          *(int *)(iVar2 + 8) = iVar5;
          *(int *)(iVar5 + 0xc) = iVar3;
        }
      }
LAB_00404889:
      *(int *)(iVar3 + 4) = iVar5;
    }
    else {
      if ((pcVar4 == (char *)0x0) || (*pcVar4 != '\0')) {
        if (param_1 == *(char **)(pcVar1 + 8)) {
          iVar3 = *(int *)(pcVar1 + 8);
          *(undefined4 *)(pcVar1 + 8) = *(undefined4 *)(iVar3 + 0xc);
          if (*(int *)(iVar3 + 0xc) != 0) {
            *(char **)(*(int *)(iVar3 + 0xc) + 4) = pcVar1;
          }
          *(undefined4 *)(iVar3 + 4) = *(undefined4 *)(pcVar1 + 4);
          if (pcVar1 == (char *)*param_2) {
            *param_2 = iVar3;
          }
          else {
            iVar5 = *(int *)(pcVar1 + 4);
            if (pcVar1 == *(char **)(iVar5 + 0xc)) {
              *(int *)(iVar5 + 0xc) = iVar3;
            }
            else {
              *(int *)(iVar5 + 8) = iVar3;
            }
          }
          *(char **)(iVar3 + 0xc) = pcVar1;
          *(int *)(pcVar1 + 4) = iVar3;
          param_1 = pcVar1;
        }
        **(undefined1 **)(param_1 + 4) = 1;
        **(undefined1 **)(*(int *)(param_1 + 4) + 4) = 0;
        iVar3 = *(int *)(*(int *)(param_1 + 4) + 4);
        iVar5 = *(int *)(iVar3 + 0xc);
        *(undefined4 *)(iVar3 + 0xc) = *(undefined4 *)(iVar5 + 8);
        if (*(int *)(iVar5 + 8) != 0) {
          *(int *)(*(int *)(iVar5 + 8) + 4) = iVar3;
        }
        *(undefined4 *)(iVar5 + 4) = *(undefined4 *)(iVar3 + 4);
        if (iVar3 == *param_2) {
          *param_2 = iVar5;
        }
        else {
          iVar2 = *(int *)(iVar3 + 4);
          if (iVar3 == *(int *)(iVar2 + 8)) {
            *(int *)(iVar2 + 8) = iVar5;
          }
          else {
            *(int *)(iVar2 + 0xc) = iVar5;
          }
        }
        *(int *)(iVar5 + 8) = iVar3;
        goto LAB_00404889;
      }
LAB_0040473b:
      *pcVar1 = '\x01';
      *pcVar4 = '\x01';
      **(undefined1 **)(*(int *)(param_1 + 4) + 4) = 0;
      param_1 = *(char **)(*(int *)(param_1 + 4) + 4);
    }
    if (param_1 == (char *)*param_2) {
      *(char *)*param_2 = '\x01';
      return;
    }
  } while( true );
}


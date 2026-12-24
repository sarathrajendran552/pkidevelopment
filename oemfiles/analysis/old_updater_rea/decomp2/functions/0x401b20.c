// rea decompile_all
// name: FUN_00401b20
// address: 0x401b20
// body: available
// range: 0x401b20-0x4020e3 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 3b992a7c21961798d8d13a284838fa10ee95d81905cf20519406eca630428e57
// pseudocode_language: unavailable
// pseudocode_representation: unavailable
// pseudocode_source: unavailable
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source; .c extension is resume-stable path naming only and does not establish C syntax


void __thiscall FUN_00401b20(void *this,GUID *param_1)

{
  char cVar1;
  HDEVINFO DeviceInfoSet;
  PSP_DEVICE_INTERFACE_DETAIL_DATA_A p_Var2;
  BOOL BVar3;
  HANDLE hObject;
  int iVar4;
  int *piVar5;
  uint uVar6;
  int iVar7;
  int *this_00;
  CHAR *lpFileName;
  char *pcVar8;
  undefined4 *unaff_EDI;
  CHAR *pCVar9;
  char *pcVar10;
  bool bVar11;
  undefined1 local_15e;
  undefined1 local_15d;
  char *local_15c;
  undefined1 *local_158;
  undefined4 *local_14c [2];
  uint local_144 [2];
  void *local_13c;
  DWORD local_134;
  uint local_130;
  HDEVINFO local_12c;
  undefined4 *local_128;
  undefined4 local_124;
  undefined1 *local_11c;
  undefined1 *local_118;
  PSP_DEVICE_INTERFACE_DETAIL_DATA_A local_110 [3];
  char *local_104;
  undefined4 local_100;
  int local_f8;
  undefined4 local_f4 [3];
  undefined4 local_e8 [3];
  undefined4 local_dc;
  undefined4 local_d8 [3];
  HANDLE local_cc;
  undefined2 local_c8;
  undefined4 local_c4;
  DWORD local_c0;
  undefined4 local_bc [3];
  _SP_DEVICE_INTERFACE_DATA local_b0;
  undefined4 local_94 [2];
  char local_8c [12];
  undefined4 local_80 [13];
  int local_4c [3];
  undefined4 local_40 [13];
  void *local_c;
  undefined1 *puStack_8;
  HDEVINFO local_4;
  
  puStack_8 = &LAB_00406ef4;
  local_c = ExceptionList;
  local_14c[0] = (undefined4 *)0x0;
  local_4 = (HDEVINFO)0x0;
  ExceptionList = &local_c;
  local_13c = this;
  FUN_00402f00(local_110);
  local_4 = (HDEVINFO)CONCAT31(local_4._1_3_,2);
  local_12c = SetupDiGetClassDevsA(param_1,(PCSTR)0x0,(HWND)0x0,0x12);
  if (local_12c == (HDEVINFO)0xffffffff) {
    local_4 = local_12c;
    FUN_00402af0(local_110);
  }
  else {
    local_b0.cbSize = 0x1c;
    local_134 = 0;
    do {
      DeviceInfoSet = local_12c;
      BVar3 = SetupDiEnumDeviceInterfaces
                        (local_12c,(PSP_DEVINFO_DATA)0x0,param_1,local_134,&local_b0);
      if (BVar3 != 0) {
        SetupDiGetDeviceInterfaceDetailA
                  (DeviceInfoSet,&local_b0,(PSP_DEVICE_INTERFACE_DETAIL_DATA_A)0x0,0,
                   (PDWORD)local_14c,(PSP_DEVINFO_DATA)0x0);
        FUN_00402d20(local_110,local_14c[0],0);
        p_Var2 = local_110[0];
        local_110[0]->cbSize = 5;
        BVar3 = SetupDiGetDeviceInterfaceDetailA
                          (DeviceInfoSet,&local_b0,local_110[0],(DWORD)local_14c[0],&local_c0,
                           (PSP_DEVINFO_DATA)0x0);
        if (BVar3 != 0) {
          lpFileName = p_Var2->DevicePath;
          FUN_004021a0(local_bc,lpFileName);
          FUN_00402af0(local_bc);
          local_4._0_1_ = 3;
          FUN_00402f00(&local_15c);
          uVar6 = 0xffffffff;
          local_4._0_1_ = 4;
          pCVar9 = lpFileName;
          do {
            if (uVar6 == 0) break;
            uVar6 = uVar6 - 1;
            cVar1 = *pCVar9;
            pCVar9 = pCVar9 + 1;
          } while (cVar1 != '\0');
          FUN_004040d0(&local_15c,lpFileName,(int)(lpFileName + (~uVar6 - 1)),unaff_EDI);
          local_4._0_1_ = 6;
          hObject = CreateFileA(lpFileName,0xc0000000,3,(LPSECURITY_ATTRIBUTES)0x0,3,0,(HANDLE)0x0);
          if (hObject == (HANDLE)0xffffffff) {
            local_4 = (HDEVINFO)CONCAT31(local_4._1_3_,2);
            FUN_00402af0(&local_15c);
            local_4 = (HDEVINFO)0xffffffff;
            FUN_00402af0(local_110);
            ExceptionList = local_c;
            return;
          }
          local_144[0] = 0;
          iVar4 = FUN_004020f0(hObject,&local_15c,(ushort *)local_144);
          if ((iVar4 == 0) || ((short)local_144[0] == 0)) {
            if (hObject != (HANDLE)0x0) {
              CloseHandle(hObject);
            }
          }
          else {
            local_130 = 0x40;
            local_4._0_1_ = 7;
            FUN_00402b20(&local_128,0x40);
            local_4._0_1_ = 9;
            local_15d = 0;
            local_124 = FUN_00403f10((undefined1 *)local_128,0x40,&local_15d);
            local_4 = (HDEVINFO)CONCAT31(local_4._1_3_,10);
            iVar4 = FUN_004022a0((uint)hObject,&local_15c,local_128,&local_130);
            if (iVar4 == 0) {
              this_00 = (int *)((int)this + 0x18);
              FUN_00402bb0(this_00,&local_f8);
              iVar4 = local_f8;
              if (local_f8 != *this_00) {
                do {
                  iVar7 = *(int *)(iVar4 + 0x2c) - (int)*(char **)(iVar4 + 0x28);
                  if (iVar7 == (int)local_158 - (int)local_15c) {
                    bVar11 = true;
                    pcVar8 = *(char **)(iVar4 + 0x28);
                    pcVar10 = local_15c;
                    do {
                      if (iVar7 == 0) break;
                      iVar7 = iVar7 + -1;
                      bVar11 = *pcVar8 == *pcVar10;
                      pcVar8 = pcVar8 + 1;
                      pcVar10 = pcVar10 + 1;
                    } while (bVar11);
                    if (bVar11) {
                      if (hObject != (HANDLE)0x0) {
                        CloseHandle(hObject);
                      }
                      local_4._0_1_ = 6;
                      FUN_00402af0(&local_128);
                      local_4 = (HDEVINFO)CONCAT31(local_4._1_3_,2);
                      FUN_00402af0(&local_15c);
                      this = local_13c;
                      goto LAB_0040206f;
                    }
                  }
                  iVar4 = FUN_00403f60(iVar4);
                } while (iVar4 != *this_00);
              }
              local_4._0_1_ = 0xb;
              FUN_00402f10(&local_104,0x21);
              local_4._0_1_ = 0xd;
              local_15e = 0;
              local_100 = FUN_00403f10(local_104,0x21,&local_15e);
              sprintf(local_104,s_FT__04x_VSCR__d_0040a068,local_144[0] & 0xffff,
                      *(int *)((int)local_13c + 0x1c) + 1);
              pcVar8 = local_104;
              local_4._0_1_ = 0xf;
              FUN_00402f00(&local_11c);
              uVar6 = 0xffffffff;
              local_4._0_1_ = 0x10;
              pcVar10 = pcVar8;
              do {
                if (uVar6 == 0) break;
                uVar6 = uVar6 - 1;
                cVar1 = *pcVar10;
                pcVar10 = pcVar10 + 1;
              } while (cVar1 != '\0');
              FUN_004040d0(&local_11c,pcVar8,(int)(pcVar8 + (~uVar6 - 1)),unaff_EDI);
              local_4._0_1_ = 0x12;
              FUN_004033d0(local_f4);
              local_4._0_1_ = 0x13;
              FUN_004033d0(local_e8);
              local_dc = 0xffffffff;
              local_4._0_1_ = 0x15;
              FUN_00402f00(local_d8);
              local_cc = (HANDLE)0xffffffff;
              local_c8 = 0;
              local_c4 = 0;
              local_4._0_1_ = 0x16;
              FUN_00404330(local_f4,local_11c,local_118);
              FUN_00404330(local_e8,local_15c,local_158);
              local_cc = hObject;
              FUN_00402860(local_f4,local_128,local_130);
              piVar5 = FUN_00403dc0(local_4c,&local_11c,local_f4,unaff_EDI);
              local_4._0_1_ = 0x17;
              FUN_004032b0(local_8c,piVar5);
              local_4._0_1_ = 0x18;
              FUN_00402f70(local_80,piVar5 + 3);
              local_4._0_1_ = 0x19;
              FUN_00403c00(this_00,local_94,local_8c);
              local_4._0_1_ = 0x17;
              FUN_004019a0(local_80);
              FUN_00402af0((undefined4 *)local_8c);
              local_4._0_1_ = 0x16;
              FUN_004019a0(local_40);
              FUN_00402af0(local_4c);
              local_4._0_1_ = 0x12;
              FUN_00402af0(local_d8);
              FUN_00402af0(local_e8);
              FUN_00402af0(local_f4);
              local_4._0_1_ = 0xe;
              FUN_00402af0(&local_11c);
              local_4._0_1_ = 10;
              FUN_00402af0(&local_104);
              local_4._0_1_ = 6;
              FUN_00402af0(&local_128);
              local_4 = (HDEVINFO)CONCAT31(local_4._1_3_,2);
              FUN_00402af0(&local_15c);
              this = local_13c;
              goto LAB_0040206f;
            }
            if (hObject != (HANDLE)0x0) {
              CloseHandle(hObject);
            }
            local_4._0_1_ = 6;
            FUN_00402af0(&local_128);
          }
          local_4 = (HDEVINFO)CONCAT31(local_4._1_3_,2);
          FUN_00402af0(&local_15c);
        }
      }
LAB_0040206f:
      local_134 = local_134 + 1;
    } while ((int)local_134 < 0x80);
    SetupDiDestroyDeviceInfoList(local_12c);
    local_4 = (HDEVINFO)0xffffffff;
    FUN_00402af0(local_110);
  }
  ExceptionList = local_c;
  return;
}


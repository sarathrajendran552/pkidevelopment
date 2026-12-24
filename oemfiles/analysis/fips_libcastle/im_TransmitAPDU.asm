
oemfiles/extracted/HYP2003-Linux-x86_64-FIPS140-3/redist/libcastle_v2.so.1.0.0:     file format elf64-x86-64


Disassembly of section .text:

00000000000b2a1e <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb>:
   b2a1e:	55                   	push   rbp
   b2a1f:	48 89 e5             	mov    rbp,rsp
   b2a22:	53                   	push   rbx
   b2a23:	48 81 ec 98 20 00 00 	sub    rsp,0x2098
   b2a2a:	48 89 bd b8 df ff ff 	mov    QWORD PTR [rbp-0x2048],rdi
   b2a31:	48 89 b5 b0 df ff ff 	mov    QWORD PTR [rbp-0x2050],rsi
   b2a38:	48 89 95 a8 df ff ff 	mov    QWORD PTR [rbp-0x2058],rdx
   b2a3f:	48 89 8d a0 df ff ff 	mov    QWORD PTR [rbp-0x2060],rcx
   b2a46:	44 89 c0             	mov    eax,r8d
   b2a49:	88 85 9c df ff ff    	mov    BYTE PTR [rbp-0x2064],al
   b2a4f:	48 8b 85 b8 df ff ff 	mov    rax,QWORD PTR [rbp-0x2048]
   b2a56:	48 8b 00             	mov    rax,QWORD PTR [rax]
   b2a59:	48 83 c0 20          	add    rax,0x20
   b2a5d:	48 8b 00             	mov    rax,QWORD PTR [rax]
   b2a60:	48 8b bd b8 df ff ff 	mov    rdi,QWORD PTR [rbp-0x2048]
   b2a67:	ff d0                	call   rax
   b2a69:	85 c0                	test   eax,eax
   b2a6b:	0f 95 c0             	setne  al
   b2a6e:	84 c0                	test   al,al
   b2a70:	74 0f                	je     b2a81 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x63>
   b2a72:	c7 85 7c df ff ff ff 	mov    DWORD PTR [rbp-0x2084],0xffff
   b2a79:	ff 00 00 
   b2a7c:	e9 71 03 00 00       	jmp    b2df2 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x3d4>
   b2a81:	48 8b b5 b8 df ff ff 	mov    rsi,QWORD PTR [rbp-0x2048]
   b2a88:	48 8d 7d d0          	lea    rdi,[rbp-0x30]
   b2a8c:	e8 e9 05 01 00       	call   c307a <_ZN15LockTokenHolderC1EP6IToken>
   b2a91:	48 8b bd b8 df ff ff 	mov    rdi,QWORD PTR [rbp-0x2048]
   b2a98:	e8 a1 37 00 00       	call   b623e <_ZN10CToken200316ConnectAndSetenvEv>
   b2a9d:	85 c0                	test   eax,eax
   b2a9f:	0f 95 c0             	setne  al
   b2aa2:	84 c0                	test   al,al
   b2aa4:	74 2b                	je     b2ad1 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0xb3>
   b2aa6:	48 8b 85 b8 df ff ff 	mov    rax,QWORD PTR [rbp-0x2048]
   b2aad:	c6 80 28 03 00 00 00 	mov    BYTE PTR [rax+0x328],0x0
   b2ab4:	48 8b 85 b8 df ff ff 	mov    rax,QWORD PTR [rbp-0x2048]
   b2abb:	c6 80 2e 03 00 00 00 	mov    BYTE PTR [rax+0x32e],0x0
   b2ac2:	c7 85 7c df ff ff ff 	mov    DWORD PTR [rbp-0x2084],0xffff
   b2ac9:	ff 00 00 
   b2acc:	e9 18 03 00 00       	jmp    b2de9 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x3cb>
   b2ad1:	48 8d bd c0 ef ff ff 	lea    rdi,[rbp-0x1040]
   b2ad8:	ba 00 10 00 00       	mov    edx,0x1000
   b2add:	be 00 00 00 00       	mov    esi,0x0
   b2ae2:	e8 81 78 f7 ff       	call   2a368 <memset@plt>
   b2ae7:	c7 45 cc 00 10 00 00 	mov    DWORD PTR [rbp-0x34],0x1000
   b2aee:	c6 45 cb 00          	mov    BYTE PTR [rbp-0x35],0x0
   b2af2:	c6 45 ca 00          	mov    BYTE PTR [rbp-0x36],0x0
   b2af6:	48 8d bd c0 df ff ff 	lea    rdi,[rbp-0x2040]
   b2afd:	ba 00 10 00 00       	mov    edx,0x1000
   b2b02:	be 00 00 00 00       	mov    esi,0x0
   b2b07:	e8 5c 78 f7 ff       	call   2a368 <memset@plt>
   b2b0c:	c7 45 e4 03 00 00 00 	mov    DWORD PTR [rbp-0x1c],0x3
   b2b13:	c7 45 e8 01 00 00 00 	mov    DWORD PTR [rbp-0x18],0x1
   b2b1a:	eb 00                	jmp    b2b1c <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0xfe>
   b2b1c:	0f b6 85 9c df ff ff 	movzx  eax,BYTE PTR [rbp-0x2064]
   b2b23:	48 8d 4d cc          	lea    rcx,[rbp-0x34]
   b2b27:	48 8d 95 c0 ef ff ff 	lea    rdx,[rbp-0x1040]
   b2b2e:	48 8b b5 b0 df ff ff 	mov    rsi,QWORD PTR [rbp-0x2050]
   b2b35:	48 8b bd b8 df ff ff 	mov    rdi,QWORD PTR [rbp-0x2048]
   b2b3c:	41 89 c0             	mov    r8d,eax
   b2b3f:	e8 9c fd ff ff       	call   b28e0 <_ZN10CToken200316im_BuildSafeAPDUEPK4APDUPhPjb>
   b2b44:	85 c0                	test   eax,eax
   b2b46:	0f 95 c0             	setne  al
   b2b49:	84 c0                	test   al,al
   b2b4b:	74 0f                	je     b2b5c <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x13e>
   b2b4d:	c7 85 7c df ff ff fe 	mov    DWORD PTR [rbp-0x2084],0xfffe
   b2b54:	ff 00 00 
   b2b57:	e9 8d 02 00 00       	jmp    b2de9 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x3cb>
   b2b5c:	48 8b bd b8 df ff ff 	mov    rdi,QWORD PTR [rbp-0x2048]
   b2b63:	e8 48 eb fe ff       	call   a16b0 <_ZN6IToken6GetDevEv>
   b2b68:	48 89 85 80 df ff ff 	mov    QWORD PTR [rbp-0x2080],rax
   b2b6f:	48 8b 95 80 df ff ff 	mov    rdx,QWORD PTR [rbp-0x2080]
   b2b76:	48 8b 02             	mov    rax,QWORD PTR [rdx]
   b2b79:	48 83 c0 48          	add    rax,0x48
   b2b7d:	48 8b 00             	mov    rax,QWORD PTR [rax]
   b2b80:	48 89 85 88 df ff ff 	mov    QWORD PTR [rbp-0x2078],rax
   b2b87:	48 83 bd a8 df ff ff 	cmp    QWORD PTR [rbp-0x2058],0x0
   b2b8e:	00 
   b2b8f:	74 10                	je     b2ba1 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x183>
   b2b91:	48 8d 85 c0 df ff ff 	lea    rax,[rbp-0x2040]
   b2b98:	48 89 85 90 df ff ff 	mov    QWORD PTR [rbp-0x2070],rax
   b2b9f:	eb 0e                	jmp    b2baf <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x191>
   b2ba1:	48 8b 95 a8 df ff ff 	mov    rdx,QWORD PTR [rbp-0x2058]
   b2ba8:	48 89 95 90 df ff ff 	mov    QWORD PTR [rbp-0x2070],rdx
   b2baf:	8b 75 cc             	mov    esi,DWORD PTR [rbp-0x34]
   b2bb2:	48 8d 55 cb          	lea    rdx,[rbp-0x35]
   b2bb6:	48 8b 8d a0 df ff ff 	mov    rcx,QWORD PTR [rbp-0x2060]
   b2bbd:	48 8d bd c0 ef ff ff 	lea    rdi,[rbp-0x1040]
   b2bc4:	48 8d 45 ca          	lea    rax,[rbp-0x36]
   b2bc8:	48 89 04 24          	mov    QWORD PTR [rsp],rax
   b2bcc:	49 89 d1             	mov    r9,rdx
   b2bcf:	49 89 c8             	mov    r8,rcx
   b2bd2:	48 8b 8d 90 df ff ff 	mov    rcx,QWORD PTR [rbp-0x2070]
   b2bd9:	89 f2                	mov    edx,esi
   b2bdb:	48 89 fe             	mov    rsi,rdi
   b2bde:	48 8b bd 80 df ff ff 	mov    rdi,QWORD PTR [rbp-0x2080]
   b2be5:	ff 95 88 df ff ff    	call   QWORD PTR [rbp-0x2078]
   b2beb:	89 45 ec             	mov    DWORD PTR [rbp-0x14],eax
   b2bee:	0f b6 45 cb          	movzx  eax,BYTE PTR [rbp-0x35]
   b2bf2:	0f b6 c0             	movzx  eax,al
   b2bf5:	c1 e0 08             	shl    eax,0x8
   b2bf8:	89 c2                	mov    edx,eax
   b2bfa:	0f b6 45 ca          	movzx  eax,BYTE PTR [rbp-0x36]
   b2bfe:	66 0f b6 c0          	movzx  ax,al
   b2c02:	8d 04 02             	lea    eax,[rdx+rax*1]
   b2c05:	66 89 45 e2          	mov    WORD PTR [rbp-0x1e],ax
   b2c09:	81 7d ec 68 00 10 80 	cmp    DWORD PTR [rbp-0x14],0x80100068
   b2c10:	74 3e                	je     b2c50 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x232>
   b2c12:	66 81 7d e2 85 69    	cmp    WORD PTR [rbp-0x1e],0x6985
   b2c18:	75 3f                	jne    b2c59 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x23b>
   b2c1a:	83 7d e8 00          	cmp    DWORD PTR [rbp-0x18],0x0
   b2c1e:	0f 9f c0             	setg   al
   b2c21:	83 6d e8 01          	sub    DWORD PTR [rbp-0x18],0x1
   b2c25:	83 f0 01             	xor    eax,0x1
   b2c28:	84 c0                	test   al,al
   b2c2a:	75 2d                	jne    b2c59 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x23b>
   b2c2c:	48 8b 85 b8 df ff ff 	mov    rax,QWORD PTR [rbp-0x2048]
   b2c33:	0f b6 80 e3 00 00 00 	movzx  eax,BYTE PTR [rax+0xe3]
   b2c3a:	84 c0                	test   al,al
   b2c3c:	74 1b                	je     b2c59 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x23b>
   b2c3e:	48 8b 85 b8 df ff ff 	mov    rax,QWORD PTR [rbp-0x2048]
   b2c45:	0f b6 80 2c 03 00 00 	movzx  eax,BYTE PTR [rax+0x32c]
   b2c4c:	84 c0                	test   al,al
   b2c4e:	74 09                	je     b2c59 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x23b>
   b2c50:	c6 85 9a df ff ff 01 	mov    BYTE PTR [rbp-0x2066],0x1
   b2c57:	eb 07                	jmp    b2c60 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x242>
   b2c59:	c6 85 9a df ff ff 00 	mov    BYTE PTR [rbp-0x2066],0x0
   b2c60:	0f b6 85 9a df ff ff 	movzx  eax,BYTE PTR [rbp-0x2066]
   b2c67:	84 c0                	test   al,al
   b2c69:	74 28                	je     b2c93 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x275>
   b2c6b:	48 8b bd b8 df ff ff 	mov    rdi,QWORD PTR [rbp-0x2048]
   b2c72:	e8 4b 16 00 00       	call   b42c2 <_ZN10CToken200311ReSelectADFEv>
   b2c77:	85 c0                	test   eax,eax
   b2c79:	0f 95 c0             	setne  al
   b2c7c:	84 c0                	test   al,al
   b2c7e:	0f 84 98 fe ff ff    	je     b2b1c <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0xfe>
   b2c84:	c7 85 7c df ff ff fe 	mov    DWORD PTR [rbp-0x2084],0xfffe
   b2c8b:	ff 00 00 
   b2c8e:	e9 56 01 00 00       	jmp    b2de9 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x3cb>
   b2c93:	83 7d ec 00          	cmp    DWORD PTR [rbp-0x14],0x0
   b2c97:	74 0f                	je     b2ca8 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x28a>
   b2c99:	c7 85 7c df ff ff fe 	mov    DWORD PTR [rbp-0x2084],0xfffe
   b2ca0:	ff 00 00 
   b2ca3:	e9 41 01 00 00       	jmp    b2de9 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x3cb>
   b2ca8:	66 81 7d e2 88 69    	cmp    WORD PTR [rbp-0x1e],0x6988
   b2cae:	75 2d                	jne    b2cdd <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x2bf>
   b2cb0:	48 8b 85 b8 df ff ff 	mov    rax,QWORD PTR [rbp-0x2048]
   b2cb7:	0f b6 80 e3 00 00 00 	movzx  eax,BYTE PTR [rax+0xe3]
   b2cbe:	84 c0                	test   al,al
   b2cc0:	74 1b                	je     b2cdd <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x2bf>
   b2cc2:	83 7d e4 00          	cmp    DWORD PTR [rbp-0x1c],0x0
   b2cc6:	0f 9f c0             	setg   al
   b2cc9:	83 6d e4 01          	sub    DWORD PTR [rbp-0x1c],0x1
   b2ccd:	83 f0 01             	xor    eax,0x1
   b2cd0:	84 c0                	test   al,al
   b2cd2:	75 09                	jne    b2cdd <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x2bf>
   b2cd4:	c6 85 9b df ff ff 01 	mov    BYTE PTR [rbp-0x2065],0x1
   b2cdb:	eb 07                	jmp    b2ce4 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x2c6>
   b2cdd:	c6 85 9b df ff ff 00 	mov    BYTE PTR [rbp-0x2065],0x0
   b2ce4:	0f b6 85 9b df ff ff 	movzx  eax,BYTE PTR [rbp-0x2065]
   b2ceb:	84 c0                	test   al,al
   b2ced:	74 36                	je     b2d25 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x307>
   b2cef:	48 8b bd b8 df ff ff 	mov    rdi,QWORD PTR [rbp-0x2048]
   b2cf6:	48 8d 15 e3 02 16 00 	lea    rdx,[rip+0x1602e3]        # 212fe0 <INIT_KEYmac>
   b2cfd:	48 8d 35 cc 02 16 00 	lea    rsi,[rip+0x1602cc]        # 212fd0 <INIT_KEYenc>
   b2d04:	e8 a9 14 00 00       	call   b41b2 <_ZN10CToken200310GetInitKeyEPhS0_>
   b2d09:	85 c0                	test   eax,eax
   b2d0b:	0f 95 c0             	setne  al
   b2d0e:	84 c0                	test   al,al
   b2d10:	0f 84 06 fe ff ff    	je     b2b1c <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0xfe>
   b2d16:	c7 85 7c df ff ff ff 	mov    DWORD PTR [rbp-0x2084],0xffff
   b2d1d:	ff 00 00 
   b2d20:	e9 c4 00 00 00       	jmp    b2de9 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x3cb>
   b2d25:	66 81 7d e2 00 90    	cmp    WORD PTR [rbp-0x1e],0x9000
   b2d2b:	75 52                	jne    b2d7f <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x361>
   b2d2d:	48 8b 85 b8 df ff ff 	mov    rax,QWORD PTR [rbp-0x2048]
   b2d34:	0f b6 80 e3 00 00 00 	movzx  eax,BYTE PTR [rax+0xe3]
   b2d3b:	84 c0                	test   al,al
   b2d3d:	74 40                	je     b2d7f <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x361>
   b2d3f:	48 83 bd a8 df ff ff 	cmp    QWORD PTR [rbp-0x2058],0x0
   b2d46:	00 
   b2d47:	74 36                	je     b2d7f <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x361>
   b2d49:	48 8b 8d a0 df ff ff 	mov    rcx,QWORD PTR [rbp-0x2060]
   b2d50:	48 8b 95 a8 df ff ff 	mov    rdx,QWORD PTR [rbp-0x2058]
   b2d57:	48 8d b5 c0 df ff ff 	lea    rsi,[rbp-0x2040]
   b2d5e:	48 8b bd b8 df ff ff 	mov    rdi,QWORD PTR [rbp-0x2048]
   b2d65:	e8 1a ed ff ff       	call   b1a84 <_ZN10CToken200315Build_PlaintextEPhS0_Pj>
   b2d6a:	85 c0                	test   eax,eax
   b2d6c:	0f 95 c0             	setne  al
   b2d6f:	84 c0                	test   al,al
   b2d71:	74 40                	je     b2db3 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x395>
   b2d73:	c7 85 7c df ff ff ff 	mov    DWORD PTR [rbp-0x2084],0xffff
   b2d7a:	ff 00 00 
   b2d7d:	eb 6a                	jmp    b2de9 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x3cb>
   b2d7f:	66 81 7d e2 00 90    	cmp    WORD PTR [rbp-0x1e],0x9000
   b2d85:	75 2c                	jne    b2db3 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x395>
   b2d87:	48 83 bd a8 df ff ff 	cmp    QWORD PTR [rbp-0x2058],0x0
   b2d8e:	00 
   b2d8f:	74 22                	je     b2db3 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x395>
   b2d91:	48 8b 85 a0 df ff ff 	mov    rax,QWORD PTR [rbp-0x2060]
   b2d98:	8b 00                	mov    eax,DWORD PTR [rax]
   b2d9a:	89 c1                	mov    ecx,eax
   b2d9c:	48 8b 85 a8 df ff ff 	mov    rax,QWORD PTR [rbp-0x2058]
   b2da3:	48 8d 95 c0 df ff ff 	lea    rdx,[rbp-0x2040]
   b2daa:	48 89 c7             	mov    rdi,rax
   b2dad:	48 89 d6             	mov    rsi,rdx
   b2db0:	fc                   	cld
   b2db1:	f3 a4                	rep movs BYTE PTR [rdi],BYTE PTR [rsi]
   b2db3:	0f b7 45 e2          	movzx  eax,WORD PTR [rbp-0x1e]
   b2db7:	89 85 7c df ff ff    	mov    DWORD PTR [rbp-0x2084],eax
   b2dbd:	eb 2a                	jmp    b2de9 <_ZN10CToken200315im_TransmitAPDUEPK4APDUPhPjb+0x3cb>
   b2dbf:	48 89 85 70 df ff ff 	mov    QWORD PTR [rbp-0x2090],rax
   b2dc6:	48 8b 9d 70 df ff ff 	mov    rbx,QWORD PTR [rbp-0x2090]
   b2dcd:	48 8d 7d d0          	lea    rdi,[rbp-0x30]
   b2dd1:	e8 be 02 01 00       	call   c3094 <_ZN15LockTokenHolderD1Ev>
   b2dd6:	48 89 9d 70 df ff ff 	mov    QWORD PTR [rbp-0x2090],rbx
   b2ddd:	48 8b bd 70 df ff ff 	mov    rdi,QWORD PTR [rbp-0x2090]
   b2de4:	e8 8f 7e f7 ff       	call   2ac78 <_Unwind_Resume@plt>
   b2de9:	48 8d 7d d0          	lea    rdi,[rbp-0x30]
   b2ded:	e8 a2 02 01 00       	call   c3094 <_ZN15LockTokenHolderD1Ev>
   b2df2:	8b 85 7c df ff ff    	mov    eax,DWORD PTR [rbp-0x2084]
   b2df8:	48 81 c4 98 20 00 00 	add    rsp,0x2098
   b2dff:	5b                   	pop    rbx
   b2e00:	c9                   	leave
   b2e01:	c3                   	ret


oemfiles/extracted/HYP2003-Linux-x86_64-FIPS140-3/redist/libcastle_v2.so.1.0.0:     file format elf64-x86-64


Disassembly of section .text:

00000000000b0b8e <_ZN10CToken200311GetTransmitEPKhjPhPj>:
   b0b8e:	55                   	push   rbp
   b0b8f:	48 89 e5             	mov    rbp,rsp
   b0b92:	53                   	push   rbx
   b0b93:	48 81 ec 68 10 00 00 	sub    rsp,0x1068
   b0b9a:	48 89 bd c8 ef ff ff 	mov    QWORD PTR [rbp-0x1038],rdi
   b0ba1:	48 89 b5 c0 ef ff ff 	mov    QWORD PTR [rbp-0x1040],rsi
   b0ba8:	89 95 bc ef ff ff    	mov    DWORD PTR [rbp-0x1044],edx
   b0bae:	48 89 8d b0 ef ff ff 	mov    QWORD PTR [rbp-0x1050],rcx
   b0bb5:	4c 89 85 a8 ef ff ff 	mov    QWORD PTR [rbp-0x1058],r8
   b0bbc:	48 8d bd d0 ef ff ff 	lea    rdi,[rbp-0x1030]
   b0bc3:	ba 00 10 00 00       	mov    edx,0x1000
   b0bc8:	be 00 00 00 00       	mov    esi,0x0
   b0bcd:	e8 96 97 f7 ff       	call   2a368 <memset@plt>
   b0bd2:	8b 8d bc ef ff ff    	mov    ecx,DWORD PTR [rbp-0x1044]
   b0bd8:	48 8d 85 d0 ef ff ff 	lea    rax,[rbp-0x1030]
   b0bdf:	48 8b 95 c0 ef ff ff 	mov    rdx,QWORD PTR [rbp-0x1040]
   b0be6:	48 89 c7             	mov    rdi,rax
   b0be9:	48 89 d6             	mov    rsi,rdx
   b0bec:	fc                   	cld
   b0bed:	f3 a4                	rep movs BYTE PTR [rdi],BYTE PTR [rsi]
   b0bef:	8b 85 bc ef ff ff    	mov    eax,DWORD PTR [rbp-0x1044]
   b0bf5:	48 89 45 e0          	mov    QWORD PTR [rbp-0x20],rax
   b0bf9:	48 8b bd c8 ef ff ff 	mov    rdi,QWORD PTR [rbp-0x1038]
   b0c00:	e8 ab 0a ff ff       	call   a16b0 <_ZN6IToken6GetDevEv>
   b0c05:	49 89 c3             	mov    r11,rax
   b0c08:	49 8b 03             	mov    rax,QWORD PTR [r11]
   b0c0b:	48 83 c0 48          	add    rax,0x48
   b0c0f:	48 8b 18             	mov    rbx,QWORD PTR [rax]
   b0c12:	48 8d 55 df          	lea    rdx,[rbp-0x21]
   b0c16:	48 8b 8d a8 ef ff ff 	mov    rcx,QWORD PTR [rbp-0x1058]
   b0c1d:	48 8b b5 b0 ef ff ff 	mov    rsi,QWORD PTR [rbp-0x1050]
   b0c24:	8b bd bc ef ff ff    	mov    edi,DWORD PTR [rbp-0x1044]
   b0c2a:	4c 8b 95 c0 ef ff ff 	mov    r10,QWORD PTR [rbp-0x1040]
   b0c31:	48 8d 45 de          	lea    rax,[rbp-0x22]
   b0c35:	48 89 04 24          	mov    QWORD PTR [rsp],rax
   b0c39:	49 89 d1             	mov    r9,rdx
   b0c3c:	49 89 c8             	mov    r8,rcx
   b0c3f:	48 89 f1             	mov    rcx,rsi
   b0c42:	89 fa                	mov    edx,edi
   b0c44:	4c 89 d6             	mov    rsi,r10
   b0c47:	4c 89 df             	mov    rdi,r11
   b0c4a:	ff d3                	call   rbx
   b0c4c:	89 45 ec             	mov    DWORD PTR [rbp-0x14],eax
   b0c4f:	8b 45 ec             	mov    eax,DWORD PTR [rbp-0x14]
   b0c52:	48 81 c4 68 10 00 00 	add    rsp,0x1068
   b0c59:	5b                   	pop    rbx
   b0c5a:	c9                   	leave
   b0c5b:	c3                   	ret

00000000000b0c5c <_ZN10CToken200314GetAuthManagerEv>:
   b0c5c:	55                   	push   rbp
   b0c5d:	48 89 e5             	mov    rbp,rsp
   b0c60:	53                   	push   rbx
   b0c61:	48 83 ec 18          	sub    rsp,0x18
   b0c65:	48 89 7d f0          	mov    QWORD PTR [rbp-0x10],rdi
   b0c69:	48 8b 45 f0          	mov    rax,QWORD PTR [rbp-0x10]
   b0c6d:	48 8b 80 18 03 00 00 	mov    rax,QWORD PTR [rax+0x318]
   b0c74:	48 85 c0             	test   rax,rax
   b0c77:	75 4a                	jne    b0cc3 <_ZN10CToken200314GetAuthManagerEv+0x67>
   b0c79:	bf 18 00 00 00       	mov    edi,0x18
   b0c7e:	e8 e5 9f f7 ff       	call   2ac68 <_Znwm@plt>
   b0c83:	48 89 45 e8          	mov    QWORD PTR [rbp-0x18],rax
   b0c87:	48 8b 75 f0          	mov    rsi,QWORD PTR [rbp-0x10]
   b0c8b:	48 8b 7d e8          	mov    rdi,QWORD PTR [rbp-0x18]
   b0c8f:	e8 b2 b8 ff ff       	call   ac546 <_ZN15AuthManager2003C1EP10CToken2003>
   b0c94:	48 8b 55 e8          	mov    rdx,QWORD PTR [rbp-0x18]
   b0c98:	48 8b 45 f0          	mov    rax,QWORD PTR [rbp-0x10]
   b0c9c:	48 89 90 18 03 00 00 	mov    QWORD PTR [rax+0x318],rdx
   b0ca3:	eb 1e                	jmp    b0cc3 <_ZN10CToken200314GetAuthManagerEv+0x67>
   b0ca5:	48 89 45 e0          	mov    QWORD PTR [rbp-0x20],rax
   b0ca9:	48 8b 5d e0          	mov    rbx,QWORD PTR [rbp-0x20]
   b0cad:	48 8b 7d e8          	mov    rdi,QWORD PTR [rbp-0x18]
   b0cb1:	e8 e2 97 f7 ff       	call   2a498 <_ZdlPv@plt>
   b0cb6:	48 89 5d e0          	mov    QWORD PTR [rbp-0x20],rbx
   b0cba:	48 8b 7d e0          	mov    rdi,QWORD PTR [rbp-0x20]
   b0cbe:	e8 b5 9f f7 ff       	call   2ac78 <_Unwind_Resume@plt>
   b0cc3:	48 8b 45 f0          	mov    rax,QWORD PTR [rbp-0x10]
   b0cc7:	48 8b 80 18 03 00 00 	mov    rax,QWORD PTR [rax+0x318]
   b0cce:	48 83 c4 18          	add    rsp,0x18
   b0cd2:	5b                   	pop    rbx
   b0cd3:	c9                   	leave
   b0cd4:	c3                   	ret
   b0cd5:	90                   	nop

00000000000b0cd6 <_ZN10CToken200310GetTimeOutEPj>:
   b0cd6:	55                   	push   rbp
   b0cd7:	48 89 e5             	mov    rbp,rsp
   b0cda:	53                   	push   rbx
   b0cdb:	48 81 ec 98 00 00 00 	sub    rsp,0x98
   b0ce2:	48 89 7d 88          	mov    QWORD PTR [rbp-0x78],rdi
   b0ce6:	48 89 75 80          	mov    QWORD PTR [rbp-0x80],rsi
   b0cea:	48 8b 45 88          	mov    rax,QWORD PTR [rbp-0x78]
   b0cee:	48 8b 00             	mov    rax,QWORD PTR [rax]
   b0cf1:	48 05 c0 01 00 00    	add    rax,0x1c0
   b0cf7:	48 8b 00             	mov    rax,QWORD PTR [rax]
   b0cfa:	48 8b 7d 88          	mov    rdi,QWORD PTR [rbp-0x78]
   b0cfe:	ff d0                	call   rax
   b0d00:	48 89 45 e8          	mov    QWORD PTR [rbp-0x18],rax
   b0d04:	48 83 7d e8 00       	cmp    QWORD PTR [rbp-0x18],0x0
   b0d09:	75 0f                	jne    b0d1a <_ZN10CToken200310GetTimeOutEPj+0x44>
   b0d0b:	c7 85 74 ff ff ff 05 	mov    DWORD PTR [rbp-0x8c],0x5
   b0d12:	00 00 00 
   b0d15:	e9 c7 01 00 00       	jmp    b0ee1 <_ZN10CToken200310GetTimeOutEPj+0x20b>
   b0d1a:	48 8d 7d be          	lea    rdi,[rbp-0x42]
   b0d1e:	e8 63 f5 f9 ff       	call   50286 <_ZNSaIhEC1Ev>
   b0d23:	c6 45 bf 00          	mov    BYTE PTR [rbp-0x41],0x0
   b0d27:	48 8d 4d be          	lea    rcx,[rbp-0x42]
   b0d2b:	48 8d 55 bf          	lea    rdx,[rbp-0x41]
   b0d2f:	48 8d 7d a0          	lea    rdi,[rbp-0x60]
   b0d33:	be 40 00 00 00       	mov    esi,0x40
   b0d38:	e8 d3 15 fa ff       	call   52310 <_ZNSt6vectorIhSaIhEEC1EmRKhRKS0_>
   b0d3d:	48 8d 7d be          	lea    rdi,[rbp-0x42]
   b0d41:	e8 a6 43 f8 ff       	call   350ec <_ZNSaIhED1Ev>
   b0d46:	c7 45 9c 00 00 00 00 	mov    DWORD PTR [rbp-0x64],0x0
   b0d4d:	48 8b 45 e8          	mov    rax,QWORD PTR [rbp-0x18]
   b0d51:	48 8b 00             	mov    rax,QWORD PTR [rax]
   b0d54:	48 83 c0 50          	add    rax,0x50
   b0d58:	48 8b 00             	mov    rax,QWORD PTR [rax]
   b0d5b:	48 89 85 78 ff ff ff 	mov    QWORD PTR [rbp-0x88],rax
   b0d62:	48 8d 7d cf          	lea    rdi,[rbp-0x31]
   b0d66:	e8 ad 9e f7 ff       	call   2ac18 <_ZNSaIcEC1Ev@plt>
   b0d6b:	48 8d 55 cf          	lea    rdx,[rbp-0x31]
   b0d6f:	48 8d 7d c0          	lea    rdi,[rbp-0x40]
   b0d73:	48 8d 35 ab ab 0d 00 	lea    rsi,[rip+0xdabab]        # 18b925 <_ZTS22GenerateKeyPairRSAHard+0x65>
   b0d7a:	e8 99 9a f7 ff       	call   2a818 <_ZNSsC1EPKcRKSaIcE@plt>
   b0d7f:	eb 2a                	jmp    b0dab <_ZN10CToken200310GetTimeOutEPj+0xd5>
   b0d81:	48 89 85 68 ff ff ff 	mov    QWORD PTR [rbp-0x98],rax
   b0d88:	48 8b 9d 68 ff ff ff 	mov    rbx,QWORD PTR [rbp-0x98]
   b0d8f:	48 8d 7d be          	lea    rdi,[rbp-0x42]
   b0d93:	e8 54 43 f8 ff       	call   350ec <_ZNSaIhED1Ev>
   b0d98:	48 89 9d 68 ff ff ff 	mov    QWORD PTR [rbp-0x98],rbx
   b0d9f:	48 8b bd 68 ff ff ff 	mov    rdi,QWORD PTR [rbp-0x98]
   b0da6:	e8 cd 9e f7 ff       	call   2ac78 <_Unwind_Resume@plt>
   b0dab:	48 8d 7d e7          	lea    rdi,[rbp-0x19]
   b0daf:	e8 64 9e f7 ff       	call   2ac18 <_ZNSaIcEC1Ev@plt>
   b0db4:	48 8d 55 e7          	lea    rdx,[rbp-0x19]
   b0db8:	48 8d 7d d0          	lea    rdi,[rbp-0x30]
   b0dbc:	48 8d 35 6c ab 0d 00 	lea    rsi,[rip+0xdab6c]        # 18b92f <_ZTS22GenerateKeyPairRSAHard+0x6f>
   b0dc3:	e8 50 9a f7 ff       	call   2a818 <_ZNSsC1EPKcRKSaIcE@plt>
   b0dc8:	48 8d 45 9c          	lea    rax,[rbp-0x64]
   b0dcc:	48 8d 55 a0          	lea    rdx,[rbp-0x60]
   b0dd0:	48 8d 75 c0          	lea    rsi,[rbp-0x40]
   b0dd4:	48 8d 7d d0          	lea    rdi,[rbp-0x30]
   b0dd8:	4c 8b 55 e8          	mov    r10,QWORD PTR [rbp-0x18]
   b0ddc:	49 89 c1             	mov    r9,rax
   b0ddf:	49 89 d0             	mov    r8,rdx
   b0de2:	b9 00 00 00 00       	mov    ecx,0x0
   b0de7:	48 89 f2             	mov    rdx,rsi
   b0dea:	48 89 fe             	mov    rsi,rdi
   b0ded:	4c 89 d7             	mov    rdi,r10
   b0df0:	ff 95 78 ff ff ff    	call   QWORD PTR [rbp-0x88]
   b0df6:	48 8d 7d d0          	lea    rdi,[rbp-0x30]
   b0dfa:	e8 69 98 f7 ff       	call   2a668 <_ZNSsD1Ev@plt>
   b0dff:	eb 20                	jmp    b0e21 <_ZN10CToken200310GetTimeOutEPj+0x14b>
   b0e01:	48 89 85 68 ff ff ff 	mov    QWORD PTR [rbp-0x98],rax
   b0e08:	48 8b 9d 68 ff ff ff 	mov    rbx,QWORD PTR [rbp-0x98]
   b0e0f:	48 8d 7d d0          	lea    rdi,[rbp-0x30]
   b0e13:	e8 50 98 f7 ff       	call   2a668 <_ZNSsD1Ev@plt>
   b0e18:	48 89 9d 68 ff ff ff 	mov    QWORD PTR [rbp-0x98],rbx
   b0e1f:	eb 1b                	jmp    b0e3c <_ZN10CToken200310GetTimeOutEPj+0x166>
   b0e21:	48 8d 7d e7          	lea    rdi,[rbp-0x19]
   b0e25:	e8 ce 9b f7 ff       	call   2a9f8 <_ZNSaIcED1Ev@plt>
   b0e2a:	48 8d 7d c0          	lea    rdi,[rbp-0x40]
   b0e2e:	e8 35 98 f7 ff       	call   2a668 <_ZNSsD1Ev@plt>
   b0e33:	eb 37                	jmp    b0e6c <_ZN10CToken200310GetTimeOutEPj+0x196>
   b0e35:	48 89 85 68 ff ff ff 	mov    QWORD PTR [rbp-0x98],rax
   b0e3c:	48 8b 9d 68 ff ff ff 	mov    rbx,QWORD PTR [rbp-0x98]
   b0e43:	48 8d 7d e7          	lea    rdi,[rbp-0x19]
   b0e47:	e8 ac 9b f7 ff       	call   2a9f8 <_ZNSaIcED1Ev@plt>
   b0e4c:	48 89 9d 68 ff ff ff 	mov    QWORD PTR [rbp-0x98],rbx
   b0e53:	48 8b 9d 68 ff ff ff 	mov    rbx,QWORD PTR [rbp-0x98]
   b0e5a:	48 8d 7d c0          	lea    rdi,[rbp-0x40]
   b0e5e:	e8 05 98 f7 ff       	call   2a668 <_ZNSsD1Ev@plt>
   b0e63:	48 89 9d 68 ff ff ff 	mov    QWORD PTR [rbp-0x98],rbx
   b0e6a:	eb 3b                	jmp    b0ea7 <_ZN10CToken200310GetTimeOutEPj+0x1d1>
   b0e6c:	48 8d 7d cf          	lea    rdi,[rbp-0x31]
   b0e70:	e8 83 9b f7 ff       	call   2a9f8 <_ZNSaIcED1Ev@plt>
   b0e75:	48 8d 7d a0          	lea    rdi,[rbp-0x60]
   b0e79:	be 24 00 00 00       	mov    esi,0x24
   b0e7e:	e8 27 43 f8 ff       	call   351aa <_ZNSt6vectorIhSaIhEEixEm>
   b0e83:	8b 10                	mov    edx,DWORD PTR [rax]
   b0e85:	48 8b 45 80          	mov    rax,QWORD PTR [rbp-0x80]
   b0e89:	89 10                	mov    DWORD PTR [rax],edx
   b0e8b:	c7 85 74 ff ff ff 00 	mov    DWORD PTR [rbp-0x8c],0x0
   b0e92:	00 00 00 
   b0e95:	48 8d 7d a0          	lea    rdi,[rbp-0x60]
   b0e99:	e8 5c 50 f8 ff       	call   35efa <_ZNSt6vectorIhSaIhEED1Ev>
   b0e9e:	eb 41                	jmp    b0ee1 <_ZN10CToken200310GetTimeOutEPj+0x20b>
   b0ea0:	48 89 85 68 ff ff ff 	mov    QWORD PTR [rbp-0x98],rax
   b0ea7:	48 8b 9d 68 ff ff ff 	mov    rbx,QWORD PTR [rbp-0x98]
   b0eae:	48 8d 7d cf          	lea    rdi,[rbp-0x31]
   b0eb2:	e8 41 9b f7 ff       	call   2a9f8 <_ZNSaIcED1Ev@plt>
   b0eb7:	48 89 9d 68 ff ff ff 	mov    QWORD PTR [rbp-0x98],rbx
   b0ebe:	48 8b 9d 68 ff ff ff 	mov    rbx,QWORD PTR [rbp-0x98]
   b0ec5:	48 8d 7d a0          	lea    rdi,[rbp-0x60]
   b0ec9:	e8 2c 50 f8 ff       	call   35efa <_ZNSt6vectorIhSaIhEED1Ev>
   b0ece:	48 89 9d 68 ff ff ff 	mov    QWORD PTR [rbp-0x98],rbx
   b0ed5:	48 8b bd 68 ff ff ff 	mov    rdi,QWORD PTR [rbp-0x98]
   b0edc:	e8 97 9d f7 ff       	call   2ac78 <_Unwind_Resume@plt>
   b0ee1:	8b 85 74 ff ff ff    	mov    eax,DWORD PTR [rbp-0x8c]
   b0ee7:	48 81 c4 98 00 00 00 	add    rsp,0x98
   b0eee:	5b                   	pop    rbx
   b0eef:	c9                   	leave
   b0ef0:	c3                   	ret
   b0ef1:	90                   	nop

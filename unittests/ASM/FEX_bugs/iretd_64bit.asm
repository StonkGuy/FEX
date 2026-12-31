%ifdef CONFIG
{
  "RegData": {
    "RAX": "0x1",
    "RSP": "0xe0000080"
  }
}
%endif

; Without REX.W, IRET pops five 32-bit values in 64-bit mode. FEX-Emu popped 64-bit ones.
mov esp, 0xe0000040

lea rbx, [rel .end]
mov dword [rsp], ebx            ; RIP
mov dword [rsp + 4], 0x33       ; CS
mov dword [rsp + 8], 0x202      ; RFLAGS
mov dword [rsp + 12], 0xe0000080 ; RSP
mov dword [rsp + 16], 0x2b      ; SS

mov eax, -1
iretd

; Super fail
mov eax, 2
hlt

.end:
mov eax, 1

hlt

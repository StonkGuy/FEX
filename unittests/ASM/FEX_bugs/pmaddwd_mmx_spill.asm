%ifdef CONFIG
{
  "HostFeatures": ["AVX"],
  "RegData": {
    "RAX": "0x0000001100000035",
    "RBX": "0x0000001600000035",
    "RCX": "0x0000001b00000035",
    "RDX": "0x0000002000000035",
    "RSI": "0x0000002500000035",
    "RDI": "0x0000002a00000035",
    "R8": "0x0000002f00000035",
    "R9": "0x0000003400000035"
  },
  "MemoryRegions": {
    "0x100000000": "4096"
  }
}
%endif

; FEX-Emu gave the result of the MMX PMADDWD a size of 32 bits, so a spill lost the upper element.
; Keep eight results and the upper halves of all YMM registers live at the same time to force spills.
lea r14, [rel .data]
mov r15, 0x100000000

%assign i 0
%rep 8
movq mm %+ i, [r14 + i * 8]
%assign i i + 1
%endrep

%assign i 0
%rep 16
vmovdqu ymm %+ i, [r14]
%assign i i + 1
%endrep

jmp .test
.test:

%assign i 0
%rep 8
pmaddwd mm %+ i, [r14 + 64]
%assign i i + 1
%endrep

%rep 2
%assign i 0
%rep 16
vpaddd ymm %+ i, ymm %+ i, ymm %+ i
%assign i i + 1
%endrep
%endrep

%assign i 0
%rep 8
movq [r15 + i * 8], mm %+ i
%assign i i + 1
%endrep

mov rax, [r15 + 0]
mov rbx, [r15 + 8]
mov rcx, [r15 + 16]
mov rdx, [r15 + 24]
mov rsi, [r15 + 32]
mov rdi, [r15 + 40]
mov r8, [r15 + 48]
mov r9, [r15 + 56]

hlt

align 32
.data:
dw 4, 3, 2, 1
dw 4, 3, 2, 2
dw 4, 3, 2, 3
dw 4, 3, 2, 4
dw 4, 3, 2, 5
dw 4, 3, 2, 6
dw 4, 3, 2, 7
dw 4, 3, 2, 8
dw 8, 7, 6, 5

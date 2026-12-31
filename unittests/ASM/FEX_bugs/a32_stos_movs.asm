%ifdef CONFIG
{
  "RegData": {
    "R8":  "0x0000000000080108",
    "R9":  "0x0000000000080210",
    "R10": "0x0000000000000000",
    "R11": "0x4546474845464748",
    "R12": "0x4546474845464748",
    "R13": "0x0000000000000000",
    "R14": "0x4142434445464748",
    "RSI": "0x0000000000080108",
    "RDI": "0x0000000000080308"
  },
  "MemoryRegions": {
    "0x000080000": "4096"
  }
}
%endif

; FEX-Emu refused STOS, and MOVS without REP, with an address size override.
; They use EDI, ESI and ECX, and write them back zero-extended.
; The addresses are only mapped with their upper bits masked off.
mov rbx, 0x0_0008_0000
mov rax, 0x4142434445464748

mov rdi, 0x1_0008_0100
a32 stosq
mov r8, rdi

; The count is 4, and not 0x1_0000_0004.
mov rdi, 0x1_0008_0200
mov rcx, 0x1_0000_0004
a32 rep stosd
mov r9, rdi
mov r10, rcx
mov r11, [rbx + 0x200]
mov r12, [rbx + 0x208]
mov r13, [rbx + 0x210]

mov rsi, 0x1_0008_0100
mov rdi, 0x1_0008_0300
a32 movsq
mov r14, [rbx + 0x300]

hlt

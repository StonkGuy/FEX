%ifdef CONFIG
{
  "RegData": {
    "RAX": "0x0008fd3fffff7f6f",
    "RBX": "0x000000077fffb7fe"
  }
}
%endif

%macro check_done 1
  %1 %%taken
  mov r8d, 0
  jmp %%done
%%taken:
  mov r8d, 1
%%done:
  shl rax, 1
  or rax, r8
%endmacro

%macro check_done_rbx 1
  %1 %%taken
  mov r8d, 0
  jmp %%done
%%taken:
  mov r8d, 1
%%done:
  shl rbx, 1
  or rbx, r8
%endmacro

mov rax, 0

; Group 1: OP_SUBNZCV(..., 0) EQ/NEQ >= 32-bit + OP_AND peeling
mov rdx, 0x0000000100000000
test edx, edx
check_done je

mov rdx, 0x0000000100000000
test edx, edx
check_done jne

mov rdx, 0x0000000000000001
test edx, edx
check_done je

mov rdx, 0x0000000100000000
test rdx, rdx
check_done je

mov rdx, 0x0000000100000000
test rdx, rdx
check_done jne

mov rdx, 0x0000000000000040
test dl, 0x40
check_done jne

mov rdx, 0x00000000000000bf
test dl, 0x40
check_done je

mov rdx, 0x0000000000004000
test dx, 0x4000
check_done jne

mov rdx, 0x000000000000bfff
test dx, 0x4000
check_done je

mov rdx, 0x0000000000000020
and edx, 0x20
mov edx, 0
check_done jne

mov rdx, 0x0000000000000000
and edx, 0x20
check_done jne

; Group 2: OP_SUBNZCV(..., 0) MI/PL/SLT/SGE 8/16/32/64-bit
mov rdx, 0x0000000000000080
cmp dl, 0
check_done jl

mov rdx, 0x0000000000000080
cmp dl, 0
check_done jge

mov rdx, 0xffffffffffffff7f
cmp dl, 0
check_done js

mov rdx, 0xffffffffffffff7f
cmp dl, 0
check_done jns

mov rdx, 0x0000000000008000
cmp dx, 0
check_done jl

mov rdx, 0xffffffffffff7fff
cmp dx, 0
check_done jge

mov rdx, 0x0000000080000000
cmp edx, 0
check_done jl

mov rdx, 0xffffffff7fffffff
cmp edx, 0
check_done jge

mov rdx, 0x8000000000000000
cmp rdx, 0
check_done jl

mov rdx, 0x7fffffffffffffff
cmp rdx, 0
check_done jns

; Group 3: OP_TESTNZ / OP_TESTZ EQ/NEQ
mov rdx, 0x0000000000000180
test dl, 0x80
check_done jne

mov rdx, 0x000000000000017f
test dl, 0x80
check_done je

mov rdx, 0x0000000000018000
test dx, 0x8000
check_done jne

mov rdx, 0x0000000000017fff
test dx, 0x8000
check_done je

mov rdx, 0x0000000180000000
test edx, 0x80000000
check_done jne

mov rdx, 0x000000017fffffff
test edx, 0x80000000
check_done je

mov rdx, 0x8000000000000000
mov rcx, 0x8000000000000000
test rdx, rcx
check_done jne

mov rdx, 0x7fffffffffffffff
mov rcx, 0x8000000000000000
test rdx, rcx
check_done je

mov rdx, 0x0000000000000100
test dl, dl
check_done je

mov rdx, 0x0000000000010000
test dx, dx
check_done je

; Group 4: OP_TESTNZ MI/PL
mov rdx, 0x0000000000000080
test dl, dl
check_done js

mov rdx, 0xffffffffffffff7f
test dl, dl
check_done jns

mov rdx, 0x0000000000008000
test dx, dx
check_done js

mov rdx, 0xffffffffffff7fff
test dx, dx
check_done jns

mov rdx, 0x0000000000000080
test dl, 0x81
check_done js

mov rdx, 0x0000000000000080
test dl, 0x81
check_done jns

mov rdx, 0xffffffffffffff7f
test dl, 0x81
check_done jns

mov rdx, 0x0000000080000000
test edx, 0x80000000
check_done js

mov rdx, 0x8000000000000000
mov rcx, 0x8000000000000000
test rdx, rcx
check_done js

; Group 5: OP_RMIFNZCV (UGE/ULT) + OP_XOR peeling
mov rdx, 0x0000000000000001
bt edx, 0
check_done jc

mov rdx, 0x00000000fffffffe
bt edx, 0
check_done jnc

mov rdx, 0x0000000080000000
bt edx, 31
check_done jc

mov rdx, 0x8000000000000000
bt rdx, 63
check_done jc

mov rdx, 0x7fffffffffffffff
bt rdx, 63
check_done jc

mov rdx, 0x7fffffffffffffff
bt rdx, 63
check_done jnc

mov rdx, 0x0000000000000001
shr edx, 1
check_done jc

mov rdx, 0x00000000fffffffe
shr edx, 1
check_done jc

mov rdx, 0x0000000000000010
shr edx, 5
check_done jc

mov rdx, 0x4000000000000000
shr rdx, 63
check_done jc

mov rdx, 0x8000000000000000
shl rdx, 1
check_done jc

mov rdx, 0x7fffffffffffffff
shl rdx, 1
check_done jnc

mov rbx, 0

; Group 6: OP_SUBNZCV(..., 0) UGT/ULE (ja/jbe) + OP_AND peeling (Pattern A)
mov rdx, 0x0000000100000000
test edx, edx
check_done_rbx ja

mov rdx, 0x0000000100000000
test edx, edx
check_done_rbx jbe

mov rdx, 0x0000000000000001
cmp edx, 0
check_done_rbx ja

mov rdx, 0x0000000100000000
cmp rdx, 0
check_done_rbx ja

mov rdx, 0x0000000100000000
cmp rdx, 0
check_done_rbx jbe

mov rdx, 0x0000000000000040
test dl, 0x40
check_done_rbx ja

mov rdx, 0x00000000000000bf
test dl, 0x40
check_done_rbx jbe

mov rdx, 0x0000000000004000
test dx, 0x4000
check_done_rbx ja

mov rdx, 0x000000000000bfff
test dx, 0x4000
check_done_rbx jbe

; Group 7: OP_TESTNZ/OP_TESTZ + OP_CARRYINVERT peel for UGT/ULE (Pattern B)
mov rdx, 0x0000000000000180
test dl, 0x80
check_done_rbx ja

mov rdx, 0x000000000000017f
test dl, 0x80
check_done_rbx jbe

mov rdx, 0x0000000000018000
test dx, 0x8000
check_done_rbx ja

mov rdx, 0x0000000000017fff
test dx, 0x8000
check_done_rbx jbe

mov rdx, 0x0000000180000000
test edx, 0x80000000
check_done_rbx ja

mov rdx, 0x000000017fffffff
test edx, 0x80000000
check_done_rbx jbe

mov rdx, 0x8000000000000000
mov rcx, 0x8000000000000000
test rdx, rcx
check_done_rbx ja

mov rdx, 0x7fffffffffffffff
mov rcx, 0x8000000000000000
test rdx, rcx
check_done_rbx jbe

mov rdx, 0x0000000000000006
test edx, 0x3
check_done_rbx ja

mov rdx, 0x0000000000000004
test edx, 0x3
check_done_rbx jbe

mov rdx, 0x0000000000000081
test dl, 0x81
check_done_rbx ja

mov rdx, 0x000000000000017e
test dl, 0x81
check_done_rbx jbe

mov rdx, 0x0000000000000100
test dl, dl
check_done_rbx ja

mov rdx, 0x0000000000000100
test dl, dl
check_done_rbx jbe

mov rdx, 0x0000000000000101
test dl, dl
check_done_rbx ja

mov r9d, 0
mov rdx, 0x0000000000000004
test edx, 0x3
setbe r9b
check_done_rbx ja
shl rbx, 1
or rbx, r9

; Group 8: Zero-extended <32-bit cmp/test branches (Pattern C)
movzx edx, byte [rel u8_zero]
cmp dl, 0
check_done_rbx je

movzx edx, byte [rel u8_ff]
test dl, dl
check_done_rbx ja

movzx edx, word [rel u16_zero]
test dx, dx
check_done_rbx jbe

movzx edx, word [rel u16_8000]
cmp dx, 0
check_done_rbx jne

mov rdx, 0x0000000000000100
movzx edx, dl
test dl, dl
check_done_rbx je

mov rdx, 0x0000000000000180
movzx edx, dl
cmp dl, 0
check_done_rbx ja

mov rdx, 0x0000000000000100
and edx, 0xff
test dl, dl
check_done_rbx je

mov rdx, 0x0000000000010080
and edx, 0xffff
cmp dx, 0
check_done_rbx jne

mov rdx, 0x0000000000000100
and edx, 0xff
cmp dl, 0
check_done_rbx jbe

mov rdx, 0x0000000000000101
and edx, 0xff
cmp dl, 0
check_done_rbx jbe

hlt

u8_zero:  db 0x00
u8_ff:    db 0xff
u16_zero: dw 0x0000
u16_8000: dw 0x8000

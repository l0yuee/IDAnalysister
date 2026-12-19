; Scalar ABI tests, analyzed in a temporary database only.
bits 32
global _start

%macro FN 1
align 16
global %1:function
%1:
%endmacro

section .text
FN pair32
    or eax, edx
    ret

FN pair_caller32
    mov eax, 0x01234567
    mov edx, 0x76543210
    call pair32
    ret

FN missing_high32
    mov eax, 0x7654321
    call pair32
    ret

FN scattered32
    add eax, ecx
    add eax, edx
    ret

FN scattered_caller32
    mov ecx, 3
    mov eax, 1
    mov edx, 2
    call scattered32
    ret

FN mixed32
    add eax, [esp+4]
    ret

FN mixed_caller32
    mov eax, 0xaabbccdd
    push 0x22334455
    call mixed32
    add esp, 4
    ret

FN stack_fp32
    mov eax, [esp+4]
    ret

FN stack_caller32
    push 0xc0040000
    push 0
    push 0x3fc00000
    call stack_fp32
    add esp, 12
    ret

FN pop32
    push 5
    pop dword [esp+4]
    mov eax, [esp+4]
    ret

_start:
    call pair_caller32
    call missing_high32
    call scattered_caller32
    call mixed_caller32
    call stack_caller32
    push 9
    call pop32
    add esp, 4
    ret

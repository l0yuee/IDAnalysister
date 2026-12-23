; 64-bit counterpart of effects32.asm; the argument is in rdi. Never executed.
bits 64
default rel
global _start

%macro FN 1
align 16
global %1:function
%1:
%endmacro

section .text
FN sink
    mov rax, rdi
    ret

FN vex_store                    ; from xmm0
    sub rsp, 48h
    mov qword [rsp+28h], 22h
    lea r12, [rsp+20h]
    vmovdqu [r12], xmm0
    mov rdi, [rsp+28h]
    call sink
    add rsp, 48h
    ret

FN scatter_store                ; anything
    sub rsp, 48h
    mov qword [rsp+20h], 44h
    vpscatterdd [rsp+zmm4*4]{k1}, zmm2
    mov rdi, [rsp+20h]
    call sink
    add rsp, 48h
    ret

FN masked_store                 ; from xmm0
    sub rsp, 48h
    mov qword [rsp+20h], 44h
    lea rdi, [rsp+20h]
    maskmovdqu xmm0, xmm1
    mov rdi, [rsp+20h]
    call sink
    add rsp, 48h
    ret

FN kernel_read                  ; what was read
    sub rsp, 48h
    mov qword [rsp], 0
    mov rsi, rsp
    xor eax, eax
    syscall
    mov rdi, [rsp]
    call sink
    add rsp, 48h
    ret

FN address_32_bit               ; FFFFFFFFh
    sub rsp, 8
    xor ecx, ecx
    lea rdi, [ecx-1]
    call sink
    add rsp, 8
    ret

FN narrow_loads                 ; 7Fh
    sub rsp, 8
    mov eax, 7Fh
    cdqe
    mov rdi, rax
    call sink
    add rsp, 8
    ret

_start:
    call vex_store
    call scatter_store
    call masked_store
    call kernel_read
    call address_32_bit
    call narrow_loads
    ret

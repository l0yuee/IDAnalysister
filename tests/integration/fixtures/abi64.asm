; Deliberately small floating and split scalar callers.
bits 64
default rel
global _start

%macro FN 1
align 16
global %1:function
%1:
%endmacro

section .rodata
align 8
half: dq -0.5
onehalf: dd 1.5

section .text
FN takes_fp64
    addsd xmm1, xmm0
    ret

FN fp_caller64
    movss xmm0, [onehalf]
    movsd xmm2, [half]
    movsd xmm1, xmm2
    mov edi, 42
    call takes_fp64
    ret

FN fp_bits64
    mov eax, 0x3fa00000
    movd xmm0, eax
    mov rax, 0x400a000000000000
    movq xmm1, rax
    call takes_fp64
    ret

FN fp_zero64
    xorps xmm0, xmm0
    pxor xmm1, xmm1
    call takes_fp64
    ret

FN fp_stack64
    sub rsp, 16
    movsd xmm0, [half]
    movsd [rsp], xmm0
    call stack_arg
    add rsp, 16
    ret

FN stack_arg
    movsd xmm0, [rsp+8]
    ret

FN fp_clobber64
    movss xmm0, [onehalf]
    call other64
    call takes_fp64
    ret

FN fp_vex64
    vmovss xmm3, [onehalf]
    vmovss xmm0, xmm4, xmm3
    vxorpd xmm1, xmm6, xmm6
    call takes_fp64
    ret

FN fp_alias64
    movss xmm0, [onehalf]
    vaddps ymm0, ymm2, ymm2
    call takes_fp64
    ret

FN fp_packed64
    movss xmm4, [onehalf]
    movaps xmm0, xmm4
    movsd xmm5, [half]
    vmovapd xmm1, xmm5
    call takes_fp64
    ret

FN fp_mask64
    vmovss xmm0{k1}, [onehalf]
    call takes_fp64
    ret

FN fp_reset64
    movss xmm0, [onehalf]
    vzeroall
    call takes_fp64
    ret

FN other64
    xorps xmm0, xmm0
    ret

FN takes_large
    or rdi, rsi
    ret

FN large64
    mov rdi, 0x123456789abcdef0
    mov rsi, 0x0fedcba987654321
    call takes_large
    ret

_start:
    call fp_caller64
    call fp_bits64
    call fp_zero64
    call fp_stack64
    call fp_clobber64
    call fp_vex64
    call fp_alias64
    call fp_packed64
    call fp_reset64
    call fp_mask64
    call large64
    ret

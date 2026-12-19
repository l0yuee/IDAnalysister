; The ELF container gives IDA SysV defaults. ms_stack explicitly uses the
; Microsoft x64 layout to check its four home slots. Never executed.
bits 64
global _start

%macro FN 1
align 16
global %1:function
%1:
%endmacro

section .text
FN observe
    xor eax, eax
    ret

FN helper
    xor r10d, r10d
    xor edi, edi
    ret

FN ms_stack
    push rbp
    mov rbp, rsp
    sub rsp, 0x30
    mov r10, [rbp+0x30]      ; arg4 at entry RSP+0x28
    mov r11, [rsp+0x68]      ; arg5 at entry RSP+0x30
    mov qword [rbp+0x30], 51
    call observe
    leave
    ret

FN sysv_stack
    sub rsp, 0x18
    mov r10, [rsp+0x20]      ; arg6 at entry RSP+8
    mov r11, [rsp+0x28]      ; arg7 at entry RSP+16
    mov qword [rsp+0x28], 39
    call observe
    add rsp, 0x18
    ret

FN derive_and_spill
    push rbx
    sub rsp, 0x20
    mov rbx, rdi
    xor edi, edi
    lea rax, [rbx+16]
    mov rsi, rbx
    add rsi, 8
    mov rdx, rbx
    sub rdx, 4
    mov [rsp+0x18], rsi      ; entry RSP-16
    mov r8, [rsp+0x18]
    call observe
    add rsp, 0x20
    pop rbx
    ret

FN saved_copy
    push rbx
    mov rbx, rdi
    mov r10, rdi
    call helper
    call observe
    pop rbx
    ret

FN truncate_copy
    sub rsp, 8
    mov eax, edi             ; upper half of the original value lost
    mov rdx, rdi
    xor edi, edi
    call observe
    add rsp, 8
    ret

FN indexed_read
    sub rsp, 8
    mov rax, [rsi+rdi*8+16]  ; arg0 is the index, arg1 the base
    call observe
    add rsp, 8
    ret

_start:
    sub rsp, 0x30
    call ms_stack
    call sysv_stack
    call derive_and_spill
    call saved_copy
    call truncate_copy
    call indexed_read
    add rsp, 0x30
    ret

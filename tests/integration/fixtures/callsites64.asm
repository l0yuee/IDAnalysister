; 64-bit counterpart of callsites32.asm. Never executed.
bits 64
default rel
global _start

%macro FN 1
align 16
global %1:function
%1:
%endmacro

section .data
table: dq 0x1111111122222222, 2, 3

section .text
FN target
    push rbp
    mov rbp, rsp
    mov rax, [rbp+0x30]
    pop rbp
    ret

FN truncating_move
    sub rsp, 0x38
    mov rax, 0x1122334455667788
    mov ecx, eax
    call target
    add rsp, 0x38
    ret

FN sign_extending_move
    sub rsp, 0x38
    mov eax, 0xFFFFFFFF
    movsxd rcx, eax
    call target
    add rsp, 0x38
    ret

FN index_load
    sub rsp, 0x38
    mov rdx, rcx
    mov rcx, [rdx*8+table]
    call target
    add rsp, 0x38
    ret

FN tls_load
    sub rsp, 0x38
    mov rcx, gs:[0x60]
    call target
    add rsp, 0x38
    ret

FN ms_stack_args
    sub rsp, 0x38
    mov dword [rsp+0x20], 0x55
    mov qword [rsp+0x28], 0x66
    call target
    add rsp, 0x38
    ret

FN ms_tail_args
    mov qword [rsp+0x28], 0x55
    mov qword [rsp+0x30], 0x66
    jmp target

FN sysv_pushed_args
    sub rsp, 8
    push 8
    push 7
    call target
    add rsp, 0x18
    ret

; rsi and rdi belong to the callee here; rbx doesn't
FN sysv_after_call
    push rbx
    mov ebx, 9
    mov esi, 5
    call no_type
    mov edi, ebx
    call target
    pop rbx
    ret

FN no_type
    ret

FN call_no_type
    push rbx
    mov ebx, 9
    mov edi, 5
    push rbx
    call no_type
    pop rbx
    pop rbx
    ret

_start:
    call truncating_move
    call sign_extending_move
    call index_load
    call tls_load
    call ms_stack_args
    call ms_tail_args
    call sysv_pushed_args
    call call_no_type
    call sysv_after_call
    ret

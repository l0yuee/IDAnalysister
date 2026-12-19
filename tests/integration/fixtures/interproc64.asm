; SysV and Microsoft x64 forwarding layouts, for static analysis only.
bits 64
global _start

%macro FN 1
align 16
global %1:function
%1:
%endmacro

section .text
FN identity64
    mov rax, rdi
    ret

FN inner64
    sub rsp, 8
    call identity64
    add rsp, 8
    ret

FN outer64
    sub rsp, 8
    call inner64
    add rsp, 8
    ret

; Two executions of the same chain from distinct sites in one caller.
FN same_caller
    sub rsp, 8
    mov edi, 61
    call outer64
    mov edi, 73
    call outer64
    add rsp, 8
    ret

FN second_of_three
    mov rax, rsi
    ret

FN swap64
    sub rsp, 8
    mov r10, rdi
    mov rdi, rsi
    mov rsi, r10
    mov edx, 7
    call second_of_three
    add rsp, 8
    ret

FN swap_caller
    sub rsp, 8
    mov rdi, 0x1122334455667788
    mov esi, 29
    call swap64
    add rsp, 8
    ret

FN sysv_seventh
    mov rax, [rsp+8]
    ret

; Outbound stack argument 6 gets argument 0. Argument 0 gets argument 6.
FN sysv_bridge
    sub rsp, 8
    mov r10, [rsp+16]
    mov [rsp], rdi
    mov rdi, r10
    call sysv_seventh
    add rsp, 8
    ret

FN sysv_caller
    sub rsp, 8
    mov edi, 11
    mov esi, 12
    mov edx, 13
    mov ecx, 14
    mov r8d, 15
    mov r9d, 16
    mov qword [rsp], 17
    call sysv_bridge
    add rsp, 8
    ret

FN ms_fifth
    mov rax, [rsp+0x28]
    ret

; Swap argument 0 and argument 4, accounting for 32 bytes of home space.
FN ms_bridge
    mov r10, [rsp+0x28]
    sub rsp, 0x28
    mov [rsp+0x20], rcx
    mov rcx, r10
    call ms_fifth
    add rsp, 0x28
    ret

FN ms_caller
    sub rsp, 0x28
    mov ecx, 21
    mov edx, 22
    mov r8d, 23
    mov r9d, 24
    mov qword [rsp+0x20], 25
    call ms_bridge
    add rsp, 0x28
    ret

FN indirect64
    sub rsp, 8
    call rsi
    add rsp, 8
    ret

FN narrow64
    mov eax, edi
    ret

FN narrow_caller
    sub rsp, 8
    mov rdi, 0x8000000187654321
    call narrow64
    add rsp, 8
    ret

_start:
    call same_caller
    call swap_caller
    call sysv_caller
    call ms_caller
    call narrow_caller
    mov edi, 9
    lea rsi, [rel identity64]
    call indirect64
    ret

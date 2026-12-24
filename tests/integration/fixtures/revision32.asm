BITS 32
section .text

global _start, chain_head, read_stack, read_tls, replace_sp, allocate_buffer, probe_call
global call_stack, call_tls, call_sp, call_allocation, call_probe, __alloca_probe_16
global tail_left:function, tail_right:function, tail_target:function

_start:
    call chain_head
call_stack:
    call read_stack
call_tls:
    call read_tls
call_sp:
    call replace_sp
call_allocation:
    call allocate_buffer
call_probe:
    call __alloca_probe_16
    call tail_left
    call tail_right
    ret

; Looking for a return-address load must not walk the whole chain.
chain_head:
    call chain_1
    ret
chain_1:
    call chain_2
    ret
chain_2:
    call chain_3
    ret
chain_3:
    call read_stack
    ret

read_stack:
    mov eax, [esp]
    ret
read_tls:
    mov eax, [fs:esp]
    ret
replace_sp:
    mov esp, [esp]
    ret
allocate_buffer:
    mov eax, 1
    ret
__alloca_probe_16:
    pop edx
    sub esp, eax
    jmp edx

align 16
tail_target:
    mov eax, ecx
    ret
align 16
tail_left:
    mov ecx, 12
    jmp tail_target
align 16
tail_right:
    mov ecx, 19
    jmp tail_target

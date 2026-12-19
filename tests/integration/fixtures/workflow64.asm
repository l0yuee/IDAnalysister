; Scalar, alias and review examples. These fixtures are analyzed, never executed.
bits 64
default rel
global _start

%macro FN 1
align 16
global %1:function
%1:
%endmacro

section .text
FN read_shape
    mov rax, rdi
    ret

FN add_width
    mov rax, rdi
    add rax, rsi
    ret

FN choose_shape
    test edi, edi
    jz .narrow
    mov edi, 640
    mov esi, 360
    jmp .use
.narrow:
    mov edi, 360
    mov esi, 640
.use:
    call read_shape
    ret

FN conditional_shape
    test edi, edi
    mov edi, 12
    mov esi, 48
    mov eax, 15
    mov edx, 60
    cmovnz edi, eax
    cmovnz esi, edx
    call read_shape
    ret

FN bind_result
    sub rsp, 8
    mov edi, 11
    mov esi, 19
    call add_width
    mov rdi, rax
    mov esi, 17
    call read_shape
    add rsp, 8
    ret

FN join_fields
    sub rsp, 24
    mov dword [rsp+8], 0x44332211
    mov word [rsp+9], 0xaabb
    lea rdi, [rsp+8]
    mov esi, 4
    call read_shape
    add rsp, 24
    ret

FN via_register
    mov rax, read_shape
    mov edi, 9
    mov esi, 3
    call rax
    ret

FN via_readonly_slot
    mov edi, 7
    mov esi, 5
    call [rel shape_slot]
    ret

FN via_writable_slot
    call [rel mutable_slot]
    ret

FN via_choices
    test edi, edi
    jz .pair
    mov rax, read_shape
    mov edi, 2
    mov esi, 5
    jmp .invoke
.pair:
    mov rax, add_width
    mov edi, 23
    mov esi, 35
.invoke:
    call rax
    ret

FN _start
    call choose_shape
    call conditional_shape
    call bind_result
    call join_fields
    call via_register
    call via_readonly_slot
    call via_writable_slot
    call via_choices
    ret

section .rodata
align 8
shape_slot: dq read_shape

section .data
align 8
mutable_slot: dq read_shape

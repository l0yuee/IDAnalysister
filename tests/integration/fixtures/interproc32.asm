; Hand-written scalar call relationships. Only analyzed by IDA, never run.
bits 32
global _start

%macro FN 1
align 16
global %1:function
%1:
%endmacro

section .text
FN first_of_three
    mov eax, [esp+4]
    ret

; reorder(a, b) returns first_of_three(b, 53, a).
FN reorder
    push ebp
    mov ebp, esp
    push dword [ebp+8]
    push 53
    push dword [ebp+12]
    call first_of_three
    add esp, 12
    leave
    ret

FN left_caller
    push 22
    push 11
    call reorder
    add esp, 8
    ret

FN right_caller
    push 44
    push 33
    call reorder
    add esp, 8
    ret

FN second_of_two
    mov eax, [esp+8]
    ret

FN tail32
    jmp second_of_two

FN tail_caller
    push 81
    push 72
    call tail32
    add esp, 8
    ret

FN plus_three
    mov eax, [esp+4]
    add eax, 3
    ret

FN take_result
    mov eax, [esp+4]
    ret

FN return_chain
    push 19
    call plus_three
    add esp, 4
    push eax
    call take_result
    add esp, 4
    ret

; An unrelated call to the same producer must not contaminate return_chain.
FN unrelated_call
    push 100
    call plus_three
    add esp, 4
    ret

; This recursive edge also has a non-recursive caller. Following it forever
; or silently omitting it would turn a partial result into a false proof.
FN recursive_copy
    mov eax, [esp+4]
    test eax, eax
    jz .done
    push eax
    call recursive_copy
    add esp, 4
.done:
    ret

FN recursive_caller
    push 0
    call recursive_copy
    add esp, 4
    ret

FN store_arg
    mov [ecx], edx
    mov eax, ecx
    ret

FN choose_result
    cmp dword [esp+4], 0
    jz .zero
    mov eax, 41
    ret
.zero:
    mov eax, 42
    ret

FN typed_identity
    mov eax, [esp+4]
    ret

FN typed_caller
    push 47
    call typed_identity
    add esp, 4
    ret

; A typed void function may still leave a concrete value in EAX.
FN typed_void
    mov eax, 31
    ret

FN typed_pair
    mov edx, 1
    mov eax, 37
    ret

; Only AL belongs to a declared char result.
FN typed_char
    mov eax, 0x12345641
    ret

_start:
    call left_caller
    call right_caller
    call tail_caller
    call return_chain
    call unrelated_call
    call recursive_caller
    sub esp, 4
    mov ecx, esp
    mov edx, 23
    call store_arg
    add esp, 4
    push 1
    call choose_result
    add esp, 4
    call typed_caller
    call typed_void
    call typed_pair
    call typed_char
    ret

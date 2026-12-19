; Call observe at the point where each test reads the incoming argument's
; current location and surviving copies. Only analyzed by IDA, never run.
bits 32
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
    mov eax, [esp+4]
    mov dword [eax], 0
    ret

FN cdecl_copy
    push ebp
    mov ebp, esp
    sub esp, 0x10
    mov eax, [ebp+12]       ; arg1 at entry ESP+8
    mov [ebp-4], eax        ; local at entry ESP-8
    xor eax, eax
    mov ecx, [esp+12]       ; reload same local via ESP
    mov dword [ebp+12], 23  ; replace arg1, but keep both copies
    call observe
    leave
    ret

FN stdcall_sp
    sub esp, 12
    mov edx, [esp+16]       ; arg0
    mov dword [esp+20], 55  ; arg1
    call observe
    add esp, 12
    ret 8

FN partial_store
    mov eax, [esp+4]
    mov byte [esp+5], 0
    call observe
    ret

FN exposed_slot
    push ebp
    mov ebp, esp
    lea eax, [ebp+8]        ; pass &arg0, rather than arg0 itself
    push eax
    call helper
    add esp, 4
    mov edx, [ebp+8]
    call observe
    leave
    ret

FN merged_copies
    test eax, eax
    jz .other
    mov ecx, [esp+4]
    mov edx, ecx
    jmp .done
.other:
    mov ecx, [esp+4]
.done:
    call observe            ; ECX is a copy on both paths, EDX only on one
    ret

FN optional_use
    test eax, eax
    jz .done
    mov edx, [esp+4]
.done:
    call observe
    ret

FN push_copy
    push dword [esp+4]      ; source read before ESP changes
    mov dword [esp+8], 0    ; original arg0
    mov eax, [esp]
    call observe
    add esp, 4
    ret

FN read_derived
    mov eax, [esp+4]
    lea ecx, [eax+24]
    mov edx, [ecx]          ; read through a derived pointer
    call observe
    ret

FN inferred_width
    movzx eax, word [esp+8]
    call observe
    ret

_start:
    push 2
    push 1
    call stdcall_sp
    push 2
    push 1
    call cdecl_copy
    call partial_store
    call exposed_slot
    call merged_copies
    call optional_use
    call push_copy
    call read_derived
    call inferred_width
    add esp, 8
    ret

; What instructions and calls do besides the obvious. Every caller passes
; `sink` one argument whose true value is in the comment. Never executed.
bits 32
global _start

%macro FN 1
align 16
global %1:function
%1:
%endmacro
%macro PROLOGUE 0
    push ebp
    mov ebp, esp
    sub esp, 40h
%endmacro
%macro EPILOGUE 0
    leave
    ret
%endmacro
%macro SINK 1
    push %1
    call sink
%endmacro

section .data
global words:data, other:data, pointer:data
words: dd 11h, 22h, 33h, 44h
other: dd 5
pointer: dd other

section .text
FN sink
    mov eax, [esp+4]
    ret

FN fill
    mov eax, [esp+4]
    mov dword [eax], 99h
    ret

FN loop_clears_global           ; 0
    PROLOGUE
    mov eax, words
.next:
    mov dword [eax], 0
    add eax, 4
    cmp eax, words+16
    jne .next
    SINK dword [words]
    EPILOGUE

FN loop_clears_global_indexed   ; 0
    PROLOGUE
    xor eax, eax
.next:
    mov byte [eax+words], 0
    inc eax
    cmp eax, 16
    jne .next
    SINK dword [words]
    EPILOGUE

FN one_of_two_globals           ; 200h or 5
    PROLOGUE
    mov eax, words
    test ecx, ecx
    jz .store
    mov eax, other
.store:
    mov dword [other], 5
    mov dword [eax], 200h
    SINK dword [other]
    EPILOGUE

FN lowered_pointer              ; 99h
    PROLOGUE
    mov dword [ebp-18h], 5
    lea eax, [ebp-8]
    sub eax, 10h
    push eax
    call fill
    add esp, 4
    SINK dword [ebp-18h]
    EPILOGUE

FN tail_a
    mov ebx, 0AAh
    jmp shared_tail
FN tail_b
    mov ebx, 0BBh
    jmp shared_tail
shared_tail:                    ; AAh or BBh
    SINK ebx
    add esp, 4
    ret

FN finally_block                ; 2
    PROLOGUE
    mov dword [ebp-4], 1
    call .finally
    SINK dword [ebp-4]
    EPILOGUE
.finally:
    mov dword [ebp-4], 2
    ret

FN alloca_probe                 ; esp -= eax
    pop ecx
    sub esp, eax
    jmp ecx

FN probed_by_callee             ; 7
    PROLOGUE
    mov dword [ebp-10h], 7
    mov eax, [ebp+8]
    call alloca_probe
    mov ecx, esp
    mov dword [ecx], 5
    SINK dword [ebp-10h]
    EPILOGUE

FN through_stored_pointer       ; 6
    PROLOGUE
    lea eax, [ebp-4]
    push eax
    call fill
    add esp, 4
    mov dword [ebp-4], 1
    mov eax, [pointer]
    mov dword [eax], 6
    SINK dword [ebp-4]
    EPILOGUE

FN copied_base                  ; 2
    PROLOGUE
    push 0
    call fill
    mov ebx, eax
    mov esi, eax
    mov dword [ebx+4], 1
    mov dword [esi+4], 2
    SINK dword [ebx+4]
    EPILOGUE

FN pc_thunk_bx
    mov ebx, [esp]
    ret

FN after_pc_thunk               ; the address of .here
    PROLOGUE
    mov ebx, 20h
    call pc_thunk_bx
.here:
    SINK ebx
    EPILOGUE

FN address_16_bit               ; 33h
    PROLOGUE
    mov dword [esp], 33h
    a16 mov dword [si], 77h
    SINK dword [esp]
    EPILOGUE

FN port_input                   ; what was read
    PROLOGUE
    mov dword [ebp-8], 1
    lea edi, [ebp-8]
    insd
    SINK dword [ebp-8]
    EPILOGUE

FN bit_string                   ; unknown bit
    PROLOGUE
    mov dword [ebp-8], 1
    bts dword [ebp-0Ch], ecx
    SINK dword [ebp-8]
    EPILOGUE

FN kernel_read                  ; what was read
    PROLOGUE
    mov dword [ebp-8], 1
    lea ecx, [ebp-8]
    mov eax, 3
    int 80h
    SINK dword [ebp-8]
    EPILOGUE

FN float_field                  ; 99h
    PROLOGUE
    fldz
    fstp qword [ebp-18h]
    mov dword [ebp-10h], 7
    lea eax, [ebp-18h]
    push eax
    call fill
    add esp, 4
    SINK dword [ebp-10h]
    EPILOGUE

FN returns_struct
    mov eax, [esp+4]
    ret
FN call_returns_struct          ; (hidden pointer), 101h, 102h
    PROLOGUE
    push 102h
    push 101h
    lea eax, [ebp-20h]
    push eax
    call returns_struct
    EPILOGUE

FN print
    mov eax, [esp+4]
    ret
FN call_print                   ; 101h, 102h, 103h
    PROLOGUE
    push 103h
    push 102h
    push 101h
    call print
    EPILOGUE

FN in_registers
    mov eax, ecx
    add eax, edx
    add eax, [esp+4]
    ret 4
FN call_in_registers            ; 1, 2, 3
    PROLOGUE
    push 3
    mov edx, 2
    mov ecx, 1
    call in_registers
    EPILOGUE

FN behind
    mov eax, [esp+4]
    inc eax
    ret
FN thunk
    jmp behind
FN call_thunk                   ; 77h
    PROLOGUE
    push 77h
    call thunk
    EPILOGUE

FN stack_argument               ; still argument 0 (.a), not any more (.b)
    push ebp
    mov ebp, esp
    mov eax, [ebp+8]
global stack_argument_kept, stack_argument_lost
stack_argument_kept:
    nop
    mov dword [ebp+8], 5
stack_argument_lost:
    nop
    pop ebp
    ret

_start:
    call loop_clears_global
    call loop_clears_global_indexed
    call one_of_two_globals
    call lowered_pointer
    call tail_a
    call tail_b
    call finally_block
    call probed_by_callee
    call through_stored_pointer
    call copied_base
    call after_pc_thunk
    call address_16_bit
    call port_input
    call bit_string
    call kernel_read
    call float_field
    call call_returns_struct
    call call_print
    call call_in_registers
    call call_thunk
    call stack_argument
    ret

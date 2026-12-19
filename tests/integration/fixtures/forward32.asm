; Functions whose argument (passed in ecx) is or is not still intact when
; `sink` is called — see test_forward_regressions.py. Never executed.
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
    sub esp, 0x20
%endmacro

%macro EPILOGUE 0
    leave
    ret
%endmacro

section .data
buf: times 16 dd 0

section .text
FN sink
    push ebp
    mov ebp, esp
    mov eax, 1
    pop ebp
    ret

; -- the argument survives --------------------------------------------------
FN keep_spill
    PROLOGUE
    mov [ebp-8], ecx
    xor ecx, ecx
    mov ecx, [ebp-8]
    call sink
    EPILOGUE

FN keep_spill_via_esp
    PROLOGUE
    mov [ebp-8], ecx
    xor ecx, ecx
    mov ecx, [esp+0x18]
    call sink
    EPILOGUE

FN keep_push_reload
    push ecx
    xor ecx, ecx
    mov ecx, [esp]
    call sink
    add esp, 4
    ret

FN keep_long_function
    times 5000 nop
    call sink
    ret

FN keep_spill_across_alloca
    PROLOGUE
    mov [ebp-8], ecx
    sub esp, eax
    push 0
    mov ecx, [ebp-8]
    call sink
    EPILOGUE

FN lose_copied_address
    PROLOGUE
    mov [ebp-8], ecx
    lea esi, [ebp-0xc]
    mov dword [esi+4], 7
    mov ecx, [ebp-8]
    call sink
    EPILOGUE

FN lose_alloca
    PROLOGUE
    mov [esp], ecx
    sub esp, eax
    mov ecx, [esp]
    call sink
    EPILOGUE

FN keep_other_local_passed
    PROLOGUE
    mov [ebp-0x10], ecx
    lea eax, [ebp-8]
    push eax
    call sink
    add esp, 4
    mov ecx, [ebp-0x10]
    call sink
    EPILOGUE

%macro MANY 2
FN %1
    PROLOGUE
%assign i 0
%rep 90
    cmp edx, i
    jz near .m
%assign i i+1
%endrep
    %2
.m: call sink
    EPILOGUE
%endmacro
MANY keep_many_paths, nop

; -- the argument does not survive ------------------------------------------
MANY lose_many_paths, {mov ecx, 5}

FN lose_cmov_mem
    PROLOGUE
    mov eax, ecx
    test edx, edx
    cmovz ecx, [eax]
    call sink
    EPILOGUE

FN lose_bsf_mem
    PROLOGUE
    mov [ebp-8], ecx
    bsf ecx, [ebp-8]
    call sink
    EPILOGUE

FN lose_narrow_reload
    PROLOGUE
    mov [ebp-8], ecx
    movzx ecx, byte [ebp-8]
    call sink
    EPILOGUE

FN lose_narrow_reg
    PROLOGUE
    movzx ecx, cx
    call sink
    EPILOGUE

FN lose_xchg_mem
    PROLOGUE
    mov dword [ebp-8], 0
    xchg ecx, [ebp-8]
    call sink
    EPILOGUE

FN lose_rep_stos
    PROLOGUE
    mov edi, buf
    rep stosd
    call sink
    EPILOGUE

FN lose_cpuid
    PROLOGUE
    cpuid
    call sink
    EPILOGUE

FN lose_loop_counter
.again:
    nop
    loop .again
    call sink
    ret

FN lose_partial_overwrite
    PROLOGUE
    mov [ebp-8], ecx
    mov byte [ebp-7], 0
    mov ecx, [ebp-8]
    call sink
    EPILOGUE

FN lose_push_overwrite
    sub esp, 4
    mov [esp], ecx
    add esp, 4
    push 0
    mov ecx, [esp]
    call sink
    add esp, 4
    ret

FN lose_esp_alias
    PROLOGUE
    mov [ebp-8], ecx
    mov dword [esp+0x18], 0
    mov ecx, [ebp-8]
    call sink
    EPILOGUE

FN lose_local_passed
    PROLOGUE
    mov [ebp-8], ecx
    lea eax, [ebp-8]
    push eax
    call sink
    add esp, 4
    mov ecx, [ebp-8]
    call sink
    EPILOGUE

FN lose_entry_loop
    cmp ecx, 1
    nop
    mov ecx, 5
    jnz lose_entry_loop
    ret

; -- constants read back at a different width -------------------------------
FN const_narrow_reload
    PROLOGUE
    mov dword [ebp-8], 0x1234
    movzx ecx, byte [ebp-8]
    call sink
    EPILOGUE

FN const_sign_extend
    PROLOGUE
    mov edx, 0x80
    movsx ecx, dl
    call sink
    EPILOGUE

_start:
    call keep_spill
    call keep_spill_via_esp
    call keep_push_reload
    call keep_other_local_passed
    call keep_many_paths
    call keep_long_function
    call keep_spill_across_alloca
    call lose_copied_address
    call lose_alloca
    call lose_many_paths
    call lose_cmov_mem
    call lose_bsf_mem
    call lose_narrow_reload
    call lose_narrow_reg
    call lose_xchg_mem
    call lose_rep_stos
    call lose_cpuid
    call lose_loop_counter
    call lose_partial_overwrite
    call lose_push_overwrite
    call lose_esp_alias
    call lose_local_passed
    call lose_entry_loop
    call const_narrow_reload
    call const_sign_extend
    ret

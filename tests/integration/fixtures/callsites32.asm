; 32-bit call sites whose correct argument value is known by construction.
; Each function below isolates one instruction shape that used to resolve to a
; confident wrong value; the truth is asserted in test_callsite_regressions.py.
;
; Build: nasm -f elf32 callsites32.asm -o callsites32.o && ld -m elf_i386 ...
; (driven by tests/integration/conftest.py). Never executed.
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
table:  dd 0x11111111, 0x22222222, 0x33333333, 0x44444444
objA:   dd 0xA0, 0xA4, 0xA8
objB:   dd 0xB0, 0xB4, 0xB8
gptr:   dd table
bytev:  db 0xFF, 0, 0, 0
gval:   dd 0x1337
buf:    times 16 dd 0

section .bss
        resd 1          ; the linker's own __bss_start label goes here
bssv:   resd 1

section .text
FN target
    push ebp
    mov ebp, esp
    mov eax, [ebp+8]
    add eax, [ebp+12]
    pop ebp
    ret

FN helper
    push ebp
    mov ebp, esp
    mov eax, 1
    pop ebp
    ret

; -- pushes as stack writes (inferred prototypes) --------------------------
FN push_two
    PROLOGUE
    push 0x22
    push 0x11
    call target
    EPILOGUE

FN mov_two
    PROLOGUE
    mov dword [esp+4], 0x22
    mov dword [esp], 0x11
    call target
    EPILOGUE

; outer arguments pushed before an inner call that produces the first one
FN push_nested
    PROLOGUE
    push 0x22
    push 7
    call helper
    add esp, 4
    push 0x11
    call target
    EPILOGUE

; -- indexed globals --------------------------------------------------------
FN index_load
    PROLOGUE
    mov eax, [table+ecx*4]
    push eax
    call target
    EPILOGUE

FN index_lea
    PROLOGUE
    lea eax, [table+ecx*4]
    push eax
    call target
    EPILOGUE

FN index_store
    PROLOGUE
    mov dword [table+ecx*4], 5
    push dword [table]
    call target
    EPILOGUE

; -- segment overrides ------------------------------------------------------
FN tls_load
    PROLOGUE
    mov eax, fs:[table]
    push eax
    call target
    EPILOGUE

; -- arithmetic on values that are not plain constants ----------------------
FN add_loaded
    PROLOGUE
    mov eax, [gptr]
    add eax, 8
    push eax
    call target
    EPILOGUE

FN add_returned
    PROLOGUE
    call helper
    add eax, 4
    push eax
    call target
    EPILOGUE

; -- push sequences ---------------------------------------------------------
FN push_diverge
    PROLOGUE
    test ecx, ecx
    jz .a
    push 1
    jmp .b
.a: push 2
.b: call target
    EPILOGUE

FN push_agree
    PROLOGUE
    test ecx, ecx
    jz .a
    push 9
    jmp .b
.a: push 9
.b: call target
    EPILOGUE

FN push_before_branch
    PROLOGUE
    push 5
    test ecx, ecx
    jz .a
    mov ebx, 3
.a: call target
    EPILOGUE

FN push_pop
    PROLOGUE
    push 1
    pop ecx
    push 2
    call target
    EPILOGUE

; -- memory reached through a register --------------------------------------
FN base_reassigned
    PROLOGUE
    mov eax, objA
    mov dword [eax+4], 5
    mov eax, objB
    push dword [eax+4]
    call target
    EPILOGUE

FN frame_reg_reassigned
    push ebp
    mov ebp, objA
    mov dword [ebp+4], 5
    mov ebp, objB
    push dword [ebp+4]
    call target
    add esp, 4
    pop ebp
    ret

FN base_reloaded
    PROLOGUE
    mov eax, objB
    mov dword [eax+4], 5
    mov eax, objB
    push dword [eax+4]
    call target
    EPILOGUE

FN direct_then_indirect
    PROLOGUE
    mov dword [objB+4], 9
    mov eax, objB
    push dword [eax+4]
    call target
    EPILOGUE

FN indirect_then_direct
    PROLOGUE
    mov eax, objB
    mov dword [eax+4], 9
    push dword [objB+4]
    call target
    EPILOGUE

; -- widths -----------------------------------------------------------------
FN write_low_byte
    PROLOGUE
    mov dword [ebp-8], 0x11223344
    mov byte [ebp-8], 0
    push dword [ebp-8]
    call target
    EPILOGUE

FN write_mid_byte
    PROLOGUE
    mov dword [ebp-8], 0x11223344
    mov byte [ebp-7], 0
    push dword [ebp-8]
    call target
    EPILOGUE

FN read_mid_byte
    PROLOGUE
    mov dword [ebp-8], 0x11223344
    movzx eax, byte [ebp-7]
    push eax
    call target
    EPILOGUE

FN read_high_reg
    PROLOGUE
    mov eax, 0x1234
    movzx ecx, ah
    push ecx
    call target
    EPILOGUE

FN read_low_reg
    PROLOGUE
    mov eax, 0x1234
    movzx ecx, al
    push ecx
    call target
    EPILOGUE

FN high_then_low_reg
    PROLOGUE
    mov ah, 3
    mov al, 5
    movzx ecx, ah
    push ecx
    call target
    EPILOGUE

FN sign_extend_load
    PROLOGUE
    movsx eax, byte [bytev]
    push eax
    call target
    EPILOGUE

FN sign_extend_reg
    PROLOGUE
    mov edx, 0x80
    movsx eax, dl
    push eax
    call target
    EPILOGUE

FN bool_return
    PROLOGUE
    call helper
    movzx eax, al
    push eax
    call target
    EPILOGUE

; -- registers written without being named as operands ----------------------
FN implicit_mul
    PROLOGUE
    mov edx, 7
    mov eax, 3
    mul ecx
    push edx
    call target
    EPILOGUE

FN implicit_mul8
    PROLOGUE
    mov edx, 7
    mov eax, 3
    mul cl
    push edx
    call target
    EPILOGUE

FN implicit_imul2
    PROLOGUE
    mov edx, 7
    imul ecx, eax
    push edx
    call target
    EPILOGUE

FN implicit_cpuid
    PROLOGUE
    mov ebx, 7
    cpuid
    push ebx
    call target
    EPILOGUE

FN implicit_stos
    PROLOGUE
    mov edi, buf
    mov ecx, 4
    xor eax, eax
    rep stosd
    push edi
    call target
    EPILOGUE

FN implicit_stos_count
    PROLOGUE
    mov edi, buf
    mov ecx, 4
    xor eax, eax
    stosd
    push ecx
    call target
    EPILOGUE

FN implicit_cmpxchg
    PROLOGUE
    mov eax, 7
    cmpxchg [buf], ecx
    push eax
    call target
    EPILOGUE

FN rep_fill_global
    PROLOGUE
    mov dword [buf+8], 5
    mov edi, buf
    mov ecx, 4
    xor eax, eax
    rep stosd
    push dword [buf+8]
    call target
    EPILOGUE

; -- control flow -----------------------------------------------------------
FN entry_loop
    push eax
    call target
    add esp, 4
    mov eax, 5
    jmp entry_loop

FN many_ifs
    PROLOGUE
    mov ebx, 5
%assign i 0
%rep 12
    cmp ecx, i
    jz .skip %+ i
    mov edx, i
.skip %+ i:
%assign i i+1
%endrep
    push ebx
    call target
    EPILOGUE

FN loop_counter
    PROLOGUE
    xor esi, esi
.l: push esi
    call target
    add esp, 4
    add esi, 1
    cmp esi, 10
    jl .l
    EPILOGUE

; -- tail calls -------------------------------------------------------------
FN tail_esp
    mov dword [esp+4], 0x41
    mov dword [esp+8], 0x42
    jmp target

FN tail_ebp
    push ebp
    mov ebp, esp
    mov dword [ebp+8], 0x51
    mov dword [ebp+12], 0x52
    pop ebp
    jmp target

; -- locals whose address is passed -----------------------------------------
FN local_passed
    PROLOGUE
    mov dword [ebp-8], 0x77
    lea eax, [ebp-8]
    push eax
    call helper
    add esp, 4
    push dword [ebp-8]
    call target
    EPILOGUE

; the local that is passed lies above the one that is read
FN local_not_passed
    PROLOGUE
    mov dword [ebp-0x10], 0x77
    lea eax, [ebp-8]
    push eax
    call helper
    add esp, 4
    push dword [ebp-0x10]
    call target
    EPILOGUE

; `helper(&s)`, then `s.field`: IDA shows the two as separate variables
FN local_field_passed
    PROLOGUE
    mov dword [ebp-0xC], 0x77
    lea eax, [ebp-0x10]
    push eax
    call helper
    add esp, 4
    push dword [ebp-0xC]
    call target
    EPILOGUE

; `mov eax, esp` is how compilers write `lea eax, [esp+0]`
FN local_passed_as_esp
    PROLOGUE
    mov dword [esp+4], 0x77
    mov eax, esp
    push eax
    call helper
    add esp, 4
    push dword [esp+4]
    call target
    EPILOGUE

; frame pointer omitted: ebp is just the register that holds `&s`
FN local_passed_in_ebp
    push ebp
    sub esp, 0x20
    mov dword [esp+0x14], 0x77
    lea ebp, [esp+0x10]
    push ebp
    call helper
    add esp, 4
    push dword [esp+0x14]
    call target
    add esp, 0x24
    pop ebp
    ret

FN local_passed_later
    PROLOGUE
    mov dword [ebp-8], 0x77
    push 1
    call helper
    add esp, 4
    push dword [ebp-8]
    call target
    lea eax, [ebp-8]
    push eax
    call helper
    EPILOGUE

; -- discovery, prototypes --------------------------------------------------
FN self_loop
    dec ecx
    jz .out
    jmp self_loop
.out:
    ret

FN call_self_loop
    PROLOGUE
    call self_loop
    EPILOGUE

FN no_args
    push ebp
    mov ebp, esp
    mov eax, 1
    pop ebp
    ret

FN call_no_args
    PROLOGUE
    call no_args
    EPILOGUE

FN wide_target
    push ebp
    mov ebp, esp
    mov eax, [ebp+8]
    pop ebp
    ret

FN call_wide
    PROLOGUE
    push 3
    push 1
    push 0x80000000
    call wide_target
    EPILOGUE

FN unmapped_load
    PROLOGUE
    push dword [bssv]
    call target
    EPILOGUE

; -- where registers point into the stack -------------------------------------
; gcc -fstack-clash-protection: the loop compares esp with a copy of itself
FN probed_stack
    push ebp
    mov ebp, esp
    lea eax, [esp-0x3000]
.probe:
    sub esp, 0x1000
    or dword [esp], 0
    cmp esp, eax
    jne .probe
    mov dword [ebp-0x10], 0x77
    lea eax, [ebp-0x10]
    push eax
    call helper
    push dword [ebp-0x10]
    call target
    EPILOGUE

FN realigned_store
    PROLOGUE
    and esp, -16
    lea ebx, [ebp-8]
    mov dword [ebp-8], 5
    mov dword [ebx], 7
    push dword [ebp-8]
    call target
    EPILOGUE

FN store_after_popa
    PROLOGUE
    mov dword [esp+0x18], 5
    pushad
    popad
    mov dword [ebp-8], 7
    push dword [esp+0x18]
    call target
    EPILOGUE

FN far_pointer
    PROLOGUE
    mov esi, gval
    mov dword [gval], 5
    times 100 nop
    mov dword [esi], 7
    push dword [gval]
    call target
    EPILOGUE

; `pop [esp+4]` adds to esp first
FN pop_to_stack
    PROLOGUE
    mov dword [esp], 1
    mov dword [esp+4], 2
    push 7
    pop dword [esp+4]
    call target
    EPILOGUE

FN two_halves
    PROLOGUE
    mov word [esp+2], 0x2222
    mov word [esp], 0x1111
    call target
    EPILOGUE

FN dynamic_alloca
    PROLOGUE
    mov dword [esp], 5
    sub esp, eax
    push dword [esp]
    call target
    EPILOGUE

FN local_above_alloca
    PROLOGUE
    mov dword [ebp-8], 5
    sub esp, eax
    push 1
    push 2
    push dword [ebp-8]
    call target
    EPILOGUE

FN write_salc
    PROLOGUE
    mov eax, 5
    salc
    push eax
    call target
    EPILOGUE

FN write_lar
    PROLOGUE
    mov eax, 5
    lar eax, ecx
    push eax
    call target
    EPILOGUE

FN write_fnstenv
    PROLOGUE
    mov dword [ebp-8], 5
    fnstenv [ebp-0x1c]
    push dword [ebp-8]
    call target
    EPILOGUE

FN write_movdiri
    PROLOGUE
    mov dword [ebp-8], 5
    movdiri [ebp-8], eax
    push dword [ebp-8]
    call target
    EPILOGUE

FN element_passed
    PROLOGUE
    mov dword [ebp-8], 0x77
    lea eax, [ebp+ecx*4-0x10]
    push eax
    call helper
    push dword [ebp-8]
    call target
    EPILOGUE

; target(helper(2), 1)
FN pushed_before_inner_call
    PROLOGUE
    push 1
    push 2
    call helper
    add esp, 4
    push eax
    call target
    EPILOGUE

FN three_pushed
    PROLOGUE
    push 3
    push 2
    push 1
    call target
    EPILOGUE

FN copied_address
    PROLOGUE
    lea esi, [ebp-0xc]
    mov dword [esi+4], 5
    mov dword [ebp-8], 7
    push dword [esi+4]
    call target
    EPILOGUE

FN push_overwritten
    PROLOGUE
    mov ebx, esp
    push 5
    mov dword [ebx-4], 7
    call target
    EPILOGUE

; the flow chart gets an empty block for `helper`, reached at two depths
FN jumps_out
    PROLOGUE
    test ecx, ecx
    jz helper
    sub esp, eax
    test edx, edx
    jz helper
    push 9
    call target
    EPILOGUE

; -- shapes only Hex-Rays can fold ------------------------------------------
FN hx_const
    PROLOGUE
    mov eax, 3
    imul eax, eax, 7
    push 1
    push eax
    call target
    EPILOGUE

FN hx_global
    PROLOGUE
    test ecx, ecx
    jz .a
    mov dword [gval], 5
.a: push 1
    push dword [gval]
    call target
    EPILOGUE

FN hx_addr
    PROLOGUE
    mov eax, 1
    imul eax, eax, 4
    add eax, buf
    push 1
    push eax
    call target
    EPILOGUE

FN hx_offset
    PROLOGUE
    push -1
    push buf
    call target
    EPILOGUE

_start:
    call hx_offset
    call push_two
    call mov_two
    call push_nested
    call index_load
    call index_lea
    call index_store
    call tls_load
    call add_loaded
    call add_returned
    call push_diverge
    call push_agree
    call push_before_branch
    call push_pop
    call base_reassigned
    call frame_reg_reassigned
    call base_reloaded
    call direct_then_indirect
    call indirect_then_direct
    call write_low_byte
    call write_mid_byte
    call read_mid_byte
    call read_high_reg
    call read_low_reg
    call high_then_low_reg
    call sign_extend_load
    call sign_extend_reg
    call bool_return
    call implicit_mul
    call implicit_mul8
    call implicit_imul2
    call implicit_cpuid
    call implicit_stos
    call implicit_stos_count
    call implicit_cmpxchg
    call rep_fill_global
    call many_ifs
    call loop_counter
    call tail_esp
    call tail_ebp
    call local_passed
    call local_not_passed
    call local_field_passed
    call local_passed_as_esp
    call local_passed_in_ebp
    call local_passed_later
    call call_self_loop
    call call_no_args
    call call_wide
    call unmapped_load
    call hx_const
    call hx_global
    call hx_addr
    call probed_stack
    call realigned_store
    call store_after_popa
    call far_pointer
    call pop_to_stack
    call two_halves
    call dynamic_alloca
    call local_above_alloca
    call write_salc
    call write_lar
    call write_fnstenv
    call write_movdiri
    call element_passed
    call pushed_before_inner_call
    call three_pushed
    call copied_address
    call push_overwritten
    call jumps_out
    call entry_loop
    ret

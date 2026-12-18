; Flat 32-bit shellcode loaded at base 0, so `fs:[0x30]` (the PEB pointer)
; and linear address 0x30 — plain image bytes — are easy to confuse.
bits 32
org 0
    push ebp
    mov ebp, esp
    mov eax, fs:[0x30]
    push eax
    call target
    leave
    ret
times 0x30-($-$$) db 0x90
    dd 0xDEADBEEF
times 0x40-($-$$) db 0x90
target:
    push ebp
    mov ebp, esp
    mov eax, [ebp+8]
    pop ebp
    ret

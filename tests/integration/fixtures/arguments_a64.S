/* AAPCS64 analysis inputs, assembled into a disposable ELF object. */
.text
.p2align 2
.globl sum_two
.type sum_two, %function
sum_two:
    add x0, x0, x1
    ret
.size sum_two, .-sum_two

.globl ten_values
.type ten_values, %function
ten_values:
    ldr x0, [sp, #8]
    ret
.size ten_values, .-ten_values

.globl pass_ten
.type pass_ten, %function
pass_ten:
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    sub sp, sp, #16
    mov x0, #17
    mov w1, #23
    movz x2, #0x5678
    movk x2, #0x1234, lsl #16
    mov w3, #40
    add w4, w3, #2
    mov x5, #44
    mov x6, #46
    mov x7, #48
    mov x8, #50
    str x8, [sp]
    mov x9, #52
    str x9, [sp, #8]
    bl ten_values
    add sp, sp, #16
    ldp x29, x30, [sp], #32
    ret
.size pass_ten, .-pass_ten

.globl pass_choice
.type pass_choice, %function
pass_choice:
    cbz w0, 1f
    mov x0, #7
    mov x1, #14
    b 2f
1:  mov x0, #4
    mov x1, #8
2:  b sum_two
.size pass_choice, .-pass_choice

.globl pass_return
.type pass_return, %function
pass_return:
    stp x29, x30, [sp, #-16]!
    mov x0, #9
    mov x1, #7
    bl sum_two
    ldp x29, x30, [sp], #16
    ret
.size pass_return, .-pass_return

.globl pass_pointer
.type pass_pointer, %function
pass_pointer:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    tbz w1, #3, 3f
    adrp x0, word
    add x0, x0, :lo12:word
    ldr w1, [x0]
    blr x2
3:  ldp x29, x30, [sp], #16
    ret
.size pass_pointer, .-pass_pointer

.globl pass_advanced
.type pass_advanced, %function
pass_advanced:
    stp x29, x30, [sp, #-16]!
    mov x0, #9
    nop
    movk x0, #0x42, lsl #16
    mov x1, xzr
    mov x2, #8
    sub x2, x2, #3
    mov x3, #0
    add x3, x3, #2, lsl #12
    bl ten_values
    ldp x29, x30, [sp], #16
    ret
.size pass_advanced, .-pass_advanced

.globl conditional
.type conditional, %function
conditional:
    cmp x1, #1
    b.eq sum_two
    ret
.size conditional, .-conditional

.globl store_pair
.type store_pair, %function
store_pair:
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    mov w3, #0x1234
    mov w4, #0x5678
    stp w3, w4, [sp, #16]
    mov w5, #0xaa
    strb w5, [sp, #17]
    add x0, sp, #16
    mov x1, #8
    bl sum_two
    ldp x29, x30, [sp], #32
    ret
.size store_pair, .-store_pair

.globl via_address
.type via_address, %function
via_address:
    stp x29, x30, [sp, #-16]!
    adr x9, sum_two
    mov x0, #25
    mov x1, #42
    blr x9
    ldp x29, x30, [sp], #16
    ret
.size via_address, .-via_address

.globl store_mixed
.type store_mixed, %function
store_mixed:
    stp x29, x30, [sp, #-48]!
    mov x29, sp
    mov x3, #-1
    str x3, [sp, #16]
    mov w4, #0x8001
    strh w4, [sp, #18]
    mov w5, #0x81
    sturb w5, [sp, #16]
    ldrsb x6, [sp, #16]
    ldrsh w7, [sp, #18]
    str x6, [sp, #24]
    str w7, [sp, #32]
    add x0, sp, #16
    mov x1, #20
    bl sum_two
    ldp x29, x30, [sp], #48
    ret
.size store_mixed, .-store_mixed

.data
.p2align 3
word:
    .word 19

/* The call has nine floating and nine integer arguments. Keep both stack
   spills visible to the compiler without linking or executing this file. */
static volatile double output;
#define KEEP __attribute__((noinline))

KEEP void mixed(int a, double b, float c, int d,
                double f2, double f3, double f4, double f5, double f6, double f7, double f8,
                int i2, int i3, int i4, int i5, int i6, int i7, int i8)
{
    output = a + b + c + d + f2 + f3 + f4 + f5 + f6 + f7 + f8
             + i2 + i3 + i4 + i5 + i6 + i7 + i8;
}

KEEP void pass_mixed(void)
{
    mixed(23, 1.5, -2.0f, 34, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 2, 3, 4, 5, 6, 7, 8);
}

KEEP void leave_mixed(int a, double b, float c, int d,
                      double f2, double f3, double f4, double f5, double f6, double f7, double f8,
                      int i2, int i3, int i4, int i5, int i6, int i7, int i8)
{
    mixed(a, b, c, d, f2, f3, f4, f5, f6, f7, f8, i2, i3, i4, i5, i6, i7, i8);
}

KEEP void enter_mixed(void)
{
    leave_mixed(17, 1.5, -2.0f, 34, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 2, 3, 4, 5, 6, 7, 8);
}

/* Pin the operand forms independently of optimizer choices. */
__asm__(
    ".text\n"
    ".globl read_index\n"
    ".type read_index,%function\n"
    "read_index:\n"
    "sub sp,sp,#32\n"
    "mov x2,#19\n"
    "mov x3,#41\n"
    "stp x2,x3,[sp,#8]\n"
    "mov x4,#1\n"
    "ldr x0,[sp,w4,uxtw #3]\n"
    "add x5,sp,#24\n"
    "mov w4,#-1\n"
    "ldr x1,[x5,w4,sxtw #3]\n"
    "add sp,sp,#32\n"
    "b consume_pair\n"
    ".size read_index,.-read_index\n"
    ".globl consume_pair\n"
    ".type consume_pair,%function\n"
    "consume_pair:\n"
    "add x0,x0,x1\n"
    "ret\n"
    ".size consume_pair,.-consume_pair\n"
);

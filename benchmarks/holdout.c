/* Separate source family for measuring generalization. Never executed. */
#if defined(_MSC_VER)
#define KEEP __declspec(noinline)
#else
#define KEEP __attribute__((noinline))
#endif

static volatile unsigned accumulator;

KEEP unsigned receive_values(unsigned id, unsigned width, unsigned height)
{
    accumulator = id;
    return width + height;
}

KEEP unsigned dimensions(unsigned horizontal)
{
    unsigned width, height;
    if (horizontal) {
        width = 640;
        height = 360;
    } else {
        width = 360;
        height = 640;
    }
    return receive_values(7, width, height) + 2;
}

KEEP unsigned select_format(unsigned flags)
{
    return receive_values(9, flags & 8 ? 8 : 12, 24);
}

KEEP unsigned colors(void)
{
    unsigned rgb = 0x123456;
    return receive_values(rgb >> 16, (rgb >> 8) & 255, rgb & 255) ^ 0xab;
}

KEEP unsigned constants(void)
{
    return receive_values(0, 0x80000000U, 0xffffffffU);
}

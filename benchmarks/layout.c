/* Third, independent source family. Only the object files are analyzed. */
#if defined(_MSC_VER)
#define KEEP __declspec(noinline)
#else
#define KEEP __attribute__((noinline))
#endif

static volatile unsigned observed;

KEEP unsigned receive_values(unsigned shape, unsigned stride, unsigned count)
{
    observed = shape;
    return stride * count;
}

KEEP unsigned grid(unsigned wide)
{
    unsigned stride = wide ? 256 : 64;
    unsigned count = wide ? 3 : 12;
    return receive_values(11, stride, count);
}

KEEP unsigned packing(unsigned mode)
{
    unsigned width = (mode & 0x20U) ? 4 : 2;
    return receive_values(17, width, 37) + 5;
}

KEEP unsigned rounded(void)
{
    unsigned alignment = 16;
    unsigned stride = (45 + alignment - 1) & ~(alignment - 1);
    return receive_values(47, stride, 7) * 2;
}

KEEP unsigned sentinel(void)
{
    unsigned short padded = (unsigned short) -2;
    return receive_values(16, padded, (unsigned)(signed char) -7);
}

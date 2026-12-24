/* Independent validation family, compile only. No input files or runtime. */
#if defined(_MSC_VER)
#define KEEP __declspec(noinline)
#else
#define KEEP __attribute__((noinline))
#endif

static volatile unsigned recorded;

KEEP unsigned receive_values(unsigned order, unsigned packs, unsigned weight)
{
    recorded = order;
    return packs * weight;
}

KEEP unsigned shipping(unsigned cold)
{
    unsigned packs, weight;
    if (cold) {
        packs = 6;
        weight = 480;
    } else {
        packs = 12;
        weight = 240;
    }
    return receive_values(21, packs, weight) + 1;
}

KEEP unsigned invoice(unsigned large)
{
    unsigned units = large ? 64 : 32;
    return receive_values(25, units, 175);
}

KEEP unsigned cartons(void)
{
    unsigned full = 14;
    unsigned extra = 5;
    return receive_values(18, (full << 3) + extra, 50) - 1;
}

KEEP unsigned revision(void)
{
    unsigned group = 0x7e550300U;
    return receive_values(group >> 24, (group >> 16) & 255, (group >> 8) & 255);
}

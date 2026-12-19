/* Freestanding input for static call-site measurements. Never executed.
 * The receiver stays callable at every optimization level. add_pair is a
 * separate inlining opportunity. Test oracles are maintained in Python. */
#if defined(_MSC_VER)
#define KEEP __declspec(noinline)
#else
#define KEEP __attribute__((noinline))
#endif

static volatile unsigned saved;

KEEP unsigned receive_values(unsigned first, unsigned second, unsigned third)
{
    saved = first + second;
    return third;
}

KEEP unsigned pass_direct(void)
{
    return receive_values(17, 23, 41);
}

KEEP unsigned pass_local(void)
{
    unsigned base = 19;
    return receive_values(base + 1, base * 2, 500) + 1;
}

static unsigned add_pair(unsigned a, unsigned b)
{
    return a + b;
}

KEEP unsigned pass_call(void)
{
    return receive_values(add_pair(5, 8), 33, 77);
}

KEEP unsigned pass_select(unsigned condition)
{
    return receive_values(condition ? 29 : 31, 12, 34);
}

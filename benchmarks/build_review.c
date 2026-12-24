/* Local review of two object files. Neither is linked or run. */
static volatile unsigned out;
__attribute__((noinline)) unsigned emit_count(unsigned n) {
    out = n;
    return n + 1;
}
#ifdef SECOND
unsigned page_west(void) { return emit_count(9) + 2; }
unsigned page_main(void) { return emit_count(5) + 1; }
unsigned page_east(void) { return emit_count(9) + 2; }
unsigned page_new(void) { return emit_count(27) + 1; }
static __attribute__((always_inline)) inline unsigned bridge(void) {
#else
unsigned page_main(void) { return emit_count(4) + 1; }
unsigned page_east(void) { return emit_count(9) + 2; }
unsigned page_old(void) { return emit_count(81) + 1; }
unsigned page_west(void) { return emit_count(9) + 2; }
static __attribute__((noinline)) unsigned bridge(void) {
#endif
    return emit_count(31) + 7;
}
unsigned page_wrap(void) { return bridge() + 1; }

int blink_abi_version(void) { return 1; }
static unsigned char arena[65536];
int blink_alloc(int size) { (void)size; return (int)arena; }
long long blink_decide(int ptr, int len) {
    (void)ptr; (void)len;
    volatile int x = 0;
    for (;;) { x++; }
    return 0;
}

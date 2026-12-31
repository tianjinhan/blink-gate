int blink_abi_version(void) { return 99; }
static unsigned char arena[65536];
int blink_alloc(int size) { (void)size; return (int)arena; }
long long blink_decide(int ptr, int len) { (void)ptr; (void)len; return 0; }

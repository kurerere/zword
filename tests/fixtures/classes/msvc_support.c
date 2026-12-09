// What the MSVC ABI's RTTI and floating point refer to, for a freestanding link.
int _fltused = 0;
// The vtable of std::type_info that every type descriptor points to.
__attribute__((used)) const void *zw_type_info_vtable[2] __asm__("??_7type_info@@6B@") = {0, 0};
void *memset(void *d, int c, __SIZE_TYPE__ n) {
    unsigned char *p = d;
    while (n--) *p++ = (unsigned char)c;
    return d;
}

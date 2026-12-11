/* stubs_mac: the C++ runtime pieces eh.cpp needs on macOS, so that it links
 * without libc++abi (for build.sh). Nothing here runs. */
static char buffer[64];
void *__cxa_allocate_exception(unsigned long n) { (void)n; return buffer; }
void __cxa_throw(void *e, void *t, void (*d)(void *)) { (void)e; (void)t; (void)d; for (;;) {} }
void *__cxa_begin_catch(void *e) { return e; }
void __cxa_end_catch(void) {}
void _Unwind_Resume(void *e) { (void)e; for (;;) {} }
int __gxx_personality_v0(void) { return 0; }
void _ZSt9terminatev(void) { for (;;) {} }
void _ZdlPv(void *p) { (void)p; }
void _ZdlPvm(void *p, unsigned long n) { (void)p; (void)n; }
void *_ZTVN10__cxxabiv117__class_type_infoE[4];
void *_ZTVN10__cxxabiv120__si_class_type_infoE[4];
const void *_ZTIi[2];

/* What a static libstdc++ would define, for a test binary: the type_info
   classes' vtables (RTTI points at them), operator new and delete. */
void *_ZTVN10__cxxabiv117__class_type_infoE[11];
void *_ZTVN10__cxxabiv120__si_class_type_infoE[11];
void *_ZTVN10__cxxabiv121__vmi_class_type_infoE[11];
static char heap[4096]; static unsigned used;
void *_Znwj(unsigned n) { void *p = heap + used; used += (n + 7) & ~7u; return p; }
void _ZdlPv(void *p) { (void)p; }
void _ZdlPvj(void *p, unsigned n) { (void)p; (void)n; }
void __cxa_pure_virtual(void) { for (;;) {} }

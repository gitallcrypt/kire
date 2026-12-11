// stubs: what eh.cpp needs from the C++ runtime on Windows and cannot
// import from a DLL (for build.sh).
extern "C" {
void *rtti_dummy_vftable[2] = {nullptr, nullptr};
int _fltused = 0;
void __std_terminate() {}
}
void operator delete(void *, unsigned long long) noexcept {}
void operator delete(void *) noexcept {}
#pragma comment(linker, "/alternatename:??_7type_info@@6B@=rtti_dummy_vftable")

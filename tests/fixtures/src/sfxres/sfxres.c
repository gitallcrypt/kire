/* A self-extractor that keeps its payload in a resource (RCDATA
   "PAYLOAD"): { uint32_t size; LZ77 bytes as sfx.c's }, written beside
   itself as helper.dll. No C library. */
#include <stdint.h>

typedef void *HANDLE;
__declspec(dllimport) uint32_t __stdcall GetModuleFileNameA(void *, char *, uint32_t);
__declspec(dllimport) HANDLE __stdcall CreateFileA(const char *, uint32_t, uint32_t, void *, uint32_t, uint32_t, HANDLE);
__declspec(dllimport) int __stdcall WriteFile(HANDLE, const void *, uint32_t, uint32_t *, void *);
__declspec(dllimport) int __stdcall CloseHandle(HANDLE);
__declspec(dllimport) void *__stdcall VirtualAlloc(void *, uintptr_t, uint32_t, uint32_t);
__declspec(dllimport) void __stdcall ExitProcess(uint32_t);
__declspec(dllimport) HANDLE __stdcall FindResourceA(void *, const char *, const char *);
__declspec(dllimport) HANDLE __stdcall LoadResource(void *, HANDLE);
__declspec(dllimport) void *__stdcall LockResource(HANDLE);
__declspec(dllimport) uint32_t __stdcall SizeofResource(void *, HANDLE);
__declspec(dllimport) int __stdcall MessageBoxA(void *, const char *, const char *, unsigned);

static uint32_t unpack(const uint8_t *in, uint32_t n, uint8_t *out)
{
    uint32_t i = 0, o = 0;
    while (i < n) {
        uint8_t flags = in[i++];
        for (int b = 0; b < 8 && i < n; b++) {
            if (flags & (1 << b)) {
                uint32_t back = in[i] | ((in[i + 1] & 0x0f) << 8);
                uint32_t len = (in[i + 1] >> 4) + 3;
                i += 2;
                while (len--) {
                    out[o] = out[o - back];
                    o++;
                }
            } else {
                out[o++] = in[i++];
            }
        }
    }
    return o;
}

void __stdcall entry(void)
{
    char path[260];
    uint32_t got;
    HANDLE r = FindResourceA(0, "PAYLOAD", (const char *)10);
    if (!r) {
        MessageBoxA(0, "The setup is damaged", "Setup", 0x10);
        ExitProcess(1);
    }
    const uint8_t *data = LockResource(LoadResource(0, r));
    uint32_t n = SizeofResource(0, r);
    uint32_t size = *(const uint32_t *)data;
    uint8_t *bytes = VirtualAlloc(0, size + 32, 0x3000, 4);
    if (unpack(data + 4, n - 4, bytes) != size)
        ExitProcess(2);
    uint32_t len = GetModuleFileNameA(0, path, sizeof path);
    while (len && path[len - 1] != '\\')
        len--;
    const char *name = "helper.dll";
    for (int i = 0; name[i]; i++)
        path[len++] = name[i];
    path[len] = 0;
    HANDLE w = CreateFileA(path, 0x40000000, 0, 0, 2, 0x80, 0);
    WriteFile(w, bytes, size, &got, 0);
    CloseHandle(w);
    ExitProcess(0);
}

/* A self-extracting program of its own making: files packed after its
   end (pack.py), which it reads from its own file and writes beside
   itself, then says so. The archive, at the end of the file:
     entries, each { char name[24]; uint32_t offset, size, packed; }
     { uint32_t count; char magic[4] = "RSFX"; }
   Each file's bytes are LZ77-packed: a flags byte, then for each of its
   eight bits (low first) a literal byte (0) or a match (1): two bytes,
   12 bits back (1-4095) and 4 bits length (3-18). No C library. */
#include <stdint.h>

typedef void *HANDLE;
__declspec(dllimport) uint32_t __stdcall GetModuleFileNameA(void *, char *, uint32_t);
__declspec(dllimport) HANDLE __stdcall CreateFileA(const char *, uint32_t, uint32_t, void *, uint32_t, uint32_t, HANDLE);
__declspec(dllimport) int __stdcall ReadFile(HANDLE, void *, uint32_t, uint32_t *, void *);
__declspec(dllimport) int __stdcall WriteFile(HANDLE, const void *, uint32_t, uint32_t *, void *);
__declspec(dllimport) uint32_t __stdcall SetFilePointer(HANDLE, int32_t, int32_t *, uint32_t);
__declspec(dllimport) uint32_t __stdcall GetFileSize(HANDLE, uint32_t *);
__declspec(dllimport) int __stdcall CloseHandle(HANDLE);
__declspec(dllimport) void *__stdcall VirtualAlloc(void *, uintptr_t, uint32_t, uint32_t);
__declspec(dllimport) void __stdcall ExitProcess(uint32_t);
__declspec(dllimport) int __stdcall MessageBoxA(void *, const char *, const char *, unsigned);

struct entry {
    char name[24];
    uint32_t offset, size, packed;
};
struct trailer {
    uint32_t count;
    char magic[4];
};

static void fail(const char *why)
{
    MessageBoxA(0, why, "Setup", 0x10);
    ExitProcess(1);
}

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
    char path[260], out[300];
    uint32_t got;
    struct trailer t;
    struct entry e[8];
    GetModuleFileNameA(0, path, sizeof path);
    HANDLE f = CreateFileA(path, 0x80000000, 1, 0, 3, 0, 0);
    if (f == (HANDLE)-1)
        fail("Cannot open the setup file");
    uint32_t size = GetFileSize(f, 0);
    SetFilePointer(f, (int32_t)(size - sizeof t), 0, 0);
    ReadFile(f, &t, sizeof t, &got, 0);
    if (t.magic[0] != 'R' || t.magic[1] != 'S' || t.magic[2] != 'F' || t.magic[3] != 'X' || t.count > 8)
        fail("The setup file is damaged");
    SetFilePointer(f, (int32_t)(size - sizeof t - t.count * sizeof e[0]), 0, 0);
    ReadFile(f, e, t.count * sizeof e[0], &got, 0);
    // The folder the program is in.
    int dir = 0;
    for (int i = 0; path[i]; i++)
        if (path[i] == '\\')
            dir = i + 1;
    for (uint32_t k = 0; k < t.count; k++) {
        uint8_t *packed = VirtualAlloc(0, e[k].packed, 0x3000, 4);
        uint8_t *bytes = VirtualAlloc(0, e[k].size + 32, 0x3000, 4);
        SetFilePointer(f, (int32_t)e[k].offset, 0, 0);
        ReadFile(f, packed, e[k].packed, &got, 0);
        if (unpack(packed, e[k].packed, bytes) != e[k].size)
            fail("A file in the setup is damaged");
        int n = 0;
        for (; n < dir; n++)
            out[n] = path[n];
        for (int i = 0; e[k].name[i] && i < 24; i++)
            out[n++] = e[k].name[i];
        out[n] = 0;
        HANDLE w = CreateFileA(out, 0x40000000, 0, 0, 2, 0x80, 0);
        if (w == (HANDLE)-1)
            fail("Cannot write a file");
        WriteFile(w, bytes, e[k].size, &got, 0);
        CloseHandle(w);
    }
    CloseHandle(f);
    MessageBoxA(0, "The files are in place.", "Setup", 0x40);
    ExitProcess(0);
}

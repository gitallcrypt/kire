typedef unsigned short wchar_t;
__declspec(dllimport) void __stdcall ExitProcess(unsigned int);
__declspec(dllimport) int __stdcall MessageBoxW(void*, const wchar_t*, const wchar_t*, unsigned int);
const char *ascii_msg = "plain ascii string in .rdata";
const char *utf8_msg = u8"UTF-8: héllo wörld ✓";
static const wchar_t *wide_msg = L"wide string for MessageBoxW";
void mainCRTStartup(void) { MessageBoxW(0, wide_msg, L"Caption text", 0); ExitProcess(utf8_msg[0] + ascii_msg[1]); }

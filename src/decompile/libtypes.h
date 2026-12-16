// Types of the C library, POSIX and Windows, for the decompiler: what the
// library prototypes (protos.txt) point at, laid out for the binary's ABI.
// Sections apply to some targets only (`//@ NAME`): all, unix (Linux and
// macOS), linux, linux-x86_64, linux-aarch64, windows, windows-64,
// windows-32. Debug information and the project's declarations win over
// these.

//@ all
struct timeval { long tv_sec; long tv_usec; };
struct timespec { long tv_sec; long tv_nsec; };
struct in_addr { unsigned int s_addr; };
struct sockaddr { unsigned short sa_family; char sa_data[14]; };
struct sockaddr_in {
    unsigned short sin_family;
    unsigned short sin_port;
    struct in_addr sin_addr;
    unsigned char sin_zero[8];
};
struct in6_addr { unsigned char s6_addr[16]; };
struct sockaddr_in6 {
    unsigned short sin6_family;
    unsigned short sin6_port;
    unsigned int sin6_flowinfo;
    struct in6_addr sin6_addr;
    unsigned int sin6_scope_id;
};

//@ unix
struct timezone { int tz_minuteswest; int tz_dsttime; };
struct tm {
    int tm_sec; int tm_min; int tm_hour; int tm_mday; int tm_mon; int tm_year;
    int tm_wday; int tm_yday; int tm_isdst; long tm_gmtoff; const char *tm_zone;
};
struct iovec { void *iov_base; unsigned long iov_len; };
struct pollfd { int fd; short events; short revents; };
struct group { char *gr_name; char *gr_passwd; unsigned int gr_gid; char **gr_mem; };
struct rlimit { unsigned long rlim_cur; unsigned long rlim_max; };
struct winsize {
    unsigned short ws_row; unsigned short ws_col;
    unsigned short ws_xpixel; unsigned short ws_ypixel;
};
struct option { const char *name; int has_arg; int *flag; int val; };
struct hostent {
    char *h_name; char **h_aliases; int h_addrtype; int h_length; char **h_addr_list;
};

//@ unix-glibc
struct sockaddr_un { unsigned short sun_family; char sun_path[108]; };
struct passwd {
    char *pw_name; char *pw_passwd; unsigned int pw_uid; unsigned int pw_gid;
    char *pw_gecos; char *pw_dir; char *pw_shell;
};

//@ linux
struct addrinfo {
    int ai_flags; int ai_family; int ai_socktype; int ai_protocol;
    unsigned int ai_addrlen; struct sockaddr *ai_addr; char *ai_canonname;
    struct addrinfo *ai_next;
};
struct msghdr {
    void *msg_name; unsigned int msg_namelen; struct iovec *msg_iov;
    unsigned long msg_iovlen; void *msg_control; unsigned long msg_controllen;
    int msg_flags;
};
struct dirent {
    unsigned long d_ino; long d_off; unsigned short d_reclen;
    unsigned char d_type; char d_name[256];
};
struct utsname {
    char sysname[65]; char nodename[65]; char release[65];
    char version[65]; char machine[65]; char domainname[65];
};
struct sigaction {
    void (*sa_handler)(int);
    unsigned char sa_mask[128];
    int sa_flags;
    void (*sa_restorer)(void);
};

//@ linux-x86_64
struct stat {
    unsigned long st_dev; unsigned long st_ino; unsigned long st_nlink;
    unsigned int st_mode; unsigned int st_uid; unsigned int st_gid; int __pad0;
    unsigned long st_rdev; long st_size; long st_blksize; long st_blocks;
    struct timespec st_atim; struct timespec st_mtim; struct timespec st_ctim;
    long __unused[3];
};

//@ linux-aarch64
struct stat {
    unsigned long st_dev; unsigned long st_ino; unsigned int st_mode;
    unsigned int st_nlink; unsigned int st_uid; unsigned int st_gid;
    unsigned long st_rdev; unsigned long __pad1; long st_size; int st_blksize;
    int __pad2; long st_blocks;
    struct timespec st_atim; struct timespec st_mtim; struct timespec st_ctim;
    int __unused[2];
};

//@ freebsd
struct sockaddr_un { unsigned char sun_len; unsigned char sun_family; char sun_path[104]; };
struct passwd {
    char *pw_name; char *pw_passwd; unsigned int pw_uid; unsigned int pw_gid;
    long pw_change; char *pw_class; char *pw_gecos; char *pw_dir; char *pw_shell;
    long pw_expire; int pw_fields;
};
struct addrinfo {
    int ai_flags; int ai_family; int ai_socktype; int ai_protocol;
    unsigned int ai_addrlen; char *ai_canonname; struct sockaddr *ai_addr;
    struct addrinfo *ai_next;
};
struct msghdr {
    void *msg_name; unsigned int msg_namelen; struct iovec *msg_iov;
    int msg_iovlen; void *msg_control; unsigned int msg_controllen;
    int msg_flags;
};
struct dirent {
    unsigned long d_fileno; long d_off; unsigned short d_reclen;
    unsigned char d_type; unsigned char d_pad0; unsigned short d_namlen;
    unsigned short d_pad1; char d_name[256];
};
struct utsname {
    char sysname[256]; char nodename[256]; char release[256];
    char version[256]; char machine[256];
};
struct sigaction {
    void (*sa_handler)(int);
    int sa_flags;
    unsigned int sa_mask[4];
};

//@ freebsd-64
struct stat {
    unsigned long st_dev; unsigned long st_ino; unsigned long st_nlink;
    unsigned short st_mode; short st_bsdflags; unsigned int st_uid;
    unsigned int st_gid; int st_padding1; unsigned long st_rdev;
    struct timespec st_atim; struct timespec st_mtim; struct timespec st_ctim;
    struct timespec st_birthtim;
    long st_size; long st_blocks; int st_blksize; unsigned int st_flags;
    unsigned long st_gen; unsigned long st_filerev; unsigned long st_spare[9];
};

//@ windows
typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned short USHORT;
typedef unsigned short WCHAR;
typedef unsigned long DWORD;
typedef unsigned long ULONG;
typedef long LONG;
typedef int BOOL;
typedef unsigned int UINT;
typedef void *PVOID;
typedef void *LPVOID;
typedef void *HANDLE;
typedef void *HMODULE;
typedef void *HINSTANCE;
typedef void *HWND;
typedef void *HICON;
typedef void *HCURSOR;
typedef void *HBRUSH;
typedef char *LPSTR;
typedef const char *LPCSTR;
typedef WCHAR *LPWSTR;
typedef WCHAR *PWSTR;
typedef const WCHAR *LPCWSTR;

typedef struct _SECURITY_ATTRIBUTES {
    DWORD nLength; LPVOID lpSecurityDescriptor; BOOL bInheritHandle;
} SECURITY_ATTRIBUTES;
typedef struct _STARTUPINFOA {
    DWORD cb; LPSTR lpReserved; LPSTR lpDesktop; LPSTR lpTitle;
    DWORD dwX; DWORD dwY; DWORD dwXSize; DWORD dwYSize;
    DWORD dwXCountChars; DWORD dwYCountChars; DWORD dwFillAttribute;
    DWORD dwFlags; WORD wShowWindow; WORD cbReserved2; BYTE *lpReserved2;
    HANDLE hStdInput; HANDLE hStdOutput; HANDLE hStdError;
} STARTUPINFOA;
typedef struct _STARTUPINFOW {
    DWORD cb; LPWSTR lpReserved; LPWSTR lpDesktop; LPWSTR lpTitle;
    DWORD dwX; DWORD dwY; DWORD dwXSize; DWORD dwYSize;
    DWORD dwXCountChars; DWORD dwYCountChars; DWORD dwFillAttribute;
    DWORD dwFlags; WORD wShowWindow; WORD cbReserved2; BYTE *lpReserved2;
    HANDLE hStdInput; HANDLE hStdOutput; HANDLE hStdError;
} STARTUPINFOW;
typedef struct _PROCESS_INFORMATION {
    HANDLE hProcess; HANDLE hThread; DWORD dwProcessId; DWORD dwThreadId;
} PROCESS_INFORMATION;
typedef struct _FILETIME { DWORD dwLowDateTime; DWORD dwHighDateTime; } FILETIME;
typedef struct _SYSTEMTIME {
    WORD wYear; WORD wMonth; WORD wDayOfWeek; WORD wDay;
    WORD wHour; WORD wMinute; WORD wSecond; WORD wMilliseconds;
} SYSTEMTIME;
typedef struct _WIN32_FIND_DATAA {
    DWORD dwFileAttributes; FILETIME ftCreationTime; FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime; DWORD nFileSizeHigh; DWORD nFileSizeLow;
    DWORD dwReserved0; DWORD dwReserved1; char cFileName[260];
    char cAlternateFileName[14];
} WIN32_FIND_DATAA;
typedef struct _WIN32_FIND_DATAW {
    DWORD dwFileAttributes; FILETIME ftCreationTime; FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime; DWORD nFileSizeHigh; DWORD nFileSizeLow;
    DWORD dwReserved0; DWORD dwReserved1; WCHAR cFileName[260];
    WCHAR cAlternateFileName[14];
} WIN32_FIND_DATAW;
typedef struct _OSVERSIONINFOA {
    DWORD dwOSVersionInfoSize; DWORD dwMajorVersion; DWORD dwMinorVersion;
    DWORD dwBuildNumber; DWORD dwPlatformId; char szCSDVersion[128];
} OSVERSIONINFOA;
typedef struct _OSVERSIONINFOW {
    DWORD dwOSVersionInfoSize; DWORD dwMajorVersion; DWORD dwMinorVersion;
    DWORD dwBuildNumber; DWORD dwPlatformId; WCHAR szCSDVersion[128];
} OSVERSIONINFOW;
typedef struct tagPOINT { LONG x; LONG y; } POINT;
typedef struct tagRECT { LONG left; LONG top; LONG right; LONG bottom; } RECT;
typedef struct tagPAINTSTRUCT {
    HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore; BOOL fIncUpdate; BYTE rgbReserved[32];
} PAINTSTRUCT;
typedef struct _GUID { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } GUID;
typedef struct _LIST_ENTRY { struct _LIST_ENTRY *Flink; struct _LIST_ENTRY *Blink; } LIST_ENTRY;
typedef struct _UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } UNICODE_STRING;
typedef struct _CRITICAL_SECTION {
    PVOID DebugInfo; LONG LockCount; LONG RecursionCount; HANDLE OwningThread;
    HANDLE LockSemaphore; ULONG_PTR SpinCount;
} CRITICAL_SECTION;
typedef struct _OVERLAPPED {
    ULONG_PTR Internal; ULONG_PTR InternalHigh; DWORD Offset; DWORD OffsetHigh;
    HANDLE hEvent;
} OVERLAPPED;
typedef struct _MEMORY_BASIC_INFORMATION {
    PVOID BaseAddress; PVOID AllocationBase; DWORD AllocationProtect;
    SIZE_T RegionSize; DWORD State; DWORD Protect; DWORD Type;
} MEMORY_BASIC_INFORMATION;
typedef struct _SYSTEM_INFO {
    WORD wProcessorArchitecture; WORD wReserved; DWORD dwPageSize;
    LPVOID lpMinimumApplicationAddress; LPVOID lpMaximumApplicationAddress;
    ULONG_PTR dwActiveProcessorMask; DWORD dwNumberOfProcessors;
    DWORD dwProcessorType; DWORD dwAllocationGranularity;
    WORD wProcessorLevel; WORD wProcessorRevision;
} SYSTEM_INFO;
typedef struct tagPROCESSENTRY32 {
    DWORD dwSize; DWORD cntUsage; DWORD th32ProcessID; ULONG_PTR th32DefaultHeapID;
    DWORD th32ModuleID; DWORD cntThreads; DWORD th32ParentProcessID;
    LONG pcPriClassBase; DWORD dwFlags; char szExeFile[260];
} PROCESSENTRY32;
typedef struct tagPROCESSENTRY32W {
    DWORD dwSize; DWORD cntUsage; DWORD th32ProcessID; ULONG_PTR th32DefaultHeapID;
    DWORD th32ModuleID; DWORD cntThreads; DWORD th32ParentProcessID;
    LONG pcPriClassBase; DWORD dwFlags; WCHAR szExeFile[260];
} PROCESSENTRY32W;
typedef struct tagMODULEENTRY32 {
    DWORD dwSize; DWORD th32ModuleID; DWORD th32ProcessID; DWORD GlblcntUsage;
    DWORD ProccntUsage; BYTE *modBaseAddr; DWORD modBaseSize; HMODULE hModule;
    char szModule[256]; char szExePath[260];
} MODULEENTRY32;
typedef struct tagMODULEENTRY32W {
    DWORD dwSize; DWORD th32ModuleID; DWORD th32ProcessID; DWORD GlblcntUsage;
    DWORD ProccntUsage; BYTE *modBaseAddr; DWORD modBaseSize; HMODULE hModule;
    WCHAR szModule[256]; WCHAR szExePath[260];
} MODULEENTRY32W;
typedef struct tagMSG {
    HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; POINT pt;
} MSG;
typedef struct tagWNDCLASSA {
    UINT style; LRESULT (*lpfnWndProc)(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);
    int cbClsExtra; int cbWndExtra; HINSTANCE hInstance; HICON hIcon;
    HCURSOR hCursor; HBRUSH hbrBackground; LPCSTR lpszMenuName; LPCSTR lpszClassName;
} WNDCLASSA;
typedef struct tagWNDCLASSW {
    UINT style; LRESULT (*lpfnWndProc)(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);
    int cbClsExtra; int cbWndExtra; HINSTANCE hInstance; HICON hIcon;
    HCURSOR hCursor; HBRUSH hbrBackground; LPCWSTR lpszMenuName; LPCWSTR lpszClassName;
} WNDCLASSW;
typedef struct tagWNDCLASSEXA {
    UINT cbSize; UINT style; LRESULT (*lpfnWndProc)(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);
    int cbClsExtra; int cbWndExtra; HINSTANCE hInstance; HICON hIcon;
    HCURSOR hCursor; HBRUSH hbrBackground; LPCSTR lpszMenuName; LPCSTR lpszClassName;
    HICON hIconSm;
} WNDCLASSEXA;
typedef struct tagWNDCLASSEXW {
    UINT cbSize; UINT style; LRESULT (*lpfnWndProc)(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);
    int cbClsExtra; int cbWndExtra; HINSTANCE hInstance; HICON hIcon;
    HCURSOR hCursor; HBRUSH hbrBackground; LPCWSTR lpszMenuName; LPCWSTR lpszClassName;
    HICON hIconSm;
} WNDCLASSEXW;
struct addrinfo {
    int ai_flags; int ai_family; int ai_socktype; int ai_protocol;
    SIZE_T ai_addrlen; char *ai_canonname; struct sockaddr *ai_addr;
    struct addrinfo *ai_next;
};
struct hostent {
    char *h_name; char **h_aliases; short h_addrtype; short h_length; char **h_addr_list;
};
struct tm {
    int tm_sec; int tm_min; int tm_hour; int tm_mday; int tm_mon; int tm_year;
    int tm_wday; int tm_yday; int tm_isdst;
};

// The PE format, for code that reads modules in memory.
typedef struct _IMAGE_DOS_HEADER {
    WORD e_magic; WORD e_cblp; WORD e_cp; WORD e_crlc; WORD e_cparhdr;
    WORD e_minalloc; WORD e_maxalloc; WORD e_ss; WORD e_sp; WORD e_csum;
    WORD e_ip; WORD e_cs; WORD e_lfarlc; WORD e_ovno; WORD e_res[4];
    WORD e_oemid; WORD e_oeminfo; WORD e_res2[10]; LONG e_lfanew;
} IMAGE_DOS_HEADER;
typedef struct _IMAGE_FILE_HEADER {
    WORD Machine; WORD NumberOfSections; DWORD TimeDateStamp;
    DWORD PointerToSymbolTable; DWORD NumberOfSymbols;
    WORD SizeOfOptionalHeader; WORD Characteristics;
} IMAGE_FILE_HEADER;
typedef struct _IMAGE_DATA_DIRECTORY { DWORD VirtualAddress; DWORD Size; } IMAGE_DATA_DIRECTORY;
typedef struct _IMAGE_OPTIONAL_HEADER64 {
    WORD Magic; BYTE MajorLinkerVersion; BYTE MinorLinkerVersion; DWORD SizeOfCode;
    DWORD SizeOfInitializedData; DWORD SizeOfUninitializedData;
    DWORD AddressOfEntryPoint; DWORD BaseOfCode; unsigned long long ImageBase;
    DWORD SectionAlignment; DWORD FileAlignment; WORD MajorOperatingSystemVersion;
    WORD MinorOperatingSystemVersion; WORD MajorImageVersion; WORD MinorImageVersion;
    WORD MajorSubsystemVersion; WORD MinorSubsystemVersion; DWORD Win32VersionValue;
    DWORD SizeOfImage; DWORD SizeOfHeaders; DWORD CheckSum; WORD Subsystem;
    WORD DllCharacteristics; unsigned long long SizeOfStackReserve;
    unsigned long long SizeOfStackCommit; unsigned long long SizeOfHeapReserve;
    unsigned long long SizeOfHeapCommit; DWORD LoaderFlags; DWORD NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER64;
typedef struct _IMAGE_OPTIONAL_HEADER32 {
    WORD Magic; BYTE MajorLinkerVersion; BYTE MinorLinkerVersion; DWORD SizeOfCode;
    DWORD SizeOfInitializedData; DWORD SizeOfUninitializedData;
    DWORD AddressOfEntryPoint; DWORD BaseOfCode; DWORD BaseOfData; DWORD ImageBase;
    DWORD SectionAlignment; DWORD FileAlignment; WORD MajorOperatingSystemVersion;
    WORD MinorOperatingSystemVersion; WORD MajorImageVersion; WORD MinorImageVersion;
    WORD MajorSubsystemVersion; WORD MinorSubsystemVersion; DWORD Win32VersionValue;
    DWORD SizeOfImage; DWORD SizeOfHeaders; DWORD CheckSum; WORD Subsystem;
    WORD DllCharacteristics; DWORD SizeOfStackReserve; DWORD SizeOfStackCommit;
    DWORD SizeOfHeapReserve; DWORD SizeOfHeapCommit; DWORD LoaderFlags;
    DWORD NumberOfRvaAndSizes; IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER32;
typedef struct _IMAGE_NT_HEADERS64 {
    DWORD Signature; IMAGE_FILE_HEADER FileHeader; IMAGE_OPTIONAL_HEADER64 OptionalHeader;
} IMAGE_NT_HEADERS64;
typedef struct _IMAGE_NT_HEADERS32 {
    DWORD Signature; IMAGE_FILE_HEADER FileHeader; IMAGE_OPTIONAL_HEADER32 OptionalHeader;
} IMAGE_NT_HEADERS32;
typedef struct _IMAGE_SECTION_HEADER {
    BYTE Name[8]; DWORD VirtualSize; DWORD VirtualAddress; DWORD SizeOfRawData;
    DWORD PointerToRawData; DWORD PointerToRelocations; DWORD PointerToLinenumbers;
    WORD NumberOfRelocations; WORD NumberOfLinenumbers; DWORD Characteristics;
} IMAGE_SECTION_HEADER;
typedef struct _IMAGE_EXPORT_DIRECTORY {
    DWORD Characteristics; DWORD TimeDateStamp; WORD MajorVersion; WORD MinorVersion;
    DWORD Name; DWORD Base; DWORD NumberOfFunctions; DWORD NumberOfNames;
    DWORD AddressOfFunctions; DWORD AddressOfNames; DWORD AddressOfNameOrdinals;
} IMAGE_EXPORT_DIRECTORY;
typedef struct _IMAGE_IMPORT_DESCRIPTOR {
    DWORD OriginalFirstThunk; DWORD TimeDateStamp; DWORD ForwarderChain;
    DWORD Name; DWORD FirstThunk;
} IMAGE_IMPORT_DESCRIPTOR;

//@ windows-64
typedef struct WSAData {
    WORD wVersion; WORD wHighVersion; unsigned short iMaxSockets;
    unsigned short iMaxUdpDg; char *lpVendorInfo; char szDescription[257];
    char szSystemStatus[129];
} WSADATA;

//@ windows-32
typedef struct WSAData {
    WORD wVersion; WORD wHighVersion; char szDescription[257];
    char szSystemStatus[129]; unsigned short iMaxSockets;
    unsigned short iMaxUdpDg; char *lpVendorInfo;
} WSADATA;

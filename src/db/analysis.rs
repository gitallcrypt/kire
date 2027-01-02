//! Project-wide analysis run after linking:
//!
//! - **Signatures:** functions without a name get the name of a function
//!   elsewhere in the project (an object, a static library, a binary with
//!   symbols) that has the same code (see `sigs`).
//! - **Behaviour tags:** what a function does, from the APIs it calls:
//!   `network`, `file-write`, `process-create`, ... Calls to imports (and
//!   functions named like an API in statically linked code) give a function
//!   its direct tags; its callers get them too, through local calls and
//!   through imports resolved to functions in other binaries.
//! - **Decompiler analysis:** `analyze_stored` reruns the whole-program
//!   analysis (`decompile::analyze_binary`) for a binary already in the
//!   project (`db analyze`).

use crate::hmap::{HashMap, HashSet};
use std::collections::VecDeque;

use rusqlite::{Transaction, params};

/// What APIs say about the code that calls them. A pattern is an exact
/// name, or a prefix ending in `*`. Names are compared without leading
/// underscores, symbol versions (`@GLIBC_2.2.5`) and the `A`/`W` suffix of
/// Windows functions.
pub const RULES: &[(&str, &[&str])] = &[
    (
        "network",
        &[
            "socket",
            "connect",
            "send",
            "sendto",
            "sendmsg",
            "recv",
            "recvfrom",
            "recvmsg",
            "WSAStartup",
            "WSASocket",
            "WSAConnect",
            "WSASend",
            "WSARecv",
            "WSAIoctl",
            "closesocket",
            "ioctlsocket",
            "setsockopt",
            "getsockopt",
            "getpeername",
            "inet_addr",
            "inet_pton",
            "inet_ntop",
            "inet_ntoa",
            "htons",
            "ntohs",
            "WSAEventSelect",
            "socketpair",
            "net.Dial*",
            "net.(*Dialer).Dial*",
        ],
    ),
    (
        "network-server",
        &[
            "bind",
            "listen",
            "accept",
            "accept4",
            "AcceptEx",
            "WSAAccept",
            "net.Listen*",
            "net/http.ListenAndServe*",
            "net/http.(*Server).Serve*",
        ],
    ),
    (
        "dns",
        &[
            "getaddrinfo",
            "GetAddrInfo",
            "GetAddrInfoEx",
            "gethostbyname",
            "gethostbyname2",
            "gethostbyaddr",
            "getnameinfo",
            "res_query",
            "res_search",
            "DnsQuery*",
            "DnsQuery_",
        ],
    ),
    (
        "http",
        &[
            "WinHttp*",
            "InternetOpen*",
            "InternetConnect",
            "InternetReadFile",
            "InternetOpenUrl",
            "HttpOpenRequest",
            "HttpSendRequest*",
            "HttpQueryInfo",
            "URLDownloadToFile",
            "URLOpenStream",
            "curl_easy_*",
            "curl_multi_*",
            "net/http.(*Client).*",
            "net/http.Get",
            "net/http.Post*",
            "net/http.(*Transport).*",
            "net/http.NewRequest*",
        ],
    ),
    (
        "tls",
        &[
            "crypto/tls.*",
            "SSL_*",
            "TLS_*",
            "OPENSSL_init_ssl",
            "AcquireCredentialsHandle",
            "InitializeSecurityContext",
            "EncryptMessage",
            "DecryptMessage",
            "gnutls_*",
            "mbedtls_ssl_*",
        ],
    ),
    (
        "file-read",
        &[
            "open",
            "open64",
            "openat",
            "openat64",
            "fopen",
            "fopen64",
            "fread",
            "read",
            "pread",
            "pread64",
            "fgets",
            "getline",
            "getdelim",
            "fgetc",
            "fscanf",
            "CreateFile",
            "CreateFile2",
            "OpenFile",
            "ReadFile",
            "ReadFileEx",
            "_wfopen",
            "NtReadFile",
            "NtCreateFile",
            "os.Open",
            "os.OpenFile",
            "os.ReadFile",
            "os.(*File).Read",
            "io/ioutil.ReadFile",
        ],
    ),
    (
        "file-write",
        &[
            "fwrite",
            "write",
            "pwrite",
            "pwrite64",
            "fputs",
            "fputc",
            "fprintf",
            "vfprintf",
            "WriteFile",
            "WriteFileEx",
            "creat",
            "creat64",
            "ftruncate",
            "truncate",
            "NtWriteFile",
            "SetEndOfFile",
            "CopyFile*",
            "MoveFile*",
            "rename",
            "renameat",
            "link",
            "symlink",
            "mkdir",
            "CreateDirectory*",
            "chmod",
            "fchmod",
            "chown",
            "SetFileAttributes",
            "os.Create",
            "os.WriteFile",
            "os.(*File).Write",
            "os.Mkdir*",
            "os.Rename",
            "os.Chmod",
        ],
    ),
    (
        "file-delete",
        &[
            "unlink",
            "unlinkat",
            "remove",
            "rmdir",
            "DeleteFile",
            "RemoveDirectory",
            "SHFileOperation",
            "os.Remove",
            "os.RemoveAll",
        ],
    ),
    (
        "file-enumerate",
        &[
            "opendir",
            "fdopendir",
            "readdir",
            "readdir64",
            "scandir",
            "glob",
            "nftw",
            "ftw",
            "fts_open",
            "FindFirstFile*",
            "FindNextFile",
            "GetLogicalDrives",
            "GetLogicalDriveStrings",
        ],
    ),
    (
        "registry-read",
        &[
            "RegOpenKey*",
            "RegQueryValue*",
            "RegEnumKey*",
            "RegEnumValue",
            "RegGetValue",
            "RegQueryInfoKey",
        ],
    ),
    (
        "registry-write",
        &[
            "RegSetValue*",
            "RegCreateKey*",
            "RegDeleteKey*",
            "RegDeleteValue",
            "RegSetKeyValue",
            "RegDeleteTree",
        ],
    ),
    (
        "process-create",
        &[
            "CreateProcess*",
            "CreateProcessAsUser",
            "fork",
            "vfork",
            "clone",
            "clone3",
            "posix_spawn",
            "posix_spawnp",
            "execve",
            "execv",
            "execvp",
            "execl",
            "execlp",
            "execle",
            "execvpe",
            "fexecve",
            "os/exec.(*Cmd).Start",
            "os.StartProcess",
            "syscall.Exec",
            "syscall.ForkExec",
        ],
    ),
    (
        "shell",
        &["system", "popen", "ShellExecute*", "WinExec", "wordexp"],
    ),
    (
        "process-inject",
        &[
            "WriteProcessMemory",
            "CreateRemoteThread*",
            "VirtualAllocEx",
            "NtWriteVirtualMemory",
            "QueueUserAPC",
            "SetThreadContext",
            "NtCreateThreadEx",
            "RtlCreateUserThread",
            "ptrace",
            "process_vm_writev",
            "NtMapViewOfSection",
        ],
    ),
    (
        "process-enumerate",
        &[
            "CreateToolhelp32Snapshot",
            "Process32First*",
            "Process32Next*",
            "EnumProcesses",
            "OpenProcess",
            "NtQuerySystemInformation",
            "Module32First*",
            "Module32Next*",
        ],
    ),
    (
        "process-kill",
        &["kill", "TerminateProcess", "killpg", "tgkill"],
    ),
    (
        "thread",
        &[
            "pthread_create",
            "CreateThread",
            "_beginthreadex",
            "_beginthread",
            "thrd_create",
            "CreateFiber",
        ],
    ),
    (
        "dynamic-load",
        &[
            "dlopen",
            "dlsym",
            "dlvsym",
            "LoadLibrary*",
            "GetProcAddress",
            "LdrLoadDll",
            "LdrGetProcedureAddress",
        ],
    ),
    (
        "memory-exec",
        &[
            "VirtualProtect",
            "VirtualProtectEx",
            "VirtualAlloc",
            "mprotect",
            "NtProtectVirtualMemory",
            "NtAllocateVirtualMemory",
        ],
    ),
    (
        "crypto",
        &[
            "Crypt*",
            "BCrypt*",
            "NCrypt*",
            "EVP_*",
            "AES_*",
            "SHA1",
            "SHA256",
            "SHA512",
            "SHA*_Init",
            "MD5",
            "MD5_Init",
            "RSA_*",
            "HMAC*",
            "RAND_bytes",
            "getrandom",
            "arc4random*",
            "SystemFunction036",
            "CryptGenRandom",
            "gcry_*",
            "mbedtls_*",
            "sodium_*",
            "crypto_*",
            "crypto/aes.*",
            "crypto/cipher.*",
            "crypto/rsa.*",
            "crypto/ecdsa.*",
            "crypto/ed25519.*",
            "crypto/sha256.*",
            "crypto/sha1.*",
            "crypto/md5.*",
            "crypto/hmac.*",
        ],
    ),
    (
        "compression",
        &[
            "inflate*",
            "deflate*",
            "compress",
            "compress2",
            "uncompress",
            "gz*",
            "BZ2_*",
            "lzma_*",
            "ZSTD_*",
            "LZ4_*",
            "RtlDecompressBuffer",
            "RtlCompressBuffer",
            "compress/*",
        ],
    ),
    (
        "anti-debug",
        &[
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "OutputDebugString",
            "NtSetInformationThread",
            "DebugActiveProcess",
        ],
    ),
    (
        "privileges",
        &[
            "AdjustTokenPrivileges",
            "OpenProcessToken",
            "LookupPrivilegeValue",
            "ImpersonateLoggedOnUser",
            "DuplicateToken*",
            "setuid",
            "setgid",
            "seteuid",
            "setegid",
            "setresuid",
            "setresgid",
            "capset",
            "LogonUser",
        ],
    ),
    (
        "service",
        &[
            "OpenSCManager",
            "CreateService",
            "OpenService",
            "StartService",
            "ControlService",
            "DeleteService",
            "ChangeServiceConfig*",
            "StartServiceCtrlDispatcher",
            "RegisterServiceCtrlHandler*",
            "daemon",
        ],
    ),
    (
        "input-capture",
        &[
            "SetWindowsHookEx",
            "GetAsyncKeyState",
            "GetKeyState",
            "GetKeyboardState",
            "RegisterRawInputDevices",
            "GetRawInputData",
        ],
    ),
    (
        "screen-capture",
        &[
            "BitBlt",
            "GetDC",
            "GetWindowDC",
            "CreateCompatibleBitmap",
            "PrintWindow",
            "StretchBlt",
        ],
    ),
    (
        "clipboard",
        &[
            "OpenClipboard",
            "GetClipboardData",
            "SetClipboardData",
            "EmptyClipboard",
        ],
    ),
    (
        "environment",
        &[
            "getenv",
            "secure_getenv",
            "setenv",
            "putenv",
            "unsetenv",
            "GetEnvironmentVariable",
            "SetEnvironmentVariable",
            "ExpandEnvironmentStrings",
        ],
    ),
    (
        "system-info",
        &[
            "uname",
            "sysinfo",
            "GetComputerName*",
            "GetUserName*",
            "GetVersionEx",
            "GetSystemInfo",
            "GetNativeSystemInfo",
            "RtlGetVersion",
            "gethostname",
            "getpwuid",
            "getpwnam",
            "getlogin",
        ],
    ),
    (
        "ipc",
        &[
            "pipe",
            "pipe2",
            "mkfifo",
            "CreatePipe",
            "CreateNamedPipe",
            "ConnectNamedPipe",
            "shm_open",
            "shmget",
            "shmat",
            "msgget",
            "CreateFileMapping",
            "OpenFileMapping",
            "MapViewOfFile",
            "mq_open",
        ],
    ),
    (
        "gui",
        &[
            "CreateWindowEx",
            "CreateWindow",
            "MessageBox",
            "DialogBoxParam",
            "ShowWindow",
            "RegisterClass",
            "RegisterClassEx",
            "GetMessage",
            "DispatchMessage",
            "gtk_init",
            "XOpenDisplay",
        ],
    ),
    (
        "com",
        &[
            "CoCreateInstance",
            "CoInitialize",
            "CoInitializeEx",
            "CoGetObject",
            "OleInitialize",
        ],
    ),
    // Java / Android SDK capabilities (used by Dalvik `.dex` and JVM `.class` binaries).
    (
        "crypto",
        &[
            "Cipher.*",
            "MessageDigest.*",
            "Mac.*",
            "SecretKeySpec.*",
            "SecretKeyFactory.*",
            "KeyGenerator.*",
            "KeyPairGenerator.*",
            "KeyStore.*",
            "Signature.*",
            "SecureRandom.*",
            "IvParameterSpec.*",
            "GCMParameterSpec.*",
            "PBEKeySpec.*",
        ],
    ),
    (
        "biometric",
        &[
            "BiometricPrompt.*",
            "BiometricManager.*",
            "FingerprintManager.*",
            "KeyguardManager.*",
        ],
    ),
    (
        "clipboard",
        &[
            "ClipboardManager.*",
            "ClipData.*",
        ],
    ),
    (
        "file-read",
        &[
            "FileInputStream.*",
            "FileReader.*",
            "RandomAccessFile.*",
            "ContentResolver.openInputStream",
            "ContentResolver.openFileDescriptor",
            "ContentResolver.query",
            "AssetManager.open*",
            "Files.read*",
        ],
    ),
    (
        "file-write",
        &[
            "FileOutputStream.*",
            "FileWriter.*",
            "ContentResolver.openOutputStream",
            "ContentResolver.insert",
            "ContentResolver.update",
            "Files.write*",
        ],
    ),
    (
        "file-delete",
        &[
            "File.delete",
            "ContentResolver.delete",
            "Files.delete*",
        ],
    ),
    (
        "compression",
        &[
            "GZIPInputStream.*",
            "GZIPOutputStream.*",
            "Inflater.*",
            "Deflater.*",
            "InflaterInputStream.*",
            "DeflaterOutputStream.*",
            "ZipInputStream.*",
            "ZipOutputStream.*",
            "ZipFile.*",
        ],
    ),
    (
        "preferences",
        &[
            "SharedPreferences.*",
            "SharedPreferences$Editor.*",
            "PreferenceManager.*",
            "SQLiteDatabase.*",
            "SQLiteOpenHelper.*",
        ],
    ),
    (
        "network",
        &[
            "Socket.*",
            "DatagramSocket.*",
            "InetAddress.*",
        ],
    ),
    (
        "network-server",
        &[
            "ServerSocket.*",
        ],
    ),
    (
        "http",
        &[
            "HttpURLConnection.*",
            "HttpsURLConnection.*",
            "URL.openConnection",
            "URL.openStream",
        ],
    ),
    (
        "tls",
        &[
            "SSLContext.*",
            "SSLSocket.*",
            "SSLSocketFactory.*",
            "TrustManagerFactory.*",
            "X509TrustManager.*",
        ],
    ),
    (
        "process",
        &[
            "Runtime.exec",
            "ProcessBuilder.*",
        ],
    ),
    (
        "thread",
        &[
            "Thread.start",
            "Executors.*",
            "ExecutorService.*",
            "ThreadPoolExecutor.*",
            "ScheduledExecutorService.*",
        ],
    ),
    (
        "dynamic-load",
        &[
            "System.loadLibrary",
            "System.load",
            "DexClassLoader.*",
            "PathClassLoader.*",
            "InMemoryDexClassLoader.*",
            "Class.forName",
            "Method.invoke",
        ],
    ),
    (
        "notification",
        &[
            "NotificationManager.*",
            "NotificationManagerCompat.*",
        ],
    ),
    (
        "ipc",
        &[
            "Context.registerReceiver",
            "Context.sendBroadcast",
            "Context.startService",
            "Context.bindService",
            "BroadcastReceiver.*",
        ],
    ),
];

/// The API name a symbol stands for: without leading underscores, symbol
/// version, `@N` stdcall suffix.
fn api_base(name: &str) -> &str {
    let n = name.split('@').next().unwrap_or(name);
    let n = n.strip_prefix("__imp_").unwrap_or(n);
    n.trim_start_matches('_')
}

/// Tags matching an API name (with or without a Windows `A`/`W` suffix).
pub struct Matcher {
    exact: HashMap<String, Vec<&'static str>>,
    prefixes: Vec<(String, &'static str)>,
}

impl Default for Matcher {
    fn default() -> Self {
        Self::new()
    }
}

impl Matcher {
    pub fn new() -> Matcher {
        let mut exact: HashMap<String, Vec<&'static str>> = HashMap::default();
        let mut prefixes = Vec::new();
        for (tag, pats) in RULES {
            for p in *pats {
                let p = p.trim_start_matches('_');
                match p.strip_suffix('*') {
                    Some(pre) => prefixes.push((pre.to_string(), *tag)),
                    None => exact.entry(p.to_string()).or_default().push(tag),
                }
            }
        }
        Matcher { exact, prefixes }
    }

    pub fn tags(&self, name: &str) -> Vec<&'static str> {
        let base = api_base(name);
        if base.is_empty() {
            return Vec::new();
        }
        let look = |n: &str, out: &mut Vec<&'static str>| {
            if let Some(t) = self.exact.get(n) {
                out.extend(t.iter().copied());
            }
            for (p, t) in &self.prefixes {
                if n.starts_with(p.as_str()) && !out.contains(t) {
                    out.push(t);
                }
            }
        };
        let mut out: Vec<&'static str> = Vec::new();
        look(base, &mut out);
        // CreateFileW -> CreateFile
        if out.is_empty()
            && base.len() > 2
            && (base.ends_with('A') || base.ends_with('W'))
            && base[..base.len() - 1]
                .ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        {
            look(&base[..base.len() - 1], &mut out);
        }
        out.sort();
        out.dedup();
        out
    }
}

/// Name unnamed functions after named functions with the same code.
/// Returns the number named.
pub fn match_signatures(tx: &Transaction) -> rusqlite::Result<usize> {
    tx.execute(
        "UPDATE functions SET matched_name = NULL, matched_from = NULL, demangled = NULL
         WHERE matched_name IS NOT NULL",
        [],
    )?;
    let mut by_sig: std::collections::HashMap<u64, Option<String>> =
        std::collections::HashMap::new();
    let mut from: HashMap<u64, i64> = HashMap::default();
    {
        let mut st = tx.prepare(
            "SELECT sig, name, binary_id FROM functions
             WHERE sig IS NOT NULL AND name IS NOT NULL AND import_name IS NULL ORDER BY binary_id, address",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (sig, name, bin) = row?;
            crate::sigs::add_name(&mut by_sig, sig, name);
            from.entry(sig).or_insert(bin);
        }
    }
    let targets: Vec<(i64, u64, String, String)> = {
        let mut st = tx.prepare(
            "SELECT f.id, f.sig, b.format, b.arch FROM functions f JOIN binaries b ON b.id = f.binary_id
             WHERE f.sig IS NOT NULL AND f.name IS NULL AND f.import_name IS NULL",
        )?;
        st.query_map([], |r| {
            Ok((r.get(0)?, r.get::<_, i64>(1)? as u64, r.get(2)?, r.get(3)?))
        })?
        .collect::<Result<_, _>>()?
    };
    let mut upd = tx.prepare(
        "UPDATE functions SET matched_name = ?2, matched_from = ?3, demangled = ?4 WHERE id = ?1",
    )?;
    let mut n = 0;
    for (id, sig, format, arch) in targets {
        // The project's binaries first, then the signature sets that come
        // with Kire (library code; no binary it is from).
        let (name, from) = match by_sig.get(&sig) {
            Some(n) => (n.clone(), from.get(&sig).copied()),
            None => {
                let (a, o) = crate::sigs::target_from_names(&format, &arch);
                (
                    crate::sigs::shipped(a, o).get(&sig).cloned().flatten(),
                    None,
                )
            }
        };
        if let Some(name) = name {
            let dem = super::extract::demangled(&name);
            upd.execute(params![id, name, from, dem])?;
            n += 1;
        }
    }
    n -= program_own_matches(tx)?;
    Ok(n)
}

/// Set matches that are an MSVC program's own code with the same
/// instructions (`decompile::library_region_of`; change 509): not named
/// after the library function. Returns how many.
fn program_own_matches(tx: &Transaction) -> rusqlite::Result<usize> {
    let bins: Vec<(i64, String)> = tx
        .prepare("SELECT id, path FROM binaries WHERE format LIKE 'pe%'")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut n = 0;
    for (bin, path) in bins {
        let head = {
            use std::io::Read;
            let mut buf = vec![0u8; 0x1000];
            let Ok(mut f) = std::fs::File::open(&path) else { continue };
            let k = f.read(&mut buf).unwrap_or(0);
            buf.truncate(k);
            buf
        };
        if !crate::decompile::msvc_linked(&head) {
            continue;
        }
        let mut addrs = Vec::new();
        let mut matched: crate::hmap::HashSet<u64> = Default::default();
        let mut ids: HashMap<u64, i64> = HashMap::default();
        {
            let mut st = tx.prepare(
                "SELECT id, address, matched_name IS NOT NULL AND matched_from IS NULL FROM functions
                 WHERE binary_id = ?1 AND import_name IS NULL",
            )?;
            for r in st.query_map([bin], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, bool>(2)?)))? {
                let (id, a, m) = r?;
                addrs.push(a);
                ids.insert(a, id);
                if m {
                    matched.insert(a);
                }
            }
        }
        if matched.is_empty() {
            continue;
        }
        let mut callees: crate::hmap::HashMap<u64, Vec<u64>> = Default::default();
        {
            let mut st = tx.prepare(
                "SELECT f.address, g.address FROM calls c JOIN functions f ON f.id = c.caller_id
                 JOIN functions g ON g.id = c.callee_id WHERE c.binary_id = ?1 AND g.import_name IS NULL",
            )?;
            for r in st.query_map([bin], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)))? {
                let (a, b) = r?;
                callees.entry(a).or_default().push(b);
            }
        }
        let (_, wrong) = crate::decompile::library_region_of(&addrs, &matched, &Default::default(), &callees, false);
        for a in wrong {
            if let Some(id) = ids.get(&a) {
                tx.execute(
                    "UPDATE functions SET matched_name = NULL, matched_from = NULL, demangled = NULL WHERE id = ?1",
                    [id],
                )?;
                n += 1;
            }
        }
    }
    Ok(n)
}

/// Compute `function_tags` for the whole project. `direct` is 2 for a
/// function that is such an API (an import stub, or code named like the
/// API: libc's `connect`, Go's `net.Dial`), 1 for one that calls an API,
/// 0 for one that reaches an API through other functions.
pub fn compute_tags(tx: &Transaction) -> rusqlite::Result<usize> {
    type Tags = HashMap<i64, HashMap<&'static str, Vec<String>>>;
    let m = Matcher::new();
    tx.execute("DELETE FROM function_tags", [])?;
    let note = |map: &mut Tags, f: i64, tag: &'static str, apis: &[String]| {
        let v = map.entry(f).or_default().entry(tag).or_default();
        for a in apis {
            if v.len() < 4 && !v.contains(a) {
                v.push(a.clone());
            }
        }
    };
    // Compiler / CRT error-handling and security-cookie barriers: these call
    // `IsDebuggerPresent`, `TerminateProcess`, `MessageBoxW`, etc. on fatal
    // errors, and almost every function in an MSVC `/GS` binary calls them.
    // Keep their own direct tags, but don't propagate those tags upward to
    // every caller in the binary.
    let is_crt_barrier = |raw: &str| -> bool {
        let n = api_base(raw);
        let n = n.strip_prefix("guess_").unwrap_or(n);
        matches!(
            n,
            "security_check_cookie"
                | "report_gsfailure"
                | "report_rangecheckfailure"
                | "report_securityfailure"
                | "report_securityfailureEx"
                | "scrt_fastfail"
                | "fastfail"
                | "abort"
                | "terminate"
                | "std_terminate"
                | "invoke_watson"
                | "invalid_parameter"
                | "invalid_parameter_noinfo"
                | "invalid_parameter_noinfo_noreturn"
                | "wassert"
                | "assert"
                | "acrt_report_runtime_error"
                | "CrtDbgReport"
                | "CrtDbgReportW"
                | "CrtDbgReportV"
                | "CrtDbgReportWV"
        ) || n.starts_with("report_gsfailure")
            || n.starts_with("security_check_cookie")
            || n.starts_with("CrtDbgReport")
    };
    let mut crt_barriers: HashSet<i64> = HashSet::default();
    // The APIs themselves.
    let mut api: Tags = HashMap::default();
    {
        let mut st = tx.prepare(
            "SELECT id, COALESCE(import_name, name, matched_name) FROM functions
             WHERE import_name IS NOT NULL OR name IS NOT NULL OR matched_name IS NOT NULL",
        )?;
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (id, name) = row?;
            if is_crt_barrier(&name) {
                crt_barriers.insert(id);
            }
            for t in m.tags(&name) {
                note(&mut api, id, t, &[api_base(&name).to_string()]);
            }
        }
    }
    // Calls: to imports (the caller calls the API), to local functions
    // and, through imports resolved to other binaries, to their functions.
    let remote: HashMap<(i64, String), i64> = {
        let mut st = tx.prepare(
            "SELECT i.binary_id, i.name, h.id FROM imports i
             JOIN symbols s ON s.id = i.resolved_symbol_id
             JOIN functions h ON h.binary_id = s.binary_id AND h.address = s.address",
        )?;
        st.query_map([], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?
            .collect::<Result<_, _>>()?
    };
    let mut direct: Tags = HashMap::default();
    let mut callers: HashMap<i64, Vec<i64>> = HashMap::default();
    {
        let mut st =
            tx.prepare("SELECT caller_id, callee_id, binary_id, import_name FROM calls")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        for row in rows {
            let (caller, callee, bin, import) = row?;
            if let Some(c) = callee {
                callers.entry(c).or_default().push(caller);
            }
            if let Some(name) = import {
                for t in m.tags(&name) {
                    note(&mut direct, caller, t, &[api_base(&name).to_string()]);
                }
                if let Some(&r) = remote.get(&(bin, name.clone())) {
                    callers.entry(r).or_default().push(caller);
                }
            }
        }
    }
    // Also propagate capability tags up through resolved virtual/interface calls (`vcalls`).
    if let Ok(mut st) = tx.prepare("SELECT caller_id, callee_id FROM vcalls")
        && let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
    {
        for row in rows.flatten() {
            callers.entry(row.1).or_default().push(row.0);
        }
    }
    // Functions that use known constants (AES's tables, a CRC table):
    // they do it themselves.
    {
        let mut st = tx.prepare("SELECT function_id, kind, what FROM function_consts")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (f, kind, what) = row?;
            let tag: &'static str = match kind.as_str() {
                "crypto" => "crypto",
                "checksum" => "checksum",
                "encoding" => "encoding",
                "compression" => "compression",
                _ => continue,
            };
            note(&mut direct, f, tag, &[what]);
        }
    }
    // Callers of an API (that aren't part of it) call it.
    for (&f, tags) in &api {
        for &c in callers.get(&f).map(Vec::as_slice).unwrap_or(&[]) {
            for (tag, apis) in tags {
                let inside = api.get(&c).is_some_and(|t| t.contains_key(tag));
                if !inside {
                    note(&mut direct, c, tag, apis);
                }
            }
        }
    }
    // Also treat unnamed stripped CRT abort/GS-failure helpers as barriers:
    // functions that directly call both `IsDebuggerPresent` and
    // `TerminateProcess`, or `noreturn` functions directly calling
    // `TerminateProcess`. (Once, when `direct` is whole, and the analysis
    // read for the few it matters to: for each API function, a search
    // through every function's analysis took OpenSSL's `add` from 36 s to
    // 112 s. Change 966.)
    {
        let mut noreturn = tx.prepare(
            "SELECT COALESCE(analysis LIKE '%\"noreturn\":true%', 0) FROM functions WHERE id = ?1",
        )?;
        for (&fid, tags) in &direct {
            let calls = |tag: &str, name: &str| {
                tags.get(tag).is_some_and(|v| v.iter().any(|a| a == name))
            };
            if calls("process-kill", "TerminateProcess")
                && (calls("anti-debug", "IsDebuggerPresent")
                    || noreturn.query_row([fid], |r| r.get::<_, bool>(0))?)
            {
                crt_barriers.insert(fid);
            }
        }
    }
    // Up the call graph, per tag: what reaches them.
    let mut reached: Tags = HashMap::default();
    let mut all_tags: HashSet<&'static str> = HashSet::default();
    for t in direct.values().chain(api.values()) {
        all_tags.extend(t.keys().copied());
    }
    for tag in all_tags {
        let mut queue: VecDeque<i64> = VecDeque::new();
        let mut seen: HashSet<i64> = HashSet::default();
        for map in [&api, &direct] {
            for (&f, t) in map {
                if t.contains_key(tag) && seen.insert(f) {
                    queue.push_back(f);
                }
            }
        }
        while let Some(f) = queue.pop_front() {
            if crt_barriers.contains(&f) {
                continue;
            }
            let apis: Vec<String> = direct
                .get(&f)
                .and_then(|t| t.get(tag))
                .or_else(|| reached.get(&f).and_then(|t| t.get(tag)))
                .or_else(|| api.get(&f).and_then(|t| t.get(tag)))
                .cloned()
                .unwrap_or_default();
            for &c in callers.get(&f).map(Vec::as_slice).unwrap_or(&[]) {
                if seen.insert(c) {
                    note(&mut reached, c, tag, &apis);
                    queue.push_back(c);
                }
            }
        }
    }
    let mut ins = tx.prepare(
        "INSERT INTO function_tags(function_id, tag, direct, apis) VALUES (?1, ?2, ?3, ?4)",
    )?;
    let mut n = 0;
    for (level, map) in [(2, &api), (1, &direct), (0, &reached)] {
        for (f, t) in map {
            for (tag, apis) in t {
                // The strongest reason only.
                if level < 2 && api.get(f).is_some_and(|x| x.contains_key(tag)) {
                    continue;
                }
                if level < 1 && direct.get(f).is_some_and(|x| x.contains_key(tag)) {
                    continue;
                }
                ins.execute(params![f, tag, level, apis.join(",")])?;
                n += 1;
            }
        }
    }
    Ok(n)
}

/// How `analyze_stored` went.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Functions with results.
    pub functions: usize,
    /// Run again from the stored analysis: the functions worked out again.
    pub incremental: Option<usize>,
    /// Why the whole analysis ran instead of only what a change reaches.
    pub full_because: Option<String>,
    /// Structs recovered from the whole program.
    pub structs: usize,
    pub seconds: f64,
}

/// What the stored analysis (summaries, facts) means: changed with what
/// the decompiler keeps there or works out from it. A project analysed
/// under another is analysed again in full when it is opened to write
/// (`refresh_old_analysis`), and never worked out incrementally from.
/// Raised by hand, apart from the version (a date since change 802; until
/// then its third number): the number is in lib.rs's `analysis_version!`.
/// Raised only when the stored analysis means something else: its format,
/// or old results that make C that doesn't compile (callers given
/// arguments a function no longer takes). A build whose results are only
/// better leaves it: binaries another build analysed stay current, and
/// `db cache` names them for `--refresh` (`analysed_by_other_build`;
/// opening a large project, libcef.dll, doesn't analyse it all again).
/// Since change 921.
pub const ANALYSIS_VERSION: &str = analysis_version!();

/// A project's binaries whose stored analysis another build made (their
/// last full run's version line, `analysis_runs.rsobjdump`; none recorded
/// counts as another): id, name, and that build (`None`: not recorded).
/// Current still, while the analysis version is the same; `db cache
/// --refresh` analyses them again (as kept code an older build made is
/// made again: change 461). Since change 921.
pub fn analysed_by_other_build(conn: &rusqlite::Connection) -> Result<Vec<(i64, String, Option<String>)>, String> {
    let mut st = conn
        .prepare(
            "SELECT b.id, b.name,
                    (SELECT r.rsobjdump FROM analysis_runs r WHERE r.binary_id = b.id AND r.kind = 'full'
                     ORDER BY r.id DESC LIMIT 1) AS by
             FROM binaries b
             WHERE EXISTS (SELECT 1 FROM functions f WHERE f.binary_id = b.id AND f.analysis IS NOT NULL)
             ORDER BY b.id",
        )
        .map_err(|e| e.to_string())?;
    let rows = st
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)))
        .map_err(|e| e.to_string())?;
    let mut v = Vec::new();
    for row in rows {
        let (id, name, by) = row.map_err(|e| e.to_string())?;
        if by.as_deref() != Some(crate::VERSION) {
            v.push((id, name, by));
        }
    }
    Ok(v)
}

/// The analysis version a project's stored analysis has (none: from
/// before versions were kept).
pub fn stored_version(conn: &rusqlite::Connection) -> Option<String> {
    use rusqlite::OptionalExtension;
    conn.query_row(
        "SELECT value FROM meta WHERE key = 'analysis_version'",
        [],
        |r| r.get(0),
    )
    .optional()
    .ok()
    .flatten()
}

/// A project's analysis being brought up to date in the background (the
/// MCP server and the viewer answer meanwhile): binaries done, of how
/// many, and the one under way. `None`: none running in this process.
static REFRESH: std::sync::Mutex<Option<(usize, usize, String)>> = std::sync::Mutex::new(None);

/// Where a background refresh of the analysis is (see `REFRESH`).
pub fn refresh_progress() -> Option<(usize, usize, String)> {
    REFRESH.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Bring the project's analysis up to date on a thread of its own, so the
/// MCP server and the viewer answer at once (the tools read the older
/// analysis meanwhile, and say so). Nothing when it is current.
pub fn refresh_in_background(project: &std::path::Path) {
    if crate::switches::on("KIRE_REFRESH_WAIT") {
        if let Ok(mut c) = super::open_quick(project, false) {
            let _ = refresh_old_analysis(&mut c);
        }
        return;
    }
    let Ok(conn) = super::open_quick(project, false) else {
        return;
    };
    if crate::switches::on("KIRE_KEEP_OLD_ANALYSIS")
        || stored_version(&conn).as_deref() == Some(ANALYSIS_VERSION)
    {
        return;
    }
    // (Another process refreshing it: left to it. The desktop app may
    // start a server twice.)
    if other_refresher(&conn).is_some() {
        return;
    }
    drop(conn);
    {
        let mut r = REFRESH.lock().unwrap_or_else(|e| e.into_inner());
        if r.is_some() {
            return;
        }
        *r = Some((0, 0, String::new()));
    }
    // (Its mark, every 30 seconds while it runs.)
    {
        let project = project.to_path_buf();
        std::thread::spawn(move || {
            while refresh_progress().is_some() {
                if let Ok(c) = super::open_quick(&project, false) {
                    let _ = c.execute(
                        "INSERT OR REPLACE INTO meta(key, value) VALUES ('analysis_refresh_owner', ?1)",
                        [format!("{}:{}", std::process::id(), unix_now())],
                    );
                }
                std::thread::sleep(std::time::Duration::from_secs(30));
            }
        });
    }
    let project = project.to_path_buf();
    let handle = crate::util::spawn(move || {
        let result = super::open_quick(&project, false).and_then(|mut c| {
            refresh_old_analysis_with(&mut c, &mut |done, total, name| {
                *REFRESH.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((done, total, name.to_string()));
            })
        });
        if let Err(m) = result {
            eprintln!("kire: analysing the project again: {m}");
        }
        *REFRESH.lock().unwrap_or_else(|e| e.into_inner()) = None;
    });
    *REFRESH_THREAD.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Another process making the project's analysis again, alive (its mark,
/// `meta.analysis_refresh_owner`, seen in the last 90 seconds): its id.
pub fn other_refresher(conn: &rusqlite::Connection) -> Option<String> {
    if crate::switches::on("KIRE_REFRESH_SHARED") {
        return None;
    }
    let owner: String = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'analysis_refresh_owner'",
            [],
            |r| r.get(0),
        )
        .ok()?;
    let (pid, at) = owner.split_once(':')?;
    (pid != std::process::id().to_string()
        && at
            .parse::<u64>()
            .is_ok_and(|t| unix_now().saturating_sub(t) < 90))
    .then(|| pid.to_string())
}

/// The background refresh's thread, to finish before the process ends.
static REFRESH_THREAD: std::sync::Mutex<Option<std::thread::JoinHandle<()>>> =
    std::sync::Mutex::new(None);

/// Let a background refresh of the analysis finish (the MCP server at the
/// end of its input: the work isn't lost; a refresh cut short anyway goes
/// on from the binaries not done yet next time).
pub fn finish_refresh() {
    let h = REFRESH_THREAD
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some(h) = h {
        let _ = h.join();
    }
}

/// A project whose stored analysis an older Kire made: each binary
/// analysed again in full (an old analysis gives callers arguments a
/// function no longer takes, which doesn't compile).
pub fn refresh_old_analysis(conn: &mut rusqlite::Connection) -> Result<(), String> {
    // (One on a thread of this process, or in another process: not again
    // here.)
    if refresh_progress().is_some() || other_refresher(conn).is_some() {
        return Ok(());
    }
    refresh_old_analysis_with(conn, &mut |_, _, _| {})
}

fn refresh_old_analysis_with(
    conn: &mut rusqlite::Connection,
    progress: &mut dyn FnMut(usize, usize, &str),
) -> Result<(), String> {
    if crate::switches::on("KIRE_KEEP_OLD_ANALYSIS") {
        return Ok(());
    }
    if stored_version(conn).as_deref() == Some(ANALYSIS_VERSION) {
        return Ok(());
    }
    // (Binaries a refresh by this version cut short had done already
    // (`meta.analysis_refresh`: `217:1,5,9`): not again.)
    let mark: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'analysis_refresh'",
            [],
            |r| r.get(0),
        )
        .ok();
    let mut done_already: Vec<i64> = mark
        .as_deref()
        .and_then(|m| m.strip_prefix(&format!("{ANALYSIS_VERSION}:")))
        .map(|l| l.split(',').filter_map(|x| x.parse().ok()).collect())
        .unwrap_or_default();
    let ids: Vec<i64> = {
        let mut st = conn
            .prepare("SELECT DISTINCT binary_id FROM functions WHERE analysis IS NOT NULL")
            .map_err(|e| e.to_string())?;
        st.query_map([], |r| r.get(0))
            .map_err(|e| e.to_string())?
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?
    };
    if !ids.is_empty() {
        eprintln!(
            "kire: the project's analysis is from an older Kire: analysing its {} binar{} again",
            ids.len(),
            if ids.len() == 1 { "y" } else { "ies" }
        );
    }
    let why = format!(
        "analysis from an older Kire ({})",
        stored_version(conn).unwrap_or_else(|| "none recorded".into())
    );
    let ids: Vec<i64> = ids
        .into_iter()
        .filter(|id| !done_already.contains(id))
        .collect();
    for (i, id) in ids.iter().enumerate() {
        let name: String = conn
            .query_row("SELECT name FROM binaries WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .unwrap_or_default();
        progress(i, ids.len(), &name);
        analyze_stored(conn, *id, None, &why)?;
        done_already.push(*id);
        let list: Vec<String> = done_already.iter().map(|x| x.to_string()).collect();
        conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('analysis_refresh', ?1)",
            [format!("{ANALYSIS_VERSION}:{}", list.join(","))],
        )
        .map_err(|e| e.to_string())?;
    }
    progress(ids.len(), ids.len(), "");
    conn.execute(
        "DELETE FROM meta WHERE key IN ('analysis_refresh', 'analysis_refresh_owner')",
        [],
    )
    .map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('analysis_version', ?1)",
        [ANALYSIS_VERSION],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// `db analyze`: run the whole-program analysis of a binary's functions
/// again and store it. With `changed` (functions a change concerns), only
/// what the change reaches is worked out again, from the stored analysis;
/// the whole analysis runs when that isn't possible. `why`: what asked for
/// it, kept with the run in `analysis_runs`.
pub fn analyze_stored(
    conn: &mut rusqlite::Connection,
    binary_id: i64,
    changed: Option<&[u64]>,
    why: &str,
) -> Result<Outcome, String> {
    let t0 = std::time::Instant::now();
    let (path, sha, debug_file): (String, String, Option<String>) = conn
        .query_row(
            "SELECT path, sha256, debug_file FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| e.to_string())?;
    let funcs = function_list(conn, binary_id)?;
    let (names, sized) = super::serve::binary_names(conn, binary_id).map_err(|(_, m)| m)?;
    // What the project tells the decompiler (prototypes, types; not the
    // structs recovered last time: worked out again).
    let mut user = super::decls::load(conn, binary_id)?;
    user.recovered = Default::default();
    // What is stored: summaries, facts, and the debug information's
    // prototypes (not read again for a change).
    let mut stored = crate::decompile::analysis::Analysis::default();
    let mut stored_protos: HashMap<u64, crate::decompile::proto::Proto> = HashMap::default();
    let mut stored_text: HashMap<u64, String> = HashMap::default();
    // (An older Kire's analysis: not worked out from.)
    let current = stored_version(conn).as_deref() == Some(ANALYSIS_VERSION)
        || crate::switches::on("KIRE_KEEP_OLD_ANALYSIS");
    if changed.is_some() {
        let mut st = conn
            .prepare("SELECT address, analysis FROM functions WHERE binary_id = ?1 AND analysis IS NOT NULL")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([binary_id], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            let (a, text) = row.map_err(|e| e.to_string())?;
            let a = a as u64;
            let (sum, proto) = crate::decompile::analysis_from_json(&text);
            if let Some(sm) = sum {
                stored.summaries.insert(a, sm);
            }
            if let Some(f) = crate::decompile::facts_from_json(&text) {
                stored.facts.insert(a, f);
            }
            if let Some(p) = proto.filter(|p| matches!(p.source, "dwarf" | "pdb")) {
                stored_protos.insert(a, p);
            }
            stored_text.insert(a, text);
        }
    }
    // The project's direct call targets and function starts, so that
    // basic-block-reordered chunks (jumped to, never called) are joined to
    // their function as at `add`, not taken for tail calls (MSACCESS's
    // `_setjmp3` lost its result to its far chunks after every analysis
    // run again here).
    let called = super::serve::called_set(conn, binary_id).map_err(|(_, m)| m)?;
    let mut starts: Vec<u64> = funcs.iter().map(|f| f.0).collect();
    starts.sort_unstable();
    starts.dedup();
    let mut outcome = Outcome::default();
    let (result, protos) = super::funcs::with_binary(&path, &sha, |obj, _, _| {
        let mut ctx =
            crate::decompile::context_with(obj, Box::new(move |a| names.get(&a).cloned()), sized);
        if !crate::switches::on("KIRE_STORED_CHUNKS_OFF") {
            ctx.called = Some(std::sync::Arc::new(move |a| called.contains(&a)));
            ctx.starts = std::sync::Arc::new(starts);
            ctx.bbt_falls = false;
        }
        super::funcs::name_ordinals(conn, binary_id, obj, &mut ctx);
        // (The functions named by hand: their `Class::method` names make
        // methods of one object.)
        if let Ok(mut st) = conn.prepare("SELECT address FROM user_names WHERE binary_sha256 = ?1")
        {
            let named: std::collections::HashSet<u64> = st
                .query_map([&sha], |r| r.get::<_, i64>(0))
                .map(|rows| rows.flatten().map(|a| a as u64).collect())
                .unwrap_or_default();
            ctx.hand_named = std::sync::Arc::new(named);
        }
        let list: Vec<(u64, u64)> = funcs.iter().map(|f| (f.0, f.1)).collect();
        let keep: HashSet<u64> = funcs.iter().filter(|f| f.2).map(|f| f.0).collect();
        if let Some(changed) = changed
            && !stored.facts.is_empty()
            && current
        {
            ctx.set_protos(stored_protos.clone());
            super::decls::apply(&ctx, &user);
            let mut protos = stored_protos.clone();
            protos.extend(user.protos.clone());
            for (a, p) in &user.header_protos {
                protos.entry(*a).or_insert_with(|| p.clone());
            }
            match crate::decompile::analysis::reanalyze(
                obj,
                &ctx,
                &list,
                &keep,
                stored.clone(),
                changed,
            ) {
                Ok((a, n)) => {
                    outcome.incremental = Some(n);
                    return Ok((a, protos));
                }
                Err(why) => outcome.full_because = Some(why),
            }
        } else if changed.is_some() {
            outcome.full_because = Some("no stored analysis to start from".into());
        }
        // Prototypes from the binary's DWARF or its debug file.
        let debug = debug_file.as_ref().map(|p| crate::debuginfo::DebugInfo {
            path: p.into(),
            kind: if p.to_ascii_lowercase().ends_with(".pdb") {
                crate::debuginfo::Kind::Pdb
            } else {
                crate::debuginfo::Kind::Dwarf
            },
            functions: Vec::new(),
            lines: None,
            data: Vec::new(),
        });
        let protos = crate::decompile::debug_protos(obj, debug.as_ref());
        ctx.set_protos(protos.clone());
        super::decls::apply(&ctx, &user);
        // Stored with the analysis: debug information's prototypes, and
        // those the project gives.
        let mut protos = protos;
        protos.extend(user.protos.clone());
        for (a, p) in &user.header_protos {
            protos.entry(*a).or_insert_with(|| p.clone());
        }
        Ok((
            crate::decompile::analysis::analyze(obj, &ctx, &list, &keep),
            protos,
        ))
    })?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    {
        let mut st = tx
            .prepare("UPDATE functions SET analysis = ?3 WHERE binary_id = ?1 AND address = ?2")
            .map_err(|e| e.to_string())?;
        let mut addrs: HashSet<u64> = result
            .summaries
            .keys()
            .chain(protos.keys())
            .copied()
            .collect();
        addrs.extend(stored_text.keys().copied());
        if outcome.incremental.is_none() {
            tx.execute(
                "UPDATE functions SET analysis = NULL WHERE binary_id = ?1",
                [binary_id],
            )
            .map_err(|e| e.to_string())?;
        }
        for a in addrs {
            let text = crate::decompile::analysis_json(
                result.summaries.get(&a),
                protos.get(&a),
                result.facts.get(&a),
            );
            // After a change, only what changed is written.
            if outcome.incremental.is_some() && text.as_ref() == stored_text.get(&a) {
                continue;
            }
            st.execute(rusqlite::params![binary_id, a as i64, text])
                .map_err(|e| e.to_string())?;
        }
        // (Only when they changed: the kept code of the functions that use
        // what changed is dropped.)
        let data = result.structs.to_json().to_string();
        let old: Option<String> = tx
            .query_row(
                "SELECT data FROM recovered_structs WHERE binary_id = ?1",
                [binary_id],
                |r| r.get(0),
            )
            .ok();
        if old.as_deref() != Some(data.as_str()) {
            super::kept::targeted(&tx, |tx| {
                tx.execute(
                    "INSERT OR REPLACE INTO recovered_structs(binary_id, data) VALUES (?1, ?2)",
                    rusqlite::params![binary_id, data],
                )
                .map_err(|e| e.to_string())?;
                super::kept::recovered_changed(tx, binary_id, old.as_deref(), &data)
            })?;
        }
    }
    if outcome.incremental.is_none() {
        store_pieces(&tx, binary_id, &result.outside)?;
    }
    store_vcalls(&tx, binary_id, &result.structs.resolved_calls)?;
    tx.commit().map_err(|e| e.to_string())?;
    outcome.structs = result.structs.anchors.len();
    outcome.functions = result.summaries.len();
    outcome.seconds = t0.elapsed().as_secs_f64();
    // (A record of the run is not worth failing it for.)
    let _ = record_run(
        conn,
        binary_id,
        &Run {
            why,
            full_because: outcome.full_because.as_deref(),
            functions: outcome.functions,
            changed: outcome.incremental,
            structs: outcome.structs,
            seconds: outcome.seconds,
        },
    );
    Ok(outcome)
}

/// Persist indirect call sites resolved by whole-program struct/vtable
/// recovery (`call [[this] + slot*ptr]` and `call [p + off]`) into `vcalls`.
/// Replaces any previous rows for `binary_id`.
pub fn store_vcalls(
    conn: &rusqlite::Connection,
    binary_id: i64,
    calls: &[crate::decompile::structs::ResolvedCall],
) -> Result<(), String> {
    let deleted = conn
        .execute("DELETE FROM vcalls WHERE binary_id = ?1", [binary_id])
        .map_err(|e| e.to_string())?;
    if calls.is_empty() && deleted == 0 {
        return Ok(());
    }
    if !calls.is_empty() {
        let by_addr: HashMap<u64, i64> = {
            let mut st = conn
                .prepare_cached(
                    "SELECT address, COALESCE(piece_of, id) FROM functions WHERE binary_id = ?1",
                )
                .map_err(|e| e.to_string())?;
            let rows = st
                .query_map([binary_id], |r| {
                    Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)?))
                })
                .map_err(|e| e.to_string())?;
            let mut m = HashMap::default();
            for r in rows.flatten() {
                m.insert(r.0, r.1);
            }
            m
        };
        let mut st = conn
            .prepare_cached(
                "INSERT INTO vcalls(binary_id, caller_id, site, callee_id, tail, via_class, slot)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .map_err(|e| e.to_string())?;
        for c in calls {
            let Some(&caller_id) = by_addr.get(&c.caller) else {
                continue;
            };
            let Some(&callee_id) = by_addr.get(&c.callee) else {
                continue;
            };
            st.execute(rusqlite::params![
                binary_id,
                caller_id,
                c.site as i64,
                callee_id,
                c.tail as i64,
                c.via_class.as_deref(),
                c.slot.map(|s| s as i64),
            ])
            .map_err(|e| e.to_string())?;
        }
    }
    // Keep cached `functions.calls` and `functions.callers` counts (used by the
    // Functions table and `sort=callers` / `sort=calls`) in sync with `vcalls`.
    conn.execute(
        "UPDATE functions SET
            calls = (SELECT COUNT(*) FROM calls c WHERE c.caller_id = functions.id)
                  + (SELECT COUNT(DISTINCT v.site) FROM vcalls v
                     WHERE v.caller_id = functions.id
                       AND NOT EXISTS (
                           SELECT 1 FROM calls c
                           WHERE c.caller_id = v.caller_id AND c.site = v.site
                       )),
            callers = (SELECT COUNT(*) FROM calls c WHERE c.callee_id = functions.id)
                    + (SELECT COUNT(*) FROM vcalls v WHERE v.callee_id = functions.id)
         WHERE binary_id = ?1",
        [binary_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// A binary's functions laid out in pieces (from a whole analysis run):
/// each piece found as a function of its own marked `piece_of` the whole,
/// and the calls made from the pieces counted as the whole's (the call
/// graph, callers, `import_callers`). Nothing for an update (`outside`
/// empty: the last whole run's stays).
pub fn store_pieces(
    conn: &rusqlite::Connection,
    binary_id: i64,
    outside: &HashMap<u64, crate::decompile::analysis::Outside>,
) -> Result<(), String> {
    use rusqlite::params;
    let e = |x: rusqlite::Error| x.to_string();
    if outside.is_empty() || crate::switches::on("KIRE_PIECES_OFF") {
        return Ok(());
    }
    let ids: HashMap<u64, i64> = {
        let mut st = conn
            .prepare("SELECT address, id FROM functions WHERE binary_id = ?1")
            .map_err(e)?;
        st.query_map([binary_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
    };
    // The wholes: functions with pieces that are no other's piece (a
    // piece's own code runs on into the pieces after it: those are the
    // whole's too). A piece two share goes to the first.
    let named: HashSet<u64> = outside
        .values()
        .flat_map(|o| o.pieces.iter().copied())
        .collect();
    let mut wholes: Vec<u64> = outside
        .keys()
        .copied()
        .filter(|f| !named.contains(f))
        .collect();
    wholes.sort_unstable();
    let mut pieces: HashMap<i64, i64> = HashMap::default();
    let mut sites: Vec<(u64, i64)> = Vec::new();
    for f in wholes {
        let Some(&fid) = ids.get(&f) else { continue };
        let mut todo: Vec<u64> = outside[&f].pieces.clone();
        let mut seen: HashSet<u64> = HashSet::default();
        while let Some(p) = todo.pop() {
            if p == f || !seen.insert(p) {
                continue;
            }
            if let Some(&pid) = ids.get(&p) {
                pieces.entry(pid).or_insert(fid);
            }
            if let Some(o) = outside.get(&p) {
                todo.extend(o.pieces.iter().copied());
            }
        }
        for &s in &outside[&f].call_sites {
            sites.push((s, fid));
        }
    }
    // (A piece's own calls are the whole's too: its code is the whole's.)
    let mut touched: HashSet<i64> = HashSet::default();
    {
        let mut clear = conn
            .prepare("SELECT id FROM functions WHERE binary_id = ?1 AND piece_of IS NOT NULL")
            .map_err(e)?;
        let old: Vec<i64> = clear
            .query_map([binary_id], |r| r.get(0))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?;
        let mut up = conn
            .prepare("UPDATE functions SET piece_of = ?2 WHERE id = ?1 AND piece_of IS NOT ?2")
            .map_err(e)?;
        for id in old {
            if !pieces.contains_key(&id) {
                up.execute(params![id, Option::<i64>::None]).map_err(e)?;
            }
        }
        for (pid, fid) in &pieces {
            up.execute(params![pid, fid]).map_err(e)?;
        }
        // A piece's calls (and its jumps) are the whole's.
        let mut moved = conn
            .prepare("UPDATE calls SET caller_id = ?2 WHERE caller_id = ?1")
            .map_err(e)?;
        for (pid, fid) in &pieces {
            if moved.execute(params![pid, fid]).map_err(e)? > 0 {
                touched.insert(*pid);
                touched.insert(*fid);
            }
        }
    }
    if !sites.is_empty() {
        // (The binary's calls by site, read once.)
        let mut by_site: HashMap<u64, Vec<(i64, i64)>> = HashMap::default();
        {
            let mut st = conn
                .prepare("SELECT rowid, site, caller_id FROM calls WHERE binary_id = ?1")
                .map_err(e)?;
            let rows = st
                .query_map([binary_id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)? as u64,
                        r.get::<_, i64>(2)?,
                    ))
                })
                .map_err(e)?;
            for row in rows {
                let (rowid, site, caller) = row.map_err(e)?;
                by_site.entry(site).or_default().push((rowid, caller));
            }
        }
        let mut up = conn
            .prepare("UPDATE calls SET caller_id = ?2 WHERE rowid = ?1")
            .map_err(e)?;
        let mut claimed: HashSet<u64> = HashSet::default();
        for (s, fid) in sites {
            if !claimed.insert(s) {
                continue;
            }
            for &(rowid, caller) in by_site.get(&s).into_iter().flatten() {
                if caller != fid {
                    up.execute(params![rowid, fid]).map_err(e)?;
                    touched.insert(caller);
                    touched.insert(fid);
                }
            }
        }
    }
    let mut count = conn
        .prepare(
            "UPDATE functions SET calls = (SELECT COUNT(*) FROM calls c WHERE c.caller_id = functions.id)
             WHERE id = ?1",
        )
        .map_err(e)?;
    for id in touched {
        count.execute([id]).map_err(e)?;
    }
    Ok(())
}

/// One run of the whole-program analysis, for `analysis_runs`.
pub struct Run<'a> {
    /// What asked for it ("added", "db analyze", "changes: 2 prototype", ...).
    pub why: &'a str,
    /// An update that became a full run: why.
    pub full_because: Option<&'a str>,
    /// Functions with a summary afterwards.
    pub functions: usize,
    /// An update: the functions worked out again (None: a full run).
    pub changed: Option<usize>,
    /// Structs recovered.
    pub structs: usize,
    pub seconds: f64,
}

/// Keep a record of an analysis run: when, by which Kire and analysis
/// version, full or an update and why, what it covered and how long it took
/// (`binary_info`'s `analysis_runs`, `project_info`'s `analysis`).
pub fn record_run(conn: &rusqlite::Connection, binary_id: i64, run: &Run) -> Result<(), String> {
    if crate::switches::on("KIRE_ANALYSIS_RUNS_OFF") {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO analysis_runs(binary_id, at, rsobjdump, analysis_version, kind, why, full_because,
                                   functions, changed, structs, seconds)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        rusqlite::params![
            binary_id,
            super::now(),
            crate::VERSION,
            ANALYSIS_VERSION,
            if run.changed.is_some() { "update" } else { "full" },
            run.why,
            run.full_because,
            run.functions as i64,
            run.changed.map(|n| n as i64),
            run.structs as i64,
            (run.seconds * 1000.0).round() / 1000.0,
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// A binary's functions for the whole-program analysis: (address, size,
/// whether callers elsewhere may use its result).
pub fn function_list(
    conn: &rusqlite::Connection,
    binary_id: i64,
) -> Result<Vec<(u64, u64, bool)>, String> {
    let mut st = conn
        .prepare(
            "SELECT address, size, exported OR sources LIKE '%export%' OR sources LIKE '%entry%'
             OR sources LIKE '%vtable%'
             FROM functions WHERE binary_id = ?1 AND import_name IS NULL",
        )
        .map_err(|e| e.to_string())?;
    st.query_map([binary_id], |r| {
        Ok((
            r.get::<_, i64>(0)? as u64,
            r.get::<_, i64>(1)? as u64,
            r.get::<_, bool>(2)?,
        ))
    })
    .map_err(|e| e.to_string())?
    .collect::<Result<_, _>>()
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_names() {
        let m = Matcher::new();
        assert_eq!(m.tags("CreateFileW"), vec!["file-read"]);
        assert_eq!(m.tags("connect@GLIBC_2.2.5"), vec!["network"]);
        assert_eq!(m.tags("__imp_RegSetValueExW"), vec!["registry-write"]);
        assert_eq!(m.tags("WinHttpOpen"), vec!["http"]);
        assert!(m.tags("printf").is_empty());
        assert_eq!(m.tags("_system"), vec!["shell"]);
        assert_eq!(m.tags("net/http.(*Client).Do"), vec!["http"]);
        // Android / Java DEX API symbols
        assert_eq!(m.tags("Cipher.getInstance"), vec!["crypto"]);
        assert_eq!(m.tags("SecretKeySpec.<init>"), vec!["crypto"]);
        assert_eq!(m.tags("BiometricPrompt.authenticate"), vec!["biometric"]);
        assert_eq!(m.tags("ClipboardManager.setPrimaryClip"), vec!["clipboard"]);
        assert_eq!(m.tags("SharedPreferences.edit"), vec!["preferences"]);
        assert_eq!(m.tags("FileOutputStream.<init>"), vec!["file-write"]);
        assert_eq!(m.tags("BroadcastReceiver.<init>"), vec!["ipc"]);
    }
}

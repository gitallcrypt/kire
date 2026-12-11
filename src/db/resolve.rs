//! Finding the files a binary depends on, the way each platform's loader
//! would look for them.
//!
//! - ELF: `DT_RPATH` (if there is no `DT_RUNPATH`), `LD_LIBRARY_PATH`,
//!   `DT_RUNPATH`, `/etc/ld.so.conf`, then the standard library directories,
//!   with `$ORIGIN` expanded.
//! - PE: the application directory, the system directories (`System32` /
//!   `SysWOW64`, `System`, the Windows directory) and `PATH`. API-set names
//!   (`api-ms-win-*`, `ext-ms-*`) are virtual and are not looked up.
//! - Mach-O: absolute install names, `@executable_path`, `@loader_path` and
//!   `@rpath` (using `LC_RPATH` entries).
//!
//! Extra directories given with `-L` are searched first, and the dependent
//! binary's own directory last, so a set of binaries copied from another
//! machine can be analysed together. `--sysroot` re-roots absolute system
//! paths, e.g. to analyse a Linux or Windows file tree from another OS.

use std::path::{Path, PathBuf};

use super::extract::Facts;

pub struct Searcher {
    pub extra: Vec<PathBuf>,
    pub sysroot: Option<PathBuf>,
}

pub enum Lookup {
    Found(PathBuf),
    /// A Windows API set: resolved by the loader, not a file.
    ApiSet,
    NotFound,
}

pub fn is_api_set(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l.starts_with("api-ms-") || l.starts_with("ext-ms-")
}

impl Searcher {
    fn reroot(&self, p: &Path) -> PathBuf {
        match &self.sysroot {
            Some(root) if p.has_root() => {
                let rel: PathBuf = p
                    .components()
                    .filter(|c| matches!(c, std::path::Component::Normal(_)))
                    .collect();
                root.join(rel)
            }
            _ => p.to_path_buf(),
        }
    }

    /// Look for the file `dep` needed by `f` (stored at `dependent`).
    /// `root_dir` is the directory of the executable that started the chain.
    /// Whether a library found at `p` is one of the system's (the Windows
    /// directory; `/lib`, `/usr/lib` and the like; macOS's `/usr/lib` and
    /// `/System`), not one that came with the program (in `root`, the
    /// directory of the program that started the chain, or a directory
    /// given with `-L`).
    pub fn is_system(&self, p: &Path, root: &Path) -> bool {
        let lower = |q: &Path| q.to_string_lossy().replace('\\', "/").to_lowercase();
        let lp = lower(p);
        let under = |d: &Path| {
            let ld = lower(d);
            let ld = ld.trim_end_matches('/');
            !ld.is_empty() && lp.starts_with(&format!("{ld}/"))
        };
        let base = self.sysroot.clone().unwrap_or_else(|| PathBuf::from("/"));
        let windows = match &self.sysroot {
            Some(r) => r.join("Windows"),
            None if cfg!(windows) => {
                PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()))
            }
            None => PathBuf::from("/nonexistent-windows"),
        };
        // (The Windows directory first: a program kept there has the
        // system's libraries next to it.)
        if under(&windows) {
            return true;
        }
        if under(root) || self.extra.iter().any(|d| under(d)) {
            return false;
        }
        [
            "lib",
            "lib32",
            "lib64",
            "usr/lib",
            "usr/lib32",
            "usr/lib64",
            "usr/libexec",
            "System",
        ]
        .iter()
        .any(|d| under(&base.join(d)))
    }

    pub fn find(
        &self,
        dep: &str,
        f: &Facts,
        dependent: &Path,
        root_dir: &Path,
        matches: &dyn Fn(&Path) -> bool,
    ) -> Lookup {
        let dep_dir = dependent
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let found = if f.format.starts_with("pe") {
            if is_api_set(dep) {
                return Lookup::ApiSet;
            }
            self.find_pe(dep, f, &dep_dir, root_dir, matches)
        } else if f.format.starts_with("mach-o") {
            self.find_macho(dep, f, &dep_dir, root_dir, matches)
        } else {
            self.find_elf(dep, f, &dep_dir, matches)
        };
        match found {
            Some(p) => Lookup::Found(normalize(&std::path::absolute(&p).unwrap_or(p))),
            None => Lookup::NotFound,
        }
    }

    fn find_elf(
        &self,
        dep: &str,
        f: &Facts,
        dep_dir: &Path,
        matches: &dyn Fn(&Path) -> bool,
    ) -> Option<PathBuf> {
        let expand = |p: &str| -> PathBuf {
            let lib = if f.bits == 64 { "lib64" } else { "lib" };
            let s = p
                .replace("${ORIGIN}", &dep_dir.to_string_lossy())
                .replace("$ORIGIN", &dep_dir.to_string_lossy())
                .replace("${LIB}", lib)
                .replace("$LIB", lib);
            let pb = PathBuf::from(&s);
            if s.starts_with(&*dep_dir.to_string_lossy()) {
                pb
            } else {
                self.reroot(&pb)
            }
        };
        let try_path =
            |p: PathBuf| -> Option<PathBuf> { (p.is_file() && matches(&p)).then_some(p) };

        // A name with a slash is a path (the interpreter, or an explicit DT_NEEDED path).
        if dep.contains('/') {
            if let Some(p) = try_path(self.reroot(Path::new(dep))) {
                return Some(p);
            }
            let base = Path::new(dep).file_name()?.to_string_lossy().into_owned();
            return self.find_elf(&base, f, dep_dir, matches);
        }

        let mut dirs: Vec<PathBuf> = self.extra.clone();
        if f.runpath.is_empty() {
            dirs.extend(f.rpath.iter().map(|p| expand(p)));
        }
        if let Ok(ld) = std::env::var("LD_LIBRARY_PATH") {
            dirs.extend(
                ld.split(':')
                    .filter(|s| !s.is_empty())
                    .map(|p| self.reroot(Path::new(p))),
            );
        }
        dirs.extend(f.runpath.iter().map(|p| expand(p)));
        dirs.extend(self.ld_so_conf());
        let triplet = match f.arch.as_str() {
            "i386:x86-64" => Some("x86_64-linux-gnu"),
            "i386" => Some("i386-linux-gnu"),
            "aarch64" => Some("aarch64-linux-gnu"),
            "arm" => Some("arm-linux-gnueabihf"),
            "riscv:rv64" => Some("riscv64-linux-gnu"),
            "powerpc:common64" => Some("powerpc64le-linux-gnu"),
            "s390:64-bit" => Some("s390x-linux-gnu"),
            _ => None,
        };
        let mut std_dirs: Vec<String> = Vec::new();
        if let Some(t) = triplet {
            std_dirs.push(format!("/lib/{t}"));
            std_dirs.push(format!("/usr/lib/{t}"));
        }
        if f.bits == 64 {
            std_dirs.extend(["/lib64".into(), "/usr/lib64".into()]);
        } else {
            std_dirs.extend(["/lib32".into(), "/usr/lib32".into()]);
        }
        std_dirs.extend(["/lib".into(), "/usr/lib".into(), "/usr/local/lib".into()]);
        dirs.extend(std_dirs.iter().map(|d| self.reroot(Path::new(d))));
        dirs.push(dep_dir.to_path_buf());
        dirs.iter().find_map(|d| try_path(d.join(dep)))
    }

    /// Directories from `/etc/ld.so.conf` (and its `include` files).
    fn ld_so_conf(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut files = vec![self.reroot(Path::new("/etc/ld.so.conf"))];
        let mut seen = 0;
        while let Some(file) = files.pop() {
            seen += 1;
            if seen > 64 {
                break;
            }
            let Ok(text) = std::fs::read_to_string(&file) else {
                continue;
            };
            for line in text.lines() {
                let line = line.split('#').next().unwrap_or("").trim();
                if let Some(pattern) = line.strip_prefix("include") {
                    let pattern = pattern.trim();
                    // Only the common "dir/*.conf" form of glob.
                    let p = self.reroot(Path::new(pattern));
                    if let (Some(dir), Some(name)) = (p.parent(), p.file_name()) {
                        let name = name.to_string_lossy();
                        if let Some(suffix) = name.strip_prefix('*') {
                            if let Ok(rd) = std::fs::read_dir(dir) {
                                let mut confs: Vec<PathBuf> = rd
                                    .flatten()
                                    .map(|e| e.path())
                                    .filter(|e| e.to_string_lossy().ends_with(suffix))
                                    .collect();
                                confs.sort();
                                files.extend(confs.into_iter().rev());
                            }
                        } else {
                            files.push(p);
                        }
                    }
                } else if !line.is_empty() {
                    out.push(self.reroot(Path::new(line)));
                }
            }
        }
        out
    }

    fn find_pe(
        &self,
        dep: &str,
        f: &Facts,
        dep_dir: &Path,
        root_dir: &Path,
        matches: &dyn Fn(&Path) -> bool,
    ) -> Option<PathBuf> {
        let mut dirs: Vec<PathBuf> = vec![dep_dir.to_path_buf(), root_dir.to_path_buf()];
        dirs.extend(self.extra.iter().cloned());
        let windows = match &self.sysroot {
            Some(root) => Some(root.join("Windows")),
            None if cfg!(windows) => Some(PathBuf::from(
                std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()),
            )),
            None => None,
        };
        if let Some(win) = windows {
            // 32-bit programs on 64-bit Windows load system DLLs from SysWOW64.
            let wow = win.join("SysWOW64");
            if f.bits == 32 && wow.is_dir() {
                dirs.push(wow);
            } else {
                dirs.push(win.join("System32"));
            }
            dirs.push(win.join("System"));
            dirs.push(win);
        }
        if self.sysroot.is_none()
            && let Some(path) = std::env::var_os("PATH")
        {
            dirs.extend(std::env::split_paths(&path));
        }
        dirs.iter()
            .find_map(|d| find_case_insensitive(d, dep).filter(|p| matches(p)))
    }

    fn find_macho(
        &self,
        dep: &str,
        f: &Facts,
        dep_dir: &Path,
        root_dir: &Path,
        matches: &dyn Fn(&Path) -> bool,
    ) -> Option<PathBuf> {
        let subst = |p: &str| -> Option<PathBuf> {
            if let Some(rest) = p.strip_prefix("@executable_path/") {
                Some(root_dir.join(rest))
            } else if let Some(rest) = p.strip_prefix("@loader_path/") {
                Some(dep_dir.join(rest))
            } else if p.starts_with('@') {
                None
            } else {
                Some(self.reroot(Path::new(p)))
            }
        };
        let try_path =
            |p: PathBuf| -> Option<PathBuf> { (p.is_file() && matches(&p)).then_some(p) };
        let candidates: Vec<PathBuf> = if let Some(rest) = dep.strip_prefix("@rpath/") {
            f.rpath
                .iter()
                .filter_map(|r| subst(r))
                .map(|r| r.join(rest))
                .collect()
        } else {
            subst(dep).into_iter().collect()
        };
        if let Some(p) = candidates.into_iter().find_map(try_path) {
            return Some(p);
        }
        // Fall back to the file name in -L directories and next to the binary.
        let base = Path::new(dep).file_name()?.to_string_lossy().into_owned();
        self.extra
            .iter()
            .chain(std::iter::once(&dep_dir.to_path_buf()))
            .find_map(|d| try_path(d.join(&base)))
    }
}

/// `dir/name`, matching the file name case-insensitively (as Windows does)
/// even on case-sensitive file systems.
fn find_case_insensitive(dir: &Path, name: &str) -> Option<PathBuf> {
    let direct = dir.join(name);
    if direct.is_file() {
        return Some(direct);
    }
    if cfg!(windows) {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .find(|e| e.file_name().to_string_lossy().to_ascii_lowercase() == lower)
        .map(|e| e.path())
        .filter(|p| p.is_file())
}

/// Remove `.` and `..` components without touching the file system (so a
/// symlinked library keeps its own name), e.g. `/usr/lib/llvm/bin/../lib/x`
/// becomes `/usr/lib/llvm/lib/x`.
pub fn normalize(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

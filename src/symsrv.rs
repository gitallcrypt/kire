//! Symbol paths and symbol servers, as WinDbg reads `_NT_SYMBOL_PATH`:
//!
//! ```text
//! C:\symbols;srv*C:\symcache*https://msdl.microsoft.com/download/symbols
//! ```
//!
//! Elements are separated by `;`:
//!
//! - a directory: searched directly and as a symbol store
//!   (`name.pdb/GUIDAGE/name.pdb`);
//! - `srv*[store*...]URL` (or `symsrv*symsrv.dll*[store*...]URL`): a symbol
//!   server. Files are downloaded into the first store (the downstream
//!   cache), which is searched first; without one, into the directory of
//!   the last `cache*DIR` element, or a default cache;
//! - `srv*store*...` without a URL: symbol stores only;
//! - `cache*DIR`: where files from servers are kept.
//!
//! A server is asked for `URL/name/KEY/name`, then for the compressed
//! `name` with a final `_` (a CAB file), then for `file.ptr` (a pointer to
//! a file on a share).
//!
//! The same downloads serve debuginfod servers (`DEBUGINFOD_URLS`), which
//! give ELF debug files by build ID.

use std::collections::HashSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Element {
    /// A directory or a local symbol store.
    Dir(PathBuf),
    /// A symbol server and the local stores in front of it.
    Server {
        /// Where downloads go (also searched).
        cache: PathBuf,
        /// Other local stores before the server.
        stores: Vec<PathBuf>,
        url: String,
    },
}

/// The default downstream store for `srv*URL` without one.
pub fn default_cache() -> PathBuf {
    if let Some(d) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(d).join("rsobjdump").join("symbols");
    }
    if let Some(d) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(d).join("rsobjdump").join("symbols");
    }
    if let Some(h) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(h)
            .join(".cache")
            .join("rsobjdump")
            .join("symbols");
    }
    std::env::temp_dir().join("kire-symbols")
}

fn is_url(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
}

/// Parse a symbol path (`_NT_SYMBOL_PATH` syntax).
pub fn parse(path: &str) -> Vec<Element> {
    let mut out = Vec::new();
    let mut cache: Option<PathBuf> = None;
    for entry in path.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        let lower = entry.to_ascii_lowercase();
        let mut parts: Vec<&str> = entry.split('*').collect();
        if lower.starts_with("cache*") {
            let dir = parts.get(1).copied().unwrap_or("");
            let dir = if dir.is_empty() {
                default_cache()
            } else {
                PathBuf::from(dir)
            };
            out.push(Element::Dir(dir.clone()));
            cache = Some(dir);
            continue;
        }
        if lower.starts_with("srv*") || lower.starts_with("symsrv*") {
            parts.remove(0);
            if lower.starts_with("symsrv*") && !parts.is_empty() {
                parts.remove(0); // the DLL name, e.g. symsrv.dll
            }
            let parts: Vec<&str> = parts.into_iter().filter(|p| !p.is_empty()).collect();
            match parts.split_last() {
                Some((url, stores)) if is_url(url) => {
                    let mut stores: Vec<PathBuf> = stores.iter().map(PathBuf::from).collect();
                    let cache = if stores.is_empty() {
                        cache.clone().unwrap_or_else(default_cache)
                    } else {
                        stores.remove(0)
                    };
                    out.push(Element::Server {
                        cache,
                        stores,
                        url: url.trim_end_matches('/').to_string(),
                    });
                }
                _ => out.extend(parts.iter().map(|p| Element::Dir(PathBuf::from(p)))),
            }
            continue;
        }
        if is_url(entry) {
            // A bare URL: a server with the default cache.
            out.push(Element::Server {
                cache: cache.clone().unwrap_or_else(default_cache),
                stores: Vec::new(),
                url: entry.trim_end_matches('/').to_string(),
            });
            continue;
        }
        out.push(Element::Dir(PathBuf::from(entry)));
    }
    out
}

/// Local directories of a symbol path, in order: plain directories and
/// stores, and the caches and stores of servers.
pub fn local_dirs(elements: &[Element]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in elements {
        match e {
            Element::Dir(d) => out.push(d.clone()),
            Element::Server { cache, stores, .. } => {
                out.push(cache.clone());
                out.extend(stores.iter().cloned());
            }
        }
    }
    out
}

/// URLs already asked for without success in this run.
static MISSES: Mutex<Option<HashSet<String>>> = Mutex::new(None);

fn missed(url: &str) -> bool {
    MISSES
        .lock()
        .ok()
        .and_then(|m| m.as_ref().map(|s| s.contains(url)))
        .unwrap_or(false)
}

fn remember_miss(url: &str) {
    if let Ok(mut m) = MISSES.lock() {
        m.get_or_insert_with(HashSet::new).insert(url.to_string());
    }
}

/// Servers that failed (not answering, or answering with an error) in
/// this run: not asked again, so one dead server doesn't hold up every
/// binary of a project.
static DOWN: Mutex<Option<HashSet<String>>> = Mutex::new(None);

fn is_down(server: &str) -> bool {
    DOWN.lock()
        .ok()
        .and_then(|m| m.as_ref().map(|s| s.contains(server)))
        .unwrap_or(false)
}

/// GET `url` from `server`, which is remembered as down when it fails.
fn get_from(server: &str, url: &str) -> Result<Got, String> {
    let r = get(url);
    if r.is_err()
        && let Ok(mut m) = DOWN.lock()
    {
        m.get_or_insert_with(HashSet::new)
            .insert(server.to_string());
    }
    r
}

/// What a GET returned.
enum Got {
    Data(Vec<u8>),
    NotFound,
}

fn get(url: &str) -> Result<Got, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        // Symbol servers (and the Microsoft one) expect symsrv's agent.
        .user_agent("Microsoft-Symbol-Server/10.0.0.0")
        // A server that doesn't start answering within half a minute is
        // taken to be down; a large PDB may take a while to arrive.
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_response(Some(Duration::from_secs(30)))
        .timeout_recv_body(Some(Duration::from_secs(600)))
        .http_status_as_error(false)
        .build()
        .into();
    let mut resp = agent.get(url).call().map_err(|e| format!("{url}: {e}"))?;
    let status = resp.status().as_u16();
    if status == 404 || status == 410 {
        return Ok(Got::NotFound);
    }
    if !(200..300).contains(&status) {
        return Err(format!("{url}: the server answered {status}"));
    }
    let data = resp
        .body_mut()
        .with_config()
        .limit(4 << 30)
        .read_to_vec()
        .map_err(|e| format!("{url}: {e}"))?;
    Ok(Got::Data(data))
}

/// The one file in a CAB archive (a compressed `.pd_` / `.dl_`).
fn uncab(data: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut cab =
        cab::Cabinet::new(std::io::Cursor::new(data)).map_err(|e| format!("bad CAB file: {e}"))?;
    let name = cab
        .folder_entries()
        .flat_map(|f| f.file_entries())
        .map(|f| f.name().to_string())
        .next()
        .ok_or("empty CAB file")?;
    let mut out = Vec::new();
    cab.read_file(&name)
        .and_then(|mut r| r.read_to_end(&mut out))
        .map_err(|e| format!("bad CAB file: {e}"))?;
    Ok(out)
}

/// Write `data` to `dest` (through a temporary file, so that a parallel
/// reader never sees half a file).
fn store(dest: &Path, data: &[u8]) -> Result<(), String> {
    let dir = dest.parent().ok_or("bad cache path")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = dir.join(format!(
        ".{}.{}.part",
        dest.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("download"),
        std::process::id()
    ));
    std::fs::write(&tmp, data).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {e}", dest.display())
    })
}

/// Download `name` with key `key` (e.g. `GUIDAGE` for a PDB) from the
/// server into its cache, as `cache/name/KEY/name`. `check` says whether
/// the file is the right one; a wrong file is not kept.
pub fn fetch(
    url: &str,
    cache: &Path,
    name: &str,
    key: &str,
    check: &dyn Fn(&Path) -> Result<(), String>,
) -> Result<Option<PathBuf>, String> {
    let dest = cache.join(name).join(key).join(name);
    if dest.is_file() {
        return Ok(Some(dest));
    }
    let base = format!("{url}/{name}/{key}");
    let plain = format!("{base}/{name}");
    if missed(&plain) || is_down(url) {
        return Ok(None);
    }
    let host = url
        .split("://")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .unwrap_or(url);
    eprintln!("kire: looking for {name} on {host}");
    let mut data = match get_from(url, &plain)? {
        Got::Data(d) => Some(d),
        Got::NotFound => None,
    };
    if data.is_none() {
        // Compressed: name.pd_ (a CAB holding name.pdb).
        let mut packed = name.to_string();
        packed.pop();
        packed.push('_');
        if let Got::Data(d) = get_from(url, &format!("{base}/{packed}"))? {
            data = Some(uncab(d)?);
        }
    }
    if data.is_none() {
        // file.ptr: "PATH:\\server\share\name.pdb" (or "MSG: ...").
        if let Got::Data(d) = get_from(url, &format!("{base}/file.ptr"))? {
            let text = String::from_utf8_lossy(&d);
            if let Some(p) = text.trim().strip_prefix("PATH:") {
                let p = PathBuf::from(p.trim());
                if p.is_file() {
                    data = Some(std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?);
                }
            }
        }
    }
    let Some(data) = data else {
        remember_miss(&plain);
        return Ok(None);
    };
    store(&dest, &data)?;
    if let Err(why) = check(&dest) {
        let _ = std::fs::remove_file(&dest);
        return Err(format!("{plain} {why}"));
    }
    Ok(Some(dest))
}

// ---------------------------------------------------------------------------
// debuginfod (ELF debug files by build ID)
// ---------------------------------------------------------------------------

/// debuginfod servers from `DEBUGINFOD_URLS` (separated by spaces).
pub fn debuginfod_urls() -> Vec<String> {
    std::env::var("DEBUGINFOD_URLS")
        .unwrap_or_default()
        .split_whitespace()
        .filter(|u| is_url(u))
        .map(|u| u.trim_end_matches('/').to_string())
        .collect()
}

/// The debuginfod client cache, shared with gdb and the elfutils tools:
/// `$DEBUGINFOD_CACHE_PATH`, or `debuginfod_client` in the user's cache.
pub fn debuginfod_cache() -> PathBuf {
    if let Some(d) = std::env::var_os("DEBUGINFOD_CACHE_PATH").filter(|v| !v.is_empty()) {
        return PathBuf::from(d);
    }
    if let Some(d) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(d).join("debuginfod_client");
    }
    if let Some(h) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(h).join(".cache").join("debuginfod_client");
    }
    std::env::temp_dir().join("debuginfod_client")
}

/// Download the debug file of build ID `id` (hex) from a debuginfod
/// server into `cache/ID/debuginfo`.
pub fn fetch_debuginfod(
    url: &str,
    cache: &Path,
    id: &str,
    check: &dyn Fn(&Path) -> Result<(), String>,
) -> Result<Option<PathBuf>, String> {
    let dest = cache.join(id).join("debuginfo");
    if dest.is_file() {
        return Ok(Some(dest));
    }
    let full = format!("{url}/buildid/{id}/debuginfo");
    if missed(&full) || is_down(url) {
        return Ok(None);
    }
    let host = url
        .split("://")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .unwrap_or(url);
    eprintln!("kire: looking for build ID {id} on {host}");
    let data = match get_from(url, &full)? {
        Got::Data(d) => d,
        Got::NotFound => {
            remember_miss(&full);
            return Ok(None);
        }
    };
    store(&dest, &data)?;
    if let Err(why) = check(&dest) {
        let _ = std::fs::remove_file(&dest);
        return Err(format!("{full} {why}"));
    }
    Ok(Some(dest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_paths() {
        let e = parse(
            r"C:\sym; cache*D:\cache ;srv*C:\down*\\share\st*https://msdl.microsoft.com/download/symbols/;srv*https://x.example/s;symsrv*symsrv.dll*E:\c*http://h/s;srv*F:\only",
        );
        assert_eq!(e[0], Element::Dir(PathBuf::from(r"C:\sym")));
        assert_eq!(e[1], Element::Dir(PathBuf::from(r"D:\cache")));
        assert_eq!(
            e[2],
            Element::Server {
                cache: PathBuf::from(r"C:\down"),
                stores: vec![PathBuf::from(r"\\share\st")],
                url: "https://msdl.microsoft.com/download/symbols".into()
            }
        );
        // No store of its own: the cache* directory.
        assert_eq!(
            e[3],
            Element::Server {
                cache: PathBuf::from(r"D:\cache"),
                stores: vec![],
                url: "https://x.example/s".into()
            }
        );
        assert_eq!(
            e[4],
            Element::Server {
                cache: PathBuf::from(r"E:\c"),
                stores: vec![],
                url: "http://h/s".into()
            }
        );
        assert_eq!(e[5], Element::Dir(PathBuf::from(r"F:\only")));
        assert_eq!(e.len(), 6);
    }
}

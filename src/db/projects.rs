//! The project a running `db serve` (its page and its `/mcp`) or `db mcp`
//! works on, switched while it runs: one for the whole server (the page
//! and every MCP client together), chosen among the projects of one
//! folder (the starting project's, or `--projects-dir`), by name only, so
//! no client reaches other files. New projects are made there, empty.
//! Since change 624.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};

use serde_json::{Value, json};

/// The extension a project made here gets (`kire db NAME.db ...`).
const EXT: &str = "db";

struct Projects {
    dir: PathBuf,
    current: RwLock<PathBuf>,
    /// Bumped at each switch: whoever keeps a connection opens it again.
    generation: AtomicU64,
    read_only: bool,
}

static PROJECTS: OnceLock<Projects> = OnceLock::new();

/// Set up for a server started on `start` (once per process).
pub(crate) fn init(start: &Path, dir: Option<&Path>, read_only: bool) {
    let start = std::path::absolute(start).unwrap_or_else(|_| start.to_path_buf());
    let dir = match dir {
        Some(d) => std::path::absolute(d).unwrap_or_else(|_| d.to_path_buf()),
        None => start.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(".")),
    };
    let _ = PROJECTS.set(Projects {
        dir,
        current: RwLock::new(start),
        generation: AtomicU64::new(0),
        read_only,
    });
}

/// The project now: the one switched to, or `given` where no server set
/// this up (the command line's tools).
pub(crate) fn current(given: &Path) -> PathBuf {
    match PROJECTS.get() {
        Some(p) => p.current.read().unwrap_or_else(|e| e.into_inner()).clone(),
        None => given.to_path_buf(),
    }
}

/// How many switches so far (a connection opened at another one is stale).
pub(crate) fn generation() -> u64 {
    PROJECTS.get().map_or(0, |p| p.generation.load(Ordering::SeqCst))
}

fn state() -> Result<&'static Projects, String> {
    PROJECTS
        .get()
        .ok_or_else(|| "switching projects needs a running server (db serve or db mcp)".to_string())
}

/// A project's file in the folder, from a name a client gave: no folders,
/// no `..`, the extension added when it has none.
fn path_of(p: &Projects, name: &str) -> Result<PathBuf, String> {
    let name = name.trim();
    let bad = name.is_empty()
        || name.contains(['/', '\\', ':', '\0'])
        || name == "."
        || name == ".."
        || name.starts_with('.');
    if bad {
        return Err(format!(
            "{name:?}: a project is named by its file name in {} (no folders)",
            p.dir.display()
        ));
    }
    let file = if Path::new(name).extension().is_some() {
        name.to_string()
    } else {
        format!("{name}.{EXT}")
    };
    Ok(p.dir.join(file))
}

/// Whether a file is a Kire project (its `meta` table has a schema
/// version), read-only and quick.
fn is_project(path: &Path) -> bool {
    let Ok(c) = rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) else {
        return false;
    };
    c.query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |r| r.get::<_, String>(0))
        .is_ok()
}

/// The projects in the folder, the current one marked.
pub(crate) fn list() -> Result<Value, String> {
    let p = state()?;
    let cur = p.current.read().unwrap_or_else(|e| e.into_inner()).clone();
    let mut out = Vec::new();
    let entries = std::fs::read_dir(&p.dir).map_err(|e| format!("{}: {e}", p.dir.display()))?;
    for e in entries.flatten() {
        let path = e.path();
        if !path.is_file() || path.extension().and_then(|x| x.to_str()) != Some(EXT) || !is_project(&path) {
            continue;
        }
        let meta = e.metadata().ok();
        out.push(json!({
            "name": path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
            "current": path == cur,
            "size": meta.as_ref().map(|m| m.len()),
        }));
    }
    // (The current one also when it lies elsewhere: started on a path
    // outside the folder.)
    if cur.parent() != Some(p.dir.as_path()) {
        out.push(json!({ "name": cur.display().to_string(), "current": true, "elsewhere": true }));
    }
    out.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(json!({
        "folder": p.dir.display().to_string(),
        "current": cur.display().to_string(),
        "read_only": p.read_only,
        "projects": out,
    }))
}

fn switch_to(p: &Projects, path: PathBuf) {
    *p.current.write().unwrap_or_else(|e| e.into_inner()) = path.clone();
    p.generation.fetch_add(1, Ordering::SeqCst);
    // (An analysis from an older Kire is made again in the background, as
    // when a server starts on it.)
    if !p.read_only {
        super::analysis::refresh_in_background(&path);
    }
}

/// Switch to a project of the folder, by name.
pub(crate) fn open(name: &str) -> Result<Value, String> {
    let p = state()?;
    let path = path_of(p, name)?;
    if !path.is_file() {
        return Err(format!("{}: no such project in {}", name.trim(), p.dir.display()));
    }
    if !p.read_only {
        // (Brought up to date first: new tables, upgrades.)
        super::open_quick(&path, false)?;
    }
    if !is_project(&path) {
        return Err(format!("{}: not a Kire project", path.display()));
    }
    let version: String = rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .and_then(|c| c.query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |r| r.get(0)))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if version != super::SCHEMA_VERSION {
        return Err(format!("{}: unsupported project schema version {version}", path.display()));
    }
    switch_to(p, path.clone());
    super::serve::on_project_switched(&path);
    Ok(json!({ "current": path.display().to_string(), "created": false }))
}

/// Make a new, empty project in the folder and switch to it.
pub(crate) fn create(name: &str) -> Result<Value, String> {
    let p = state()?;
    if p.read_only {
        return Err("the server is read-only (--read-only): no new projects".into());
    }
    let path = path_of(p, name)?;
    if path.exists() {
        return Err(format!("{}: there is a file of that name already (open it instead)", path.display()));
    }
    drop(super::open_quick(&path, true)?);
    switch_to(p, path.clone());
    Ok(json!({ "current": path.display().to_string(), "created": true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_stay_in_the_folder() {
        let p = Projects {
            dir: PathBuf::from("/x"),
            current: RwLock::new(PathBuf::from("/x/a.db")),
            generation: AtomicU64::new(0),
            read_only: false,
        };
        assert_eq!(path_of(&p, "b").unwrap(), PathBuf::from("/x/b.db"));
        assert_eq!(path_of(&p, "b.kire").unwrap(), PathBuf::from("/x/b.kire"));
        for bad in ["", "..", "../b", "a/b", "a\\b", "C:b", ".hidden"] {
            assert!(path_of(&p, bad).is_err(), "{bad:?}");
        }
    }
}

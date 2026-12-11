//! Where the project looks for the libraries its binaries need, besides
//! the system's places: folders given (`add -L DIR`, MCP `add_binaries`'
//! `lib_paths`, `db lib-paths --add`), and a sysroot (a copy of another
//! machine's files), kept in the project (`lib_paths`) so every later
//! add, add-again and lookup uses them: the binaries analysed often
//! aren't installed, so their libraries aren't where the system keeps
//! them.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, params};

use super::resolve::Searcher;

fn e(err: rusqlite::Error) -> String {
    err.to_string()
}

/// The folders kept, in the order given, and the sysroot.
pub(crate) fn stored(conn: &Connection) -> Result<(Vec<PathBuf>, Option<PathBuf>), String> {
    let mut st = conn
        .prepare("SELECT path, kind FROM lib_paths ORDER BY rowid")
        .map_err(e)?;
    let rows: Vec<(String, String)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    let mut dirs = Vec::new();
    let mut sysroot = None;
    for (p, k) in rows {
        if k == "sysroot" {
            sysroot = Some(PathBuf::from(p));
        } else {
            dirs.push(PathBuf::from(p));
        }
    }
    Ok((dirs, sysroot))
}

fn absolute(p: &Path) -> PathBuf {
    super::resolve::normalize(&std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf()))
}

/// Keep folders (and a sysroot) in the project; those new, as kept.
pub(crate) fn keep(
    conn: &Connection,
    dirs: &[PathBuf],
    sysroot: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    let mut new = Vec::new();
    for d in dirs {
        let d = absolute(d);
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO lib_paths(path, kind, added) VALUES (?1, 'lib', ?2)",
                params![d.to_string_lossy(), super::now()],
            )
            .map_err(e)?;
        if n > 0 {
            new.push(d);
        }
    }
    if let Some(r) = sysroot {
        let r = absolute(r);
        conn.execute("DELETE FROM lib_paths WHERE kind = 'sysroot'", [])
            .map_err(e)?;
        conn.execute(
            "INSERT OR REPLACE INTO lib_paths(path, kind, added) VALUES (?1, 'sysroot', ?2)",
            params![r.to_string_lossy(), super::now()],
        )
        .map_err(e)?;
    }
    Ok(new)
}

/// Stop looking in folders (or, with `sysroot`, under the sysroot).
pub(crate) fn forget(conn: &Connection, dirs: &[PathBuf], sysroot: bool) -> Result<usize, String> {
    let mut n = 0;
    for d in dirs {
        for p in [d.clone(), absolute(d)] {
            n += conn
                .execute(
                    "DELETE FROM lib_paths WHERE path = ?1 AND kind = 'lib'",
                    [p.to_string_lossy()],
                )
                .map_err(e)?;
        }
    }
    if sysroot {
        n += conn
            .execute("DELETE FROM lib_paths WHERE kind = 'sysroot'", [])
            .map_err(e)?;
    }
    Ok(n)
}

/// The searcher for an add: the folders given first, then those kept;
/// the sysroot given, or the one kept. What is given is kept.
pub(crate) fn searcher(
    conn: &Connection,
    given: &[PathBuf],
    sysroot: Option<&Path>,
) -> Result<Searcher, String> {
    keep(conn, given, sysroot)?;
    let (kept, kept_root) = stored(conn)?;
    let mut extra: Vec<PathBuf> = given.iter().map(|d| absolute(d)).collect();
    for d in kept {
        if !extra.contains(&d) {
            extra.push(d);
        }
    }
    Ok(Searcher {
        extra,
        sysroot: sysroot.map(absolute).or(kept_root),
    })
}

/// The libraries the project's binaries need that weren't found, looked
/// for in `dirs` (by name; a PE's case-blind) and added (with what they
/// need). What adding them said, if anything was found.
pub(crate) fn add_found(conn: &mut Connection, dirs: &[PathBuf]) -> Result<Option<String>, String> {
    let missing: Vec<(String, String)> = {
        let mut st = conn
            .prepare(
                "SELECT DISTINCT d.library, b.format FROM dependencies d JOIN binaries b ON b.id = d.binary_id
                 WHERE d.resolved_id IS NULL AND d.lookup = 'not-found'",
            )
            .map_err(e)?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
    };
    let mut found: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        let names: Vec<(String, PathBuf)> = rd
            .flatten()
            .filter(|x| x.path().is_file())
            .map(|x| (x.file_name().to_string_lossy().into_owned(), x.path()))
            .collect();
        for (lib, format) in &missing {
            let base = Path::new(lib)
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_else(|| lib.clone());
            let pe = format.starts_with("pe");
            if let Some((_, p)) = names.iter().find(|(n, _)| {
                if pe {
                    n.eq_ignore_ascii_case(&base)
                } else {
                    *n == base
                }
            }) && !found.contains(p)
            {
                found.push(p.clone());
            }
        }
    }
    if found.is_empty() {
        return Ok(None);
    }
    let out = super::add_paths(conn, &found, true, false, false, super::Embed::Added, true)?;
    Ok(Some(out))
}

/// `db PROJECT lib-paths [--add DIR]... [--remove DIR]... [--sysroot DIR |
/// --no-sysroot]`: what the project keeps, after the changes; libraries
/// not found before that are in a folder added, added.
pub fn cli(
    conn: &mut Connection,
    add: &[PathBuf],
    remove: &[PathBuf],
    sysroot: Option<&Path>,
    no_sysroot: bool,
    out: &mut String,
) -> Result<(), String> {
    let gone = forget(conn, remove, no_sysroot)?;
    if gone > 0 {
        out.push_str(&format!("{gone} taken out\n"));
    }
    let new = keep(conn, add, sysroot)?;
    let (dirs, root) = stored(conn)?;
    out.push_str(&text(&dirs, root.as_deref()));
    if !new.is_empty() {
        match add_found(conn, &new)? {
            Some(said) => {
                out.push_str("\nLibraries not found before, in the folders added:\n");
                out.push_str(&said);
            }
            None => {
                out.push_str("(no library the project's binaries lacked is in the folders added)\n")
            }
        }
    }
    Ok(())
}

/// The folders and sysroot as text.
pub(crate) fn text(dirs: &[PathBuf], root: Option<&Path>) -> String {
    let mut out = String::new();
    if dirs.is_empty() {
        out.push_str(
            "Library folders: none kept (only the binaries' own folders and the system's)\n",
        );
    } else {
        out.push_str("Library folders (looked in before the system's):\n");
        for d in dirs {
            out.push_str(&format!("  {}\n", d.display()));
        }
    }
    if let Some(r) = root {
        out.push_str(&format!("Sysroot: {}\n", r.display()));
    }
    out
}

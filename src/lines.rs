//! DWARF line information for `-l` (line numbers) and `-S` (source
//! interleaving) during disassembly.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

use gimli::{EndianArcSlice, Reader as _, RelocateReader, RunTimeEndian};
use object::{Object, ObjectSection};

/// Relocations for one DWARF section (needed for relocatable objects).
#[derive(Debug, Default, Clone)]
pub struct Relocs(Option<Arc<object::RelocationMap>>);

impl gimli::read::Relocate<usize> for Relocs {
    fn relocate_address(&self, offset: usize, value: u64) -> gimli::Result<u64> {
        Ok(match &self.0 {
            Some(m) => m.relocate(offset as u64, value),
            None => value,
        })
    }

    fn relocate_offset(&self, offset: usize, value: usize) -> gimli::Result<usize> {
        match &self.0 {
            Some(m) => {
                <usize as gimli::ReaderOffset>::from_u64(m.relocate(offset as u64, value as u64))
            }
            None => Ok(value),
        }
    }
}

/// The DWARF sections are copied, so line information outlives the file.
pub type Reader = RelocateReader<EndianArcSlice<RunTimeEndian>, Relocs>;

/// The DWARF of an object file (relocated, for relocatable objects).
pub fn load_dwarf_sections(file: &object::File<'_>) -> Option<gimli::Dwarf<Reader>> {
    let endian = if file.is_little_endian() {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    };
    let relocatable = file.kind() == object::ObjectKind::Relocatable;
    let load = |id: gimli::SectionId| -> Result<Reader, gimli::Error> {
        let Some(section) = file.section_by_name(id.name()) else {
            return Ok(RelocateReader::new(
                EndianArcSlice::new(Arc::from(&[][..]), endian),
                Relocs(None),
            ));
        };
        let data: Arc<[u8]> = match section.uncompressed_data() {
            Ok(d) => Arc::from(&*d),
            Err(_) => Arc::from(&[][..]),
        };
        let relocs = if relocatable {
            Relocs(Some(Arc::new(section.relocation_map().unwrap_or_default())))
        } else {
            Relocs(None)
        };
        Ok(RelocateReader::new(
            EndianArcSlice::new(data, endian),
            relocs,
        ))
    };
    gimli::Dwarf::load(load).ok()
}

/// One row of the line table, valid for `[start, end)`.
struct Row {
    start: u64,
    end: u64,
    file: usize,
    line: u32,
    discriminator: u32,
}

/// A resolved source position.
pub struct Loc {
    pub file: String,
    pub line: u32,
    pub discriminator: u32,
    pub function: Option<String>,
}

pub struct LineInfo {
    ctx: Option<addr2line::Context<Reader>>,
    files: Vec<String>,
    rows: Vec<Row>,
    /// Function ranges (start, end, name), when there is no DWARF context
    /// to name the function (PDB line information).
    funcs: Vec<(u64, u64, String)>,
}

fn reader_string(
    dwarf: &gimli::Dwarf<Reader>,
    unit: &gimli::Unit<Reader>,
    attr: gimli::AttributeValue<Reader>,
) -> Option<String> {
    let r = dwarf.attr_string(unit, attr).ok()?;
    let s = gimli::Reader::to_string_lossy(&r).ok()?;
    Some(s.into_owned())
}

fn is_absolute(p: &str) -> bool {
    p.starts_with('/') || p.starts_with('\\') || (p.len() > 2 && p.as_bytes()[1] == b':')
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else if dir.ends_with('/') || dir.ends_with('\\') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

impl LineInfo {
    /// Load DWARF from an object file. Without DWARF, lookups still report
    /// the enclosing symbol, as BFD does.
    pub fn load(file: &object::File<'_>) -> Option<LineInfo> {
        Some(Self::load_dwarf(file).unwrap_or(LineInfo {
            ctx: None,
            files: Vec::new(),
            rows: Vec::new(),
            funcs: Vec::new(),
        }))
    }

    /// Line information from another source (a PDB): rows of
    /// (start, end, file, line), and function ranges for the names.
    /// A row with `end == start` runs to the next row.
    pub fn from_rows(
        mut input: Vec<(u64, u64, String, u32)>,
        mut funcs: Vec<(u64, u64, String)>,
    ) -> LineInfo {
        input.sort_by_key(|r| r.0);
        let mut files: Vec<String> = Vec::new();
        let mut ids: HashMap<String, usize> = HashMap::new();
        let mut rows = Vec::with_capacity(input.len());
        for i in 0..input.len() {
            let (start, mut end, ref file, line) = input[i];
            if end <= start {
                end = input
                    .get(i + 1)
                    .map(|n| n.0)
                    .unwrap_or(start + 1)
                    .max(start + 1);
            }
            let id = *ids.entry(file.clone()).or_insert_with(|| {
                files.push(file.clone());
                files.len() - 1
            });
            rows.push(Row {
                start,
                end,
                file: id,
                line,
                discriminator: 0,
            });
        }
        funcs.sort_by_key(|f| f.0);
        LineInfo {
            ctx: None,
            files,
            rows,
            funcs,
        }
    }

    /// The function containing `addr`, by the function ranges.
    fn range_function(&self, addr: u64) -> Option<&str> {
        let i = self.funcs.partition_point(|f| f.0 <= addr);
        self.funcs[..i]
            .iter()
            .rev()
            .find(|f| addr < f.1)
            .map(|f| f.2.as_str())
    }

    fn load_dwarf(file: &object::File<'_>) -> Option<LineInfo> {
        let dwarf = load_dwarf_sections(file)?;
        if gimli::Section::reader(&dwarf.debug_line).is_empty() {
            return None;
        }

        let mut files: Vec<String> = Vec::new();
        let mut file_ids: HashMap<String, usize> = HashMap::new();
        let mut rows: Vec<Row> = Vec::new();
        let mut units = dwarf.units();
        while let Ok(Some(header)) = units.next() {
            let Ok(unit) = dwarf.unit(header) else {
                continue;
            };
            let Some(program) = unit.line_program.clone() else {
                continue;
            };
            let comp_dir = unit
                .comp_dir
                .as_ref()
                .and_then(|d| {
                    gimli::Reader::to_string_lossy(d)
                        .ok()
                        .map(|s| s.into_owned())
                })
                .unwrap_or_default();
            let mut path_cache: HashMap<u64, usize> = HashMap::new();
            let mut seq: Vec<(u64, usize, u32, u32)> = Vec::new();
            let mut state = program.rows();
            while let Ok(Some((hdr, row))) = state.next_row() {
                if row.end_sequence() {
                    let end = row.address();
                    for (i, r) in seq.iter().enumerate() {
                        let next = seq.get(i + 1).map(|n| n.0).unwrap_or(end);
                        if next > r.0 {
                            rows.push(Row {
                                start: r.0,
                                end: next,
                                file: r.1,
                                line: r.2,
                                discriminator: r.3,
                            });
                        }
                    }
                    seq.clear();
                    continue;
                }
                let file_index = row.file_index();
                let fid = match path_cache.get(&file_index) {
                    Some(id) => *id,
                    None => {
                        let path = match row.file(hdr) {
                            Some(entry) => {
                                let name = reader_string(&dwarf, &unit, entry.path_name())
                                    .unwrap_or_default();
                                if is_absolute(&name) {
                                    name
                                } else {
                                    let dir = entry
                                        .directory(hdr)
                                        .and_then(|d| reader_string(&dwarf, &unit, d))
                                        .unwrap_or_default();
                                    let dir = if dir.is_empty() || is_absolute(&dir) {
                                        dir
                                    } else {
                                        join(&comp_dir, &dir)
                                    };
                                    let dir = if dir.is_empty() {
                                        comp_dir.clone()
                                    } else {
                                        dir
                                    };
                                    join(&dir, &name)
                                }
                            }
                            None => "???".to_string(),
                        };
                        let id = *file_ids.entry(path.clone()).or_insert_with(|| {
                            files.push(path);
                            files.len() - 1
                        });
                        path_cache.insert(file_index, id);
                        id
                    }
                };
                let line = row.line().map(|l| l.get() as u32).unwrap_or(0);
                // Several rows at one address: the last one wins.
                if let Some(last) = seq.last_mut()
                    && last.0 == row.address()
                {
                    *last = (row.address(), fid, line, row.discriminator() as u32);
                    continue;
                }
                seq.push((row.address(), fid, line, row.discriminator() as u32));
            }
        }
        rows.sort_by_key(|r| r.start);
        let ctx = addr2line::Context::from_dwarf(dwarf).ok();
        Some(LineInfo {
            ctx,
            files,
            rows,
            funcs: Vec::new(),
        })
    }

    /// The line table rows that start in `start..end`, plus the one
    /// covering `start`: (address, file, line), by address.
    pub fn rows_in(&self, start: u64, end: u64) -> Vec<(u64, &str, u32)> {
        let i = self.rows.partition_point(|r| r.start <= start);
        let first = self.rows[..i]
            .iter()
            .rev()
            .find(|r| start < r.end)
            .map(|r| (start, self.files[r.file].as_str(), r.line));
        let mut out: Vec<(u64, &str, u32)> = first.into_iter().collect();
        for r in &self.rows[i..] {
            if r.start >= end {
                break;
            }
            out.push((r.start, self.files[r.file].as_str(), r.line));
        }
        out.retain(|r| r.2 > 0);
        out.dedup_by(|b, a| a.1 == b.1 && a.2 == b.2);
        out
    }

    pub fn find(&self, addr: u64, fallback_function: Option<&str>) -> Option<Loc> {
        let i = self.rows.partition_point(|r| r.start <= addr);
        let Some(row) = self.rows[..i].iter().rev().find(|r| addr < r.end) else {
            // No line info: like BFD, still report the enclosing symbol.
            return fallback_function.map(|f| Loc {
                file: String::new(),
                line: 0,
                discriminator: 0,
                function: Some(f.to_string()),
            });
        };
        let function =
            self.ctx
                .as_ref()
                .and_then(|ctx| match ctx.find_frames(addr).skip_all_loads() {
                    Ok(mut frames) => match frames.next() {
                        Ok(Some(frame)) => frame
                            .function
                            .and_then(|f| f.raw_name().ok().map(|n| n.into_owned())),
                        _ => None,
                    },
                    Err(_) => None,
                });
        let function = function
            .or_else(|| self.range_function(addr).map(str::to_string))
            .or_else(|| fallback_function.map(|f| f.to_string()));
        Some(Loc {
            file: self.files[row.file].clone(),
            line: row.line,
            discriminator: row.discriminator,
            function,
        })
    }
}

/// A source file being shown with `-S`.
struct SourceFile {
    lines: Vec<String>,
    last_line: u32,
    max_printed: u32,
    first: bool,
}

/// State carried across instructions, as in objdump's `show_line`.
pub struct LineState {
    pub with_lines: bool,
    pub with_source: bool,
    pub demangle: bool,
    prev_function: Option<String>,
    prev_line: Option<u32>,
    prev_discriminator: u32,
    sources: HashMap<String, Option<SourceFile>>,
    /// Where to look for source files whose recorded path doesn't exist
    /// here (see `find_source`).
    pub source_dirs: Vec<std::path::PathBuf>,
}

/// The source file recorded as `file`, on this machine: the path itself,
/// its spelling on the other side of WSL, or, for a file built elsewhere,
/// the longest tail of its path found under one of `dirs`
/// (`/build/proj/src/a.c` is found as `DIR/src/a.c` or `DIR/a.c`).
pub fn find_source(file: &str, dirs: &[std::path::PathBuf]) -> Option<std::path::PathBuf> {
    use std::path::{Path, PathBuf};
    if Path::new(file).is_file() {
        return Some(PathBuf::from(file));
    }
    if let Some(o) = crate::util::other_system_path(file)
        && Path::new(&o).is_file()
    {
        return Some(PathBuf::from(o));
    }
    let parts: Vec<&str> = file
        .split(['/', '\\'])
        .filter(|p| !p.is_empty() && !p.ends_with(':'))
        .collect();
    for skip in 0..parts.len() {
        let tail: PathBuf = parts[skip..].iter().collect();
        for d in dirs {
            let p = d.join(&tail);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// `dir` and the directories above it (a few levels): where the sources
/// of a binary in a build tree usually are.
pub fn with_parents(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let dir = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    dir.ancestors()
        .take(6)
        .filter(|a| a.parent().is_some())
        .map(|a| a.to_path_buf())
        .collect()
}

const SHOW_PRECEDING_CONTEXT_LINES: u32 = 5;

impl LineState {
    pub fn new(with_lines: bool, with_source: bool, demangle: bool) -> LineState {
        LineState {
            with_lines,
            with_source,
            demangle,
            prev_function: None,
            prev_line: None,
            prev_discriminator: 0,
            sources: HashMap::new(),
            source_dirs: Vec::new(),
        }
    }

    pub fn show(
        &mut self,
        info: &LineInfo,
        addr: u64,
        fallback_function: Option<&str>,
        out: &mut String,
    ) {
        let Some(loc) = info.find(addr, fallback_function) else {
            return;
        };
        let function = loc.function.clone().filter(|f| !f.is_empty());
        let fn_changed = function.is_some() && function != self.prev_function;
        if self.with_lines {
            if let Some(f) = &function
                && fn_changed
            {
                let _ = writeln!(out, "{}():", crate::symbols::display_name(f, self.demangle));
                self.prev_line = None;
            }
            if loc.line > 0
                && (Some(loc.line) != self.prev_line
                    || loc.discriminator != self.prev_discriminator)
            {
                if loc.discriminator > 0 {
                    let _ = writeln!(
                        out,
                        "{}:{} (discriminator {})",
                        loc.file, loc.line, loc.discriminator
                    );
                } else {
                    let _ = writeln!(out, "{}:{}", loc.file, loc.line);
                }
            }
        }
        if self.with_source && loc.line > 0 {
            let dirs = &self.source_dirs;
            let entry = self.sources.entry(loc.file.clone()).or_insert_with(|| {
                find_source(&loc.file, dirs)
                    .and_then(|p| std::fs::read(p).ok())
                    .map(|bytes| SourceFile {
                        lines: String::from_utf8_lossy(&bytes)
                            .split_inclusive('\n')
                            .map(|s| s.to_string())
                            .collect(),
                        last_line: 0,
                        max_printed: 0,
                        first: true,
                    })
            });
            if let Some(p) = entry {
                let line = loc.line;
                if line != p.last_line {
                    // Show a few lines of context, but never repeat lines
                    // already printed (objdump's SHOW_PRECEDING_CONTEXT_LINES).
                    let mut l = line.saturating_sub(SHOW_PRECEDING_CONTEXT_LINES).max(1);
                    if p.max_printed >= l {
                        l = if p.max_printed < line {
                            p.max_printed + 1
                        } else {
                            line
                        };
                    }
                    for n in l..=line {
                        if let Some(text) = p.lines.get(n as usize - 1) {
                            out.push_str(text);
                            if !text.ends_with('\n') {
                                out.push('\n');
                            }
                        }
                    }
                    if p.max_printed < line {
                        p.max_printed = line;
                    }
                    p.last_line = line;
                    p.first = false;
                }
            }
        }
        if fn_changed {
            self.prev_function = function;
        }
        if loc.line > 0 && Some(loc.line) != self.prev_line {
            self.prev_line = Some(loc.line);
        }
        self.prev_discriminator = loc.discriminator;
    }
}

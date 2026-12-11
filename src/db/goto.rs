//! Go to an address as a crash report gives it: `0x4012a3`, a backtrace
//! line (`./prog(+0x12a3) [0x55d4c00012a3]`, `./prog(main+0x1a)`), a
//! module and an offset (`prog.exe+0x12a3`, WinDbg's `prog!main+0x1a`), or
//! a sum (`0x55d4c00012a3-0x55d4c0000000`, the address minus where the
//! program was loaded).

use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};

/// What an address expression came to: the address, and how it was read.
#[derive(Debug, PartialEq)]
pub struct Resolved {
    pub address: u64,
    pub how: String,
}

/// Where the binary's code is, for names in an expression.
pub trait Names {
    /// The address of a function or symbol of this name.
    fn named(&self, name: &str) -> Option<u64>;
    /// Is this the binary's own name (`prog`, `prog.exe`)?
    fn is_module(&self, name: &str) -> bool;
    /// Where a module offset counts from: the image base on Windows (an
    /// RVA), 0 elsewhere (glibc's `+0x...` is from where the program was
    /// loaded, and a position-independent program's addresses start at 0).
    fn base(&self) -> u64;
}

/// Read an address expression.
pub fn resolve(q: &str, names: &dyn Names) -> Result<Resolved, String> {
    let q = q.trim();
    if q.is_empty() {
        return Err("no address given".into());
    }
    // A backtrace line: what is between the parentheses, or else the
    // address in brackets.
    let mut text = q.to_string();
    let mut how = Vec::new();
    if let (Some(o), Some(c)) = (q.find('('), q.rfind(')'))
        && o < c
    {
        let inside = q[o + 1..c].trim();
        if !inside.is_empty() {
            text = inside.to_string();
            how.push("the part in parentheses of a backtrace line".to_string());
        } else if let (Some(o), Some(c)) = (q.find('['), q.rfind(']'))
            && o < c
        {
            text = q[o + 1..c].trim().to_string();
            how.push("the address in brackets of a backtrace line".to_string());
        }
    } else if let (Some(o), Some(c)) = (q.find('['), q.rfind(']'))
        && o < c
        && q[..o].trim().is_empty()
    {
        text = q[o + 1..c].trim().to_string();
    }
    // WinDbg: `module!symbol+0x10`.
    if let Some(i) = text.find('!') {
        let module = text[..i].trim();
        if names.is_module(module) || !module.contains(' ') {
            text = text[i + 1..].to_string();
        }
    }
    // A sum of terms.
    let mut total: i128 = 0;
    let mut sign: i128 = 1;
    let mut first = true;
    let mut term = String::new();
    let mut terms: Vec<(i128, String)> = Vec::new();
    for ch in text.chars() {
        if ch == '+' || ch == '-' {
            if !term.trim().is_empty() {
                terms.push((sign, term.trim().to_string()));
            } else if first && ch == '+' {
                // `+0x12a3`: from where the module was loaded.
                terms.push((1, "\u{0}base".into()));
            }
            first = false;
            term.clear();
            sign = if ch == '+' { 1 } else { -1 };
        } else {
            if !ch.is_whitespace() {
                first = false;
            }
            term.push(ch);
        }
    }
    if !term.trim().is_empty() {
        terms.push((sign, term.trim().to_string()));
    }
    if terms.is_empty() {
        return Err(format!("no address in {q:?}"));
    }
    for (sign, t) in &terms {
        let v = if t == "\u{0}base" {
            if names.base() != 0 {
                how.push(format!("an offset from the image base {:#x}", names.base()));
            }
            names.base()
        } else if let Some(v) = number(t) {
            v
        } else if names.is_module(t) {
            how.push(if names.base() != 0 {
                format!("{t}: the image base {:#x}", names.base())
            } else {
                format!("{t}: where it was loaded")
            });
            names.base()
        } else if let Some(a) = names.named(t) {
            how.push(format!("{t} at {a:#x}"));
            a
        } else {
            return Err(format!(
                "{t:?} is neither an address nor a name in this binary"
            ));
        };
        total += sign * v as i128;
    }
    if !(0..=u64::MAX as i128).contains(&total) {
        return Err(format!("{q:?} comes to a negative address"));
    }
    Ok(Resolved {
        address: total as u64,
        how: how.join("; "),
    })
}

/// A number: hexadecimal (`0x12a3`, `12a3`, `12a3h`), or decimal with `#`
/// or `0n` (`#4771`, WinDbg's `0n4771`).
fn number(t: &str) -> Option<u64> {
    let t = t.trim().replace('`', "");
    if let Some(d) = t.strip_prefix('#').or_else(|| t.strip_prefix("0n")) {
        return d.parse().ok();
    }
    let h = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .or_else(|| t.strip_suffix('h'))
        .unwrap_or(&t);
    if h.is_empty() || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(h, 16).ok()
}

/// A binary of the project, for `resolve`.
struct Project<'c> {
    conn: &'c Connection,
    binary_id: i64,
    name: String,
    base: u64,
}

impl Names for Project<'_> {
    fn named(&self, name: &str) -> Option<u64> {
        if let Ok(v) = super::funcs::find(self.conn, self.binary_id, name)
            && let Some(f) = v.first()
        {
            return Some(f.address as u64);
        }
        self.conn
            .query_row(
                "SELECT address FROM symbols WHERE binary_id = ?1 AND (name = ?2 OR demangled = ?2)
                 ORDER BY exported DESC LIMIT 1",
                rusqlite::params![self.binary_id, name],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .ok()
            .flatten()
            .map(|a| a as u64)
    }

    fn is_module(&self, name: &str) -> bool {
        let n = name.rsplit(['/', '\\']).next().unwrap_or(name);
        let stem = |s: &str| {
            let s = s.to_ascii_lowercase();
            match s.rsplit_once('.') {
                Some((a, "exe" | "dll" | "so" | "sys" | "dylib" | "efi")) => a.to_string(),
                _ => s,
            }
        };
        !n.is_empty() && stem(n) == stem(&self.name)
    }

    fn base(&self) -> u64 {
        self.base
    }
}

/// `/api/binary/ID/goto?q=...`: where an address expression is: the
/// function (and the instruction) or the data.
pub fn goto(conn: &Connection, binary_id: i64, q: &str) -> Result<Value, (u16, String)> {
    let (name, format, base): (String, String, Option<i64>) = conn
        .query_row(
            "SELECT name, format, image_base FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| (404, e.to_string()))?;
    let pe = format.starts_with("pe");
    let p = Project {
        conn,
        binary_id,
        name,
        base: if pe { base.unwrap_or(0) as u64 } else { 0 },
    };
    let r = resolve(q, &p).map_err(|m| (400, m))?;
    let a = r.address;
    let hexa = format!("{a:x}");
    let mut v = super::data::at(conn, binary_id, &hexa)?;
    v["how"] = json!(r.how);
    // In a function: the instruction, and, for an address a call returns
    // to (a backtrace's frames after the first), the call.
    let f: Option<(i64, i64)> = conn
        .query_row(
            "SELECT id, address FROM functions WHERE binary_id = ?1 AND address <= ?2 AND ?2 < address + MAX(size, 1)
             AND import_name IS NULL ORDER BY address DESC LIMIT 1",
            rusqlite::params![binary_id, a as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| (500, e.to_string()))?;
    if let Some((id, start)) = f {
        let call: Option<i64> = conn
            .query_row(
                "SELECT site FROM calls WHERE caller_id = ?1 AND site < ?2 AND site >= ?2 - 15
                 ORDER BY site DESC LIMIT 1",
                rusqlite::params![id, a as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| (500, e.to_string()))?;
        let starts = super::funcs::instruction_starts(conn, id).unwrap_or_default();
        if let Some(k) = starts.iter().rposition(|&s| s <= a) {
            v["instruction"] = json!(format!("{:x}", starts[k]));
            // An address a call returns to (a backtrace's frames after
            // the first): the call is the instruction before.
            if starts[k] == a && k > 0 && call == Some(starts[k - 1] as i64) {
                v["call_before"] = json!(format!("{:x}", starts[k - 1]));
            }
        }
        v["href"] = json!(format!(
            "#/f/{id}?at={}",
            v["instruction"]
                .as_str()
                .map(str::to_string)
                .unwrap_or(hexa.clone())
        ));
        v["function_id"] = json!(id);
        v["function_address"] = json!(format!("{start:x}"));
    } else if v["section"].is_string() {
        v["href"] = json!(format!("#/b/{binary_id}/data?at={hexa}"));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct T;
    impl Names for T {
        fn named(&self, name: &str) -> Option<u64> {
            (name == "main").then_some(0x1150)
        }
        fn is_module(&self, name: &str) -> bool {
            matches!(name, "prog" | "./prog" | "prog.exe")
        }
        fn base(&self) -> u64 {
            0x1_4000_0000
        }
    }

    fn at(q: &str) -> u64 {
        resolve(q, &T)
            .unwrap_or_else(|e| panic!("{q}: {e}"))
            .address
    }

    #[test]
    fn crash_addresses() {
        assert_eq!(at("0x4012a3"), 0x4012a3);
        assert_eq!(at("4012a3"), 0x4012a3);
        assert_eq!(at("00000001`400012a3"), 0x1_4000_12a3);
        assert_eq!(at("main+0x1a"), 0x116a);
        assert_eq!(at("./prog(main+0x1a) [0x55d4c000116a]"), 0x116a);
        assert_eq!(at("./prog(+0x12a3) [0x55d4c00012a3]"), 0x1_4000_12a3);
        assert_eq!(at("./prog() [0x4012a3]"), 0x4012a3);
        assert_eq!(at("prog.exe+0x12a3"), 0x1_4000_12a3);
        assert_eq!(at("prog!main+0x10"), 0x1160);
        assert_eq!(at("0x55d4c00012a3 - 0x55d4c0000000"), 0x12a3);
        assert_eq!(at("main+#16"), 0x1160);
        assert!(resolve("nothing+4", &T).is_err());
        assert!(resolve("0x10-0x20", &T).is_err());
    }
}

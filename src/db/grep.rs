//! Lines of a listing that match a pattern, with lines of context, as the
//! API and the MCP tools give them (`grep` on disassembly and decompiled
//! code, and a search of every function's): so that an assistant reads
//! the lines it is after rather than a whole function.
//!
//! A pattern is text to look for, case-insensitively: `|` between
//! alternatives (`fld|fstp`), `*` for any run of characters within the
//! line (`call*SaveContenuto`).

/// A pattern made ready for matching.
pub struct Pattern {
    /// Alternatives; each the pieces between its `*`s, lowercased.
    alts: Vec<Vec<String>>,
}

impl Pattern {
    pub fn new(pattern: &str) -> Option<Pattern> {
        let alts: Vec<Vec<String>> = pattern
            .split('|')
            .map(|a| a.trim())
            .filter(|a| !a.is_empty())
            .map(|a| a.to_lowercase().split('*').map(str::to_string).collect())
            .collect();
        (!alts.is_empty()).then_some(Pattern { alts })
    }

    /// SQL LIKE patterns a text holding a match holds one of (each
    /// alternative's pieces in order, `\` escaping), for a query to pick
    /// the texts worth reading; None where JSON's escaping of the text
    /// stored (quotes, backslashes, control characters) would hide a match.
    pub fn likes(&self) -> Option<Vec<String>> {
        let mut out = Vec::new();
        for pieces in &self.alts {
            let mut l = String::from("%");
            for p in pieces {
                if p.chars()
                    .any(|c| c == '"' || c == '\\' || c.is_control() || !c.is_ascii())
                {
                    return None;
                }
                for c in p.chars() {
                    if matches!(c, '%' | '_' | '\\') {
                        l.push('\\');
                    }
                    l.push(c);
                }
                l.push('%');
            }
            out.push(l);
        }
        Some(out)
    }

    pub fn is_match(&self, line: &str) -> bool {
        let line = line.to_lowercase();
        self.alts.iter().any(|pieces| {
            let mut at = 0;
            pieces.iter().all(|p| match line[at..].find(p.as_str()) {
                Some(i) => {
                    at += i + p.len();
                    true
                }
                None => false,
            })
        })
    }
}

/// The lines of `text` matching `pattern`, each with `context` lines
/// before and after; groups that don't touch apart with `--`. With
/// `numbered`, each line starts with its number (`12: ` for a match,
/// `12- ` for context, as grep writes them). Also how many lines matched.
pub fn filter(text: &str, pattern: &Pattern, context: usize, numbered: bool) -> (String, usize) {
    let lines: Vec<&str> = text.lines().collect();
    let hits: Vec<usize> = (0..lines.len())
        .filter(|&i| pattern.is_match(lines[i]))
        .collect();
    let mut keep = vec![false; lines.len()];
    for &i in &hits {
        let end = (i + context).min(lines.len().saturating_sub(1));
        for k in keep
            .iter_mut()
            .take(end + 1)
            .skip(i.saturating_sub(context))
        {
            *k = true;
        }
    }
    let mut out = String::new();
    let mut last: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        if !keep[i] {
            continue;
        }
        if let Some(l) = last
            && i > l + 1
        {
            out.push_str("--\n");
        }
        if numbered {
            let mark = if hits.binary_search(&i).is_ok() {
                ':'
            } else {
                '-'
            };
            out.push_str(&format!("{}{mark} ", i + 1));
        }
        out.push_str(line);
        out.push('\n');
        last = Some(i);
    }
    (out, hits.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alternatives_and_wildcards() {
        let p = Pattern::new("fld|FSTP").unwrap();
        assert!(p.is_match("  19af4:\td9 05 00 00 00 00 \tfld    DWORD PTR ds:0x0"));
        assert!(p.is_match("fstp st(1)"));
        assert!(!p.is_match("mov eax, 1"));
        let p = Pattern::new("call*SaveContenuto").unwrap();
        assert!(p.is_match("call   1a000 <_ZN8FileUtils13SaveContenutoE>"));
        assert!(!p.is_match("SaveContenuto then call"));
        assert!(Pattern::new(" | ").is_none());
        assert_eq!(
            Pattern::new("call*Save_x|fld").unwrap().likes(),
            Some(vec!["%call%save\\_x%".to_string(), "%fld%".to_string()])
        );
        assert_eq!(Pattern::new("a\"b").unwrap().likes(), None);
    }

    #[test]
    fn context_and_groups() {
        let text = "a\nb\nhit 1\nc\nd\ne\nf\nhit 2\ng";
        let p = Pattern::new("hit").unwrap();
        let (out, n) = filter(text, &p, 1, true);
        assert_eq!(n, 2);
        assert_eq!(out, "2- b\n3: hit 1\n4- c\n--\n7- f\n8: hit 2\n9- g\n");
        let (out, _) = filter(text, &p, 0, false);
        assert_eq!(out, "hit 1\n--\nhit 2\n");
        // Groups that touch run together.
        let (out, _) = filter(text, &p, 2, false);
        assert_eq!(out, "a\nb\nhit 1\nc\nd\ne\nf\nhit 2\ng\n");
    }
}

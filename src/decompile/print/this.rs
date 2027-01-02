//! `this->` left out where C++ doesn't need it: `m_pState->SetAlias()`, not
//! `this->m_pState->SetAlias()`, in the readable view. Change 1086.

use std::collections::HashSet;

/// The text of a method whose members' names are the source's (its
/// prototype's place says so: debug information), without the `this->`
/// before those no other name in it could be taken for. Kept before what
/// nobody wrote: `vptr`, `base_...`, the `this` a lambda has captured, and in `this->~T()`, which needs it.
/// Of `made`, members named by where they are, each keeps it too: that it
/// is the object's is all such a name says. `KIRE_THIS_KEPT`.
pub(in crate::decompile) fn left_out(text: String, made: impl Fn(&str) -> bool) -> String {
    const THIS: &str = "this->";
    if !text.contains(THIS) || crate::switches::on("KIRE_THIS_KEPT") {
        return text;
    }
    // Each name in the code (not in strings): where, and what is before it.
    let b = text.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80;
    let mut alone: HashSet<&str> = HashSet::new();
    let mut members: Vec<(usize, &str)> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            q @ (b'"' | b'\'') => {
                // (To the end of the line at most: an apostrophe in a
                // comment opens nothing.)
                let mut j = i + 1;
                while j < b.len() && b[j] != q && b[j] != b'\n' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                i = if b.get(j) == Some(&q) { j + 1 } else { i + 1 };
            }
            c if word(c) => {
                let st = i;
                while i < b.len() && word(b[i]) {
                    i += 1;
                }
                let (before, name) = (&text[..st], &text[st..i]);
                if let Some(x) = before.strip_suffix(THIS)
                    && !x.ends_with(|c: char| c == '.' || c == '>' || c.is_alphanumeric() || c == '_')
                {
                    members.push((st, name));
                } else if !before.ends_with("->") && !before.ends_with('.') && !before.ends_with("::") {
                    alone.insert(name);
                }
            }
            _ => i += 1,
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for (at, name) in members {
        if !alone.contains(name) && !matches!(name, "vptr" | "vbptr" | "this" | "__this") && !name.starts_with("base_") && !made(name) {
            out.push_str(&text[from..at - THIS.len()]);
            from = at;
        }
    }
    out.push_str(&text[from..]);
    out
}

#[cfg(test)]
mod tests {
    use super::left_out;

    #[test]
    fn this_is_left_out_where_nothing_shadows_the_member() {
        let f = |s: &str| left_out(s.to_string(), |n| n.starts_with("f_"));
        assert_eq!(f("this->m_a = this->b.c + 1;"), "m_a = b.c + 1;");
        assert_eq!(f("this->size()->x(this);"), "size()->x(this);");
        // A local or parameter of the name, anywhere in the function.
        assert_eq!(f("int len;\nthis->len = len;\nthis->n = p->len;"), "int len;\nthis->len = len;\nn = p->len;");
        // Another's member of the name isn't it.
        assert_eq!(f("this->len = p->len;"), "len = p->len;");
        // Names nobody gave, a destructor, what only ends in `this`.
        for s in ["this->vptr = x;", "this->this->n = 1;", "this->f_8 = 1;", "this->base_A.x = 1;", "this->~T();", "r.this->n;"] {
            assert_eq!(f(s), s);
        }
        // Strings are text.
        assert_eq!(f("puts(\"this->a\"); this->a = 1;"), "puts(\"this->a\"); a = 1;");
        assert_eq!(f("// don't\nthis->a = 1;"), "// don't\na = 1;");
    }
}

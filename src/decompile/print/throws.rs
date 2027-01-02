//! An exception made and thrown, as C++ writes it: `throw
//! YAML::ParserException(mark, msg);`, in the readable view. Change 1093.
//!
//! What the code does is, by GCC's and Clang's runtime, `p =
//! __cxa_allocate_exception(64); YAML::ParserException::ParserException(p,
//! mark, msg); msg.~string(); throw *p;`, and by MSVC's `e =
//! YAML::ParserException(mark, msg); throw e;`.

use std::collections::HashSet;

use crate::decompile::names::last_scope;

fn ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// Whether `name` is in `text`, as a whole word.
fn names(text: &str, name: &str) -> bool {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    text.match_indices(name)
        .any(|(i, _)| !word(text[..i].chars().next_back()) && !word(text[i + name.len()..].chars().next()))
}

/// The class whose constructor `t`, `A::B::B(p, x, y);`, calls for the
/// object at `p`, and the arguments after it.
fn constructed<'a>(t: &'a str, p: &str) -> Option<(&'a str, &'a str)> {
    let t = t.strip_suffix(");")?;
    let (name, rest) = t.match_indices('(').find_map(|(i, _)| {
        let rest = t[i + 1..].strip_prefix(p)?;
        (rest.is_empty() || rest.starts_with(", ")).then(|| (&t[..i], rest.strip_prefix(", ").unwrap_or("")))
    })?;
    if name.contains(" = ") || name.contains('(') {
        return None;
    }
    let (class, method) = last_scope(name)?;
    let bare = |n: &'a str| n.split('<').next().unwrap_or(n);
    let own = bare(last_scope(class).map_or(class, |x| x.1));
    let x = bare(method).strip_prefix(own)?;
    (x.is_empty() || x.strip_prefix('_').is_some_and(|x| x.bytes().all(|c| c.is_ascii_hexdigit())))
        .then_some((class, rest))
}

/// The text with its exceptions so, and `map`'s lines moved with it.
/// `KIRE_THROWN_AS_MADE`.
pub(in crate::decompile) fn as_source(text: String, map: &mut [(u64, u32)]) -> String {
    if !text.contains("throw ") || crate::switches::on("KIRE_THROWN_AS_MADE") {
        return text;
    }
    let mut lines: Vec<Option<String>> = text.split('\n').map(|l| Some(l.to_string())).collect();
    let mut objects: HashSet<String> = HashSet::new();
    for i in 0..lines.len() {
        if let Some((x, gone, said)) = thrown(&lines, i) {
            for k in gone {
                lines[k] = None;
            }
            lines[i] = Some(said);
            objects.insert(x);
        }
    }
    if objects.is_empty() {
        return text;
    }
    // The object's memory and its variable, where nothing else has it.
    let comment = |l: &str| l.trim_start().starts_with("//");
    for x in objects {
        let made = format!("{x} = __cxa_allocate_exception(");
        let is_made = |l: &str| l.trim_start().starts_with(&made) && l.ends_with(");");
        // (`    YAML::BadFile* obj;`, `    std::bad_cast this_2; // [sp-0x28]`.)
        let declared = |l: &str| {
            l.split("; // [").next().is_some_and(|d| {
                d.strip_suffix(';').unwrap_or(d).strip_suffix(x.as_str()).is_some_and(|t| {
                    t.starts_with("    ") && t.ends_with([' ', '*']) && !t.contains(['=', '(', ';']) && !t.trim().is_empty()
                        && !matches!(t.trim(), "return" | "goto" | "throw")
                })
            }) && (l.ends_with(';') || l.contains("; // ["))
        };
        let other = lines.iter().flatten().any(|l| !comment(l) && names(l, &x) && !is_made(l) && !declared(l));
        if !other {
            for l in &mut lines {
                if l.as_ref().is_some_and(|l| !comment(l) && (is_made(l) || names(l, &x) && declared(l))) {
                    *l = None;
                }
            }
        }
    }
    // (No declaration left: nor the empty line after them.)
    let mut before = "";
    let mut bare = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let Some(l) = l else { continue };
        if l.is_empty() && before == "{" {
            bare.push(i);
        }
        before = l;
    }
    for i in bare {
        lines[i] = None;
    }
    // (That the runtime frees the object if making it throws is said by
    // `throw` too.)
    for l in &mut lines {
        let Some(t) = l else { continue };
        const RUNS: &str = "// an exception going through here runs: ";
        let Some((before, runs)) = t.split_once(RUNS) else { continue };
        let mut runs = runs.to_string();
        while let Some(i) = runs.find("__cxa_free_exception(")
            && let Some(n) = runs[i..].find(");")
            && ident(&runs[i + "__cxa_free_exception(".len()..i + n])
        {
            runs.replace_range(i..i + n + 2, "");
            runs = runs.replace("  ", " ").trim().to_string();
        }
        *l = if runs.is_empty() { None } else { Some(format!("{before}{RUNS}{runs}")) };
    }
    // (What was on a line that is gone: on the next there is.)
    let mut now = Vec::with_capacity(lines.len());
    let mut n = 1u32;
    for l in &lines {
        now.push(n);
        n += l.is_some() as u32;
    }
    for (_, at) in map.iter_mut() {
        if let Some(k) = (*at as usize).checked_sub(1).and_then(|k| now.get(k)) {
            *at = *k;
        }
    }
    lines.into_iter().flatten().collect::<Vec<_>>().join("\n")
}

/// Line `i`, `throw *p; /* T */`, with what makes the object before it: its
/// variable, the lines no longer needed and what it is now.
fn thrown(lines: &[Option<String>], i: usize) -> Option<(String, Vec<usize>, String)> {
    let line = lines[i].as_ref()?;
    let t = line.trim_start();
    let indent = &line[..line.len() - t.len()];
    let (x, class) = t.strip_prefix("throw ")?.strip_suffix(" */")?.split_once("; /* ")?;
    let (x, pointer) = x.strip_prefix('*').map_or((x, false), |x| (x, true));
    if !ident(x) {
        return None;
    }
    let mut gone = Vec::new();
    let mut ended: Vec<&str> = Vec::new();
    let mut vtable = false;
    for k in (0..i).rev() {
        let Some(l) = &lines[k] else { continue };
        let t = l.strip_prefix(indent)?;
        if t.starts_with("// ") {
            continue;
        }
        if t.starts_with([' ', '}']) {
            return None;
        }
        // (A local's destructor: what leaving by the exception does.)
        if let Some((o, rest)) = t.split_once(".~").or_else(|| t.split_once("->~"))
            && ident(o)
            && o != x
            && rest.strip_suffix("();").is_some_and(|n| !n.contains(['(', ';']))
        {
            if t[o.len()..].starts_with("->") {
                ended.push(o);
            }
            gone.push(k);
            continue;
        }
        if pointer
            && !vtable
            && let Some(v) = t.strip_prefix("*(int64_t*)").or_else(|| t.strip_prefix("*(int32_t*)"))
            && v.strip_prefix(x).and_then(|v| v.strip_prefix(" = &")).and_then(|v| v.strip_suffix("::vtable;")) == Some(class)
        {
            vtable = true;
            gone.push(k);
            continue;
        }
        // (`throw 5;`: no class, a store.)
        if pointer
            && !vtable
            && gone.is_empty()
            && let Some((to, v)) = t.split_once(" = ")
            && let Some(v) = v.strip_suffix(';')
            && to.strip_suffix(x).is_some_and(|c| c == "*" || c.starts_with("*(") && c.ends_with("*)") && !c[2..].contains('('))
            && !class.contains("::")
            && !names(v, x)
        {
            return Some((x.to_string(), vec![k], format!("{indent}throw {v}; /* {class} */")));
        }
        let (by, args) = if pointer {
            constructed(t, x)?
        } else {
            let a = t.strip_prefix(x)?.strip_prefix(" = ")?.strip_prefix(class)?.strip_prefix('(')?;
            (class, a.strip_suffix(");")?)
        };
        // (Its own constructor put inline leaves its base's, and its own
        // table: with that one's arguments.)
        if by != class && !vtable || names(args, x) || ended.iter().any(|o| !names(args, o)) {
            return None;
        }
        gone.push(k);
        let note = if by == class { String::new() } else { format!(" // given to {by}'s constructor") };
        return Some((x.to_string(), gone, format!("{indent}throw {class}({args});{note}")));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::as_source;

    fn f(s: &str) -> String {
        as_source(s.to_string(), &mut [])
    }

    #[test]
    fn exceptions_are_thrown_as_they_are_made() {
        // GCC's: memory, the constructor, the throw; and the lines' places.
        let mut map = [(0x10, 3), (0x20, 5), (0x30, 6), (0x40, 7)];
        assert_eq!(
            as_source(
                "{\n    A::E* obj;\n    obj = __cxa_allocate_exception(64);\n    // an exception going through here runs: __cxa_free_exception(obj);\n    A::E::E(obj, mark, msg_);\n    msg_.~string();\n    throw *obj; /* A::E */\n}".into(),
                &mut map
            ),
            "{\n    throw A::E(mark, msg_);\n}"
        );
        assert_eq!(map, [(0x10, 2), (0x20, 2), (0x30, 2), (0x40, 2)]);
        // Its constructor put inline: its base's, and its table.
        assert_eq!(
            f("    obj = __cxa_allocate_exception(64);\n    A::B::B_1f0(obj, mark);\n    *(int64_t*)obj = &A::E::vtable;\n    throw *obj; /* A::E */"),
            "    throw A::E(mark); // given to A::B's constructor"
        );
        // A number.
        assert_eq!(f("    obj = __cxa_allocate_exception(4);\n    *(int32_t*)obj = k + 1;\n    throw *obj; /* int */"), "    throw k + 1; /* int */");
        // MSVC's: a local.
        assert_eq!(f("    std::bad_cast this_2; // [sp-0x28]\n\n    this_2 = std::bad_cast();\n    throw this_2; /* std::bad_cast */"), "\n    throw std::bad_cast();");
    }

    #[test]
    fn what_else_is_done_with_an_exception_is_kept() {
        for s in [
            // Something is stored in it.
            "    obj = __cxa_allocate_exception(64);\n    A::E::E(obj);\n    obj->n = 1;\n    throw *obj; /* A::E */",
            // Another class's constructor, without this one's table.
            "    A::B::B(obj);\n    throw *obj; /* A::E */",
            // Made in a branch.
            "    if (c) {\n        e = A::E(1);\n    }\n    throw e; /* A::E */",
            // Somebody else's object ends first.
            "    A::E::E(obj, x);\n    p->~T();\n    throw *obj; /* A::E */",
        ] {
            assert_eq!(f(s), s);
        }
        // Named elsewhere: its memory stays.
        assert_eq!(
            f("    obj = __cxa_allocate_exception(64);\n    last = obj;\n    A::E::E(obj);\n    throw *obj; /* A::E */"),
            "    obj = __cxa_allocate_exception(64);\n    last = obj;\n    throw A::E();"
        );
    }
}

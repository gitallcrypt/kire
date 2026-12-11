//! Types as C++ declarations: what a header defining them would say, with
//! the layout (offsets, sizes, padding, vtable slots) in comments.

use std::fmt::Write as _;

use super::{Kind, Member, MemberKind, TypeDef, source_names};

/// Split a qualified name at its top-level `::` (not inside template
/// arguments or parentheses): `a::B<c::D>::E` -> `a`, `B<c::D>`, `E`.
pub fn split_qualified(name: &str) -> Vec<&str> {
    let b = name.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'<' | b'(' => depth += 1,
            b'>' | b')' => depth -= 1,
            b':' if depth == 0 && b.get(i + 1) == Some(&b':') => {
                parts.push(&name[start..i]);
                i += 2;
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&name[start..]);
    parts
}

/// `type name` as C writes a declaration: `char name[4]`, `int (*name)()`.
pub fn declare(ty: &str, name: &str) -> String {
    if let Some(i) = ty.find("(*") {
        let stars = ty[i + 1..].chars().take_while(|&c| c == '*').count();
        let at = i + 1 + stars;
        return format!("{}{name}{}", &ty[..at], &ty[at..]);
    }
    if let Some(i) = ty.find('[') {
        return format!("{} {name}{}", ty[..i].trim_end(), &ty[i..]);
    }
    if name.is_empty() {
        return ty.to_string();
    }
    format!("{ty} {name}")
}

/// Drop the namespace prefix `ns` (`zoo::`) wherever a name in `text`
/// starts with it.
fn unqualify(text: &str, ns: &str) -> String {
    if ns.is_empty() {
        return text.to_string();
    }
    let prefix = format!("{ns}::");
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(&prefix) {
        let before = rest[..i].chars().last();
        let at_start = !before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == ':');
        out.push_str(&rest[..i]);
        if !at_start {
            out.push_str(&prefix);
        }
        rest = &rest[i + prefix.len()..];
    }
    out.push_str(rest);
    out
}

fn bytes(n: u64) -> String {
    if n == 1 {
        "1 byte".into()
    } else {
        format!("{n} bytes")
    }
}

fn hex(v: u64) -> String {
    format!("0x{v:x}")
}

/// Pad `code` to a comment column and add `// note`.
fn with_note(code: &str, note: &str) -> String {
    if note.is_empty() {
        return code.to_string();
    }
    let width: usize = 44;
    let pad = width.saturating_sub(code.chars().count()).max(2);
    format!("{code}{}// {note}", " ".repeat(pad))
}

/// A member's access; members are stored without a flag when public.
fn access_of(m: &Member) -> &'static str {
    if m.flags.contains(&"private") {
        "private"
    } else if m.flags.contains(&"protected") {
        "protected"
    } else {
        "public"
    }
}

/// Write `t` as a C++ declaration. `is_type(prefix)` says whether a prefix
/// of the name is a class (so the type is nested in it) rather than a
/// namespace; `slot_name` names the function in a vtable slot.
pub fn render(
    t: &TypeDef,
    is_type: &dyn Fn(&str) -> bool,
    slot_name: &dyn Fn(u64) -> Option<String>,
    out: &mut String,
) {
    let parts = split_qualified(&t.name);
    // The namespaces are the leading parts that are not types.
    let mut ns_count = 0;
    for i in 1..parts.len() {
        if is_type(&parts[..i].join("::")) {
            break;
        }
        ns_count = i;
    }
    let namespaces = &parts[..ns_count];
    let ns = namespaces.join("::");
    let u = |s: &str| unqualify(s, &ns);
    let local = u(&parts[ns_count..].join("::"));

    // Where it comes from.
    let mut note = Vec::new();
    if let (Some(f), Some(l)) = (&t.file, t.line) {
        note.push(format!("{}:{l}", f.rsplit(['/', '\\']).next().unwrap_or(f)));
    }
    if let Some(s) = t.size {
        note.push(bytes(s));
    }
    let sources = source_names(t.sources)
        .replace("dwarf", "DWARF")
        .replace("pdb", "PDB")
        .replace("rtti", "RTTI");
    note.push(format!("from {}", sources.replace(',', " and ")));
    let _ = writeln!(out, "// {}", note.join(", "));

    for n in namespaces {
        if *n == "(anonymous namespace)" {
            out.push_str("namespace {\n");
        } else {
            let _ = writeln!(out, "namespace {n} {{");
        }
    }
    if !namespaces.is_empty() {
        out.push('\n');
    }

    match t.kind {
        Kind::Typedef => {
            let target = u(t.underlying.as_deref().unwrap_or("void"));
            let _ = writeln!(out, "typedef {};", declare(&target, &local));
        }
        Kind::Enum => {
            let mut head = format!("enum {local}");
            if let Some(ty) = &t.underlying {
                let _ = write!(head, " : {}", u(ty));
            }
            let _ = writeln!(out, "{head} {{");
            let values: Vec<&Member> = t
                .members
                .iter()
                .filter(|m| m.kind == MemberKind::Enumerator)
                .collect();
            for (i, m) in values.iter().enumerate() {
                let comma = if i + 1 < values.len() { "," } else { "" };
                let _ = writeln!(out, "    {} = {}{comma}", m.name, m.value.unwrap_or(0));
            }
            out.push_str("};\n");
        }
        Kind::Class | Kind::Struct | Kind::Union => record(t, &local, &u, slot_name, out),
    }

    if !namespaces.is_empty() {
        out.push('\n');
    }
    for n in namespaces.iter().rev() {
        if *n == "(anonymous namespace)" {
            out.push_str("}  // namespace\n");
        } else {
            let _ = writeln!(out, "}}  // namespace {n}");
        }
    }
}

fn record(
    t: &TypeDef,
    local: &str,
    u: &dyn Fn(&str) -> String,
    slot_name: &dyn Fn(u64) -> Option<String>,
    out: &mut String,
) {
    let default = if t.kind == Kind::Class {
        "private"
    } else {
        "public"
    };
    // The declaration line, with the bases.
    let bases: Vec<String> = t
        .bases()
        .map(|b| {
            let mut x = String::new();
            let access = if b.flags.contains(&"private") {
                "private"
            } else if b.flags.contains(&"protected") {
                "protected"
            } else {
                "public"
            };
            x.push_str(access);
            x.push(' ');
            if b.kind == MemberKind::VirtualBase {
                x.push_str("virtual ");
            }
            x.push_str(&u(&b.name));
            x
        })
        .collect();
    // A template instance is a specialisation of it.
    if local.contains('<') {
        out.push_str("template <>\n");
    }
    let mut head = format!("{} {local}", t.kind.name());
    if !bases.is_empty() {
        let _ = write!(head, " : {}", bases.join(", "));
    }
    let _ = writeln!(out, "{head} {{");

    let mut current = default;
    let mut set_access = |out: &mut String, a: &'static str| {
        if a != current {
            let _ = writeln!(out, "{a}:");
            current = a;
        }
    };

    // The layout: bases, the vtable pointer and fields, by offset, with
    // the padding between them.
    let mut layout: Vec<&Member> = t
        .members
        .iter()
        .filter(|m| {
            matches!(
                m.kind,
                MemberKind::Base | MemberKind::VirtualBase | MemberKind::VPtr | MemberKind::Field
            )
        })
        .collect();
    layout.sort_by_key(|m| {
        (
            m.offset.unwrap_or(u64::MAX),
            m.bits.map(|b| b.0).unwrap_or(0),
        )
    });
    let only_rtti = t.sources == super::FROM_RTTI;
    if only_rtti {
        out.push_str("    // Only run-time type information describes this class: its fields aren't known.\n");
    }
    let mut end = 0u64;
    let mut fields = 0;
    for m in &layout {
        let size = m.size.unwrap_or(0);
        if let Some(o) = m.offset
            && o > end
            && m.bits.is_none()
            && t.kind != Kind::Union
            && fields > 0
        {
            // MSVC may keep a vtordisp (an adjustment for virtual calls
            // made while constructing) just before a virtual base.
            let what = if m.kind == MemberKind::VirtualBase
                && t.members.iter().any(|v| v.name == "__vbptr")
            {
                "padding, or a vtordisp"
            } else {
                "padding"
            };
            let _ = writeln!(out, "    // {}  {} of {what}", hex(end), bytes(o - end));
        }
        fields += 1;
        match m.kind {
            MemberKind::Base | MemberKind::VirtualBase => {
                let what = if m.kind == MemberKind::VirtualBase && m.offset.is_some() {
                    "virtual base, here in a complete object"
                } else if m.kind == MemberKind::VirtualBase {
                    "virtual base"
                } else {
                    "base"
                };
                let at = m.offset.map(hex).unwrap_or_else(|| "0x?".into());
                let size = m
                    .size
                    .map(|s| format!(", {}", bytes(s)))
                    .unwrap_or_default();
                let _ = writeln!(out, "    // {at}  {} ({what}{size})", u(&m.name));
            }
            MemberKind::VPtr => {
                let what = if m.name == "__vbptr" {
                    "pointer to the virtual base offsets"
                } else {
                    "vtable pointer"
                };
                let at = m.offset.map(hex).unwrap_or_else(|| "?".into());
                let _ = writeln!(out, "    // {at}  {what} ({})", m.name);
            }
            _ => {
                set_access(out, access_of(m));
                let decl = match m.bits {
                    Some((_, n)) => format!("    {} : {n};", declare(&u(&m.type_name), &m.name)),
                    None => format!("    {};", declare(&u(&m.type_name), &m.name)),
                };
                let note = match (m.offset, m.bits) {
                    (Some(o), Some((b, _))) => format!("{} bit {b}", hex(o)),
                    (Some(o), None) => format!("{}, {}", hex(o), bytes(size)),
                    _ => String::new(),
                };
                out.push_str(&with_note(&decl, &note));
                out.push('\n');
            }
        }
        if let Some(o) = m.offset {
            let e = match m.bits {
                Some((b, n)) => o + (b as u64 + n as u64).div_ceil(8),
                None => o + size,
            };
            end = end.max(e);
        }
    }
    if let Some(s) = t.size
        && end < s
        && fields > 0
        && t.kind != Kind::Union
    {
        let virtual_bases = t
            .members
            .iter()
            .any(|m| m.kind == MemberKind::VirtualBase && m.offset.is_none());
        let what = if virtual_bases {
            "virtual bases and padding"
        } else {
            "padding"
        };
        let _ = writeln!(out, "    // {}  {} of {what}", hex(end), bytes(s - end));
    }

    let statics: Vec<&Member> = t
        .members
        .iter()
        .filter(|m| m.kind == MemberKind::Static)
        .collect();
    if !statics.is_empty() {
        out.push('\n');
        for m in statics {
            set_access(out, access_of(m));
            let _ = writeln!(out, "    static {};", declare(&u(&m.type_name), &m.name));
        }
    }

    let methods: Vec<&Member> = t
        .members
        .iter()
        .filter(|m| m.kind == MemberKind::Method)
        .collect();
    if !methods.is_empty() {
        out.push('\n');
        for m in methods {
            set_access(out, access_of(m));
            let mut line = "    ".to_string();
            if m.flags.contains(&"virtual") {
                line.push_str("virtual ");
            }
            line.push_str(&u(&super::method_decl(&t.name, m)));
            if m.flags.contains(&"pure") {
                line.push_str(" = 0");
            }
            line.push(';');
            let note = m
                .slot
                .map(|s| format!("vtable slot {s}"))
                .unwrap_or_default();
            out.push_str(&with_note(&line, &note));
            out.push('\n');
        }
    }
    out.push_str("};\n");

    for vt in &t.vtables {
        let _ = writeln!(
            out,
            "\n// vtable at {}{}:",
            hex(vt.address),
            if vt.object_offset == 0 {
                String::new()
            } else {
                format!(", for the base at offset {}", vt.object_offset)
            }
        );
        for (i, &s) in vt.slots.iter().enumerate() {
            let what = if s == 0 {
                "(empty)".to_string()
            } else {
                match slot_name(s) {
                    Some(n) => format!("{} {}", hex(s), n),
                    None => hex(s),
                }
            };
            let _ = writeln!(out, "//   [{i}] {what}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarators() {
        assert_eq!(declare("char[4]", "bytes"), "char bytes[4]");
        assert_eq!(declare("int (**)()", "_vptr"), "int (**_vptr)()");
        assert_eq!(declare("int (*)(int, char*)", "f"), "int (*f)(int, char*)");
        assert_eq!(declare("const char*", "s"), "const char* s");
    }

    #[test]
    fn qualified_names() {
        assert_eq!(split_qualified("a::B<c::D>::E"), vec!["a", "B<c::D>", "E"]);
        assert_eq!(unqualify("zoo::Box<zoo::Point> x", "zoo"), "Box<Point> x");
        assert_eq!(unqualify("notzoo::X", "zoo"), "notzoo::X");
    }
}

//! Types from DWARF: structures, classes, unions, enums and typedefs, with
//! members, bases, methods and source positions.

use std::collections::HashMap;

use gimli::{AttributeValue, DwTag, constants as dw};

use super::{FROM_DWARF, Kind, Member, MemberKind, TypeDef};
use crate::lines::Reader;

/// The parts of a DIE that types need.
/// (`Default` by hand: `DwTag` has none.)
struct Node {
    tag: DwTag,
    name: Option<String>,
    parent: Option<usize>,
    children: Vec<usize>,
    ty: Option<usize>,
    byte_size: Option<u64>,
    bit_size: Option<u64>,
    /// DWARF 4 and later: the bit field's offset from the record's start.
    data_bit_offset: Option<u64>,
    /// DWARF 2 and 3 (and GCC's `-gdwarf-4`): the bit field's offset from
    /// the most significant bit of its `byte_size` storage unit.
    bit_offset: Option<u64>,
    location: Option<u64>,
    decl_file: Option<u64>,
    decl_line: Option<u64>,
    declaration: bool,
    artificial: bool,
    /// `DW_AT_prototyped`: a C function type with its parameters listed,
    /// `(void)` when there are none.
    prototyped: bool,
    external: bool,
    access: u8,
    virtuality: u8,
    slot: Option<u64>,
    value: Option<i64>,
    count: Option<u64>,
    /// DW_AT_location that is DW_OP_addr alone (a global variable).
    addr: Option<u64>,
    /// DW_AT_specification (a definition's declaration).
    spec: Option<usize>,
    /// Declared inside a function's body.
    inside: bool,
    /// ... and the function, for the outermost: its entry.
    function: Option<usize>,
}

impl Node {
    /// A bit field's first bit, counted from the record's start, with the
    /// member's storage unit at byte `at`. DWARF 4 says it outright
    /// (`DW_AT_data_bit_offset`); DWARF 2 and 3, and GCC's `-gdwarf-4`,
    /// count from the most significant bit of a `DW_AT_byte_size` unit
    /// (`DW_AT_bit_offset`), which on a little-endian target is the unit's
    /// width less the offset and the field's size. Without either, the
    /// unit's first bit (as before this was read).
    fn bit_position(&self, at: u64) -> u64 {
        if let Some(b) = self.data_bit_offset {
            return b;
        }
        match (self.bit_offset, self.bit_size, self.byte_size) {
            (Some(off), Some(size), Some(unit)) => at * 8 + (unit * 8).saturating_sub(off + size),
            _ => at * 8,
        }
    }
}

impl Default for Node {
    fn default() -> Node {
        Node {
            tag: dw::DW_TAG_null,
            name: None,
            parent: None,
            children: Vec::new(),
            ty: None,
            byte_size: None,
            bit_size: None,
            data_bit_offset: None,
            bit_offset: None,
            location: None,
            decl_file: None,
            decl_line: None,
            declaration: false,
            artificial: false,
            prototyped: false,
            external: false,
            access: 0,
            virtuality: 0,
            slot: None,
            value: None,
            count: None,
            addr: None,
            spec: None,
            inside: false,
            function: None,
        }
    }
}

const KEEP: &[DwTag] = &[
    dw::DW_TAG_namespace,
    dw::DW_TAG_structure_type,
    dw::DW_TAG_class_type,
    dw::DW_TAG_union_type,
    dw::DW_TAG_enumeration_type,
    dw::DW_TAG_typedef,
    dw::DW_TAG_base_type,
    dw::DW_TAG_pointer_type,
    dw::DW_TAG_reference_type,
    dw::DW_TAG_rvalue_reference_type,
    dw::DW_TAG_const_type,
    dw::DW_TAG_volatile_type,
    dw::DW_TAG_restrict_type,
    dw::DW_TAG_atomic_type,
    dw::DW_TAG_array_type,
    dw::DW_TAG_subrange_type,
    dw::DW_TAG_subroutine_type,
    dw::DW_TAG_ptr_to_member_type,
    dw::DW_TAG_unspecified_type,
    dw::DW_TAG_member,
    dw::DW_TAG_inheritance,
    dw::DW_TAG_enumerator,
    dw::DW_TAG_subprogram,
    dw::DW_TAG_formal_parameter,
    dw::DW_TAG_variable,
];

fn is_aggregate(t: DwTag) -> bool {
    matches!(
        t,
        dw::DW_TAG_structure_type | dw::DW_TAG_class_type | dw::DW_TAG_union_type
    )
}

/// A constant, or a location expression of the form `DW_OP_plus_uconst N`
/// / `DW_OP_constu N` (what compilers emit for member offsets and vtable
/// slots).
fn simple_value(v: &AttributeValue<Reader>) -> Option<u64> {
    if let Some(u) = v.udata_value() {
        return Some(u);
    }
    if let AttributeValue::Exprloc(e) = v {
        let mut ops = e.clone().operations(gimli::Encoding {
            format: gimli::Format::Dwarf32,
            version: 4,
            address_size: 8,
        });
        if let Ok(Some(op)) = ops.next() {
            return match op {
                gimli::Operation::PlusConstant { value } => Some(value),
                gimli::Operation::UnsignedConstant { value } => Some(value),
                gimli::Operation::SignedConstant { value } => Some(value as u64),
                _ => None,
            };
        }
    }
    None
}

/// The types, and the global variables (with an address).
pub fn types_and_globals(file: &object::File<'_>) -> (Vec<TypeDef>, Vec<super::GlobalVar>) {
    let Some(dwarf) = crate::lines::load_dwarf_sections(file) else {
        return (Vec::new(), Vec::new());
    };
    let mut out = Vec::new();
    let mut inside = Vec::new();
    let mut globals = Vec::new();
    let mut begin = Vec::new();
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else {
            continue;
        };
        begin.push(out.len());
        unit_types(&dwarf, &unit, &mut out, &mut inside, &mut globals);
    }
    several_types_across(&mut out, &begin);
    out.extend(of_one_meaning(by_function(inside, &out), &out));
    globals.sort_by_key(|g: &super::GlobalVar| g.address);
    globals.dedup_by_key(|g| g.address);
    (out, globals)
}

/// The types declared inside functions whose name means one thing in the
/// whole program: none of another function, nor of the program's own, is
/// called the same and differs. (`struct Sublist aSub[13]` in SQLite's
/// `walMergesort`: a struct C was never given, and the array didn't
/// compile. Change 976, `KIRE_FUNCTION_TYPES_OFF`.)
fn of_one_meaning(inside: Vec<TypeDef>, all: &[TypeDef]) -> Vec<TypeDef> {
    let all: std::collections::HashSet<&str> = all.iter().map(|t| t.name.as_str()).collect();
    let text = |t: &TypeDef| format!("{:?} {:?} {:?} {:?}", t.kind, t.size, t.underlying, t.members);
    // The name, its first definition, and whether every other is the same.
    let mut found: std::collections::BTreeMap<String, (TypeDef, bool)> = Default::default();
    for t in inside {
        if all.contains(t.name.as_str()) {
            continue;
        }
        match found.entry(t.name.clone()) {
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert((t, true));
            }
            std::collections::btree_map::Entry::Occupied(mut e) => {
                if text(&e.get().0) != text(&t) {
                    e.get_mut().1 = false;
                }
            }
        }
    }
    found.into_values().filter(|f| f.1).map(|f| f.0).collect()
}

/// A type of a function's own, as `Cx::qualified` writes it while it isn't
/// known whether its name needs the function's: `\u{1}FUNCTION\u{2}NAME\u{3}`.
const OF_FUNCTION: [char; 3] = ['\u{1}', '\u{2}', '\u{3}'];

/// The functions' own classes named by their function where the name alone
/// says too little: another function has a different one of that name, or
/// the program does. LevelDB's `struct LogReporter : log::Reader::Reporter`
/// in three functions and `struct State` in two were left out, and C had a
/// variable of no size, read by offsets: now `leveldb::Version::Get::State`,
/// with its members. `PCx::own_types` says the same for the variables.
/// `inside`: with each class's shape. Change 1044,
/// `KIRE_FUNCTION_TYPES_BARE`.
fn by_function(inside: Vec<(TypeDef, Option<String>)>, all: &[TypeDef]) -> Vec<TypeDef> {
    let [open, mid, close] = OF_FUNCTION;
    let all: std::collections::HashSet<&str> = all.iter().map(|t| t.name.as_str()).collect();
    let mut shapes: HashMap<String, Option<String>> = HashMap::default();
    for (t, shape) in &inside {
        // (Its own name, not one inside it.)
        let Some(name) = t.name.strip_suffix(close).and_then(|n| n.split_once(mid)) else { continue };
        let Some(shape) = shape else { continue };
        let e = shapes
            .entry(name.1.to_string())
            .or_insert_with(|| (!all.contains(name.1)).then(|| shape.clone()));
        if e.as_ref() != Some(shape) {
            *e = None;
        }
    }
    let said = |text: &mut String| {
        while let Some(i) = text.find(open) {
            let (Some(j), Some(k)) = (text[i..].find(mid), text[i..].find(close)) else { break };
            let (function, name) = (&text[i + 1..i + j], &text[i + j + 1..i + k]);
            let new = match shapes.get(name) {
                Some(None) if !function.is_empty() => format!("{function}::{name}"),
                _ => name.to_string(),
            };
            text.replace_range(i..i + k + 1, &new);
        }
    };
    inside
        .into_iter()
        .map(|(mut t, _)| {
            said(&mut t.name);
            if let Some(u) = &mut t.underlying {
                said(u);
            }
            for m in &mut t.members {
                said(&mut m.name);
                said(&mut m.type_name);
            }
            t
        })
        .collect()
}

/// What two classes of one name are told apart by: the size, and each
/// member's name and place.
fn shape_of<'a>(size: Option<u64>, members: impl Iterator<Item = (Option<&'a str>, Option<u64>)>) -> String {
    use std::fmt::Write;
    let mut out = format!("{size:?}");
    for (name, at) in members {
        let _ = write!(out, " {}@{at:?}", name.unwrap_or(""));
    }
    out
}

fn unit_types(
    dwarf: &gimli::Dwarf<Reader>,
    unit: &gimli::Unit<Reader>,
    out: &mut Vec<TypeDef>,
    inside: &mut Vec<(TypeDef, Option<String>)>,
    globals: &mut Vec<super::GlobalVar>,
) {
    let mut nodes: Vec<Node> = Vec::new();
    let mut index: HashMap<usize, usize> = HashMap::new();
    // (depth, node index or None when the DIE is skipped)
    let mut stack: Vec<(isize, Option<usize>)> = Vec::new();
    // And the functions the walk is in.
    let mut functions = Functions::default();
    let mut within: Vec<(isize, usize)> = Vec::new();
    let by_name = !crate::switches::on("KIRE_FUNCTION_TYPES_BARE");
    let mut cursor = unit.entries();
    let string = |v: AttributeValue<Reader>| -> Option<String> {
        let r = dwarf.attr_string(unit, v).ok()?;
        gimli::Reader::to_string_lossy(&r)
            .ok()
            .map(|s| s.into_owned())
    };
    while let Ok(Some(e)) = cursor.next_dfs() {
        let depth = e.depth();
        while stack.last().is_some_and(|s| s.0 >= depth) {
            stack.pop();
        }
        let tag = e.tag();
        let parent = stack.last().map(|s| s.1);
        // Keep a DIE when its parent is kept (or it is at the top), so
        // function bodies are skipped.
        let parent_ok = match parent {
            None => true,
            Some(None) => false,
            Some(Some(_)) => true,
        };
        let parent_idx = parent.flatten();
        let top = stack.len() <= 1;
        let mut keep = parent_ok && KEEP.contains(&tag);
        if keep && tag == dw::DW_TAG_subprogram {
            // Methods only (declared inside a class).
            keep = parent_idx.is_some_and(|p| is_aggregate(nodes[p].tag));
        }
        if keep && tag == dw::DW_TAG_variable {
            // Static members; and globals (at the top, in a namespace).
            keep = match parent_idx {
                Some(p) => is_aggregate(nodes[p].tag) || nodes[p].tag == dw::DW_TAG_namespace,
                None => true,
            };
        }
        if keep && tag == dw::DW_TAG_formal_parameter {
            keep = parent_idx.is_some_and(|p| {
                matches!(
                    nodes[p].tag,
                    dw::DW_TAG_subprogram | dw::DW_TAG_subroutine_type
                )
            });
        }
        if tag == dw::DW_TAG_compile_unit || tag == dw::DW_TAG_partial_unit {
            stack.push((depth, None));
            // Children of the unit are kept on their own merit.
            stack.pop();
            continue;
        }
        let _ = top;
        let mut local_static = false;
        // (A variable inside a function's body: kept too, for a static
        // one (`DW_OP_addr`, which the globals below take alone): Lua's
        // `static const lu_byte nextage[]` in `sweepgen` was declared
        // `extern int64_t sweepgen_nextage;` and indexed, C that doesn't
        // compile. Change 963, `KIRE_DWARF_LOCAL_STATICS_OFF`.)
        if !keep
            && tag == dw::DW_TAG_variable
            && matches!(parent, Some(None))
            && !crate::switches::on("KIRE_DWARF_LOCAL_STATICS_OFF")
        {
            keep = true;
            local_static = true;
        }
        // (And the types without a name such a variable may have inside
        // the function, clang's `const lu_byte[7]` after `nextage`: an
        // array, `const` or `volatile` of a type kept, never a name of
        // the function's own that another function's type of that name
        // would meet.)
        if !keep
            && matches!(
                tag,
                dw::DW_TAG_array_type | dw::DW_TAG_const_type | dw::DW_TAG_volatile_type | dw::DW_TAG_pointer_type
            )
            && matches!(parent, Some(None))
            && !e.attrs().iter().any(|a| a.name() == dw::DW_AT_name)
            && !crate::switches::on("KIRE_DWARF_LOCAL_STATICS_OFF")
        {
            keep = true;
        }
        // (And a type of the function's own, for its variables: the
        // globals below don't see it, and `of_one_meaning` says whether it
        // is given.)
        let mut in_function = parent_idx.is_some_and(|p| nodes[p].inside);
        if !keep
            && (matches!(
                tag,
                dw::DW_TAG_structure_type
                    | dw::DW_TAG_union_type
                    | dw::DW_TAG_enumeration_type
                    | dw::DW_TAG_typedef
            ) || tag == dw::DW_TAG_class_type && !crate::switches::on("KIRE_FUNCTION_CLASSES_OFF"))
            && matches!(parent, Some(None))
            && !crate::switches::on("KIRE_FUNCTION_TYPES_OFF")
        {
            keep = true;
            in_function = true;
        }
        if by_name {
            while within.last().is_some_and(|w| w.0 >= depth) {
                within.pop();
            }
            if tag == dw::DW_TAG_subprogram {
                within.push((depth, e.offset().0));
            }
        }
        if by_name && !keep && tag == dw::DW_TAG_subprogram {
            let mut f = (None, None, parent_idx);
            for a in e.attrs() {
                match (a.name(), a.value()) {
                    (dw::DW_AT_name, v) => f.0 = string(v).map(template_numbers),
                    (dw::DW_AT_specification | dw::DW_AT_abstract_origin, AttributeValue::UnitRef(o)) => {
                        f.1 = Some(o.0)
                    }
                    _ => {}
                }
            }
            functions.insert(e.offset().0, f);
        }
        // (A parameter pack's parameters: the function's. Change 1035.)
        if tag == dw::DW_TAG_GNU_formal_parameter_pack
            && matches!(parent, Some(Some(_)))
            && !crate::switches::on("KIRE_PARAMETER_PACKS_OFF")
        {
            continue;
        }
        if !keep {
            stack.push((depth, None));
            continue;
        }
        let mut n = Node {
            tag,
            parent: parent_idx,
            inside: in_function,
            function: within.last().filter(|_| in_function && parent_idx.is_none()).map(|w| w.1),
            ..Default::default()
        };
        for a in e.attrs() {
            let v = a.value();
            match a.name() {
                dw::DW_AT_name => n.name = string(v).map(template_numbers),
                dw::DW_AT_type => {
                    if let AttributeValue::UnitRef(o) = v {
                        n.ty = Some(o.0);
                    }
                }
                dw::DW_AT_byte_size => n.byte_size = v.udata_value(),
                dw::DW_AT_bit_size => n.bit_size = v.udata_value(),
                dw::DW_AT_data_bit_offset => n.data_bit_offset = v.udata_value(),
                dw::DW_AT_bit_offset => n.bit_offset = v.udata_value(),
                dw::DW_AT_data_member_location => n.location = simple_value(&v),
                dw::DW_AT_decl_file => {
                    n.decl_file = match v {
                        AttributeValue::FileIndex(i) => Some(i),
                        v => v.udata_value(),
                    }
                }
                dw::DW_AT_decl_line => n.decl_line = v.udata_value(),
                dw::DW_AT_declaration => n.declaration = matches!(v, AttributeValue::Flag(true)),
                dw::DW_AT_artificial => n.artificial = matches!(v, AttributeValue::Flag(true)),
                dw::DW_AT_prototyped => n.prototyped = matches!(v, AttributeValue::Flag(true)),
                dw::DW_AT_external => n.external = matches!(v, AttributeValue::Flag(true)),
                dw::DW_AT_accessibility => {
                    if let AttributeValue::Accessibility(x) = v {
                        n.access = x.0;
                    }
                }
                dw::DW_AT_virtuality => {
                    if let AttributeValue::Virtuality(x) = v {
                        n.virtuality = x.0;
                    }
                }
                dw::DW_AT_vtable_elem_location => n.slot = simple_value(&v),
                dw::DW_AT_const_value => {
                    n.value = v.sdata_value().or(v.udata_value().map(|u| u as i64))
                }
                dw::DW_AT_count => n.count = v.udata_value(),
                dw::DW_AT_upper_bound if n.count.is_none() => {
                    n.count = v.udata_value().map(|u| u + 1);
                }
                dw::DW_AT_location if tag == dw::DW_TAG_variable => {
                    if let AttributeValue::Exprloc(x) = &v {
                        let mut ops = x.clone().operations(unit.encoding());
                        match ops.next() {
                            Ok(Some(gimli::Operation::Address { address }))
                                if matches!(ops.next(), Ok(None)) =>
                            {
                                n.addr = Some(address);
                            }
                            // DWARF 5: an index into .debug_addr.
                            Ok(Some(gimli::Operation::AddressIndex { index }))
                                if matches!(ops.next(), Ok(None)) =>
                            {
                                n.addr = dwarf.address(unit, index).ok();
                            }
                            _ => {}
                        }
                    }
                }
                dw::DW_AT_specification => {
                    if let AttributeValue::UnitRef(o) = v {
                        n.spec = Some(o.0);
                    }
                }
                _ => {}
            }
        }
        // (Only a static one, at an address.)
        if local_static && n.addr.is_none_or(|a| a == 0) {
            stack.push((depth, None));
            continue;
        }
        let idx = nodes.len();
        if let Some(p) = parent_idx {
            nodes[p].children.push(idx);
        }
        index.insert(e.offset().0, idx);
        nodes.push(n);
        stack.push((depth, Some(idx)));
    }
    // (A lambda's class, which has no name: one by its line. Not a
    // template's, `std::call_once<...>`'s: each of those is another class
    // of that line. Change 1075.)
    let closures: Vec<(usize, String)> = {
        let cx = Cx { nodes: &nodes, index: &index, anon_named: Default::default(), aliases: Default::default(), functions: &functions };
        let of_template = |i: usize| {
            let mut at = Some(i);
            while let Some(c) = at {
                let n = &nodes[c];
                if n.function.is_some_and(|f| cx.function_name(f).is_none_or(|n| n.contains('<')))
                    || n.name.as_deref().is_some_and(|n| n.contains('<'))
                {
                    return true;
                }
                at = n.parent;
            }
            false
        };
        nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.name.is_none() && is_aggregate(n.tag))
            .filter(|(_, n)| n.children.iter().any(|&c| is_call_operator(nodes[c].tag, nodes[c].name.as_deref())))
            .filter(|(i, _)| !of_template(*i))
            .filter_map(|(i, n)| Some((i, n.decl_line.and_then(closure_name)?)))
            .collect()
    };
    for (i, name) in closures {
        for c in nodes[i].children.clone() {
            if nodes[c].tag == dw::DW_TAG_member
                && let Some(m) = nodes[c].name.as_deref().and_then(captured)
            {
                nodes[c].name = Some(m);
            }
        }
        nodes[i].name = Some(name);
    }

    // The unit's own source file.
    let own_file = own_file(unit);
    let files: Vec<Option<String>> = {
        let mut v = Vec::new();
        if let Some(lp) = &unit.line_program {
            let h = lp.header();
            for i in 0..(h.file_names().len() as u64 + 1) {
                v.push(h.file(i).and_then(|f| {
                    let name = string(f.path_name())?;
                    let dir = f.directory(h).and_then(string).unwrap_or_default();
                    Some(if name.starts_with('/') || dir.is_empty() {
                        name
                    } else {
                        format!("{dir}/{name}")
                    })
                }));
            }
        }
        v
    };

    // (A struct with no name reached other than through its typedef, an
    // array of it, `typedef struct { ... } niels_s, niels_t[1];`: written
    // by the typedef's name, `niels_s[1]`, not `struct {...}[1]`, which
    // C that compiles made an opaque struct. Change 735,
    // `KIRE_ANON_TYPEDEF_NAME_OFF`.)
    // (And one no other typedef names, `typedef struct { int a, b; }
    // vec_t[2];`: C can't be given an array of a struct without a name, so
    // it is `vec_t_element` (BusyBox's `diffreg`). Change 976,
    // `KIRE_ARRAY_ELEMENT_NAME_OFF`.)
    if !crate::switches::on("KIRE_ARRAY_ELEMENT_NAME_OFF") {
        let unnamed = |t: usize| {
            nodes[t].name.is_none()
                && !nodes[t].declaration
                && matches!(nodes[t].tag, dw::DW_TAG_structure_type | dw::DW_TAG_union_type)
        };
        let to = |i: usize| nodes[i].ty.and_then(|o| index.get(&o)).copied();
        let typedefs = || (0..nodes.len()).filter(|&i| nodes[i].tag == dw::DW_TAG_typedef && nodes[i].name.is_some());
        let named: std::collections::HashSet<usize> = typedefs().filter_map(to).collect();
        let found: Vec<(usize, String)> = typedefs()
            .filter_map(|i| {
                let a = to(i).filter(|&a| nodes[a].tag == dw::DW_TAG_array_type)?;
                let t = to(a).filter(|&t| unnamed(t) && !named.contains(&t))?;
                Some((t, format!("{}_element", nodes[i].name.as_deref()?)))
            })
            .collect();
        for (t, name) in found {
            nodes[t].name.get_or_insert(name);
        }
    }
    // (A member's own struct or union without a name, `struct SingleRequest
    // { ... union { struct FTP *ftp; ... } p; }`: named after both,
    // `SingleRequest_p`, so its members are known: `data->req.p.ftp`, not
    // `*(int64_t*)&data->req.p`. Change 981,
    // `KIRE_MEMBER_RECORD_NAME_OFF`.)
    if !crate::switches::on("KIRE_MEMBER_RECORD_NAME_OFF") {
        let record = |t: usize| {
            matches!(
                nodes[t].tag,
                dw::DW_TAG_structure_type | dw::DW_TAG_union_type | dw::DW_TAG_class_type
            ) && !nodes[t].declaration
        };
        let mut of_typedef: HashMap<usize, String> = HashMap::default();
        for n in nodes.iter().filter(|n| n.tag == dw::DW_TAG_typedef) {
            if let (Some(name), Some(&t)) = (&n.name, n.ty.and_then(|o| index.get(&o)))
                && record(t)
                && nodes[t].name.is_none()
            {
                of_typedef.entry(t).or_insert_with(|| name.clone());
            }
        }
        let mut taken: std::collections::HashSet<String> = nodes.iter().filter(|n| is_aggregate(n.tag)).filter_map(|n| n.name.clone()).collect();
        let mut work: Vec<(usize, String)> = (0..nodes.len())
            .filter(|&i| record(i))
            .filter_map(|i| Some((i, nodes[i].name.clone().or_else(|| of_typedef.get(&i).cloned())?)))
            .collect();
        work.reverse();
        let mut seen: std::collections::HashSet<usize> = work.iter().map(|w| w.0).collect();
        let mut names: Vec<(usize, String)> = Vec::new();
        while let Some((r, name)) = work.pop() {
            for &c in &nodes[r].children {
                let m = &nodes[c];
                if m.tag != dw::DW_TAG_member || m.bit_size.is_some() {
                    continue;
                }
                // (Its type, or an array's elements.)
                let mut to = m.ty.and_then(|o| index.get(&o)).copied();
                for _ in 0..4 {
                    match to {
                        Some(t)
                            if matches!(
                                nodes[t].tag,
                                dw::DW_TAG_array_type | dw::DW_TAG_const_type | dw::DW_TAG_volatile_type
                            ) =>
                        {
                            to = nodes[t].ty.and_then(|o| index.get(&o)).copied();
                        }
                        _ => break,
                    }
                }
                let Some(t) = to.filter(|&t| record(t) && nodes[t].name.is_none()) else { continue };
                if !seen.insert(t) {
                    continue;
                }
                // (An anonymous member: its members are the record's own.)
                let Some(member) = &m.name else {
                    work.push((t, name.clone()));
                    continue;
                };
                let mut new = format!("{name}_{member}");
                while !taken.insert(new.clone()) {
                    new.push('_');
                }
                work.push((t, new.clone()));
                names.push((t, new));
            }
        }
        // (Beside the record, not inside it, where clang has them: the
        // name says it all, and `(anonymous)::siginfo_t__sifields::...`
        // came before what it holds in C that compiles: 700 functions of
        // OpenSSL's and BusyBox's. Change 988.)
        for (t, name) in names {
            nodes[t].name = Some(name);
            nodes[t].parent = None;
        }
    }
    // (The program's own types, and with those inside functions.)
    let own: HashMap<usize, usize> = index.iter().filter(|x| !nodes[*x.1].inside).map(|x| (*x.0, *x.1)).collect();
    let named_by_typedef = |index: &HashMap<usize, usize>| {
        let mut anon_named: HashMap<usize, usize> = HashMap::default();
        if crate::switches::on("KIRE_ANON_TYPEDEF_NAME_OFF") {
            return anon_named;
        }
        for (i, n) in nodes.iter().enumerate() {
            if n.tag == dw::DW_TAG_typedef
                && n.name.is_some()
                && let Some(&t) = n.ty.and_then(|o| index.get(&o))
                && nodes[t].name.is_none()
                && matches!(
                    nodes[t].tag,
                    dw::DW_TAG_structure_type | dw::DW_TAG_union_type | dw::DW_TAG_enumeration_type
                )
            {
                anon_named.entry(t).or_insert(i);
            }
        }
        anon_named
    };
    let cx = Cx {
        nodes: &nodes,
        index: &own,
        anon_named: named_by_typedef(&own),
        aliases: Default::default(),
        functions: &functions,
    };
    // (Again with those known, for the ones that stand for another such:
    // `std::__ptr_rebind` for `pointer_traits<T*>::rebind`, both of them
    // `T*` and `T**`, and a `deque` of RE2's stepped by 6 for 1. Change
    // 1074, `KIRE_ALIASES_ONE_DEEP`.)
    let mut cx = cx;
    let deep = if crate::switches::on("KIRE_ALIASES_ONE_DEEP") { 1 } else { 5 };
    for _ in 0..deep {
        let found = several_types(&cx);
        if found == cx.aliases {
            break;
        }
        cx.aliases = found;
    }
    let cx = cx;
    let aliases = cx.aliases.clone();
    for (i, n) in nodes.iter().enumerate() {
        let Some(address) = n.addr.filter(|a| *a != 0) else {
            continue;
        };
        // The declaration (a static member's, an `extern`) names it.
        let decl = n.spec.and_then(|o| cx.node(o)).map(|(d, _)| d).unwrap_or(i);
        let Some(ty) = n.ty.or(nodes[decl].ty) else {
            continue;
        };
        if nodes[decl].name.is_none() {
            continue;
        }
        globals.push(super::GlobalVar {
            address,
            name: cx.qualified(decl),
            type_name: cx.type_name(ty, 0),
            size: cx.size_of(ty, 0),
        });
    }
    let with_inside = Cx {
        nodes: &nodes,
        index: &index,
        anon_named: named_by_typedef(&index),
        aliases,
        functions: &functions,
    };
    for (i, n) in nodes.iter().enumerate() {
        let kind = match n.tag {
            dw::DW_TAG_structure_type => Kind::Struct,
            dw::DW_TAG_class_type => Kind::Class,
            dw::DW_TAG_union_type => Kind::Union,
            dw::DW_TAG_enumeration_type => Kind::Enum,
            dw::DW_TAG_typedef => Kind::Typedef,
            _ => continue,
        };
        if n.declaration || n.name.is_none() {
            continue;
        }
        // (One inside a function only when it is plain data; since change
        // 1042 a class too, `class H : public WriteBatch::Handler { ... } h;`,
        // whose variable had no size in C: LevelDB. `KIRE_FUNCTION_CLASSES_OFF`.)
        if n.inside
            && crate::switches::on("KIRE_FUNCTION_CLASSES_OFF")
            && n.children
                .iter()
                .any(|&c| matches!(nodes[c].tag, dw::DW_TAG_subprogram | dw::DW_TAG_inheritance))
        {
            continue;
        }
        let cx = if n.inside { &with_inside } else { &cx };
        // (A class's shape: `by_function`.)
        let shape = (n.inside && is_aggregate(n.tag)).then(|| {
            let fields = n.children.iter().map(|&c| &nodes[c]).filter(|m| m.tag == dw::DW_TAG_member);
            shape_of(n.byte_size, fields.map(|m| (m.name.as_deref(), m.location)))
        });
        let mut give = |t: TypeDef| {
            if n.inside {
                inside.push((t, shape.clone()));
            } else {
                out.push(t);
            }
        };
        // Only types visible by name: at namespace or class scope.
        if n.parent.is_some_and(|p| {
            !matches!(nodes[p].tag, dw::DW_TAG_namespace) && !is_aggregate(nodes[p].tag)
        }) {
            continue;
        }
        // `typedef struct { ... } name;`, the C idiom, is the struct `name`.
        let anonymous = (kind == Kind::Typedef)
            .then(|| n.ty.and_then(|o| cx.node(o)))
            .flatten()
            .filter(|(_, b)| b.name.is_none() && !b.declaration)
            .and_then(|(bi, b)| {
                let k = match b.tag {
                    dw::DW_TAG_structure_type => Kind::Struct,
                    dw::DW_TAG_class_type => Kind::Class,
                    dw::DW_TAG_union_type => Kind::Union,
                    dw::DW_TAG_enumeration_type => Kind::Enum,
                    _ => return None,
                };
                Some((bi, k))
            });
        let (body, kind) = anonymous.unwrap_or((i, kind));
        if kind == Kind::Typedef && cx.aliases.contains(&i) {
            continue;
        }
        let b = &nodes[body];
        let mut t = TypeDef::new(kind, cx.qualified(i), FROM_DWARF);
        t.size = b.byte_size;
        t.units.extend(own_file.clone());
        t.line = n.decl_line.map(|l| l as u32);
        t.file = n
            .decl_file
            .and_then(|f| files.get(f as usize).cloned().flatten());
        if kind == Kind::Typedef {
            t.underlying = Some(
                n.ty.map(|o| cx.type_name(o, 0))
                    .unwrap_or_else(|| "void".into()),
            );
            t.size = n.ty.and_then(|o| cx.size_of(o, 0));
            give(t);
            continue;
        }
        if kind == Kind::Enum {
            t.underlying = b.ty.map(|o| cx.type_name(o, 0));
        }
        let mut slots_seen = false;
        for &c in &b.children {
            let m = &nodes[c];
            // Without DW_AT_accessibility, members (and bases) of a class
            // are private and those of a struct or union public.
            let access = match m.access {
                2 => Some("protected"),
                3 => Some("private"),
                0 if b.tag == dw::DW_TAG_class_type => Some("private"),
                _ => None,
            };
            let mut member = match m.tag {
                dw::DW_TAG_inheritance => {
                    let base = m.ty.map(|o| cx.type_name(o, 0)).unwrap_or_default();
                    let mut mm = Member::new(
                        if m.virtuality != 0 {
                            MemberKind::VirtualBase
                        } else {
                            MemberKind::Base
                        },
                        base.clone(),
                        base,
                    );
                    mm.offset = m.location;
                    mm.size = m.ty.and_then(|o| cx.size_of(o, 0));
                    mm
                }
                dw::DW_TAG_member
                    if m.name.is_none()
                        && !m.declaration
                        && anonymous_record(cx, m.ty).is_some() =>
                {
                    // A struct or union with neither a name nor a member
                    // name (C11's anonymous members, `union { int i; float
                    // f; };`): its members are the record's own, as C reads
                    // them (`s->i`), at their offsets in it.
                    let base = m
                        .location
                        .or(if t.kind == Kind::Union { Some(0) } else { None })
                        .unwrap_or(0);
                    flatten_anonymous(cx, m.ty, base, access, &mut t.members, 0);
                    continue;
                }
                dw::DW_TAG_member | dw::DW_TAG_variable => {
                    let static_ = m.tag == dw::DW_TAG_variable || (m.external && m.declaration);
                    let name = m.name.clone().unwrap_or_default();
                    let kind = if static_ {
                        MemberKind::Static
                    } else if m.artificial && name.starts_with("_vptr") {
                        MemberKind::VPtr
                    } else {
                        MemberKind::Field
                    };
                    let mut mm = Member::new(
                        kind,
                        name,
                        m.ty.map(|o| cx.type_name(o, 0)).unwrap_or_default(),
                    );
                    if kind != MemberKind::Static {
                        mm.offset =
                            m.location
                                .or(if t.kind == Kind::Union { Some(0) } else { None });
                        mm.size = m.byte_size.or_else(|| m.ty.and_then(|o| cx.size_of(o, 0)));
                        if let Some(bits) = m.bit_size {
                            let bit = m.bit_position(m.location.unwrap_or(0));
                            mm.offset = Some(bit / 8);
                            mm.bits = Some(((bit % 8) as u32, bits as u32));
                        }
                    }
                    mm
                }
                dw::DW_TAG_enumerator => {
                    let mut mm = Member::new(
                        MemberKind::Enumerator,
                        m.name.clone().unwrap_or_default(),
                        String::new(),
                    );
                    mm.value = m.value;
                    mm
                }
                dw::DW_TAG_subprogram => {
                    if m.artificial {
                        continue;
                    }
                    let name = m.name.clone().unwrap_or_default();
                    let mut mm = Member::new(MemberKind::Method, name, cx.signature(c));
                    if m.virtuality != 0 {
                        mm.flags.push("virtual");
                    }
                    if m.virtuality == 2 {
                        mm.flags.push("pure");
                    }
                    if m.slot.is_some() {
                        slots_seen = true;
                    }
                    mm.slot = m.slot.map(|s| s as u32);
                    mm
                }
                _ => continue,
            };
            if let Some(a) = access {
                member.flags.push(a);
            }
            if m.artificial && member.kind != MemberKind::VPtr {
                member.flags.push("artificial");
            }
            t.members.push(member);
        }
        let _ = slots_seen;
        give(t);
    }
}

/// The struct or union a member's type is when it has no name (an
/// anonymous member's): its node, and whether it is a union.
fn anonymous_record(cx: &Cx, ty: Option<usize>) -> Option<(usize, bool)> {
    let (i, b) = cx.node(ty?)?;
    let union = match b.tag {
        dw::DW_TAG_structure_type | dw::DW_TAG_class_type => false,
        dw::DW_TAG_union_type => true,
        _ => return None,
    };
    (b.name.is_none() && !b.declaration).then_some((i, union))
}

/// An anonymous member's fields pushed as the enclosing record's own, `base`
/// bytes in (nested anonymous members too).
fn flatten_anonymous(
    cx: &Cx,
    ty: Option<usize>,
    base: u64,
    access: Option<&'static str>,
    out: &mut Vec<Member>,
    depth: u32,
) {
    let Some((bi, union)) = anonymous_record(cx, ty) else {
        return;
    };
    if depth > 16 {
        return;
    }
    for &c in &cx.nodes[bi].children {
        let m = &cx.nodes[c];
        if m.tag != dw::DW_TAG_member || (m.external && m.declaration) {
            continue;
        }
        let at = m
            .location
            .or(if union { Some(0) } else { None })
            .unwrap_or(0);
        if m.name.is_none() && m.bit_size.is_none() && anonymous_record(cx, m.ty).is_some() {
            flatten_anonymous(cx, m.ty, base + at, access, out, depth + 1);
            continue;
        }
        let mut mm = Member::new(
            MemberKind::Field,
            m.name.clone().unwrap_or_default(),
            m.ty.map(|o| cx.type_name(o, 0)).unwrap_or_default(),
        );
        mm.offset = Some(base + at);
        mm.size = m.byte_size.or_else(|| m.ty.and_then(|o| cx.size_of(o, 0)));
        if let Some(bits) = m.bit_size {
            let bit = m.bit_position(at);
            mm.offset = Some(base + bit / 8);
            mm.bits = Some(((bit % 8) as u32, bits as u32));
        }
        if let Some(a) = access {
            mm.flags.push(a);
        }
        out.push(mm);
    }
}

/// Functions, for the names of the types inside them, by entry: the name,
/// the entry it is another part of, and the namespace.
type Functions = HashMap<usize, (Option<String>, Option<usize>, Option<usize>)>;

struct Cx<'a> {
    nodes: &'a [Node],
    index: &'a HashMap<usize, usize>,
    /// A struct, union or enum with no name of its own, by the typedef
    /// that names it (`typedef struct { ... } trio_s;`).
    anon_named: HashMap<usize, usize>,
    /// Typedefs of one name and several types (`several_types`).
    aliases: std::collections::HashSet<usize>,
    /// The functions not among the nodes: `unit_types`.
    functions: &'a Functions,
}

/// The name a lambda's class is given: `lambda_880`, declared at line 880.
/// Its captures had been read by offsets, `*(int64_t*)(__closure + 8)`.
/// Change 1075, `KIRE_LAMBDAS_UNNAMED`.
fn closure_name(line: u64) -> Option<String> {
    (!crate::switches::on("KIRE_LAMBDAS_UNNAMED")).then(|| format!("lambda_{line}"))
}

/// Is an entry of a class what makes it a lambda's, where the class has no
/// name: `operator()`?
fn is_call_operator(tag: DwTag, name: Option<&str>) -> bool {
    tag == dw::DW_TAG_subprogram && name.is_some_and(|n| n.starts_with("operator()"))
}

/// What a lambda captures, as its source names it: GCC's `__colors` is
/// `colors`. (Not `__this`: C++ has that word.)
fn captured(name: &str) -> Option<String> {
    let n = name.strip_prefix("__").filter(|n| !n.is_empty() && *n != "this")?;
    // (A pack's, `__args#0`.)
    Some(n.replace('#', "_"))
}

/// The typedefs in namespaces and classes whose name another of the unit
/// has for another type: GCC names an alias template's instances without
/// their arguments, `std::__ptr_rebind` for `T*` and `T**` alike, and a
/// `deque`'s end was a pointer to a pointer, stepped by 8 for 4. Types are
/// named by what such a one stands for. Change 1012,
/// `KIRE_ALIAS_TEMPLATES_BY_NAME`.
fn several_types(cx: &Cx) -> std::collections::HashSet<usize> {
    let mut found: HashMap<String, (Vec<usize>, String, bool)> = HashMap::new();
    if crate::switches::on("KIRE_ALIAS_TEMPLATES_BY_NAME") {
        return Default::default();
    }
    for (i, n) in cx.nodes.iter().enumerate() {
        if n.tag != dw::DW_TAG_typedef || n.name.is_none() || n.parent.is_none() || n.inside {
            continue;
        }
        let of = n.ty.map(|o| cx.type_name(o, 0)).unwrap_or_default();
        match found.entry(cx.qualified(i)) {
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert((vec![i], of, false));
            }
            std::collections::hash_map::Entry::Occupied(mut e) => {
                let e = e.get_mut();
                e.0.push(i);
                e.2 |= e.1 != of;
            }
        }
    }
    found.into_values().filter(|f| f.2).flat_map(|f| f.0).collect()
}

/// The same of names that are one type in each unit, but not in all: by
/// the unit's own. `units`: where each unit's types begin.
fn several_types_across(out: &mut Vec<TypeDef>, units: &[usize]) {
    if crate::switches::on("KIRE_ALIAS_TEMPLATES_BY_NAME") {
        return;
    }
    let mut first: HashMap<&str, &str> = HashMap::new();
    let mut several: std::collections::HashSet<String> = Default::default();
    for t in out.iter().filter(|t| t.kind == Kind::Typedef && t.name.contains("::")) {
        let of = t.underlying.as_deref().unwrap_or("");
        if *first.entry(&t.name).or_insert(of) != of {
            several.insert(t.name.clone());
        }
    }
    // (Of a template's own name, not a class's: `C<T>::type` is one type in
    // every unit, spelled two ways.)
    several.retain(|n| !n.contains('<'));
    if several.is_empty() {
        return;
    }
    for (k, &from) in units.iter().enumerate() {
        let to = units.get(k + 1).copied().unwrap_or(out.len());
        let own: HashMap<String, String> = out[from..to]
            .iter()
            .filter(|t| t.kind == Kind::Typedef && several.contains(&t.name))
            .map(|t| (t.name.clone(), t.underlying.clone().unwrap_or_default()))
            .collect();
        if own.is_empty() {
            continue;
        }
        let said = |text: &mut String| {
            for _ in 0..4 {
                let Some((n, at)) = own.keys().find_map(|n| stands_alone(text, n).map(|at| (n, at))) else { break };
                text.replace_range(at..at + n.len(), &own[n]);
            }
        };
        for t in &mut out[from..to] {
            if let Some(u) = &mut t.underlying {
                said(u);
            }
            for m in &mut t.members {
                said(&mut m.type_name);
            }
        }
    }
    out.retain(|t| t.kind != Kind::Typedef || !several.contains(&t.name));
}

/// Where `name` stands in `text` as a whole qualified name.
fn stands_alone(text: &str, name: &str) -> Option<usize> {
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | ':');
    text.match_indices(name)
        .map(|m| m.0)
        .find(|&i| !text[..i].ends_with(part) && !text[i + name.len()..].starts_with(|c| part(c) || c == '<'))
}

impl Cx<'_> {
    fn node(&self, off: usize) -> Option<(usize, &Node)> {
        let i = *self.index.get(&off)?;
        Some((i, &self.nodes[i]))
    }

    /// `ns::Outer::Name`.
    fn qualified(&self, i: usize) -> String {
        let mut parts = Vec::new();
        let mut cur = Some(i);
        while let Some(c) = cur {
            let n = &self.nodes[c];
            match (&n.name, n.tag) {
                (Some(name), _) => parts.push(name.clone()),
                (None, dw::DW_TAG_namespace) => parts.push("(anonymous namespace)".into()),
                (None, _) if c != i => parts.push("(anonymous)".into()),
                _ => {}
            }
            if let Some(f) = n.function.filter(|_| is_aggregate(n.tag))
                && let Some(last) = parts.last_mut()
            {
                let [open, mid, close] = OF_FUNCTION;
                *last = format!("{open}{}{mid}{last}{close}", self.function_name(f).unwrap_or_default());
            }
            cur = n.parent;
        }
        parts.reverse();
        parts.join("::")
    }

    /// The name of the function whose entry is at `off`, qualified.
    fn function_name(&self, off: usize) -> Option<String> {
        let mut at = off;
        for _ in 0..4 {
            if let Some((i, n)) = self.node(at) {
                return n.name.is_some().then(|| self.qualified(i));
            }
            let (name, spec, parent) = self.functions.get(&at)?;
            match (name, spec, parent) {
                (Some(n), _, Some(p)) => return Some(format!("{}::{n}", self.qualified(*p))),
                (Some(n), _, None) => return Some(n.clone()),
                (None, Some(s), _) => at = *s,
                (None, None, _) => return None,
            }
        }
        None
    }

    fn size_of(&self, off: usize, depth: u32) -> Option<u64> {
        if depth > 16 {
            return None;
        }
        let (_, n) = self.node(off)?;
        if let Some(s) = n.byte_size {
            return Some(s);
        }
        match n.tag {
            dw::DW_TAG_pointer_type
            | dw::DW_TAG_reference_type
            | dw::DW_TAG_rvalue_reference_type => Some(8),
            dw::DW_TAG_typedef
            | dw::DW_TAG_const_type
            | dw::DW_TAG_volatile_type
            | dw::DW_TAG_atomic_type
            | dw::DW_TAG_restrict_type => self.size_of(n.ty?, depth + 1),
            dw::DW_TAG_array_type => {
                let elem = self.size_of(n.ty?, depth + 1)?;
                let mut count = 1;
                for &c in &n.children {
                    count *= self.nodes[c].count?;
                }
                Some(elem * count)
            }
            _ => None,
        }
    }

    /// The type at `off` as C++ writes it.
    fn type_name(&self, off: usize, depth: u32) -> String {
        if depth > 16 {
            return "...".into();
        }
        let Some((i, n)) = self.node(off) else {
            return "?".into();
        };
        let inner = |s: &Self| {
            n.ty.map(|t| s.type_name(t, depth + 1))
                .unwrap_or_else(|| "void".into())
        };
        match n.tag {
            dw::DW_TAG_base_type | dw::DW_TAG_unspecified_type => {
                n.name.clone().unwrap_or_else(|| "?".into())
            }
            dw::DW_TAG_structure_type
            | dw::DW_TAG_class_type
            | dw::DW_TAG_union_type
            | dw::DW_TAG_enumeration_type
            | dw::DW_TAG_typedef => {
                if n.name.is_some() && self.aliases.contains(&i) {
                    inner(self)
                } else if n.name.is_some() {
                    self.qualified(i)
                } else if n.tag != dw::DW_TAG_typedef
                    && let Some(&t) = self.anon_named.get(&i)
                {
                    self.qualified(t)
                } else {
                    let k = match n.tag {
                        dw::DW_TAG_union_type => "union",
                        dw::DW_TAG_enumeration_type => "enum",
                        _ => "struct",
                    };
                    format!("{k} {{...}}")
                }
            }
            dw::DW_TAG_pointer_type => {
                let t = n.ty.and_then(|t| self.node(t));
                if let Some((_, f)) = t
                    && f.tag == dw::DW_TAG_subroutine_type
                {
                    return self.function_type(n.ty.unwrap(), "(*)", depth);
                }
                let mut s = inner(self);
                // A pointer to a function pointer: `int (**)()`.
                if let Some((_, p)) = t
                    && p.tag == dw::DW_TAG_pointer_type
                    && let Some(i) = s.find("(*")
                {
                    s.insert(i + 1, '*');
                    return s;
                }
                s.push('*');
                s
            }
            dw::DW_TAG_reference_type => format!("{}&", inner(self)),
            dw::DW_TAG_rvalue_reference_type => format!("{}&&", inner(self)),
            dw::DW_TAG_const_type => {
                let s = inner(self);
                if s.ends_with('*') || s.ends_with('&') {
                    format!("{s} const")
                } else {
                    format!("const {s}")
                }
            }
            dw::DW_TAG_volatile_type => format!("volatile {}", inner(self)),
            dw::DW_TAG_restrict_type => format!("{} restrict", inner(self)),
            dw::DW_TAG_atomic_type => format!("_Atomic {}", inner(self)),
            dw::DW_TAG_array_type => {
                let mut s = inner(self);
                for &c in &n.children {
                    match self.nodes[c].count {
                        Some(k) => s.push_str(&format!("[{k}]")),
                        None => s.push_str("[]"),
                    }
                }
                s
            }
            dw::DW_TAG_subroutine_type => self.function_type(off, "", depth),
            dw::DW_TAG_ptr_to_member_type => format!("{} ::*", inner(self)),
            _ => "?".into(),
        }
    }

    fn function_type(&self, off: usize, mid: &str, depth: u32) -> String {
        let Some((_, n)) = self.node(off) else {
            return "?".into();
        };
        let ret =
            n.ty.map(|t| self.type_name(t, depth + 1))
                .unwrap_or_else(|| "void".into());
        let args: Vec<String> = n
            .children
            .iter()
            .filter(|&&c| self.nodes[c].tag == dw::DW_TAG_formal_parameter)
            .map(|&c| {
                let t = self.nodes[c]
                    .ty
                    .map(|t| self.type_name(t, depth + 1))
                    .unwrap_or_default();
                // (A pointer to an array, `const unsigned char L_[][16]`,
                // written `const unsigned char[16]*`, which C doesn't
                // parse: a `void*`, which takes it, and the type is kept:
                // OpenSSL's `ocb128_f` had been an opaque struct, 45
                // functions' first error "field has incomplete type".
                // Change 730, `KIRE_ARRAY_POINTER_PARAM_KEPT`.)
                if t.ends_with("]*") && t.contains('[') && !crate::switches::on("KIRE_ARRAY_POINTER_PARAM_KEPT") {
                    return "void*".to_string();
                }
                t
            })
            .collect();
        // (A C function type that takes nothing, `DW_AT_prototyped`:
        // `(void)`, not `()`, which C reads as taking anything. Change
        // 684, `KIRE_DWARF_PROTOTYPED_OFF`.)
        // (C has no `(...)` without a named parameter before C23, so a
        // prototyped type with none takes none.)
        if args.is_empty() && n.prototyped && !crate::switches::on("KIRE_DWARF_PROTOTYPED_OFF") {
            return format!("{ret} {mid}(void)");
        }
        format!("{ret} {mid}({})", args.join(", "))
    }

    /// A method's signature: `int (int, char const*) const`.
    fn signature(&self, i: usize) -> String {
        let n = &self.nodes[i];
        let ret =
            n.ty.map(|t| self.type_name(t, 0))
                .unwrap_or_else(|| "void".into());
        let mut args = Vec::new();
        let mut is_const = false;
        let mut first = true;
        for &c in &n.children {
            let p = &self.nodes[c];
            if p.tag != dw::DW_TAG_formal_parameter {
                continue;
            }
            let t = p.ty.map(|t| self.type_name(t, 0)).unwrap_or_default();
            if p.artificial {
                // `this`, first: a pointer to const for const methods. Others
                // are the compiler's (`__vtt_parm` for virtual bases).
                if first {
                    is_const = t.starts_with("const ");
                }
                first = false;
                continue;
            }
            first = false;
            args.push(t);
        }
        format!(
            "{ret} ({}){}",
            args.join(", "),
            if is_const { " const" } else { "" }
        )
    }
}

// ---------------------------------------------------------------------------
// Function prototypes (for the decompiler)
// ---------------------------------------------------------------------------

use crate::decompile::proto::{CType, Proto, ProtoParam, TKind};

/// What prototypes need of a DIE.
#[derive(Default)]
struct PDie {
    tag: u16,
    name: Option<String>,
    ty: Option<usize>,
    byte_size: Option<u64>,
    encoding: Option<u8>,
    /// DW_AT_decl_line, a class's.
    line: Option<u64>,
    low_pc: Option<u64>,
    /// DW_AT_abstract_origin or DW_AT_specification.
    origin: Option<usize>,
    count: Option<u64>,
    artificial: bool,
    /// `DW_AT_prototyped` (change 684).
    prototyped: bool,
    /// A class's own DW_AT_calling_convention (clang's): passed and
    /// returned by reference (true) or by value.
    by_ref: Option<bool>,
    /// `= default` in the class, or `= delete`.
    defaulted: bool,
    /// A thunk to a virtual function (`_ZThn8_...`): clang lists none of
    /// its parameters.
    thunk: bool,
    children: Vec<usize>,
    /// The enclosing entry (a namespace or class, for qualified names).
    parent: Option<usize>,
    /// DW_AT_location that is DW_OP_fbreg N alone: N.
    fbreg: Option<i64>,
    /// DW_AT_location that is DW_OP_bregR N alone: (R, N).
    breg: Option<(u16, i64)>,
    /// `fbreg` and `breg` are from a list of places by address, all that
    /// are memory the same (`tin` at RSP+4 in most of the function, a
    /// constant in the rest).
    listed: bool,
    /// A variable of a function inlined here (or of a block in it).
    inner: bool,
    /// DW_AT_frame_base: None, Some(None) for DW_OP_call_frame_cfa,
    /// Some(Some(r)) for DW_OP_reg r.
    frame_base: Option<Option<u16>>,
    /// What is added to that for the frame base (`DW_OP_call_frame_cfa;
    /// DW_OP_consts -144; DW_OP_plus`, clang's in functions that push a
    /// call's arguments).
    frame_base_plus: i64,
    /// DW_AT_data_member_location (a constant).
    member_offset: Option<u64>,
    /// Has a DW_AT_location (or DW_AT_const_value: known, but in no
    /// register).
    located: bool,
    /// A parameter the code is not passed: its value is a constant
    /// (DW_AT_const_value) or the caller's (DW_OP_GNU_parameter_ref) in
    /// a clone GCC made without it (`.isra`, `.constprop`).
    not_passed: bool,
    /// ... a constant: a number, or the address of something (`DW_OP_addr
    /// X; DW_OP_stack_value`, a string's).
    constant: bool,
    /// DW_AT_calling_convention DW_CC_nocall: not called as the source's
    /// prototype says (clang changed it: a parameter nothing reads
    /// dropped, the rest moving up).
    nocall: bool,
    /// The register a parameter is in where its location starts (from this
    /// address on; 0: everywhere).
    entry_reg: Option<(u64, u16)>,
    /// A variable's or parameter's registers by address (from, to), where
    /// its location is a list of places.
    regs: Vec<(u16, u64, u64)>,
    /// How deep in the unit it is.
    depth: u8,
}

/// The register of a location that is one (`DW_OP_reg5`).
fn reg_of(e: gimli::Expression<Reader>, enc: gimli::Encoding) -> Option<u16> {
    let mut ops = e.operations(enc);
    match (ops.next(), ops.next()) {
        (Ok(Some(gimli::Operation::Register { register })), Ok(None)) => Some(register.0),
        _ => None,
    }
}

/// An expression that reads a parameter of the caller's
/// (DW_OP_GNU_parameter_ref): the parameter is not passed.
fn refers_to_caller(e: gimli::Expression<Reader>, enc: gimli::Encoding) -> bool {
    let mut ops = e.operations(enc);
    while let Ok(Some(op)) = ops.next() {
        if matches!(op, gimli::Operation::ParameterRef { .. }) {
            return true;
        }
    }
    false
}

/// The bytes of an expression attribute.
fn expr_bytes(v: &AttributeValue<Reader>) -> Option<Vec<u8>> {
    let AttributeValue::Exprloc(e) = v else {
        return None;
    };
    gimli::Reader::to_slice(&e.0).ok().map(|s| s.to_vec())
}

/// `DW_OP_bregR N` and nothing after it: (R, N).
fn breg_of(b: &[u8]) -> Option<(u16, i64)> {
    let r = *b.first()?;
    if !(0x70..=0x8f).contains(&r) {
        return None;
    }
    let mut c = b.to_vec();
    c[0] = 0x91;
    fbreg_of(&c).map(|n| (u16::from(r - 0x70), n))
}

/// `DW_OP_fbreg N` and nothing after it: N.
fn fbreg_of(b: &[u8]) -> Option<i64> {
    if b.first() != Some(&0x91) {
        return None;
    }
    let mut v: i64 = 0;
    let mut shift = 0;
    let mut i = 1;
    loop {
        let byte = *b.get(i)?;
        i += 1;
        v |= ((byte & 0x7f) as i64) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                v |= -1i64 << shift;
            }
            break;
        }
        if shift > 63 {
            return None;
        }
    }
    (i == b.len()).then_some(v)
}

/// The prototype of every function the DWARF gives an address: return
/// type, parameters (names and types, `this` included), `...`.
pub fn protos(file: &object::File<'_>) -> Vec<(u64, Proto)> {
    let Some(dwarf) = crate::lines::load_dwarf_sections(file) else {
        return Vec::new();
    };
    let ptr: u32 = if object::Object::is_64(file) { 8 } else { 4 };
    let arch = object::Object::architecture(file);
    let elf = file.format() == object::BinaryFormat::Elf;
    let pe = matches!(file.format(), object::BinaryFormat::Pe | object::BinaryFormat::Coff);
    // (32-bit x86's struct results: FreeBSD's small ones in registers.)
    let in_memory = elf
        && !matches!(object::Object::flags(file), object::FileFlags::Elf { os_abi: object::elf::ELFOSABI_FREEBSD, .. });
    // Where the frame base is from the stack pointer on entry: the CFA
    // (above the return address on x86), or the frame pointer after the
    // usual `push rbp; mov rbp, rsp` (DWARF register number, offset).
    let frame = match object::Object::architecture(file) {
        object::Architecture::X86_64 => Frame {
            cfa: 8,
            fp: Some((6, -8)),
            sp: Some(7),
        },
        object::Architecture::I386 => Frame {
            cfa: 4,
            fp: Some((5, -4)),
            sp: Some(4),
        },
        // (Its stack pointer, register 31: a variable at `DW_OP_breg31
        // WSP+1092`, clang's for FreeBSD, from the stack pointer after the
        // prologue. Item 7, `KIRE_A64_DWARF_SP_LOCALS_OFF`.)
        object::Architecture::Aarch64 => Frame {
            cfa: 0,
            fp: None,
            sp: (!crate::switches::on("KIRE_A64_DWARF_SP_LOCALS_OFF")).then_some(31),
        },
        _ => Frame {
            cfa: 0,
            fp: None,
            sp: None,
        },
    };
    // Every unit's entries, by their offset in .debug_info: a type may be
    // in another unit (Rust, LTO).
    let mut dies: HashMap<usize, PDie> = HashMap::new();
    let mut funcs: Vec<(usize, bool)> = Vec::new();
    // (Each unit's first function, and its file.)
    let mut unit_of: Vec<(usize, Option<std::sync::Arc<str>>)> = Vec::new();
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else {
            continue;
        };
        let n = funcs.len();
        unit_dies(&dwarf, &unit, &mut dies, &mut funcs);
        if funcs.len() > n {
            unit_of.push((n, own_file(&unit)));
        }
    }
    let several = several_in_namespaces(&dies, ptr);
    // (A lambda's class: as `unit_types` names it. Change 1075.)
    let empty = HashMap::default();
    let cx = PCx { dies: &dies, ptr, int_regs: &[], whole: &HashMap::default(), sizes: &HashMap::default(), own: &empty, several: &several };
    let of_template = |o: usize| {
        let mut at = Some(o);
        for _ in 0..32 {
            let Some(d) = at.and_then(|o| dies.get(&o)) else { return false };
            if d.tag == dw::DW_TAG_subprogram.0 {
                // (An instance's name is its origin's.)
                let name = at.map(|o| cx.chain(o)).into_iter().flatten().find_map(|x| x.name.clone());
                return name.is_none_or(|n| n.contains('<'))
                    || at.is_some_and(|o| cx.qualified(cx.dies[&o].origin.unwrap_or(o), "").contains('<'));
            }
            if d.name.as_deref().is_some_and(|n| n.contains('<')) {
                return true;
            }
            at = d.parent;
        }
        false
    };
    let closures: Vec<(usize, String, Vec<usize>)> = dies
        .iter()
        .filter(|(_, d)| d.name.is_none() && is_aggregate(DwTag(d.tag)))
        .filter(|(_, d)| {
            let of = |c: &usize| dies.get(c).is_some_and(|m| is_call_operator(DwTag(m.tag), m.name.as_deref()));
            d.children.iter().any(of)
        })
        .filter(|(o, _)| !of_template(**o))
        .filter_map(|(&o, d)| Some((o, d.line.and_then(closure_name)?, d.children.clone())))
        .collect();
    for (o, name, children) in closures {
        if let Some(d) = dies.get_mut(&o) {
            d.name = Some(name);
        }
        for c in children {
            if let Some(m) = dies.get_mut(&c)
                && m.tag == dw::DW_TAG_member.0
                && let Some(n) = m.name.as_deref().and_then(captured)
            {
                m.name = Some(n);
            }
        }
    }
    // (Unix's; Windows x64 has its own order.)
    let int_regs: &[u16] = match arch {
        object::Architecture::X86_64 if !matches!(file.format(), object::BinaryFormat::Pe) => {
            &[5, 4, 1, 2, 8, 9]
        }
        object::Architecture::Aarch64 => &[0, 1, 2, 3, 4, 5, 6, 7],
        object::Architecture::Arm => &[0, 1, 2, 3],
        _ => &[],
    };
    // The sizes of the classes some unit only declares, by name: clang
    // leaves the whole of one to the unit with its constructor, and a
    // `tinyxml2::XMLDocument doc` of another's had none, what is read of it
    // (`doc._errorID`) taken for variables of their own. Change 976,
    // `KIRE_DECLARED_CLASS_SIZE_OFF`.
    let mut sizes: HashMap<String, Option<u32>> = HashMap::default();
    let mut whole: HashMap<String, usize> = HashMap::default();
    let own = PCx {
        dies: &dies,
        ptr,
        int_regs,
        whole: &HashMap::default(),
        sizes: &HashMap::default(),
        own: &HashMap::default(),
        several: &several,
    }
    .own_types();
    if !crate::switches::on("KIRE_DECLARED_CLASS_SIZE_OFF") {
        let class = |d: &PDie| {
            matches!(gimli::DwTag(d.tag), dw::DW_TAG_class_type | dw::DW_TAG_structure_type) && d.name.is_some()
        };
        let named = PCx { dies: &dies, ptr, int_regs, whole: &HashMap::default(), sizes: &HashMap::default(), own: &own, several: &several };
        for (&o, d) in dies.iter().filter(|(_, d)| class(d) && d.byte_size.is_none()) {
            sizes.insert(named.qualified(o, d.name.as_deref().unwrap_or("")), None);
        }
        if !sizes.is_empty() {
            let mut apart: crate::hmap::HashSet<String> = Default::default();
            for (&o, d) in dies.iter().filter(|(_, d)| class(d)) {
                let Some(n) = d.byte_size else { continue };
                let name = named.qualified(o, d.name.as_deref().unwrap_or(""));
                if let Some(s) = sizes.get_mut(&name) {
                    if s.is_some_and(|s| s != n as u32) {
                        apart.insert(name.clone());
                    }
                    *s = Some(n as u32);
                    let w = whole.entry(name).or_insert(o);
                    *w = (*w).min(o);
                }
            }
            // (Two of a name that differ: neither.)
            for n in apart {
                sizes.remove(&n);
            }
        }
    }
    let cx = PCx { dies: &dies, ptr, int_regs, whole: &whole, sizes: &sizes, own: &own, several: &several };
    let mut out = Vec::new();
    for (i, (f, rust)) in funcs.into_iter().enumerate() {
        if let Some(mut p) = cx.proto(f) {
            p.file = unit_of.partition_point(|u| u.0 <= i).checked_sub(1).and_then(|u| unit_of[u].1.clone());
            if !rust && !crate::switches::on("KIRE_CXX_CLASSES_BY_VALUE") {
                cx.cxx_abi(f, &mut p);
            }
            if rust {
                cx.rust_abi(f, &mut p);
            } else if ptr == 8
                // (Win64, MinGW's DWARF: small structs by value differ.)
                && (arch == object::Architecture::Aarch64
                    || elf)
                || arch == object::Architecture::Arm && elf
                || pe && arch == object::Architecture::X86_64 && !crate::switches::on("KIRE_WIN64_STRUCT_PARTS_OFF")
            {
                if pe && arch == object::Architecture::X86_64 {
                    win64_abi(&mut p);
                } else {
                    cx.c_abi(f, &mut p, arch);
                }
            }
            if !rust && arch == object::Architecture::I386 && Proto::small_structs32() {
                cx.i386_abi(f, &mut p, in_memory);
            }
            // (A class of no size known returned through memory: C can't
            // say that, but it can say the pointer.)
            if p.ret_memory
                && p.ret.kind == TKind::Aggregate
                && p.ret.size == 0
                && matches!(arch, object::Architecture::X86_64 | object::Architecture::Arm)
                && !crate::switches::on("KIRE_DECLARED_CLASS_RETURNED_WHOLE")
            {
                p.ret_memory = false;
                p.ret = crate::decompile::proto::pointer_to(p.ret.clone(), ptr);
                p.params.insert(
                    0,
                    ProtoParam {
                        name: Some("result".into()),
                        ty: p.ret.clone(),
                        ..Default::default()
                    },
                );
                if !p.param_parts.is_empty() {
                    p.param_parts.insert(0, Vec::new());
                }
            }
            p.locals = cx.locals(f, frame);
            // (GCC's names for a parameter pack's, `__args#1`.)
            for l in &mut p.locals {
                l.name = l.name.replace('#', "_");
            }
            if !rust {
                p.regs = cx.in_registers(f, arch);
                for r in &mut p.regs {
                    r.name = r.name.replace('#', "_");
                }
            }
            out.push((dies[&f].low_pc.unwrap_or(0), p));
        }
    }
    out.sort_by_key(|p| p.0);
    out.dedup_by_key(|p| p.0);
    out
}

/// A unit's own source file.
fn own_file(unit: &gimli::Unit<Reader>) -> Option<std::sync::Arc<str>> {
    unit.name.as_ref().and_then(|n| {
        let text = |r: &Reader| gimli::Reader::to_string_lossy(r).ok().map(|s| s.into_owned());
        let name = text(n)?;
        let dir = unit.comp_dir.as_ref().and_then(text).unwrap_or_default();
        Some(if name.starts_with('/') || name.get(1..2) == Some(":") || dir.is_empty() {
            name.into()
        } else {
            format!("{dir}/{name}").into()
        })
    })
}

/// Where a function's frame base is, from the stack pointer on entry.
#[derive(Clone, Copy)]
struct Frame {
    cfa: i64,
    fp: Option<(u16, i64)>,
    /// The stack pointer's DWARF register number: a frame base in it (clang
    /// without a frame pointer) is from the stack pointer after the
    /// prologue.
    sp: Option<u16>,
}

/// A unit's entries (by offset in .debug_info), and its functions with
/// an address (and whether they are Rust's).
fn unit_dies(
    dwarf: &gimli::Dwarf<Reader>,
    unit: &gimli::Unit<Reader>,
    dies: &mut HashMap<usize, PDie>,
    all_funcs: &mut Vec<(usize, bool)>,
) {
    let base = unit.header.offset().0;
    // A reference to an entry: in this unit, or anywhere.
    let target = |v: &AttributeValue<Reader>| -> Option<usize> {
        match v {
            AttributeValue::UnitRef(o) => Some(base + o.0),
            AttributeValue::DebugInfoRef(o) => Some(o.0),
            _ => None,
        }
    };
    let (mut rust, mut full) = (false, false);
    let mut stack: Vec<(isize, usize)> = Vec::new();
    let mut cursor = unit.entries();
    let string = |v: AttributeValue<Reader>| -> Option<String> {
        let r = dwarf.attr_string(unit, v).ok()?;
        gimli::Reader::to_string_lossy(&r)
            .ok()
            .map(|s| s.into_owned())
    };
    let mut funcs = Vec::new();
    // Inside a function inlined somewhere, or a call site: nothing the
    // prototypes need (and most of the entries of optimized code).
    let mut skip_below: Option<isize> = None;
    // (But for its variables at one place on the stack: `inner`.)
    let mut inlined: Option<isize> = None;
    let inner = !crate::switches::on("KIRE_INNER_LOCALS_OFF");
    let in_regs = !crate::switches::on("KIRE_REGISTER_LOCALS_OFF");
    let packs = !crate::switches::on("KIRE_PARAMETER_PACKS_OFF");
    while let Ok(Some(e)) = cursor.next_dfs() {
        let depth = e.depth();
        if let Some(d) = skip_below {
            if depth > d {
                continue;
            }
            skip_below = None;
        }
        let tag = e.tag();
        if inlined.is_some_and(|d| depth <= d) {
            inlined = None;
        }
        if inner && tag == dw::DW_TAG_inlined_subroutine {
            // (What its variables are then put under: the function or the
            // block it is in, not the entry before it.)
            while inlined.is_none() && stack.last().is_some_and(|s| s.0 >= depth) {
                stack.pop();
            }
            inlined = inlined.or(Some(depth));
            continue;
        }
        if inlined.is_some() {
            if tag == dw::DW_TAG_lexical_block {
                continue;
            }
            let on_stack = tag == dw::DW_TAG_variable
                && e.attrs()
                    .iter()
                    .find(|a| a.name() == dw::DW_AT_location)
                    .is_some_and(|a| match expr_bytes(&a.value()) {
                        Some(b) => fbreg_of(&b).is_some() || breg_of(&b).is_some(),
                        // (A list of places: known below, where one is on
                        // the stack.)
                        None => true,
                    });
            if !on_stack {
                skip_below = Some(depth);
                continue;
            }
        }
        if tag == dw::DW_TAG_inlined_subroutine
            || tag == dw::DW_TAG_call_site
            || tag == dw::DW_TAG_GNU_call_site
            || tag == dw::DW_TAG_template_type_parameter
            || tag == dw::DW_TAG_template_value_parameter
            || tag == dw::DW_TAG_enumerator
        {
            skip_below = Some(depth);
            continue;
        }
        while inlined.is_none() && stack.last().is_some_and(|s| s.0 >= depth) {
            stack.pop();
        }
        // (A C++ parameter pack, `Args&&... args`, GCC's entry around the
        // parameters it stands for: they are the function's. Without them
        // `emplace_back`, `make_unique` and what they call read registers
        // nothing had set. Change 1035, `KIRE_PARAMETER_PACKS_OFF`.)
        if tag == dw::DW_TAG_GNU_formal_parameter_pack && packs {
            continue;
        }
        let off = base + e.offset().0;
        if let Some(&(_, p)) = stack.last()
            && let Some(parent) = dies.get_mut(&p)
        {
            parent.children.push(off);
        }
        let parent = stack.last().map(|s| s.1);
        if inlined.is_none() {
            stack.push((depth, off));
        }
        if tag == dw::DW_TAG_formal_parameter
            || tag == dw::DW_TAG_variable
            || tag == dw::DW_TAG_base_type
        {
            full = true;
        }
        let mut d = PDie {
            tag: e.tag().0,
            depth: depth.clamp(0, 255) as u8,
            inner: inlined.is_some(),
            parent,
            ..Default::default()
        };
        for a in e.attrs() {
            let v = a.value();
            match a.name() {
                dw::DW_AT_name => d.name = string(v).map(template_numbers),
                dw::DW_AT_linkage_name => d.thunk = string(v).is_some_and(|n| n.starts_with("_ZT")),
                dw::DW_AT_type => d.ty = target(&v),
                dw::DW_AT_decl_line if is_aggregate(tag) => d.line = v.udata_value(),
                dw::DW_AT_byte_size => d.byte_size = v.udata_value(),
                dw::DW_AT_encoding => {
                    if let AttributeValue::Encoding(x) = v {
                        d.encoding = Some(x.0);
                    }
                }
                dw::DW_AT_low_pc => d.low_pc = dwarf.attr_address(unit, v).ok().flatten(),
                // (A function in two places, GCC's with its unlikely code in
                // a part of its own (`f.cold`): the first is where it
                // starts. Without it none of them had its prototype, nor
                // its variables: a fourth of a C++ program's functions.
                // Change 1016, `KIRE_SPLIT_FUNCTIONS_UNREAD`.)
                dw::DW_AT_ranges
                    if d.low_pc.is_none()
                        && d.tag == dw::DW_TAG_subprogram.0
                        && !crate::switches::on("KIRE_SPLIT_FUNCTIONS_UNREAD") =>
                {
                    d.low_pc = dwarf
                        .attr_ranges(unit, v)
                        .ok()
                        .flatten()
                        .and_then(|mut r| r.next().ok().flatten())
                        .map(|r| r.begin)
                }
                dw::DW_AT_location => {
                    d.located = true;
                    d.fbreg = expr_bytes(&v).and_then(|b| fbreg_of(&b));
                    d.breg = expr_bytes(&v).and_then(|b| breg_of(&b));
                    if in_regs
                        && let Ok(Some(o)) = dwarf.attr_locations_offset(unit, v.clone())
                        && let Ok(mut list) = dwarf.locations(unit, o)
                    {
                        let enc = unit.encoding();
                        while let Ok(Some(l)) = list.next() {
                            let (a, b) = (l.range.begin, l.range.end);
                            if a < b && let Some(r) = reg_of(l.data, enc) {
                                match d.regs.last_mut() {
                                    Some(x) if x.0 == r && x.2 == a => x.2 = b,
                                    _ => d.regs.push((r, a, b)),
                                }
                            }
                        }
                    }
                    if tag == dw::DW_TAG_variable
                        && let Ok(Some(o)) = dwarf.attr_locations_offset(unit, v.clone())
                        && let Ok(mut list) = dwarf.locations(unit, o)
                    {
                        let mut places = Vec::new();
                        while let Ok(Some(l)) = list.next() {
                            let b = gimli::Reader::to_slice(&l.data.0).map(|b| b.to_vec()).unwrap_or_default();
                            let at = (fbreg_of(&b), breg_of(&b));
                            if at != (None, None) && !places.contains(&at) {
                                places.push(at);
                            }
                        }
                        if let [(fb, r)] = places[..] {
                            (d.fbreg, d.breg, d.listed) = (fb, r, true);
                        }
                    }
                    if tag == dw::DW_TAG_formal_parameter {
                        let enc = unit.encoding();
                        if let AttributeValue::Exprloc(e) = &v {
                            d.not_passed |= refers_to_caller(e.clone(), enc);
                            let mut ops = e.clone().operations(enc);
                            if let (
                                Ok(Some(gimli::Operation::Address { .. })),
                                Ok(Some(gimli::Operation::StackValue)),
                                Ok(None),
                            ) = (ops.next(), ops.next(), ops.next())
                                && !crate::switches::on("KIRE_CONSTANT_PARAMS_OFF")
                            {
                                d.not_passed = true;
                                d.constant = true;
                            }
                            d.entry_reg = reg_of(e.clone(), enc).map(|r| (0, r));
                        } else if let Ok(Some(o)) = dwarf.attr_locations_offset(unit, v.clone())
                            && let Ok(mut list) = dwarf.locations(unit, o)
                        {
                            let mut first = true;
                            while let Ok(Some(l)) = list.next() {
                                if std::mem::take(&mut first) {
                                    d.entry_reg = reg_of(l.data.clone(), enc).map(|r| (l.range.begin, r));
                                }
                                if refers_to_caller(l.data, enc) {
                                    d.not_passed = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                dw::DW_AT_defaulted => d.defaulted |= v.udata_value() == Some(1) || matches!(v, AttributeValue::Data1(1)),
                dw::DW_AT_deleted => d.defaulted |= matches!(v, AttributeValue::Flag(true)),
                dw::DW_AT_calling_convention => {
                    d.by_ref = match &v {
                        AttributeValue::CallingConvention(c) => Some(c.0),
                        v => v.udata_value().map(|x| x as u8),
                    }
                    .and_then(|c| match c {
                        4 => Some(true),
                        5 => Some(false),
                        _ => None,
                    });
                    d.nocall = matches!(v, AttributeValue::CallingConvention(c) if c == dw::DW_CC_nocall)
                        || v.udata_value() == Some(dw::DW_CC_nocall.0 as u64);
                }
                dw::DW_AT_const_value if tag == dw::DW_TAG_formal_parameter => {
                    d.located = true;
                    d.not_passed = true;
                    d.constant = true;
                }
                dw::DW_AT_frame_base => {
                    d.frame_base = expr_bytes(&v).and_then(|b| match b.as_slice() {
                        [0x9c] => Some(None),
                        [r @ 0x50..=0x6f] => Some(Some((*r - 0x50) as u16)),
                        // (Change 976: BusyBox's `print_shm` lost `struct
                        // shmid_ds shmds`. `KIRE_FRAME_BASE_CFA_PLUS_OFF`.)
                        [0x9c, 0x11, n @ .., 0x22] if !crate::switches::on("KIRE_FRAME_BASE_CFA_PLUS_OFF") => {
                            let mut r = gimli::EndianSlice::new(n, gimli::LittleEndian);
                            let k = gimli::Reader::read_sleb128(&mut r).ok()?;
                            gimli::Reader::is_empty(&r).then(|| {
                                d.frame_base_plus = k;
                                None
                            })
                        }
                        _ => None,
                    })
                }
                dw::DW_AT_abstract_origin | dw::DW_AT_specification => d.origin = target(&v),
                dw::DW_AT_count => d.count = v.udata_value(),
                dw::DW_AT_upper_bound if d.count.is_none() => {
                    d.count = v.udata_value().map(|u| u + 1)
                }
                dw::DW_AT_artificial => d.artificial = matches!(v, AttributeValue::Flag(true)),
                dw::DW_AT_prototyped => d.prototyped = matches!(v, AttributeValue::Flag(true)),
                dw::DW_AT_data_member_location => d.member_offset = simple_value(&v),
                dw::DW_AT_language => {
                    if let AttributeValue::Language(l) = v {
                        rust |= l == dw::DW_LANG_Rust;
                    }
                }
                _ => {}
            }
        }
        if d.tag == dw::DW_TAG_subprogram.0 && d.low_pc.is_some_and(|a| a != 0) {
            funcs.push(off);
        }
        dies.insert(off, d);
    }
    // Line tables only (`-g1`, Rust's precompiled standard library): the
    // functions are there but not their parameters or types, so no
    // prototypes (an empty one would say they take nothing).
    if full {
        all_funcs.extend(funcs.into_iter().map(|f| (f, rust)));
    }
}

/// AArch64: the registers a struct of `size` bytes is passed or returned
/// in, by its scalars and where they are (`known`: all of them): a
/// homogeneous floating point aggregate, one to four `float`s or `double`s,
/// one in each vector register (change 1004; before, two `double`s only);
/// another of up to 16 bytes eight in each integer one.
pub(super) fn a64_parts(known: bool, sc: &[(u64, CType)], size: u32) -> Option<Vec<CType>> {
    let n = size.div_ceil(8) as usize;
    let floats = known && !sc.is_empty() && sc.iter().all(|(_, t)| t.is_float());
    let w = sc.first().map_or(0, |x| x.1.size);
    let one_kind = floats
        && matches!(w, 4 | 8)
        && sc.len() <= 4
        && sc.len() as u32 * w == size
        && sc.iter().enumerate().all(|(k, (o, t))| t.size == w && *o == u64::from(w) * k as u64);
    let new = !crate::switches::on("KIRE_A64_STRUCT_PARTS_OFF");
    if floats && (one_kind && new || !new) {
        return (new || sc.len() == n && sc.iter().all(|(_, t)| t.size == 8))
            .then(|| sc.iter().map(|x| x.1.clone()).collect());
    }
    if size > 16 {
        return None;
    }
    Some(vec![super::super::decompile::proto::base_type("uint64_t", 8); n])
}

/// Win64's structs by value: one of 1, 2, 4 or 8 bytes is in the integer
/// register (or stack slot) of its place, whatever its members are; others
/// go by address (`Proto::by_address`). Change 1005.
pub(super) fn win64_abi(p: &mut Proto) {
    let word = super::super::decompile::proto::base_type("uint64_t", 8);
    let parts: Vec<Vec<CType>> = p
        .params
        .iter()
        .map(|q| match q.ty.size {
            1 | 2 | 4 | 8 if q.ty.kind == TKind::Aggregate => vec![word.clone()],
            _ => Vec::new(),
        })
        .collect();
    if parts.iter().any(|v| !v.is_empty()) {
        p.param_parts = parts;
    }
}

/// The typedefs of a namespace that are an alias template's, one for each
/// of what it was given (`std::__tuple_element_t`, 67 in RE2 at -O0, where
/// nothing is put inline): of one name and for different types. Written by
/// the name alone they were no type, `std::__tuple_element_t* f(...)`.
/// Change 1094, `KIRE_NAMESPACE_ALIASES_BY_NAME`.
fn several_in_namespaces(dies: &HashMap<usize, PDie>, ptr: u32) -> std::collections::HashSet<usize> {
    let mut out = std::collections::HashSet::new();
    if crate::switches::on("KIRE_NAMESPACE_ALIASES_BY_NAME") {
        return out;
    }
    let none = std::collections::HashSet::new();
    let (whole, sizes, own) = (HashMap::default(), HashMap::default(), HashMap::default());
    let cx = PCx { dies, ptr, int_regs: &[], whole: &whole, sizes: &sizes, own: &own, several: &none };
    // By name: each typedef, and the type it is for.
    type Typedef = (usize, usize);
    let mut of: HashMap<&str, Vec<Typedef>> = HashMap::default();
    for (&o, d) in dies {
        if d.tag == dw::DW_TAG_typedef.0
            && let (Some(n), Some(t), Some(p)) = (d.name.as_deref(), d.ty, d.parent)
            && dies.get(&p).is_some_and(|p| p.tag == dw::DW_TAG_namespace.0)
        {
            of.entry(n).or_default().push((o, t));
        }
    }
    for (n, v) in of.into_iter().filter(|v| v.1.len() > 1) {
        // (A unit has each type once: one with two of the name in one
        // namespace, or two units that differ on what it is, as written.)
        let mut by_scope: HashMap<String, Vec<Typedef>> = HashMap::default();
        for &(o, t) in &v {
            by_scope.entry(cx.qualified(o, n)).or_default().push((o, t));
        }
        for v in by_scope.into_values() {
            let first = cx.ctype(v[0].1, 0).text;
            if v[1..].iter().any(|x| x.1 != v[0].1 && cx.ctype(x.1, 0).text != first) {
                out.extend(v.iter().map(|x| x.0));
            }
        }
    }
    out
}

struct PCx<'a> {
    dies: &'a HashMap<usize, PDie>,
    ptr: u32,
    /// The registers integers and pointers are passed in, by DWARF's
    /// numbers; none where this isn't known.
    int_regs: &'a [u16],
    /// Where a class only declared in some unit is whole, by name.
    whole: &'a HashMap<String, usize>,
    /// The sizes of classes declared in some unit, by qualified name.
    sizes: &'a HashMap<String, Option<u32>>,
    /// Functions' own classes named by their function (`own_types`): that
    /// one's name, by the class's entry.
    own: &'a HashMap<usize, String>,
    /// Alias templates' typedefs in a namespace (`several_in_namespaces`).
    several: &'a std::collections::HashSet<usize>,
}

impl PCx<'_> {
    /// The parameters of `list` (function `f`'s own entry's) the code isn't
    /// passed although nothing else says so: clang leaves a parameter
    /// nothing reads out of a `static` function and the rest move up,
    /// OpenSSL's `general_allocate_prompt(ui, prompt, ...)` with `prompt` in
    /// rdi. Those with no location, where the registers the others start in
    /// aren't what the whole list says and are what the list without them
    /// says. Change 972, `KIRE_DROPPED_PARAMS_OFF`.
    fn dropped(&self, f: usize, list: &[usize]) -> Vec<usize> {
        let formal = self.formal(list);
        let gone: Vec<usize> = formal.iter().copied().filter(|c| !self.dies[c].located).collect();
        if gone.is_empty() || self.int_regs.is_empty() || crate::switches::on("KIRE_DROPPED_PARAMS_OFF") {
            return Vec::new();
        }
        let rest: Vec<usize> = formal.iter().copied().filter(|c| !gone.contains(c)).collect();
        // (GCC lists what it left out of a clone after what it passes: a
        // parameter after one the source has behind it. RE2's
        // `Compiler::PostVisit.part.0(this, re, child_frags,
        // nchild_frags)` was passed the two structs between them too.
        // Change 1074, `KIRE_DROPPED_BY_ORDER_OFF`.)
        let source = |c: &usize| self.dies[c].origin;
        let behind = |c: &usize| {
            let before = formal.iter().take_while(|x| *x != c);
            source(c).is_some() && before.clone().any(|x| self.dies[x].located && source(x) > source(c))
        };
        if gone.iter().all(behind)
            && matches!(self.fits(f, &rest), Some((1.., true)))
            && !crate::switches::on("KIRE_DROPPED_BY_ORDER_OFF")
        {
            return gone;
        }
        match (self.fits(f, &formal), self.fits(f, &rest)) {
            (Some((_, false)), Some((1.., true))) => gone,
            _ => Vec::new(),
        }
    }

    /// The parameters a clone of GCC's was made without because each is a
    /// constant (`write_str_to_file.constprop.0`, its `fname` always
    /// "/proc/timer_stats"; it had been given two arguments, the second
    /// what a register held). None: not only constants, or the others not
    /// all in the registers they are then passed in. Change 976,
    /// `KIRE_CONSTANT_PARAMS_OFF`.
    fn constants(&self, f: usize, list: &[usize]) -> Option<Vec<usize>> {
        if self.int_regs.is_empty() || crate::switches::on("KIRE_CONSTANT_PARAMS_OFF") {
            return None;
        }
        let (gone, rest): (Vec<usize>, Vec<usize>) = self.formal(list).iter().partition(|c| self.dies[c].not_passed);
        let known = gone.iter().all(|c| self.dies[c].constant) && rest.iter().all(|c| self.dies[c].located);
        (known && self.fits(f, &rest) == Some((rest.len(), true))).then_some(gone)
    }

    /// The parameters in `list` (not `...`).
    fn formal(&self, list: &[usize]) -> Vec<usize> {
        list.iter()
            .copied()
            .filter(|c| self.dies.get(c).is_some_and(|d| d.tag == dw::DW_TAG_formal_parameter.0))
            .collect()
    }

    /// Each parameter's register were `list` all that function `f` is
    /// passed: how many of the known ones say so, and whether none says
    /// otherwise.
    fn fits(&self, f: usize, list: &[usize]) -> Option<(usize, bool)> {
        let start = self.dies.get(&f).and_then(|d| d.low_pc)?;
        let (mut next, mut known, mut all) = (0, 0, true);
        for c in list {
            let ty = self.chain(*c).iter().find_map(|x| x.ty).map(|t| self.ctype(t, 0))?;
            match ty.kind {
                TKind::Float => continue,
                TKind::Aggregate => return None,
                _ if ty.size > self.ptr => return None,
                _ => {}
            }
            let r = self.int_regs.get(next).copied();
            next += 1;
            if let Some((at, got)) = self.dies[c].entry_reg
                && (at == 0 || at == start)
            {
                known += 1;
                all &= Some(got) == r;
            }
        }
        Some((known, all))
    }

    /// Follow DW_AT_abstract_origin / DW_AT_specification.
    fn chain(&self, off: usize) -> Vec<&PDie> {
        let mut v = Vec::new();
        let mut cur = Some(off);
        while let Some(o) = cur {
            let Some(d) = self.dies.get(&o) else { break };
            v.push(d);
            if v.len() > 4 {
                break;
            }
            cur = d.origin;
        }
        v
    }

    fn proto(&self, f: usize) -> Option<Proto> {
        let chain = self.chain(f);
        let ret = chain
            .iter()
            .find_map(|d| d.ty)
            .map(|t| self.passed_type(t))
            .unwrap_or_else(CType::void);
        // The parameters: of the first DIE in the chain that lists them.
        let params_of = |d: &PDie| -> Vec<usize> {
            d.children
                .iter()
                .copied()
                .filter(|c| {
                    self.dies.get(c).is_some_and(|x| {
                        x.tag == dw::DW_TAG_formal_parameter.0
                            || x.tag == dw::DW_TAG_unspecified_parameters.0
                    })
                })
                .collect()
        };
        let (from, list) = chain
            .iter()
            .enumerate()
            .map(|(k, d)| (k, params_of(d)))
            .find(|l| !l.1.is_empty())
            .unwrap_or_default();
        // (`void f(void)` it isn't: what it jumps on to takes them. Change
        // 1010, `KIRE_THUNK_TAKES_NOTHING`.)
        if list.is_empty() && chain.iter().any(|d| d.thunk) && !crate::switches::on("KIRE_THUNK_TAKES_NOTHING") {
            return None;
        }
        // The code's own entry lists them: one without a location is never
        // read (optimized out).
        let concrete = from == 0 && chain.first().is_some_and(|d| d.low_pc.is_some());
        // A clone of GCC's without some of the parameters (`.isra`,
        // `.constprop`): the source's prototype does not say what is in
        // which register (the rest move up, a pointer's fields may come
        // instead), so none.
        // (But where all it left out are constants and the rest are where
        // they then are.)
        let mut dropped = Vec::new();
        if concrete
            && list
                .iter()
                .any(|c| self.dies.get(c).is_some_and(|d| d.not_passed))
        {
            dropped = self.constants(f, &list)?;
        } else if concrete {
            dropped = self.dropped(f, &list);
        }
        // The same for clang's: a function it changed (DW_CC_nocall) with
        // a parameter nothing reads before one that is passed (dropped,
        // the rest moved up: `cw_out_do_write` without `flush_all`).
        if concrete && dropped.is_empty() && chain.first().is_some_and(|d| d.nocall) {
            let located: Vec<bool> = list
                .iter()
                .filter_map(|c| self.dies.get(c))
                .filter(|d| d.tag == dw::DW_TAG_formal_parameter.0)
                .map(|d| d.located)
                .collect();
            if located.iter().skip_while(|l| **l).any(|l| *l) {
                return None;
            }
        }
        let mut p = Proto {
            ret,
            params: Vec::new(),
            variadic: false,
            source: "dwarf",
            reg_args: 0,
            regparm: false,
            stdcall: false,
            locals: Vec::new(),
            regs: Vec::new(),
            file: None,
            ret_parts: Vec::new(),
            param_parts: Vec::new(),
            ret_struct: false,
            ret_memory: false,
        };
        for c in list {
            if dropped.contains(&c) {
                continue;
            }
            let d = &self.dies[&c];
            if d.tag == dw::DW_TAG_unspecified_parameters.0 {
                p.variadic = true;
                continue;
            }
            // (One listed after the `...`: GCC's `.constprop` of a variadic
            // function names a parameter it found constant again there,
            // with its value (`file` in OpenSSL's
            // `quic_raise_non_normal_error.constprop.0`, whose code reads
            // the others where the source has them): no parameter of its
            // own, and C takes none declared twice. Change 729,
            // `KIRE_CLONE_TWICE_KEPT`.)
            if p.variadic && !crate::switches::on("KIRE_CLONE_TWICE_KEPT") {
                continue;
            }
            let pchain = self.chain(c);
            let name = pchain.iter().find_map(|x| x.name.clone());
            let ty = pchain
                .iter()
                .find_map(|x| x.ty)
                .map(|t| self.passed_type(t))
                .unwrap_or_default();
            p.params.push(ProtoParam {
                name,
                ty,
                unused: concrete && !d.located,
            });
        }
        // (A parameter pack's, each `__args`: one name each, as C takes
        // them. Change 1012, `KIRE_PACK_NAMES_KEPT`.)
        // (Or numbered by GCC, `__args#0`, which no C name holds. Change
        // 1016, the same switch.)
        if !crate::switches::on("KIRE_PACK_NAMES_KEPT") {
            for q in &mut p.params {
                if let Some(n) = &mut q.name
                    && let Some(i) = n.find('#')
                {
                    n.truncate(i);
                }
            }
            for i in 1..p.params.len() {
                let Some(n) = p.params[i].name.clone() else { continue };
                let taken = |p: &Proto, n: &str| p.params.iter().enumerate().any(|(j, q)| j != i && q.name.as_deref() == Some(n));
                if p.params[..i].iter().any(|q| q.name.as_ref() == Some(&n)) {
                    let free = (2..).map(|k| format!("{n}_{k}")).find(|m| !taken(&p, m));
                    p.params[i].name = free;
                }
            }
        }
        Some(p)
    }

    /// C++'s classes that can't be copied as their bytes (one with a
    /// destructor or a copy constructor of its own, or virtual functions):
    /// passed as a pointer to a copy, and returned through a hidden
    /// pointer whatever their size, in every convention of the Itanium C++
    /// ABI (7-Zip's 16-byte `UString`, taken for two registers). Change
    /// 1010, `KIRE_CXX_CLASSES_BY_VALUE`.
    fn cxx_abi(&self, f: usize, p: &mut Proto) {
        let chain = self.chain(f);
        if p.ret.kind == TKind::Aggregate
            && let Some(rt) = chain.iter().find_map(|d| d.ty)
            && self.by_reference(rt, 0)
        {
            p.ret_memory = true;
        }
        let list: Vec<usize> = chain
            .iter()
            .map(|d| {
                d.children
                    .iter()
                    .copied()
                    .filter(|c| self.dies.get(c).is_some_and(|x| x.tag == dw::DW_TAG_formal_parameter.0))
                    .collect::<Vec<_>>()
            })
            .find(|l| !l.is_empty())
            .unwrap_or_default();
        if list.len() != p.params.len() {
            return;
        }
        for (q, &c) in p.params.iter_mut().zip(&list) {
            if q.ty.kind == TKind::Aggregate
                && let Some(t) = self.chain(c).iter().find_map(|x| x.ty)
                && self.by_reference(t, 0)
            {
                q.ty = crate::decompile::proto::pointer_to(q.ty.clone(), self.ptr);
            }
        }
    }

    /// Is a class passed by reference (`cxx_abi`)? clang says so in the
    /// class's entry; GCC doesn't, so by its members.
    fn by_reference(&self, t: usize, depth: u32) -> bool {
        let Some(d) = self.dies.get(&t).filter(|_| depth < 8) else {
            return false;
        };
        match gimli::DwTag(d.tag) {
            dw::DW_TAG_typedef | dw::DW_TAG_const_type | dw::DW_TAG_volatile_type | dw::DW_TAG_array_type => {
                d.ty.is_some_and(|x| self.by_reference(x, depth + 1))
            }
            dw::DW_TAG_class_type | dw::DW_TAG_structure_type | dw::DW_TAG_union_type => {
                if let Some(r) = d.by_ref {
                    return r;
                }
                let name = d.name.as_deref().unwrap_or("");
                if d.byte_size.is_none() {
                    if self.library_string(t, 0) && !crate::switches::on("KIRE_DECLARED_CLASS_PASSED_OFF") {
                        return true;
                    }
                    return self
                        .whole
                        .get(&self.qualified(t, name))
                        .map_or_else(|| self.only_declared(t), |&w| w != t && self.by_reference(w, depth + 1));
                }
                // (A template's constructors are named without its
                // arguments.)
                let bare = name.split('<').next().unwrap_or(name);
                d.children.iter().any(|c| {
                    let Some(m) = self.dies.get(c) else { return false };
                    let n = m.name.as_deref().unwrap_or("");
                    match gimli::DwTag(m.tag) {
                        dw::DW_TAG_inheritance => m.ty.is_some_and(|x| self.by_reference(x, depth + 1)),
                        dw::DW_TAG_member => {
                            n.starts_with("_vptr")
                                || m.member_offset.is_some() && m.ty.is_some_and(|x| self.by_reference(x, depth + 1))
                        }
                        dw::DW_TAG_subprogram if !m.artificial && !m.defaulted => {
                            n.starts_with('~') || n == bare && !bare.is_empty() && self.copies(m, t)
                        }
                        _ => false,
                    }
                })
            }
            _ => false,
        }
    }

    /// A class no unit describes, though this one passes or returns it
    /// whole: GCC leaves the description to the unit that has its vtable,
    /// and for the library's that is the library (`std::system_error`). So
    /// it has virtual functions. Change 1104,
    /// `KIRE_DECLARED_CLASS_RETURNED_WHOLE`.
    fn only_declared(&self, t: usize) -> bool {
        self.dies.get(&t).is_some_and(|d| {
            matches!(gimli::DwTag(d.tag), dw::DW_TAG_class_type | dw::DW_TAG_structure_type)
                && d.byte_size.is_none()
                && d.name.as_deref().is_some_and(|n| matches!(self.sizes.get(&self.qualified(t, n)), Some(None)))
        }) && !crate::switches::on("KIRE_DECLARED_CLASS_RETURNED_WHOLE")
    }

    /// Is a type a class without members of its own or its bases'?
    fn empty_class(&self, t: usize, depth: u32) -> bool {
        let Some(d) = self.dies.get(&t).filter(|_| depth < 8) else {
            return false;
        };
        match gimli::DwTag(d.tag) {
            dw::DW_TAG_typedef | dw::DW_TAG_const_type | dw::DW_TAG_volatile_type => d.ty.is_some_and(|x| self.empty_class(x, depth + 1)),
            dw::DW_TAG_class_type | dw::DW_TAG_structure_type => {
                d.byte_size == Some(1)
                    && d.children.iter().filter_map(|c| self.dies.get(c)).all(|m| match gimli::DwTag(m.tag) {
                        dw::DW_TAG_inheritance => m.ty.is_some_and(|x| self.empty_class(x, depth + 1)),
                        // (A static one has no place in it.)
                        // (Nor one of such a class: the comparator that holds
                        // a lambda without captures, `_Iter_comp_iter<...>`,
                        // is as empty to gcc and clang. Change 1074,
                        // `KIRE_EMPTY_MEMBERS_PASSED`.)
                        dw::DW_TAG_member => {
                            m.member_offset.is_none()
                                || !crate::switches::on("KIRE_EMPTY_MEMBERS_PASSED")
                                    && m.ty.is_some_and(|x| self.empty_class(x, depth + 1))
                        }
                        _ => true,
                    })
            }
            _ => false,
        }
    }

    /// Is a constructor its class `t`'s copy or move constructor: `this`,
    /// then one reference to the class?
    fn copies(&self, m: &PDie, t: usize) -> bool {
        let ps: Vec<&PDie> = m
            .children
            .iter()
            .filter_map(|c| self.dies.get(c))
            .filter(|p| p.tag == dw::DW_TAG_formal_parameter.0 && !p.artificial)
            .collect();
        let [p] = ps.as_slice() else { return false };
        let mut at = match p.ty.and_then(|x| self.dies.get(&x)) {
            Some(r) if matches!(gimli::DwTag(r.tag), dw::DW_TAG_reference_type | dw::DW_TAG_rvalue_reference_type) => r.ty,
            _ => return false,
        };
        while let Some(x) = at {
            if x == t {
                return true;
            }
            at = self.dies.get(&x).filter(|d| d.tag == dw::DW_TAG_const_type.0).and_then(|d| d.ty);
        }
        false
    }

    /// C's small structs by value (x86-64 SysV, AArch64): passed and
    /// returned in registers, eight bytes in each (`param_parts`,
    /// `ret_parts` with `ret_struct`).
    fn c_abi(&self, f: usize, p: &mut Proto, arch: object::Architecture) {
        let arm = match arch {
            object::Architecture::X86_64 => false,
            object::Architecture::Arm if !crate::switches::on("KIRE_ARM_STRUCT_PARTS_OFF") => {
                return self.arm32_abi(f, p);
            }
            object::Architecture::Aarch64 => true,
            object::Architecture::Riscv64 => return self.riscv_abi(f, p, true),
            object::Architecture::Riscv32 => return self.riscv_abi(f, p, false),
            _ => return,
        };
        let chain = self.chain(f);
        let list: Vec<usize> = chain
            .iter()
            .map(|d| {
                d.children
                    .iter()
                    .copied()
                    .filter(|c| {
                        self.dies
                            .get(c)
                            .is_some_and(|x| x.tag == dw::DW_TAG_formal_parameter.0)
                    })
                    .collect::<Vec<_>>()
            })
            .find(|l| !l.is_empty())
            .unwrap_or_default();
        let types: Vec<Option<usize>> = list
            .iter()
            .map(|&c| self.chain(c).iter().find_map(|x| x.ty))
            .collect();
        if types.len() == p.params.len() {
            let parts: Vec<Vec<CType>> = p
                .params
                .iter()
                .zip(&types)
                .map(|(q, t)| match t {
                    // (AArch64: up to four `double`s in registers.)
                    Some(t)
                        if q.ty.kind == TKind::Aggregate
                            && (1..=if arm { 32 } else { 16 }).contains(&q.ty.size) =>
                    {
                        self.eightbytes(*t, q.ty.size, arm).unwrap_or_default()
                    }
                    _ => Vec::new(),
                })
                .collect();
            if parts.iter().any(|v| !v.is_empty()) {
                p.param_parts = parts;
            }
            // (A C++ class with nothing in it, `std::forward_iterator_tag`:
            // passed in no register and nowhere on the stack. Change 1012,
            // `KIRE_EMPTY_CLASSES_PASSED`.)
            if !arm && !crate::switches::on("KIRE_EMPTY_CLASSES_PASSED") {
                for i in (0..types.len()).rev() {
                    if p.params[i].ty.kind == TKind::Aggregate && p.params[i].ty.size == 1 && types[i].is_some_and(|t| self.empty_class(t, 0)) {
                        p.params.remove(i);
                        if i < p.param_parts.len() {
                            p.param_parts.remove(i);
                        }
                    }
                }
            }
        }
        // (Up to 8 bytes: one register, xmm0 where all of it is floating
        // point; in rax it is a number, as before.)
        if p.ret.kind == TKind::Aggregate
            && !p.ret_memory
            && (1..=if arm { 32 } else { 16 }).contains(&p.ret.size)
            && let Some(rt) = chain.iter().find_map(|d| d.ty)
            && let Some(v) = self.eightbytes(rt, p.ret.size, arm)
            && (v.len() >= 2
                || (v.len() == 1 && v[0].is_float() && !crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF")))
        {
            p.ret_parts = v;
            p.ret_struct = true;
        }
    }

    /// 32-bit x86's struct results: on Linux all through memory; on Windows
    /// (MinGW) and FreeBSD those of 1, 2, 4 and 8 bytes in eax and edx, one of a single
    /// `float` or `double` not told here. Change 1007.
    fn i386_abi(&self, f: usize, p: &mut Proto, in_memory: bool) {
        if p.ret.kind != TKind::Aggregate || p.ret.size == 0 || p.ret_memory {
            return;
        }
        if in_memory || !matches!(p.ret.size, 1 | 2 | 4 | 8) {
            p.ret_memory = true;
            return;
        }
        let mut sc: Vec<(u64, CType)> = Vec::new();
        if p.ret.size == 8
            && let Some(rt) = self.chain(f).iter().find_map(|d| d.ty)
            && self.c_scalars(rt, 0, 0, 8, &mut sc)
            && !sc.iter().all(|(_, t)| t.is_float())
        {
            p.ret_parts = vec![super::super::decompile::proto::base_type("uint32_t", 4); 2];
            p.ret_struct = true;
        }
    }

    /// 32-bit ARM's structs by value (hard float): a word in each of r0-r3
    /// and on the stack after, or one to four `float`s or `double`s in
    /// vector registers; a result of those only in vector registers.
    /// Change 1004.
    fn arm32_abi(&self, f: usize, p: &mut Proto) {
        let chain = self.chain(f);
        let types: Vec<Option<usize>> = chain
            .iter()
            .map(|d| {
                d.children
                    .iter()
                    .copied()
                    .filter(|c| self.dies.get(c).is_some_and(|x| x.tag == dw::DW_TAG_formal_parameter.0))
                    .collect::<Vec<_>>()
            })
            .find(|l| !l.is_empty())
            .unwrap_or_default()
            .iter()
            .map(|&c| self.chain(c).iter().find_map(|x| x.ty))
            .collect();
        let parts = |t: usize, size: u32| -> Option<Vec<CType>> {
            let mut sc: Vec<(u64, CType)> = Vec::new();
            let known = self.c_scalars(t, 0, 0, 64, &mut sc);
            let w = sc.first().map_or(0, |x| x.1.size);
            if known
                && (1..=4).contains(&sc.len())
                && matches!(w, 4 | 8)
                && sc.len() as u32 * w == size
                && sc.iter().enumerate().all(|(k, (o, t))| t.is_float() && t.size == w && *o == u64::from(w) * k as u64)
            {
                return Some(sc.into_iter().map(|x| x.1).collect());
            }
            // (Eight bytes of it aligned to eight: from an even register.)
            let even = size.is_multiple_of(8) && sc.iter().any(|(o, t)| t.size == 8 && o % 8 == 0);
            let name = if even { super::super::decompile::proto::EVEN_WORD } else { "uint32_t" };
            Some(vec![super::super::decompile::proto::base_type(name, 4); size.div_ceil(4) as usize])
        };
        if types.len() == p.params.len() {
            let all: Vec<Vec<CType>> = p
                .params
                .iter()
                .zip(&types)
                .map(|(q, t)| match t {
                    Some(t) if q.ty.kind == TKind::Aggregate && (1..=64).contains(&q.ty.size) => {
                        parts(*t, q.ty.size).unwrap_or_default()
                    }
                    _ => Vec::new(),
                })
                .collect();
            if all.iter().any(|v| !v.is_empty()) {
                p.param_parts = all;
            }
        }
        if p.ret.kind == TKind::Aggregate
            && !p.ret_memory
            && (1..=32).contains(&p.ret.size)
            && let Some(rt) = chain.iter().find_map(|d| d.ty)
            && let Some(v) = parts(rt, p.ret.size)
            && v[0].is_float()
        {
            p.ret_parts = v;
            p.ret_struct = true;
        }
    }

    /// RISC-V hardware floating-point ABI (LP64D / ILP32D): structs containing
    /// one float, two floats, or one integer + one float (with no unions) are
    /// split across GPR/FPR argument and return registers; other structs up to
    /// `2 * XLEN` bytes use up to two integer registers.
    fn riscv_abi(&self, f: usize, p: &mut Proto, bits64: bool) {
        let xlen: u32 = if bits64 { 8 } else { 4 };
        let flen: u32 = 8;
        let max_agg: u32 = 2 * xlen.max(flen);
        let chain = self.chain(f);
        let types: Vec<Option<usize>> = chain
            .iter()
            .map(|d| {
                d.children
                    .iter()
                    .copied()
                    .filter(|c| {
                        self.dies
                            .get(c)
                            .is_some_and(|x| x.tag == dw::DW_TAG_formal_parameter.0)
                    })
                    .collect::<Vec<_>>()
            })
            .find(|l| !l.is_empty())
            .unwrap_or_default()
            .iter()
            .map(|&c| self.chain(c).iter().find_map(|x| x.ty))
            .collect();
        if types.len() == p.params.len() {
            let parts: Vec<Vec<CType>> = p
                .params
                .iter()
                .zip(&types)
                .map(|(q, t)| match t {
                    Some(t) if q.ty.kind == TKind::Aggregate && (1..=max_agg).contains(&q.ty.size) => {
                        self.riscv_parts(*t, q.ty.size, xlen, flen).unwrap_or_default()
                    }
                    _ => Vec::new(),
                })
                .collect();
            if parts.iter().any(|v| !v.is_empty()) {
                p.param_parts = parts;
            }
        }
        if p.ret.kind == TKind::Aggregate
            && !p.ret_memory
            && (1..=max_agg).contains(&p.ret.size)
            && let Some(rt) = chain.iter().find_map(|d| d.ty)
            && let Some(v) = self.riscv_parts(rt, p.ret.size, xlen, flen)
            && (v.len() >= 2
                || (v.len() == 1 && v[0].is_float() && !crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF")))
        {
            p.ret_parts = v;
            p.ret_struct = true;
        }
    }

    fn has_union(&self, t: usize, depth: u32) -> bool {
        if depth > 8 {
            return true;
        }
        let Some(d) = self.dies.get(&t) else {
            return false;
        };
        match gimli::DwTag(d.tag) {
            dw::DW_TAG_union_type => true,
            dw::DW_TAG_typedef
            | dw::DW_TAG_const_type
            | dw::DW_TAG_volatile_type
            | dw::DW_TAG_restrict_type
            | dw::DW_TAG_atomic_type => d.ty.is_some_and(|x| self.has_union(x, depth + 1)),
            dw::DW_TAG_structure_type => {
                if d.byte_size.is_none()
                    && let Some(&w) = d
                        .name
                        .as_deref()
                        .and_then(|n| self.whole.get(&self.qualified(t, n)))
                    && w != t
                {
                    return self.has_union(w, depth + 1);
                }
                d.children.iter().any(|c| {
                    self.dies
                        .get(c)
                        .filter(|x| x.tag == dw::DW_TAG_member.0)
                        .and_then(|x| x.ty)
                        .is_some_and(|ty| self.has_union(ty, depth + 1))
                })
            }
            dw::DW_TAG_array_type => d.ty.is_some_and(|x| self.has_union(x, depth + 1)),
            _ => false,
        }
    }

    fn riscv_parts(&self, t: usize, size: u32, xlen: u32, flen: u32) -> Option<Vec<CType>> {
        let mut sc: Vec<(u64, CType)> = Vec::new();
        let known = self.c_scalars(t, 0, 0, 2 * xlen.max(flen) as u64, &mut sc);
        if known && !self.has_union(t, 0) && !crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF") {
            match sc.as_slice() {
                [(0, f0)] if f0.is_float() && f0.size <= flen => {
                    return Some(vec![f0.clone()]);
                }
                [(0, t0), (o1, t1)] => {
                    let align = u64::from(t1.size.clamp(1, 8));
                    let expected = u64::from(t0.size).div_ceil(align) * align;
                    if *o1 == expected {
                        let both_float =
                            t0.is_float() && t1.is_float() && t0.size <= flen && t1.size <= flen;
                        let mixed = (t0.is_float() && !t1.is_float() && t0.size <= flen && t1.size <= xlen)
                            || (!t0.is_float() && t1.is_float() && t0.size <= xlen && t1.size <= flen);
                        if both_float || mixed {
                            return Some(vec![t0.clone(), t1.clone()]);
                        }
                    }
                }
                _ => {}
            }
        }
        if size > xlen && size <= 2 * xlen {
            let word = if xlen == 8 {
                super::super::decompile::proto::base_type("uint64_t", 8)
            } else {
                super::super::decompile::proto::base_type("uint32_t", 4)
            };
            return Some(vec![word.clone(), word]);
        }
        None
    }

    /// The registers a struct of `size` bytes is passed in: each eight
    /// bytes' type (an integer register's unless all it holds is one
    /// `double`; AArch64: a vector register's each for two doubles and
    /// nothing else). None: not as the decompiler follows it (floats
    /// packed in eight bytes, more than two parts in vector registers).
    fn eightbytes(&self, t: usize, size: u32, arm: bool) -> Option<Vec<CType>> {
        let mut sc: Vec<(u64, CType)> = Vec::new();
        let known = self.c_scalars(t, 0, 0, if arm { 32 } else { 16 }, &mut sc);
        let n = size.div_ceil(8) as u64;
        let word = super::super::decompile::proto::base_type("uint64_t", 8);
        if arm {
            return a64_parts(known, &sc, size);
        }
        let mut out = Vec::new();
        for k in 0..n {
            let inside: Vec<&(u64, CType)> = sc
                .iter()
                .filter(|(o, t)| *o < 8 * k + 8 && o + t.size as u64 > 8 * k)
                .collect();
            if known && !inside.is_empty() && inside.iter().all(|(_, t)| t.is_float()) {
                if inside.len() == 1 && inside[0].1.size == 8 {
                    out.push(inside[0].1.clone());
                    continue;
                }
                if crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF") {
                    return None;
                }
                // (One or two floats in a vector register: its low four
                // or eight bytes. Change 1003.)
                let end = inside.iter().map(|(o, t)| o + t.size as u64).max().unwrap_or(0) - 8 * k;
                let (name, w) = if end > 4 { ("double", 8) } else { ("float", 4) };
                out.push(super::super::decompile::proto::base_type(name, w));
            } else if known && inside.len() == 1 && inside[0].0 == 8 * k && inside[0].1.size == 8 {
                out.push(inside[0].1.clone());
            } else {
                out.push(word.clone());
            }
        }
        Some(out)
    }

    /// C's scalars of type `t` by offset (into structs, unions and
    /// arrays). False: a type not all of which is known here.
    fn c_scalars(&self, t: usize, base: u64, depth: u32, most: u64, out: &mut Vec<(u64, CType)>) -> bool {
        if depth > 8 || out.len() > 32 || base >= most {
            return depth <= 8 && out.len() <= 32;
        }
        let Some(d) = self.dies.get(&t) else {
            return false;
        };
        // (Only declared here: where it is whole.)
        if d.byte_size.is_none()
            && matches!(gimli::DwTag(d.tag), dw::DW_TAG_structure_type | dw::DW_TAG_class_type)
            && let Some(&w) = d.name.as_deref().and_then(|n| self.whole.get(&self.qualified(t, n)))
            && w != t
        {
            return self.c_scalars(w, base, depth + 1, most, out);
        }
        match gimli::DwTag(d.tag) {
            dw::DW_TAG_typedef
            | dw::DW_TAG_const_type
            | dw::DW_TAG_volatile_type
            | dw::DW_TAG_restrict_type
            | dw::DW_TAG_atomic_type => match d.ty {
                Some(x) => self.c_scalars(x, base, depth + 1, most, out),
                None => false,
            },
            dw::DW_TAG_base_type | dw::DW_TAG_pointer_type | dw::DW_TAG_enumeration_type => {
                let ty = self.ctype(t, 0);
                if ty.size > 0 {
                    out.push((base, ty));
                }
                true
            }
            dw::DW_TAG_structure_type | dw::DW_TAG_union_type => {
                if d.byte_size.is_none() {
                    return false;
                }
                d.children.iter().all(|c| match self.dies.get(c) {
                    Some(x) if x.tag == dw::DW_TAG_member.0 => match x.ty {
                        Some(ty) => {
                            self.c_scalars(ty, base + x.member_offset.unwrap_or(0), depth + 1, most, out)
                        }
                        None => false,
                    },
                    _ => true,
                })
            }
            dw::DW_TAG_array_type => {
                let (Some(e), total) = (d.ty, self.ctype(t, 0).size as u64) else {
                    return false;
                };
                let es = self.ctype(e, 0).size as u64;
                if es == 0 || total == 0 {
                    return false;
                }
                (0..total / es).all(|k| self.c_scalars(e, base + k * es, depth + 1, most, out))
            }
            _ => false,
        }
    }

    /// Rust's own calling convention (not `extern "C"`), as the code
    /// passes the parameters: a value of two scalars (`&str`, `&[T]`,
    /// `&dyn Trait`, `(u64, u64)`, `Option<usize>`) in two registers, one
    /// of no size not at all, another aggregate in a register when it fits
    /// one and by reference when it doesn't; a result of two scalars (or up
    /// to two registers' worth) in two registers.
    fn rust_abi(&self, f: usize, p: &mut Proto) {
        let chain = self.chain(f);
        let list: Vec<usize> = chain
            .iter()
            .map(|d| {
                d.children
                    .iter()
                    .copied()
                    .filter(|c| {
                        self.dies
                            .get(c)
                            .is_some_and(|x| x.tag == dw::DW_TAG_formal_parameter.0)
                    })
                    .collect::<Vec<_>>()
            })
            .find(|l| !l.is_empty())
            .unwrap_or_default();
        let types: Vec<Option<usize>> = list
            .iter()
            .map(|&c| self.chain(c).iter().find_map(|x| x.ty))
            .collect();
        if types.len() != p.params.len() {
            return;
        }
        let mut params = Vec::new();
        for (q, t) in p.params.drain(..).zip(types) {
            let Some(t) = t else {
                params.push(q);
                continue;
            };
            let name = q.name.clone().unwrap_or_else(|| "arg".into());
            match self.scalars(t) {
                Some(v) if v.is_empty() => {}
                Some(v) if v.len() == 1 => params.push(ProtoParam {
                    name: q.name,
                    ty: v.into_iter().next().map(|x| x.1).unwrap_or_default(),
                    unused: q.unused,
                }),
                Some(v) if v.len() == 2 => {
                    for (k, (field, ty)) in v.into_iter().enumerate() {
                        params.push(ProtoParam {
                            name: Some(part_name(&name, &field, k)),
                            ty,
                            unused: q.unused,
                        });
                    }
                }
                _ if q.ty.kind == TKind::Aggregate && q.ty.size > self.ptr => {
                    params.push(ProtoParam {
                        name: q.name,
                        ty: CType {
                            text: format!("{}*", q.ty.text),
                            size: self.ptr,
                            kind: TKind::Pointer,
                            pointee: Some(Box::new(q.ty)),
                        },
                        unused: q.unused,
                    });
                }
                _ => params.push(q),
            }
        }
        p.params = params;
        let Some(rt) = chain.iter().find_map(|d| d.ty) else {
            return;
        };
        match self.scalars(rt) {
            Some(v) if v.is_empty() => p.ret = CType::void(),
            Some(v) if v.len() == 2 => p.ret_parts = v.into_iter().map(|x| x.1).collect(),
            Some(v) if v.len() == 1 && p.ret.kind == TKind::Aggregate => {
                p.ret = v.into_iter().next().map(|x| x.1).unwrap_or_default();
            }
            _ if p.ret.kind == TKind::Aggregate
                && p.ret.size > self.ptr
                && p.ret.size <= 2 * self.ptr =>
            {
                let word = super::super::decompile::proto::base_type(
                    if self.ptr == 8 {
                        "uint64_t"
                    } else {
                        "uint32_t"
                    },
                    self.ptr,
                );
                p.ret_parts = vec![word.clone(), word];
            }
            _ => {}
        }
    }

    /// The scalars a value of type `t` is made of, by offset, with the
    /// name of the field each is (None: it isn't made of plain scalars
    /// that don't overlap: a union, an array, overlapping variants).
    fn scalars(&self, t: usize) -> Option<Vec<(String, CType)>> {
        let mut out: Vec<(u64, String, CType)> = Vec::new();
        if !self.collect_scalars(t, 0, "", 0, &mut out) {
            return None;
        }
        out.sort_by_key(|x| x.0);
        let mut merged: Vec<(u64, String, CType)> = Vec::new();
        for x in out {
            if let Some(last) = merged.last_mut() {
                if last.0 == x.0 {
                    // The same place in different variants: the larger.
                    if x.2.size > last.2.size {
                        *last = x;
                    }
                    continue;
                }
                if last.0 + last.2.size as u64 > x.0 {
                    return None;
                }
            }
            merged.push(x);
        }
        if merged.len() > 2 {
            return None;
        }
        Some(merged.into_iter().map(|x| (x.1, x.2)).collect())
    }

    fn collect_scalars(
        &self,
        t: usize,
        base: u64,
        field: &str,
        depth: u32,
        out: &mut Vec<(u64, String, CType)>,
    ) -> bool {
        if depth > 8 || out.len() > 4 {
            return false;
        }
        let Some(d) = self.dies.get(&t) else {
            return false;
        };
        let tag = gimli::DwTag(d.tag);
        match tag {
            dw::DW_TAG_typedef
            | dw::DW_TAG_const_type
            | dw::DW_TAG_volatile_type
            | dw::DW_TAG_restrict_type
            | dw::DW_TAG_atomic_type => match d.ty {
                Some(x) => self.collect_scalars(x, base, field, depth + 1, out),
                None => false,
            },
            dw::DW_TAG_base_type
            | dw::DW_TAG_pointer_type
            | dw::DW_TAG_reference_type
            | dw::DW_TAG_rvalue_reference_type
            | dw::DW_TAG_enumeration_type => {
                let ty = self.ctype(t, 0);
                if ty.size > 0 {
                    out.push((base, field.to_string(), ty));
                }
                true
            }
            dw::DW_TAG_structure_type | dw::DW_TAG_class_type => {
                match d.byte_size {
                    Some(0) => return true,
                    // Only declared here: its fields aren't known.
                    None => return false,
                    _ => {}
                }
                d.children.iter().all(|c| {
                    let Some(x) = self.dies.get(c) else {
                        return true;
                    };
                    match gimli::DwTag(x.tag) {
                        dw::DW_TAG_member => {
                            // (A type in another unit isn't followed.)
                            let Some(ty) = x.ty else { return false };
                            let name = match &x.name {
                                Some(n) => n.clone(),
                                None if x.artificial => "tag".into(),
                                None => field.to_string(),
                            };
                            self.collect_scalars(
                                ty,
                                base + x.member_offset.unwrap_or(0),
                                &name,
                                depth + 1,
                                out,
                            )
                        }
                        // An enum's tag and variants.
                        dw::DW_TAG_variant_part => x.children.iter().all(|v| {
                            let Some(vd) = self.dies.get(v) else {
                                return true;
                            };
                            match gimli::DwTag(vd.tag) {
                                dw::DW_TAG_member => match vd.ty {
                                    Some(ty) => self.collect_scalars(
                                        ty,
                                        base + vd.member_offset.unwrap_or(0),
                                        "tag",
                                        depth + 1,
                                        out,
                                    ),
                                    None => false,
                                },
                                dw::DW_TAG_variant => vd.children.iter().all(|m| {
                                    let Some(md) = self.dies.get(m) else {
                                        return true;
                                    };
                                    match (md.tag == dw::DW_TAG_member.0, md.ty) {
                                        (true, Some(ty)) => self.collect_scalars(
                                            ty,
                                            base + md.member_offset.unwrap_or(0),
                                            md.name.as_deref().unwrap_or(field),
                                            depth + 1,
                                            out,
                                        ),
                                        (true, None) => false,
                                        _ => true,
                                    }
                                }),
                                _ => true,
                            }
                        }),
                        _ => true,
                    }
                })
            }
            dw::DW_TAG_array_type => self.ctype(t, 0).size == 0,
            _ => false,
        }
    }

    /// The function's variables and parameters, and those of what is
    /// inlined in it, that are in registers, with where. Change 979,
    /// `KIRE_REGISTER_LOCALS_OFF`.
    fn in_registers(&self, f: usize, arch: object::Architecture) -> Vec<crate::decompile::proto::ProtoReg> {
        let number = |r: u16| -> Option<u8> {
            match arch {
                // (DWARF's order: rax, rdx, rcx, rbx, rsi, rdi, rbp, rsp.)
                object::Architecture::X86_64 => match r {
                    0..=7 => Some([0u8, 2, 1, 3, 6, 7, 5, 4][r as usize]),
                    8..=15 => Some(r as u8),
                    _ => None,
                },
                object::Architecture::I386 => (r < 8).then_some(r as u8),
                object::Architecture::Aarch64 => (r < 31).then_some(r as u8),
                object::Architecture::Arm => (r < 15).then_some(r as u8),
                object::Architecture::Mips => (r < 32).then_some(r as u8),
                _ => None,
            }
        };
        let Some(top) = self.dies.get(&f).map(|d| d.depth) else { return Vec::new() };
        let mut out: Vec<crate::decompile::proto::ProtoReg> = Vec::new();
        let mut work = vec![f];
        while let Some(o) = work.pop() {
            let Some(d) = self.dies.get(&o) else { continue };
            for &c in &d.children {
                let Some(x) = self.dies.get(&c) else { continue };
                if x.tag == dw::DW_TAG_lexical_block.0 {
                    work.push(c);
                    continue;
                }
                if x.regs.is_empty() {
                    continue;
                }
                let chain = self.chain(c);
                let Some(name) = chain.iter().find_map(|y| y.name.clone()) else { continue };
                let Some(t) = chain.iter().find_map(|y| y.ty) else { continue };
                let ty = self.local_type(t);
                for &(r, a, b) in &x.regs {
                    let Some(reg) = number(r) else { continue };
                    let level = x.depth.saturating_sub(top);
                    match out
                        .iter_mut()
                        .rev()
                        .find(|p| p.reg == reg && p.level == level && p.name == name && p.ty == ty)
                    {
                        Some(p) => p.ranges.push((a, b)),
                        None => out.push(crate::decompile::proto::ProtoReg {
                            name: name.clone(),
                            ty: ty.clone(),
                            reg,
                            ranges: vec![(a, b)],
                            level,
                        }),
                    }
                }
            }
        }
        for p in &mut out {
            p.ranges.sort_unstable();
        }
        out.sort_by(|a, b| a.level.cmp(&b.level).then(a.ranges[0].cmp(&b.ranges[0])));
        out
    }

    /// The function's local variables kept on the stack (in it and its
    /// lexical blocks, not in functions inlined into it).
    fn locals(&self, f: usize, frame: Frame) -> Vec<crate::decompile::proto::ProtoLocal> {
        // (From the stack pointer on entry; or after the prologue, where
        // the frame base is the stack pointer itself. None: no frame base
        // the variables' `DW_OP_fbreg` can be read from; those at
        // `DW_OP_breg` of the stack pointer still are.)
        // (A frame base below the CFA: clang's at -O2, inner blocks' slots
        // shared as with the stack pointer's, below.)
        let plus = self.chain(f).iter().find(|d| d.frame_base.is_some()).map_or(0, |d| d.frame_base_plus);
        let based = self.chain(f).iter().find_map(|d| d.frame_base).and_then(|base| match base {
            None => Some((frame.cfa + plus, false)),
            Some(r) => match frame.fp {
                Some((fp, off)) if fp == r => Some((off, false)),
                _ if frame.sp == Some(r) => Some((0, true)),
                _ => None,
            },
        });
        let sp_breg = frame.sp.is_some() && frame.fp.is_none();
        if based.is_none() && !sp_breg {
            return Vec::new();
        }
        let (base, after_prologue) = based.unwrap_or((0, true));
        let mut out: Vec<crate::decompile::proto::ProtoLocal> = Vec::new();
        let mut work = vec![f];
        // Variables of inlined functions, and of inner blocks where slots
        // are shared: arrays and structs, below.
        let mut shared: Vec<(i64, usize)> = Vec::new();
        // And those there only some of the time (a list of places), no
        // evidence but against: BusyBox's `do_iproute` has `rth` and
        // `addr` of different inlined functions on the same bytes.
        let mut others: Vec<(i64, usize)> = Vec::new();
        let mut blocks: Vec<usize> = Vec::new();
        while let Some(o) = work.pop() {
            let Some(d) = self.dies.get(&o) else { continue };
            for &c in &d.children {
                let Some(x) = self.dies.get(&c) else { continue };
                if x.inner {
                    match (x.fbreg, x.breg, based) {
                        (Some(at), _, Some((base, _))) if !x.listed => shared.push((base + at, c)),
                        (Some(at), _, Some((base, _))) => others.push((base + at, c)),
                        (_, Some((r, at)), Some((base, true))) if frame.sp == Some(r) => others.push((base + at, c)),
                        _ => {}
                    }
                    continue;
                }
                match gimli::DwTag(x.tag) {
                    // (From the stack pointer after the prologue, clang's at
                    // -O2: only the function's own; an inner block's slot
                    // is often reused for other values elsewhere, which
                    // the type would then be wrong for: Lua's `io_` on a
                    // double's slot.)
                    dw::DW_TAG_lexical_block if !after_prologue && plus == 0 => work.push(c),
                    dw::DW_TAG_lexical_block => blocks.push(c),
                    dw::DW_TAG_variable => {
                        // (Or from the stack pointer after the prologue,
                        // `DW_OP_breg31 WSP+1092`: the function's own only,
                        // as above.)
                        let (at, after_prologue, base) = match (x.fbreg, x.breg) {
                            (Some(at), _) if based.is_some() => (at, after_prologue, base),
                            (_, Some((r, at))) if sp_breg && frame.sp == Some(r) && o == f => (at, true, 0),
                            // (x86's without a frame pointer.)
                            (_, Some((r, at))) if x.listed && after_prologue && frame.sp == Some(r) => (at, true, base),
                            _ => continue,
                        };
                        let chain = self.chain(c);
                        let Some(name) = chain.iter().find_map(|y| y.name.clone()) else {
                            continue;
                        };
                        let Some(t) = chain.iter().find_map(|y| y.ty) else {
                            continue;
                        };
                        let offset = base + at;
                        // Its place from a list: an array or a struct only
                        // (clang OpenSSL's `DES_xcbc_encrypt` had `tin[2]`
                        // as two `int`s, and passed the first's address). A
                        // single value's slot is often another's too.
                        // Change 972, `KIRE_LISTED_LOCALS_OFF`.
                        if x.listed {
                            let ty = self.local_type(t);
                            let end = offset + i64::from(ty.size);
                            if ty.kind != TKind::Aggregate
                                || ty.size == 0
                                || ty.size <= self.ptr
                                    && !ty.text.contains('[')
                                || crate::switches::on("KIRE_LISTED_LOCALS_OFF")
                                || out.iter().any(|l| l.offset < end && offset < l.offset + i64::from(l.ty.size.max(1)))
                            {
                                continue;
                            }
                        }
                        // (An array of no size known, `char buf[n]` where the
                        // code says how many: no declaration C takes.
                        // BusyBox's `evalvar`. Change 977.)
                        let sized = self.local_type(t);
                        if sized.text.contains("[]") {
                            continue;
                        }
                        // A slot reused by another scope: the first keeps it.
                        if out.iter().any(|l| l.offset == offset) {
                            continue;
                        }
                        out.push(crate::decompile::proto::ProtoLocal {
                            offset,
                            name,
                            ty: self.local_type(t),
                            after_prologue,
                            from_fp: false,
                        });
                    }
                    _ => {}
                }
            }
        }
        // The blocks not looked into above, and the inlined functions'
        // variables in them.
        while let Some(o) = blocks.pop() {
            for &c in self.dies.get(&o).map_or(&[][..], |d| &d.children) {
                let Some(x) = self.dies.get(&c) else { continue };
                match gimli::DwTag(x.tag) {
                    dw::DW_TAG_lexical_block => blocks.push(c),
                    dw::DW_TAG_variable => {
                        if let (Some(at), Some((base, _)), false) = (x.fbreg, based, x.listed) {
                            shared.push((base + at, c));
                        }
                    }
                    _ => {}
                }
            }
        }
        // An array or a struct of an inlined function (clang and gcc give
        // it a place of its own, often shared with another's in the same
        // function: the tar header in BusyBox's `archivefile`, which had
        // been a buffer for each of its fields a call fills). Where only
        // variables of the one type are on those bytes. Change 976,
        // `KIRE_INNER_LOCALS_OFF`.
        if !crate::switches::on("KIRE_INNER_LOCALS_OFF") {
            let mut found: Vec<(i64, String, CType)> = Vec::new();
            for (offset, c) in shared {
                let chain = self.chain(c);
                let (Some(name), Some(t)) =
                    (chain.iter().find_map(|y| y.name.clone()), chain.iter().find_map(|y| y.ty))
                else {
                    continue;
                };
                found.push((offset, name, self.local_type(t)));
            }
            let others: Vec<(i64, CType)> = others
                .into_iter()
                .filter_map(|(o, c)| Some((o, self.local_type(self.chain(c).iter().find_map(|y| y.ty)?))))
                .filter(|(_, t)| t.kind == TKind::Aggregate && t.size > self.ptr)
                .collect();
            let end = |o: i64, t: &CType| o + i64::from(t.size.max(1));
            for (o, name, ty) in &found {
                // (Not an array of no size known: one as long as the code
                // says, `char p[n]`, BusyBox's `argstr`.)
                let whole = ty.kind == TKind::Aggregate
                    && ty.size > 0
                    && !ty.text.contains("[]")
                    && (ty.size > self.ptr || ty.text.contains('['));
                let apart = |o2: i64, t2: &CType| end(*o, ty) <= o2 || end(o2, t2) <= *o;
                if !whole
                    || !found.iter().all(|(o2, _, t2)| apart(*o2, t2) || o2 == o && t2.text == ty.text)
                    || !others.iter().all(|(o2, t2)| apart(*o2, t2) || o2 == o && t2.text == ty.text)
                    || !out.iter().all(|l| apart(l.offset, &l.ty))
                {
                    continue;
                }
                out.push(crate::decompile::proto::ProtoLocal {
                    offset: *o,
                    name: name.clone(),
                    ty: ty.clone(),
                    after_prologue,
                    from_fp: false,
                });
            }
        }
        out.sort_by_key(|l| l.offset);
        out
    }

    /// A variable's type, the size of a class this unit only declares from
    /// the unit that has it.
    fn local_type(&self, t: usize) -> CType {
        let mut ty = self.ctype(t, 0);
        if ty.kind == TKind::Aggregate && ty.size == 0 && ty.pointee.is_none() {
            let bare = ty.text.trim_start_matches("const ").trim_start_matches("volatile ");
            let bare = ["class ", "struct "].iter().find_map(|k| bare.strip_prefix(k)).unwrap_or(bare);
            if let Some(Some(n)) = self.sizes.get(bare) {
                ty.size = *n;
            }
        }
        ty
    }

    /// A parameter's or result's type: a class this unit only declares with
    /// its size too, which says how it is passed (clang's
    /// `Options SanitizeOptions(...)` in LevelDB: through a hidden pointer).
    /// Change 1042, `KIRE_DECLARED_CLASS_PASSED_OFF`.
    fn passed_type(&self, t: usize) -> CType {
        if crate::switches::on("KIRE_DECLARED_CLASS_PASSED_OFF") {
            return self.ctype(t, 0);
        }
        let mut ty = self.local_type(t);
        if ty.kind == TKind::Aggregate && ty.size == 0 && self.library_string(t, 0) {
            ty.size = if self.ptr == 8 { 32 } else { 24 };
        }
        ty
    }

    /// `std::string` (or one of other characters) that no unit has whole:
    /// clang leaves it to the C++ library's own debug information. As
    /// libstdc++ has it: four pointers' worth (24 bytes in 32 bits), passed
    /// by reference.
    fn library_string(&self, t: usize, depth: u32) -> bool {
        let Some(d) = self.dies.get(&t).filter(|_| depth < 8) else { return false };
        match gimli::DwTag(d.tag) {
            dw::DW_TAG_typedef | dw::DW_TAG_const_type | dw::DW_TAG_volatile_type => {
                d.ty.is_some_and(|x| self.library_string(x, depth + 1))
            }
            dw::DW_TAG_class_type | dw::DW_TAG_structure_type => {
                d.byte_size.is_none()
                    && d.name.as_deref().is_some_and(|n| self.qualified(t, n).starts_with("std::__cxx11::basic_string<"))
            }
            _ => false,
        }
    }

    /// `name` with the namespaces and classes around the entry at `off`
    /// (`shapes::Shape`), as the types are named.
    fn qualified(&self, off: usize, name: &str) -> String {
        let mut parts = vec![name.to_string()];
        let mut outermost = off;
        let mut cur = self.dies.get(&off).and_then(|d| d.parent);
        for _ in 0..16 {
            let Some((at, d)) = cur.and_then(|c| Some((c, self.dies.get(&c)?))) else {
                break;
            };
            let tag = gimli::DwTag(d.tag);
            if !matches!(
                tag,
                dw::DW_TAG_namespace
                    | dw::DW_TAG_class_type
                    | dw::DW_TAG_structure_type
                    | dw::DW_TAG_union_type
            ) {
                break;
            }
            parts.push(
                d.name
                    .clone()
                    .unwrap_or_else(|| "(anonymous namespace)".into()),
            );
            outermost = at;
            cur = d.parent;
        }
        parts.extend(self.own.get(&outermost).cloned());
        parts.reverse();
        parts.join("::")
    }

    /// The functions' own classes that need their function's name, and that
    /// name, as `by_function` has it of the types.
    fn own_types(&self) -> HashMap<usize, String> {
        let mut out = HashMap::default();
        if crate::switches::on("KIRE_FUNCTION_TYPES_BARE") {
            return out;
        }
        // Whether an entry is inside a function, and in which.
        let function = |off: usize| {
            let mut cur = self.dies.get(&off)?.parent;
            while let Some(d) = cur.and_then(|c| self.dies.get(&c)) {
                if d.tag == dw::DW_TAG_subprogram.0 {
                    return cur;
                }
                cur = d.parent;
            }
            None
        };
        let in_code = |d: &PDie| {
            d.parent
                .and_then(|p| self.dies.get(&p))
                .is_some_and(|p| matches!(gimli::DwTag(p.tag), dw::DW_TAG_subprogram | dw::DW_TAG_lexical_block))
        };
        let mut found: HashMap<&str, Vec<(usize, usize)>> = HashMap::default();
        for (&o, d) in self.dies {
            if let Some(name) = d.name.as_deref()
                && is_aggregate(gimli::DwTag(d.tag))
                && d.byte_size.is_some()
                && in_code(d)
                && let Some(f) = function(o)
            {
                found.entry(name).or_default().push((o, f));
            }
        }
        if found.is_empty() {
            return out;
        }
        // The program's own of such a name.
        let taken: std::collections::HashSet<&str> = self
            .dies
            .iter()
            .filter(|(_, d)| match gimli::DwTag(d.tag) {
                dw::DW_TAG_typedef | dw::DW_TAG_enumeration_type => true,
                t => is_aggregate(t) && d.byte_size.is_some(),
            })
            .filter_map(|(&o, d)| Some((o, d, *found.get_key_value(d.name.as_deref()?)?.0)))
            .filter(|&(o, d, name)| !in_code(d) && self.qualified(o, name) == name)
            .map(|x| x.2)
            .collect();
        for (name, list) in found {
            let shape = |o: usize| {
                let d = &self.dies[&o];
                let fields = d.children.iter().filter_map(|c| self.dies.get(c)).filter(|c| c.tag == dw::DW_TAG_member.0);
                shape_of(d.byte_size, fields.map(|m| (m.name.as_deref(), m.member_offset)))
            };
            let first = shape(list[0].0);
            if !taken.contains(name) && list[1..].iter().all(|x| shape(x.0) == first) {
                continue;
            }
            for (o, f) in list {
                let mut at = f;
                for _ in 0..4 {
                    let Some(d) = self.dies.get(&at) else { break };
                    if let Some(n) = &d.name {
                        out.insert(o, self.qualified(at, n));
                        break;
                    }
                    let Some(next) = d.origin else { break };
                    at = next;
                }
            }
        }
        out
    }

    /// A typedef in a class beside another of its name for another type
    /// (`template<bool, bool> using _BracketMatcher`), or in a template's
    /// function.
    fn of_several(&self, off: usize, name: &str) -> bool {
        if crate::switches::on("KIRE_ALIAS_TEMPLATES_BY_NAME") {
            return false;
        }
        let Some(d) = self.dies.get(&off) else { return false };
        let Some(p) = d.parent.and_then(|p| self.dies.get(&p)) else { return false };
        match gimli::DwTag(p.tag) {
            dw::DW_TAG_class_type | dw::DW_TAG_structure_type => p.children.iter().any(|&c| {
                c != off
                    && self.dies.get(&c).is_some_and(|x| {
                        x.tag == dw::DW_TAG_typedef.0 && x.name.as_deref() == Some(name) && x.ty != d.ty
                    })
            })
                // (A template's `type`, what it makes of its arguments:
                // `std::remove_reference<re2::Prog&>::type`. Change 1094.)
                || name == "type"
                    && p.name.as_deref().is_some_and(|n| n.contains('<'))
                    && !crate::switches::on("KIRE_NAMESPACE_ALIASES_BY_NAME"),
            dw::DW_TAG_namespace => self.several.contains(&off),
            dw::DW_TAG_subprogram | dw::DW_TAG_lexical_block => {
                // (Or in a lambda of a template's function, `using iterator =
                // ...; [=](iterator it) {...}` in {fmt}: the function around
                // it. Change 1104, `KIRE_LAMBDA_ALIASES_BY_NAME`.)
                let up = !crate::switches::on("KIRE_LAMBDA_ALIASES_BY_NAME");
                let mut at = Some(p);
                for _ in 0..12 {
                    let Some(q) = at else { break };
                    let named = |x: &PDie| x.name.as_deref().is_some_and(|n| n.contains('<'));
                    if matches!(gimli::DwTag(q.tag), dw::DW_TAG_subprogram | dw::DW_TAG_lexical_block)
                        && (named(q) || q.origin.and_then(|o| self.dies.get(&o)).is_some_and(named))
                    {
                        return true;
                    }
                    if !up {
                        break;
                    }
                    at = q.parent.and_then(|u| self.dies.get(&u));
                }
                false
            }
            _ => false,
        }
    }

    /// The type at `off`.
    fn ctype(&self, off: usize, depth: u32) -> CType {
        let unknown = || CType {
            text: "?".into(),
            size: 0,
            kind: TKind::Aggregate,
            pointee: None,
        };
        if depth > 12 {
            return unknown();
        }
        let Some(d) = self.dies.get(&off) else {
            return unknown();
        };
        let inner = |s: &Self| {
            d.ty.map(|t| s.ctype(t, depth + 1))
                .unwrap_or_else(CType::void)
        };
        let tag = gimli::DwTag(d.tag);
        match tag {
            dw::DW_TAG_base_type => {
                let size = d.byte_size.unwrap_or(0) as u32;
                let kind = match d.encoding.map(gimli::DwAte) {
                    Some(dw::DW_ATE_float) => TKind::Float,
                    Some(dw::DW_ATE_unsigned)
                    | Some(dw::DW_ATE_unsigned_char)
                    | Some(dw::DW_ATE_boolean) => TKind::Uint,
                    _ => TKind::Int,
                };
                CType {
                    text: d.name.clone().unwrap_or_else(|| "?".into()),
                    size,
                    kind,
                    pointee: None,
                }
            }
            dw::DW_TAG_unspecified_type => CType {
                text: d.name.clone().unwrap_or_else(|| "void".into()),
                size: self.ptr,
                kind: TKind::Pointer,
                pointee: None,
            },
            dw::DW_TAG_typedef => {
                let mut t = inner(self);
                // (One of several of its name, an alias template's or a
                // function's own (`_ValueType`), which the types don't
                // have: what it stands for. Change 1016,
                // `KIRE_ALIAS_TEMPLATES_BY_NAME`.)
                if let Some(n) = &d.name
                    && !self.of_several(off, n)
                {
                    // (With its namespace or class, as the types have it:
                    // `NArchive::N7z::CNum`, else a type nothing defines.
                    // Change 1010, `KIRE_TYPEDEF_NAMES_BARE`.)
                    t.text = if crate::switches::on("KIRE_TYPEDEF_NAMES_BARE") {
                        n.clone()
                    } else {
                        self.qualified(off, n)
                    };
                }
                t
            }
            dw::DW_TAG_const_type | dw::DW_TAG_volatile_type => {
                let mut t = inner(self);
                let q = if tag == dw::DW_TAG_const_type {
                    "const"
                } else {
                    "volatile"
                };
                t.text = if t.text.ends_with('*') {
                    format!("{} {q}", t.text)
                } else {
                    format!("{q} {}", t.text)
                };
                t
            }
            dw::DW_TAG_restrict_type | dw::DW_TAG_atomic_type => inner(self),
            dw::DW_TAG_pointer_type
            | dw::DW_TAG_reference_type
            | dw::DW_TAG_rvalue_reference_type => {
                let target = inner(self);
                let mark = if tag == dw::DW_TAG_pointer_type {
                    "*"
                } else {
                    "&"
                };
                let fptr =
                    d.ty.and_then(|t| self.dies.get(&t))
                        .is_some_and(|t| t.tag == dw::DW_TAG_subroutine_type.0);
                let text = if fptr {
                    // What the function returns and takes: `int (*)(char*,
                    // int)`. (`()` said nothing of its parameters, and calls
                    // through it lost their arguments, or kept registers
                    // set for something else.)
                    let f = d.ty.and_then(|t| self.dies.get(&t));
                    let ret = f
                        .and_then(|f| f.ty)
                        .map(|r| self.ctype(r, depth + 1).text)
                        .unwrap_or_else(|| "void".into());
                    let params: Option<Vec<String>> = f.map(|f| {
                        f.children
                            .iter()
                            .filter_map(|c| self.dies.get(c))
                            .filter(|c| c.tag == dw::DW_TAG_formal_parameter.0)
                            .map(|c| {
                                c.ty.map(|t| self.ctype(t, depth + 1).text)
                                    .unwrap_or_default()
                            })
                            .collect()
                    });
                    let variadic = f.is_some_and(|f| {
                        f.children
                            .iter()
                            .filter_map(|c| self.dies.get(c))
                            .any(|c| c.tag == dw::DW_TAG_unspecified_parameters.0)
                    });
                    match params {
                        // (A type C can't write in a list, or none known:
                        // as before.)
                        Some(p)
                            if depth < 4
                                && !p.is_empty()
                                && !variadic
                                && p.iter().all(|t| {
                                    !t.is_empty() && !t.contains("{...}") && !t.contains('(')
                                }) =>
                        {
                            format!("{ret} (*)({})", p.join(", "))
                        }
                        // (A C function type taking nothing, prototyped:
                        // `(void)`; `()` takes anything in C. Change 684,
                        // `KIRE_DWARF_PROTOTYPED_OFF`.)
                        Some(p)
                            if p.is_empty()
                                && !variadic
                                && f.is_some_and(|f| f.prototyped)
                                && !crate::switches::on("KIRE_DWARF_PROTOTYPED_OFF") =>
                        {
                            format!("{ret} (*)(void)")
                        }
                        _ => format!("{ret} (*)()"),
                    }
                } else if mark == "&"
                    && let Some(i) = target.text.find('[')
                    && target.text.ends_with(']')
                    && !crate::switches::on("KIRE_ARRAY_REFERENCES_KEPT")
                {
                    // (To an array, `const char (&)[2]`, which had been
                    // `char[2]&`: to its first element. Change 1016.)
                    let elem = &target.text[..i];
                    let rows = target.pointee.as_deref().filter(|e| e.text == elem).cloned();
                    return CType {
                        text: if rows.is_some() { format!("{elem}*") } else { "void*".into() },
                        size: self.ptr,
                        kind: TKind::Pointer,
                        pointee: Some(Box::new(rows.unwrap_or_else(CType::void))),
                    };
                } else {
                    format!("{}{mark}", target.text)
                };
                CType {
                    text,
                    size: self.ptr,
                    kind: TKind::Pointer,
                    pointee: (!fptr).then(|| Box::new(target)),
                }
            }
            dw::DW_TAG_structure_type | dw::DW_TAG_class_type | dw::DW_TAG_union_type => {
                let k = match tag {
                    dw::DW_TAG_union_type => "union",
                    dw::DW_TAG_class_type => "class",
                    _ => "struct",
                };
                CType {
                    text: match &d.name {
                        Some(n) => format!("{k} {}", self.qualified(off, n)),
                        None => format!("{k} {{...}}"),
                    },
                    size: d.byte_size.unwrap_or(0) as u32,
                    kind: TKind::Aggregate,
                    pointee: None,
                }
            }
            dw::DW_TAG_enumeration_type => CType {
                text: d
                    .name
                    .as_ref()
                    .map(|n| {
                        if crate::switches::on("KIRE_TYPEDEF_NAMES_BARE") {
                            format!("enum {n}")
                        } else {
                            format!("enum {}", self.qualified(off, n))
                        }
                    })
                    .unwrap_or_else(|| "enum {...}".into()),
                size: d.byte_size.unwrap_or(4) as u32,
                kind: TKind::Uint,
                pointee: None,
            },
            dw::DW_TAG_array_type => {
                let elem = inner(self);
                let dims: Vec<Option<u64>> =
                    d.children.iter().filter_map(|c| self.dies.get(c)).map(|x| x.count).collect();
                let text = |dims: &[Option<u64>]| {
                    let dims: String = dims
                        .iter()
                        .map(|k| k.map_or("[]".to_string(), |k| format!("[{k}]")))
                        .collect();
                    format!("{}{dims}", elem.text)
                };
                // An array of arrays: its elements are the rows
                // (`char buf[5][256]`: `buf[4]`, not `&buf[1024]`, which is
                // the row 1,024 in C: OpenSSL's `rotate_index`). Change 972,
                // `KIRE_ARRAY_OF_ARRAYS_FLAT`: its elements the scalars.
                let mut ty = elem.clone();
                let mut from = dims.len();
                let flat = crate::switches::on("KIRE_ARRAY_OF_ARRAYS_FLAT");
                loop {
                    let to = from;
                    from = if flat { 0 } else { from.saturating_sub(1) };
                    let n: u64 = dims[from..to].iter().flatten().product();
                    ty = CType {
                        text: text(&dims[from..]),
                        size: (ty.size as u64 * n) as u32,
                        kind: TKind::Aggregate,
                        pointee: Some(Box::new(ty)),
                    };
                    if from == 0 {
                        break;
                    }
                }
                ty
            }
            dw::DW_TAG_subroutine_type => CType {
                text: "void ()".into(),
                size: 0,
                kind: TKind::Aggregate,
                pointee: None,
            },
            _ => unknown(),
        }
    }
}

/// A template's numbers without the suffix of their type: GCC names one
/// class `_Tuple_impl<0, T>` in one unit and `_Tuple_impl<0UL, T>` in
/// another, and one's members were asked of the other. Change 1012,
/// `KIRE_TEMPLATE_NUMBERS_AS_WRITTEN`.
fn template_numbers(name: String) -> String {
    // (GCC's C++ name of the struct a `va_list` is made of. Change 1042.)
    if name == "typedef __va_list_tag __va_list_tag" {
        return "__va_list_tag".into();
    }
    if !name.contains('<') || !name.contains(['L', 'U', 'l', 'u']) || crate::switches::on("KIRE_TEMPLATE_NUMBERS_AS_WRITTEN") {
        return name;
    }
    let b = name.as_bytes();
    let mut out = String::with_capacity(name.len());
    let (mut i, mut from) = (0, 0);
    while i < b.len() {
        let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        if !b[i].is_ascii_digit() || i == 0 || word(b[i - 1]) || !matches!(b[i - 1], b'<' | b' ' | b',' | b'-' | b'(') {
            i += 1;
            continue;
        }
        let digits = i + b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
        let end = digits + b[digits..].iter().take_while(|c| matches!(c, b'u' | b'U' | b'l' | b'L')).count();
        if end > digits && matches!(b.get(end), Some(b',' | b'>' | b' ' | b')')) {
            out.push_str(&name[from..digits]);
            from = end;
        }
        i = end.max(i + 1);
    }
    out.push_str(&name[from..]);
    out
}

#[cfg(test)]
mod template_number_tests {
    #[test]
    fn an_alias_templates_instances_by_their_types() {
        use super::*;
        let typedef = |n: &str, of: &str| {
            let mut t = TypeDef::new(Kind::Typedef, n.to_string(), FROM_DWARF);
            t.underlying = Some(of.to_string());
            t
        };
        let mut l = vec![
            typedef("std::rebind", "a*"),
            typedef("D<a>::end", "std::rebind"),
            typedef("ns::same", "int"),
            typedef("std::rebind", "b**"),
            typedef("D<b>::end", "std::rebind"),
            typedef("D<b>::other", "std::rebind_t"),
            typedef("ns::same", "int"),
        ];
        several_types_across(&mut l, &[0, 3]);
        let got: Vec<(&str, &str)> = l.iter().map(|t| (t.name.as_str(), t.underlying.as_deref().unwrap())).collect();
        assert_eq!(
            got,
            [("D<a>::end", "a*"), ("ns::same", "int"), ("D<b>::end", "b**"), ("D<b>::other", "std::rebind_t"), ("ns::same", "int")]
        );
    }

    #[test]
    fn suffixes_left_out() {
        let t = |s: &str| super::template_numbers(s.to_string());
        assert_eq!(t("_Tuple_impl<0UL, a::B*, C<1ul> >"), "_Tuple_impl<0, a::B*, C<1> >");
        assert_eq!(t("aligned<16u, -2L>"), "aligned<16, -2>");
        assert_eq!(t("X<a0UL, 0xful, b<3> >"), "X<a0UL, 0xful, b<3> >");
        assert_eq!(t("plain0UL"), "plain0UL");
    }
}

/// The name of one of the two registers a Rust value is passed in:
/// `s` and `s_len` for a slice or `&str`, `p_x` and `p_y` for a struct.
fn part_name(name: &str, field: &str, k: usize) -> String {
    match field {
        "data_ptr" | "pointer" if k == 0 => name.to_string(),
        "length" => format!("{name}_len"),
        "vtable" => format!("{name}_vtable"),
        "" => format!("{name}_{k}"),
        f => format!("{name}_{}", f.trim_start_matches('_')),
    }
}

#[cfg(test)]
mod bit_field_tests {
    use super::Node;

    /// `struct { uint8_t a; unsigned b:3; unsigned c:5; unsigned d:9; uint64_t
    /// wide:40; }`, as GCC describes it with `-gdwarf-4` (`DW_AT_bit_offset`
    /// from the unit's most significant bit) and with `-gdwarf-5`
    /// (`DW_AT_data_bit_offset` from the struct's start).
    #[test]
    fn bit_fields_of_both_dwarf_forms() {
        let gcc4 = |location: u64, unit: u64, size: u64, off: u64| Node {
            location: Some(location),
            byte_size: Some(unit),
            bit_size: Some(size),
            bit_offset: Some(off),
            ..Default::default()
        };
        // c: 5 bits at bit 11 (byte 1, bit 3) of a 4-byte unit at 0.
        assert_eq!(gcc4(0, 4, 5, 16).bit_position(0), 11);
        // b: 3 bits at bit 8.
        assert_eq!(gcc4(0, 4, 3, 21).bit_position(0), 8);
        // wide: 40 bits at bit 64, in an 8-byte unit at byte 8.
        assert_eq!(gcc4(8, 8, 40, 24).bit_position(8), 64);
        let dwarf5 = Node {
            data_bit_offset: Some(11),
            bit_size: Some(5),
            ..Default::default()
        };
        assert_eq!(dwarf5.bit_position(0), 11);
        // Neither: the unit's first bit.
        let bare = Node {
            bit_size: Some(5),
            ..Default::default()
        };
        assert_eq!(bare.bit_position(4), 32);
    }
}

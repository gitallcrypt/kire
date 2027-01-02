//! The nodes of libstdc++'s trees, `std::map`'s and `std::set`'s. The
//! library walks them by pointers to the part they all start with,
//! `_Rb_tree_node_base`, and reads the value after it: `rbp[5] == 0` for
//! `i->empty()`. The tree's own type says what the value is. Change 1076,
//! `KIRE_TREE_NODES_OFF`.

use super::ctypes::{Abi, Field, Record, TypeEnv, base_member_name};
use super::ir::{Callee, Expr, Loc, StmtKind};
use super::proto::{CType, TKind, pointer_to};
use super::variables::{EarlyTypes, base_and_offset, times_set};
use super::{Ctx, passes, typing};
use crate::hmap::{HashMap, HashSet};

const BASE: &str = "std::_Rb_tree_node_base";
const TREE: &str = "std::_Rb_tree<";

/// `a, b<c, d>` at its commas outside brackets.
fn arguments(s: &str) -> Vec<&str> {
    let (mut depth, mut from, mut out) = (0, 0, Vec::new());
    for (i, c) in s.char_indices() {
        match c {
            '<' | '(' | '[' | '{' => depth += 1,
            '>' | ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(s[from..i].trim());
                from = i + 1;
            }
            _ => {}
        }
    }
    out.push(s[from..].trim());
    out
}

/// A tree's node, by the tree: `std::_Rb_tree<K, V, ...>`'s is
/// `std::_Rb_tree_node<V>`.
fn node_name(tree: &str) -> Option<String> {
    let inside = tree.strip_prefix(TREE)?.strip_suffix('>')?;
    let value = *arguments(inside).get(1)?;
    let close = if value.ends_with('>') { " >" } else { ">" };
    Some(format!("std::_Rb_tree_node<{value}{close}"))
}

/// The nodes of the trees among the types, with the value in them: the
/// library declares bytes, `__aligned_membuf<V> _M_storage`.
pub(super) fn into_types(env: &mut TypeEnv, abi: Abi) {
    if crate::switches::on("KIRE_TREE_NODES_OFF") {
        return;
    }
    let Some(base) = env.records.get(BASE).filter(|r| r.size > 0).cloned() else { return };
    let trees: Vec<String> = env.records.keys().filter(|n| n.starts_with(TREE)).cloned().collect();
    for tree in trees {
        let Some(name) = node_name(&tree) else { continue };
        let Some(value) = tree
            .strip_prefix(TREE)
            .and_then(|t| t.strip_suffix('>'))
            .and_then(|t| arguments(t).get(1).and_then(|v| env.parse_type(v, abi)))
            .filter(|t| t.size > 0)
        else {
            continue;
        };
        let align = env.align_of(&value, abi).max(base.align);
        let at = base.size.next_multiple_of(env.align_of(&value, abi));
        let size = (at + value.size).next_multiple_of(align);
        if env.records.get(&name).is_some_and(|r| !r.incomplete && r.size != 0 && r.size != size) {
            continue;
        }
        let first = CType { text: BASE.into(), size: base.size, kind: TKind::Aggregate, pointee: None };
        let fields = vec![
            Field { name: base_member_name(BASE), offset: 0, ty: first, bits: None },
            Field { name: "_M_storage".into(), offset: at, ty: value, bits: None },
        ];
        env.records.insert(name.clone(), Record { name, size, align, union: false, fields, incomplete: false });
    }
}

/// What is `off` bytes into a struct that holds a tree: the tree, and how
/// far into it.
fn tree_at(env: &TypeEnv, ty: &CType, off: i64) -> Option<(String, i64)> {
    let mut r = env.record_of(ty)?;
    let mut off = off;
    for _ in 0..12 {
        if r.name.starts_with(TREE) {
            return Some((r.name.clone(), off));
        }
        let inside = |f: &&Field| {
            f.ty.kind == TKind::Aggregate && i64::from(f.offset) <= off && off < i64::from(f.offset) + i64::from(f.ty.size)
        };
        let f = r.fields.iter().filter(inside).max_by_key(|f| f.ty.size)?;
        off -= i64::from(f.offset);
        r = env.record_of(&f.ty)?;
    }
    None
}

/// What a value is, of a walk over a tree.
#[derive(Clone, PartialEq, Debug)]
enum Is {
    /// A node of this type.
    Node(String),
    /// The tree's header, which ends the walk, or no node at all.
    End,
}

struct Walk<'a> {
    types: &'a EarlyTypes,
    nodes: HashMap<Loc, String>,
    /// Those that hold something else too, a register used again: nodes to
    /// what is given their value.
    mixed: HashMap<Loc, String>,
    /// Those that hold only where a walk ends.
    ends: HashSet<Loc>,
    word: i64,
}

impl Walk<'_> {
    fn node(&self, l: &Loc) -> Option<&String> {
        self.nodes.get(l).or_else(|| self.mixed.get(l))
    }

    /// The struct an address is in: its type and the offset.
    fn place(&self, a: &Expr) -> Option<(CType, i64)> {
        let (base, off) = base_and_offset(a);
        match base {
            Some(b) => {
                let t = typing::expr_type(self.types, &b)?;
                Some((t.pointee.as_deref().filter(|_| t.kind == TKind::Pointer)?.clone(), off))
            }
            None => self.slot(off),
        }
    }

    fn slot(&self, o: i64) -> Option<(CType, i64)> {
        let (at, t) = self.types.slots.range(..=o).next_back()?;
        (o < at + i64::from(t.size)).then(|| (t.clone(), o - at))
    }

    /// What a pointer read from this place is: the tree's root, first or
    /// last node (`_M_header`'s `_M_parent`, `_M_left`, `_M_right`, after
    /// the comparison's word and the colour's).
    fn read(&self, place: Option<(CType, i64)>) -> Option<Is> {
        let (t, off) = place?;
        let (tree, off) = tree_at(&self.types.env, &t, off)?;
        (2..=4).any(|k| off == k * self.word).then(|| node_name(&tree).map(Is::Node)).flatten()
    }

    fn of(&self, e: &Expr) -> Option<Is> {
        match e {
            Expr::Const(0, _) => Some(Is::End),
            Expr::Loc(Loc::Stack(o, w)) if i64::from(*w) == self.word && !self.nodes.contains_key(&Loc::Stack(*o, *w)) => {
                self.read(self.slot(*o))
            }
            Expr::Loc(l) if self.ends.contains(l) => Some(Is::End),
            Expr::Loc(l) => self.node(l).cloned().map(Is::Node),
            Expr::Load(a, w, false) if i64::from(*w) == self.word => {
                let (base, off) = base_and_offset(a);
                if let Some(Expr::Loc(l)) = &base
                    && let Some(n) = self.node(l)
                {
                    return (1..=3).any(|k| off == k * self.word).then(|| Is::Node(n.clone()));
                }
                self.read(self.place(a))
            }
            _ => {
                let (t, off) = self.place(e)?;
                let (_, off) = tree_at(&self.types.env, &t, off)?;
                (off == self.word).then_some(Is::End)
            }
        }
    }
}

/// The variables that hold a tree's nodes, as pointers to them.
pub(super) fn into_variables(ctx: &Ctx, f: &mut passes::Func) {
    if crate::switches::on("KIRE_TREE_NODES_OFF") || !ctx.types.borrow().records.contains_key(BASE) {
        return;
    }
    let defs = times_set(f);
    let types = EarlyTypes::new(ctx, f, &defs);
    let mut w = Walk { types: &types, nodes: HashMap::default(), mixed: HashMap::default(), ends: HashSet::default(), word: i64::from(f.full) };
    let stepped = |c: &Callee| {
        let name = match c {
            Callee::Addr(a) => (ctx.name_at)(*a),
            Callee::Named(n) => Some(n.clone()),
            Callee::Ptr(_) => None,
        };
        name.is_some_and(|n| ["_Rb_tree_increment", "_Rb_tree_decrement", "_Rb_tree_rebalance_for_erase"].iter().any(|s| n.contains(s)))
    };
    // (Every value a variable is given: a node, or where a walk ends.)
    let values = |w: &Walk| {
        let mut out: HashMap<Loc, Vec<Option<Is>>> = HashMap::default();
        for s in f.blocks.iter().flat_map(|b| &b.stmts) {
            match &s.kind {
                StmtKind::Assign(l, Expr::Call(c, args)) if stepped(c) => {
                    out.entry(*l).or_default().push(args.first().and_then(|a| w.of(a)));
                }
                StmtKind::Assign(l, e) => out.entry(*l).or_default().push(w.of(e)),
                StmtKind::Call { ret, ret2, callee, args, .. } => {
                    if let Some(l) = ret {
                        let v = if stepped(callee) { args.first().and_then(|a| w.of(a)) } else { None };
                        out.entry(*l).or_default().push(v);
                    }
                    if let Some(l) = ret2 {
                        out.entry(*l).or_default().push(None);
                    }
                }
                StmtKind::Asm { writes, .. } => {
                    for l in writes {
                        out.entry(*l).or_default().push(None);
                    }
                }
                _ => {}
            }
        }
        out
    };
    let var = |l: &Loc| matches!(l, Loc::Reg(_) | Loc::Web(..)).then(|| typing::Var::of_loc(l, f.full)).flatten();
    for _ in 0..8 {
        let before = (w.nodes.len(), w.ends.len());
        let found = values(&w);
        w.ends.extend(found.iter().filter(|(l, v)| var(l).is_some() && v.iter().all(|x| *x == Some(Is::End))).map(|x| *x.0));
        for (l, v) in &found {
            if !w.nodes.contains_key(l)
                && var(l).is_some()
                && let Some(n) = v.iter().find_map(|x| if let Some(Is::Node(n)) = x { Some(n) } else { None })
            {
                w.nodes.insert(*l, n.clone());
            }
        }
        if (w.nodes.len(), w.ends.len()) == before {
            break;
        }
    }
    // Those that hold something else too: not.
    loop {
        let found = values(&w);
        let wrong: Vec<Loc> = w
            .nodes
            .iter()
            .filter(|(l, n)| {
                found.get(*l).is_none_or(|v| !v.iter().all(|x| matches!(x, Some(Is::End)) || matches!(x, Some(Is::Node(m)) if m == *n)))
            })
            .map(|x| *x.0)
            .collect();
        if wrong.is_empty() {
            break;
        }
        for l in wrong {
            if let Some(n) = w.nodes.remove(&l) {
                w.mixed.insert(l, n);
            }
        }
    }
    let nodes = w.nodes;
    for (l, n) in nodes {
        let Some(size) = types.env.records.get(&n).map(|r| r.size) else { continue };
        let Some(v) = typing::Var::of_loc(&l, f.full) else { continue };
        let node = CType { text: n, size, kind: TKind::Aggregate, pointee: None };
        f.vars.entry(v).or_insert(typing::VarInfo { name: None, ty: Some(pointer_to(node, u32::from(f.full))), debug: true });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_trees_node_by_its_name() {
        let n = |t: &str| super::node_name(t);
        assert_eq!(
            n("std::_Rb_tree<int, std::pair<int const, P>, std::_Select1st<std::pair<int const, P> >, std::less<int>, std::allocator<int> >").as_deref(),
            Some("std::_Rb_tree_node<std::pair<int const, P> >")
        );
        assert_eq!(n("std::_Rb_tree<long int, long int, std::_Identity<long int>, std::less<long int> >").as_deref(), Some("std::_Rb_tree_node<long int>"));
        assert_eq!(n("std::set<int>"), None);
    }
}

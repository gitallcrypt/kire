//! Control-flow graphs of C function bodies, from their text, and an edit
//! distance between two of them (SAILR's measure, USENIX Security 2024:
//! the decompiled code's control flow against the source's, so that fewer
//! `goto`s can't hide a shape further from the source).
//!
//! The graph is the structured statements' (`if`, loops, `switch`,
//! `break`, `continue`, `goto`, `return`) with runs of plain statements
//! as one node and nodes that only pass on merged away, so how many
//! statements a run has doesn't count, only the shape. Macros in the
//! source count as plain statements (their own control flow isn't seen).
//! The distance is an upper bound on the graph edit distance (unit costs:
//! a node or an edge put in or taken out) from one node mapping, found as
//! an assignment problem over the nodes' degrees (Riesen and Bunke),
//! entry to entry and exit to exit.

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Id(String),
    P(char),
}

fn tokens(text: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let b: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == '/' && b.get(i + 1) == Some(&'/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && b.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                i += 1;
            }
            i += 2;
        } else if c == '#' && out_line_start(&b, i) {
            // A preprocessor line (and its continuations).
            while i < b.len() && b[i] != '\n' {
                if b[i] == '\\' {
                    i += 1;
                }
                i += 1;
            }
        } else if c == '"' || c == '\'' {
            i += 1;
            while i < b.len() && b[i] != c {
                if b[i] == '\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            out.push(Tok::Id("lit".into()));
        } else if c.is_alphanumeric() || c == '_' {
            let s = i;
            while i < b.len()
                && (b[i].is_alphanumeric() || b[i] == '_' || b[i] == '.' && b[s].is_ascii_digit())
            {
                i += 1;
            }
            out.push(Tok::Id(b[s..i].iter().collect()));
        } else if c == ':' && b.get(i + 1) == Some(&':') {
            i += 2;
            out.push(Tok::P('.'));
        } else {
            if !c.is_whitespace() {
                out.push(Tok::P(c));
            }
            i += 1;
        }
    }
    out
}

fn out_line_start(b: &[char], i: usize) -> bool {
    b[..i]
        .iter()
        .rev()
        .take_while(|c| **c != '\n')
        .all(|c| c.is_whitespace())
}

/// A control-flow graph: successors of each node; node 0 the entry, node
/// 1 the exit (every `return` goes there).
#[derive(Debug, Clone, Default)]
pub struct Cfg {
    pub succs: Vec<Vec<usize>>,
}

impl Cfg {
    pub fn nodes(&self) -> usize {
        self.succs.len()
    }
    pub fn edges(&self) -> usize {
        self.succs.iter().map(Vec::len).sum()
    }
}

struct Builder<'a> {
    t: &'a [Tok],
    i: usize,
    succs: Vec<Vec<usize>>,
    labels: HashMap<String, usize>,
    gotos: Vec<(usize, String)>,
    /// (continue target, break target) of the enclosing loops and
    /// switches (a switch: no continue target of its own).
    targets: Vec<(Option<usize>, usize)>,
    /// The enclosing switch's case nodes being collected.
    cases: Vec<Vec<usize>>,
    steps: usize,
}

const EXIT: usize = 1;

impl Builder<'_> {
    fn node(&mut self) -> usize {
        self.succs.push(Vec::new());
        self.succs.len() - 1
    }
    fn edge(&mut self, a: usize, b: usize) {
        if !self.succs[a].contains(&b) {
            self.succs[a].push(b);
        }
    }
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }
    fn is(&self, s: &str) -> bool {
        matches!(self.peek(), Some(Tok::Id(x)) if x == s)
    }
    fn is_p(&self, c: char) -> bool {
        self.peek() == Some(&Tok::P(c))
    }
    /// Past a balanced `( ... )`.
    fn parens(&mut self) {
        if !self.is_p('(') {
            return;
        }
        let mut d = 0;
        while let Some(t) = self.peek() {
            match t {
                Tok::P('(') => d += 1,
                Tok::P(')') => {
                    d -= 1;
                    if d == 0 {
                        self.i += 1;
                        return;
                    }
                }
                _ => {}
            }
            self.i += 1;
        }
    }
    /// Past a plain statement, to its `;` (braces of an initializer or a
    /// statement expression inside).
    fn plain(&mut self) {
        let mut d = 0i32;
        while let Some(t) = self.peek() {
            match t {
                Tok::P('(') | Tok::P('{') | Tok::P('[') => d += 1,
                Tok::P(')') | Tok::P(']') => d -= 1,
                Tok::P('}') => {
                    if d == 0 {
                        return; // (a block's end: a statement without `;`)
                    }
                    d -= 1;
                }
                Tok::P(';') if d <= 0 => {
                    self.i += 1;
                    return;
                }
                _ => {}
            }
            self.i += 1;
        }
    }

    /// The statement at the cursor, entered from `cur`; where control goes
    /// on after it (None: it doesn't: return, break, goto, ...).
    fn stmt(&mut self, cur: Option<usize>) -> Option<usize> {
        self.steps += 1;
        if self.steps > 200_000 {
            self.i = self.t.len();
            return cur;
        }
        let Some(tok) = self.peek().cloned() else {
            return cur;
        };
        // Code after a jump is reached only through a label: a node of its
        // own nothing comes to yet.
        let cur = match cur {
            Some(c) => c,
            None => self.node(),
        };
        match tok {
            Tok::P('{') => {
                self.i += 1;
                let mut c = Some(cur);
                while self.peek().is_some() && !self.is_p('}') {
                    let before = self.i;
                    c = self.stmt(c);
                    if self.i == before {
                        self.i += 1;
                    }
                }
                self.i += 1;
                c
            }
            Tok::P(';') => {
                self.i += 1;
                Some(cur)
            }
            Tok::Id(w) => match w.as_str() {
                "if" => {
                    self.i += 1;
                    self.parens();
                    let test = self.node();
                    self.edge(cur, test);
                    let t = self.node();
                    self.edge(test, t);
                    let after_t = self.stmt(Some(t));
                    let join = self.node();
                    if let Some(x) = after_t {
                        self.edge(x, join);
                    }
                    if self.is("else") {
                        self.i += 1;
                        let e = self.node();
                        self.edge(test, e);
                        if let Some(x) = self.stmt(Some(e)) {
                            self.edge(x, join);
                        }
                    } else {
                        self.edge(test, join);
                    }
                    Some(join)
                }
                "while" | "for" => {
                    self.i += 1;
                    self.parens();
                    let head = self.node();
                    self.edge(cur, head);
                    let exit = self.node();
                    // `while (1)`/`for (;;)` still get the edge out: the
                    // text alone doesn't say (and the decompiled code
                    // writes `while (true)` with breaks).
                    self.edge(head, exit);
                    let body = self.node();
                    self.edge(head, body);
                    self.targets.push((Some(head), exit));
                    if let Some(x) = self.stmt(Some(body)) {
                        self.edge(x, head);
                    }
                    self.targets.pop();
                    Some(exit)
                }
                "do" => {
                    self.i += 1;
                    let body = self.node();
                    self.edge(cur, body);
                    let test = self.node();
                    let exit = self.node();
                    self.targets.push((Some(test), exit));
                    let end = self.stmt(Some(body));
                    self.targets.pop();
                    if let Some(x) = end {
                        self.edge(x, test);
                    }
                    if self.is("while") {
                        self.i += 1;
                        self.parens();
                    }
                    if self.is_p(';') {
                        self.i += 1;
                    }
                    self.edge(test, body);
                    self.edge(test, exit);
                    Some(exit)
                }
                "switch" => {
                    self.i += 1;
                    self.parens();
                    let sw = self.node();
                    self.edge(cur, sw);
                    let exit = self.node();
                    self.targets.push((None, exit));
                    self.cases.push(Vec::new());
                    let end = self.stmt(None);
                    let cases = self.cases.pop().unwrap_or_default();
                    self.targets.pop();
                    if let Some(x) = end {
                        self.edge(x, exit);
                    }
                    let mut default = false;
                    for c in cases {
                        if c == usize::MAX {
                            default = true;
                            continue;
                        }
                        self.edge(sw, c);
                    }
                    if !default {
                        self.edge(sw, exit);
                    }
                    Some(exit)
                }
                "case" | "default" => {
                    let is_default = w == "default";
                    while self.peek().is_some() && !self.is_p(':') {
                        self.i += 1;
                    }
                    self.i += 1;
                    // A case starts a node the switch goes to (falling into
                    // it from the case before as well).
                    let n = self.node();
                    self.edge(cur, n);
                    if let Some(cs) = self.cases.last_mut() {
                        cs.push(n);
                        if is_default {
                            cs.push(usize::MAX);
                        }
                    }
                    Some(n)
                }
                "break" | "continue" => {
                    self.i += 1;
                    if self.is_p(';') {
                        self.i += 1;
                    }
                    let to = if w == "break" {
                        self.targets.last().map(|t| t.1)
                    } else {
                        self.targets.iter().rev().find_map(|t| t.0)
                    };
                    if let Some(to) = to {
                        self.edge(cur, to);
                    }
                    None
                }
                "return" => {
                    self.plain();
                    self.edge(cur, EXIT);
                    None
                }
                "goto" => {
                    self.i += 1;
                    if let Some(Tok::Id(l)) = self.peek().cloned() {
                        self.gotos.push((cur, l));
                        self.i += 1;
                    }
                    if self.is_p(';') {
                        self.i += 1;
                    }
                    None
                }
                _ if self.t.get(self.i + 1) == Some(&Tok::P(':'))
                    && self.t.get(self.i + 2) != Some(&Tok::P(':')) =>
                {
                    // A label.
                    self.i += 2;
                    let n = self.node();
                    self.edge(cur, n);
                    self.labels.insert(w.clone(), n);
                    Some(n)
                }
                _ => {
                    self.plain();
                    Some(cur)
                }
            },
            _ => {
                self.plain();
                Some(cur)
            }
        }
    }
}

/// The control-flow graph of a function's text: from its first `{` (the
/// signature before it is skipped) to the end. None when there is no body.
pub fn build(text: &str) -> Option<Cfg> {
    let t = tokens(text);
    let start = t.iter().position(|x| *x == Tok::P('{'))?;
    let mut b = Builder {
        t: &t[start..],
        i: 0,
        succs: vec![Vec::new(), Vec::new()],
        labels: HashMap::new(),
        gotos: Vec::new(),
        targets: Vec::new(),
        cases: Vec::new(),
        steps: 0,
    };
    let first = b.node();
    b.edge(0, first);
    if let Some(end) = b.stmt(Some(first)) {
        b.edge(end, EXIT);
    }
    for (from, l) in std::mem::take(&mut b.gotos) {
        if let Some(&to) = b.labels.get(&l) {
            b.edge(from, to);
        }
    }
    Some(simplify(b.succs))
}

/// Nodes nothing reaches dropped; nodes with one way in and one way out
/// merged into a path (a run of statements, a node that only passes on).
fn simplify(succs: Vec<Vec<usize>>) -> Cfg {
    let n = succs.len();
    let mut s = succs;
    // Reachable from the entry: the rest dropped.
    let mut live = vec![false; n];
    let mut work = vec![0];
    while let Some(x) = work.pop() {
        if !std::mem::replace(&mut live[x], true) {
            work.extend(s[x].iter().copied());
        }
    }
    live[EXIT] = true;
    for x in 0..n {
        if !live[x] {
            s[x].clear();
        }
    }
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (a, ss) in s.iter().enumerate() {
        for &b in ss {
            if !preds[b].contains(&a) {
                preds[b].push(a);
            }
        }
    }
    // A node with one way in and one way out (not itself): its
    // predecessor goes straight on. Predecessor lists kept up to date.
    let mut changed = true;
    while changed {
        changed = false;
        for x in 2..n {
            if !live[x]
                || s[x].len() != 1
                || s[x][0] == x
                || preds[x].len() != 1
                || preds[x][0] == x
            {
                continue;
            }
            let to = s[x][0];
            let p = preds[x][0];
            // (Not where the predecessor goes there already: the two ways
            // would become one, and the branch would be gone.)
            if s[p].contains(&to) {
                continue;
            }
            for y in s[p].iter_mut() {
                if *y == x {
                    *y = to;
                }
            }
            let mut seen = Vec::new();
            s[p].retain(|y| {
                let keep = !seen.contains(y);
                seen.push(*y);
                keep
            });
            preds[to].retain(|&q| q != x);
            if !preds[to].contains(&p) {
                preds[to].push(p);
            }
            s[x].clear();
            preds[x].clear();
            live[x] = false;
            changed = true;
        }
    }
    // Renumber the live nodes (entry and exit stay 0 and 1).
    let keep: Vec<usize> = (0..n).filter(|&x| x < 2 || live[x]).collect();
    let idx: HashMap<usize, usize> = keep.iter().enumerate().map(|(i, &x)| (x, i)).collect();
    Cfg {
        succs: keep
            .iter()
            .map(|&x| s[x].iter().filter_map(|y| idx.get(y).copied()).collect())
            .collect(),
    }
}

/// An upper bound on the edit distance from `a` to `b` (unit costs for a
/// node or an edge put in or taken out); None when either is too big to
/// work out (more than 400 nodes).
pub fn edit_distance(a: &Cfg, b: &Cfg) -> Option<usize> {
    let (n, m) = (a.nodes(), b.nodes());
    if n > 400 || m > 400 {
        return None;
    }
    let deg = |g: &Cfg| -> Vec<(usize, usize)> {
        let mut ins = vec![0; g.nodes()];
        for ss in &g.succs {
            for &y in ss {
                ins[y] += 1;
            }
        }
        (0..g.nodes()).map(|x| (ins[x], g.succs[x].len())).collect()
    };
    let (da, db) = (deg(a), deg(b));
    // The assignment: n + m rows and columns; a's node i to b's node j,
    // to deletion, or an insertion of b's node j.
    let size = n + m;
    const BIG: i64 = 1 << 40;
    let mut cost = vec![vec![0i64; size]; size];
    for i in 0..size {
        for j in 0..size {
            cost[i][j] = if i < n && j < m {
                // (Entry to entry, exit to exit only.)
                if (i < 2 || j < 2) && i != j {
                    BIG
                } else {
                    let (ai, ao) = da[i];
                    let (bi, bo) = db[j];
                    (ai.abs_diff(bi) + ao.abs_diff(bo)) as i64
                }
            } else if i < n {
                // Delete a's node i (and its edges, half each end).
                if j - m == i {
                    2 + (da[i].0 + da[i].1) as i64
                } else {
                    BIG
                }
            } else if j < m {
                if i - n == j {
                    2 + (db[j].0 + db[j].1) as i64
                } else {
                    BIG
                }
            } else {
                0
            };
        }
    }
    let assign = hungarian(&cost);
    // The cost of that mapping, exactly: nodes put in and taken out, edges
    // of a not mapped onto an edge of b, and edges of b not covered.
    let map: Vec<Option<usize>> = (0..n)
        .map(|i| (assign[i] < m).then_some(assign[i]))
        .collect();
    let mapped = map.iter().filter(|x| x.is_some()).count();
    let mut d = (n - mapped) + (m - mapped);
    let mut covered = 0;
    for (x, ss) in a.succs.iter().enumerate() {
        for &y in ss {
            match (map[x], map[y]) {
                (Some(p), Some(q)) if b.succs[p].contains(&q) => covered += 1,
                _ => d += 1,
            }
        }
    }
    d += b.edges() - covered;
    Some(d)
}

/// The assignment of rows to columns with the least total cost (the
/// Hungarian method, O(n^3)): for each row, its column.
fn hungarian(c: &[Vec<i64>]) -> Vec<usize> {
    let n = c.len();
    if n == 0 {
        return Vec::new();
    }
    const INF: i64 = i64::MAX / 4;
    let mut u = vec![0i64; n + 1];
    let mut v = vec![0i64; n + 1];
    let mut p = vec![0usize; n + 1];
    let mut way = vec![0usize; n + 1];
    for i in 1..=n {
        p[0] = i;
        let mut j0 = 0;
        let mut minv = vec![INF; n + 1];
        let mut used = vec![false; n + 1];
        loop {
            used[j0] = true;
            let i0 = p[j0];
            let mut delta = INF;
            let mut j1 = 0;
            for j in 1..=n {
                if !used[j] {
                    let cur = c[i0 - 1][j - 1] - u[i0] - v[j];
                    if cur < minv[j] {
                        minv[j] = cur;
                        way[j] = j0;
                    }
                    if minv[j] < delta {
                        delta = minv[j];
                        j1 = j;
                    }
                }
            }
            for j in 0..=n {
                if used[j] {
                    u[p[j]] += delta;
                    v[j] -= delta;
                } else {
                    minv[j] -= delta;
                }
            }
            j0 = j1;
            if p[j0] == 0 {
                break;
            }
        }
        loop {
            let j1 = way[j0];
            p[j0] = p[j1];
            j0 = j1;
            if j0 == 0 {
                break;
            }
        }
    }
    let mut row = vec![0usize; n];
    for j in 1..=n {
        if p[j] > 0 {
            row[p[j] - 1] = j - 1;
        }
    }
    row
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(text: &str) -> Cfg {
        build(text).unwrap()
    }

    #[test]
    fn same_shape_same_graph() {
        let a = g("int f(int x) { int y = 0; while (x > 0) { y += x; x--; } return y; }");
        let b = g(
            "int64_t f(int64_t a1) { int64_t r = 0;\n if (a1 > 0) { do { r += a1; a1--; } while (a1 > 0); }\n return r; }",
        );
        let c = g("int f(int x) { int y = 0; while (x > 0) { y += x; x--; } return y; }");
        assert_eq!(edit_distance(&a, &c), Some(0));
        // A rotated loop is another shape (`if` around a `do`/`while`:
        // three more nodes; the bound from one mapping is 11).
        let d = edit_distance(&a, &b).unwrap();
        assert!(d > 0 && d <= 11, "{d}");
    }

    #[test]
    fn statements_dont_count_only_shape() {
        let a = g("void f() { a(); b(); c(); if (x) { d(); e(); } g(); }");
        let b = g("void f() { a(); if (x) d(); }");
        assert_eq!(edit_distance(&a, &b), Some(0));
    }

    #[test]
    fn gotos_and_switches() {
        let a = g(
            "int f(int k) { switch (k) { case 1: return 3; case 2: k++; break; default: k--; } if (k) goto out; k = 2; out: return k; }",
        );
        assert!(a.nodes() > 4, "{a:?}");
        let b = g(
            "int f(int k) { if (k == 1) return 3; if (k == 2) k++; else k--; if (k) goto out; k = 2; out: return k; }",
        );
        assert!(edit_distance(&a, &b).unwrap() > 0);
        assert_eq!(edit_distance(&a, &a), Some(0));
    }
}

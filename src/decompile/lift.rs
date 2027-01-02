//! What the lifters share: cutting a function's statements into blocks.
//!
//! `x86::lift` and `arm64::lift` each walk their instructions in address
//! order and keep the state their instruction set needs; `Blocks` does the
//! rest the same way for both: a block starts at each leader (the one
//! before falls through into it), ends at a terminator, and a path that
//! runs into bytes that weren't decoded ends there, said in a comment.

use super::ir::{Block, Stmt, StmtKind};
use std::collections::BTreeSet;

#[derive(Default)]
pub struct Blocks {
    done: Vec<Block>,
    cur: Option<Block>,
}

impl Blocks {
    /// Does a block start at `a`: a leader, or the last block ended?
    pub fn starts_at(&self, a: u64, leaders: &BTreeSet<u64>) -> bool {
        leaders.contains(&a) || self.cur.is_none()
    }

    /// Start a block at `a`. The one before, if still open, ends; it falls
    /// through into this one when `falls` (not from the end of a function
    /// into a part of it placed below).
    pub fn start(&mut self, a: u64, falls: bool) {
        if let Some(mut b) = self.cur.take() {
            if falls {
                b.stmts.push(Stmt::new(StmtKind::Jump(a), a));
            }
            self.done.push(b);
        }
        self.cur = Some(Block {
            start: a,
            stmts: Vec::new(),
            succs: Vec::new(),
            preds: Vec::new(),
        });
    }

    /// One instruction's statements, at `a`. `noreturn`: it is a call that
    /// doesn't return (its result is never used, and the path ends).
    /// `next`: the address after it, and whether an instruction was decoded
    /// there.
    pub fn add(
        &mut self,
        a: u64,
        mut stmts: Vec<Stmt>,
        noreturn: bool,
        next: u64,
        next_known: bool,
    ) {
        if noreturn {
            for s in &mut stmts {
                if let StmtKind::Call { ret, .. } = &mut s.kind {
                    *ret = None;
                }
            }
            stmts.push(Stmt::new(StmtKind::NoReturn, a));
        }
        let Some(b) = self.cur.as_mut() else {
            // (`start` always comes first.)
            return;
        };
        let ends = stmts.iter().any(|s| s.is_terminator());
        b.stmts.extend(stmts);
        if ends {
            self.done.extend(self.cur.take());
        } else if !next_known
            && let Some(mut b) = self.cur.take()
        {
            // Runs into something that isn't decoded (the end of the
            // function, or bytes that didn't decode).
            b.stmts.push(Stmt::new(
                StmtKind::Asm {
                    text: format!("/* falls through to {next:#x} */"),
                    reads: Vec::new(),
                    writes: Vec::new(),
                },
                a,
            ));
            b.stmts.push(Stmt::new(StmtKind::NoReturn, a));
            self.done.push(b);
        }
    }

    /// The blocks, in the order they were started.
    pub fn finish(mut self) -> Vec<Block> {
        self.done.extend(self.cur.take());
        self.done
    }
}

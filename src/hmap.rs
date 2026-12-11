//! Hash maps and sets whose order is the same every run.
//!
//! The standard ones hash with keys chosen at random when the process
//! starts, so the order they are walked in changes from run to run; where
//! that order reaches the output (which of two candidates is taken first,
//! which joins are made before others are refused), the same binary
//! decompiled twice could come out different. These hash with fixed keys:
//! the order still isn't meaningful, but it is the same every run.
//!
//! (`KIRE_HASH_SEED=n` hashes with other keys, for finding code whose
//! output depends on the order: it is the same with every seed where none
//! does.)

use std::collections::hash_map::DefaultHasher;
use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

/// Hashing with fixed keys (or those `KIRE_HASH_SEED` gives).
#[derive(Clone, Copy, Debug, Default)]
pub struct Fixed;

fn seed() -> u64 {
    static SEED: OnceLock<u64> = OnceLock::new();
    *SEED.get_or_init(|| {
        crate::switches::var("KIRE_HASH_SEED")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    })
}

impl BuildHasher for Fixed {
    type Hasher = DefaultHasher;

    fn build_hasher(&self) -> DefaultHasher {
        let mut h = DefaultHasher::new();
        let s = seed();
        if s != 0 {
            h.write_u64(s);
        }
        h
    }
}

pub type HashMap<K, V> = std::collections::HashMap<K, V, Fixed>;
pub type HashSet<T> = std::collections::HashSet<T, Fixed>;

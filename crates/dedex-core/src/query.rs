//! Salsa-style lazy memoized query database and panic-isolated worker execution.

use std::any::Any;
use std::hash::Hash;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use dashmap::DashMap;

use crate::error::{DedexError, Result};

/// Resource budget limits enforced on per-method / per-chunk lifting and emulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetConfig {
    /// Maximum bytecode instructions or IR nodes per method before fallback.
    pub max_instructions: usize,
    /// Maximum CFG basic blocks per method before Tier 2/5 fallback.
    pub max_basic_blocks: usize,
    /// Maximum decompressed bytes per ZIP entry (zip-bomb protection).
    pub max_entry_uncompressed_bytes: u64,
    /// Maximum total decompressed bytes across an archive.
    pub max_total_uncompressed_bytes: u64,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            max_instructions: 250_000,
            max_basic_blocks: 32_768,
            max_entry_uncompressed_bytes: 512 * 1024 * 1024, // 512 MiB
            max_total_uncompressed_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB
        }
    }
}

/// Thread-safe lazy memoization cache for pure decompiler queries.
#[derive(Debug, Default)]
pub struct QueryCache<K, V>
where
    K: Eq + Hash,
{
    inner: DashMap<K, Arc<V>>,
}

impl<K, V> QueryCache<K, V>
where
    K: Eq + Hash + Clone,
{
    /// Creates an empty query cache.
    pub fn new() -> Self {
        Self {
            inner: DashMap::new(),
        }
    }

    /// Returns a cached value or computes and stores it on cache miss.
    pub fn get_or_insert_with<F>(&self, key: K, compute: F) -> Result<Arc<V>>
    where
        F: FnOnce(&K) -> Result<V>,
    {
        if let Some(existing) = self.inner.get(&key) {
            return Ok(Arc::clone(existing.value()));
        }
        let computed = Arc::new(compute(&key)?);
        self.inner.insert(key, Arc::clone(&computed));
        Ok(computed)
    }

    /// Number of memoized entries.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if no queries have been memoized.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

/// Runs a per-method or per-chunk closure inside `std::panic::catch_unwind`
/// so a bug or adversarial input never aborts the entire decompilation job.
pub fn run_isolated<T, F>(context: impl Into<String>, f: F) -> Result<T>
where
    F: FnOnce() -> Result<T>,
{
    let ctx = context.into();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(payload) => Err(DedexError::InternalPanic {
            context: ctx,
            message: panic_payload_to_string(payload),
        }),
    }
}

fn panic_payload_to_string(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

//! Fast ripgrep/MeiliSearch-inspired symbol & string search index for DeDex.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// A single indexed item (class, method, string literal, or native symbol).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedItem {
    /// Category (`"class"`, `"method"`, `"string"`, `"native_symbol"`).
    pub kind: &'static str,
    /// Full symbol or string text.
    pub text: String,
    /// Source container or DEX/SO name.
    pub source: String,
    /// Optional byte offset in source.
    pub offset: Option<u64>,
}

/// Inverted trigram + substring/fuzzy search index (zero external server).
#[derive(Debug, Default, Clone)]
pub struct SymbolIndex {
    items: Vec<IndexedItem>,
    trigrams: HashMap<[u8; 3], Vec<usize>>,
}

impl SymbolIndex {
    /// Creates an empty `SymbolIndex`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts an item and indexes its lowercase ASCII trigrams.
    pub fn insert(&mut self, item: IndexedItem) {
        let idx = self.items.len();
        let lower = item.text.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        if bytes.len() >= 3 {
            for w in bytes.windows(3) {
                let key = [w[0], w[1], w[2]];
                let list = self.trigrams.entry(key).or_default();
                if list.last().copied() != Some(idx) {
                    list.push(idx);
                }
            }
        }
        self.items.push(item);
    }

    /// Returns total indexed items.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` if empty.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Searches indexed items using trigram candidate narrowing + case-insensitive matching.
    pub fn search(&self, query: &str, limit: usize) -> Vec<&IndexedItem> {
        if query.is_empty() || limit == 0 {
            return Vec::new();
        }
        let q_lower = query.to_ascii_lowercase();
        let q_bytes = q_lower.as_bytes();

        if q_bytes.len() < 3 {
            return self
                .items
                .iter()
                .filter(|it| it.text.to_ascii_lowercase().contains(&q_lower))
                .take(limit)
                .collect();
        }

        // Intersect sorted trigram posting lists without BTreeSet allocations
        let mut candidates: Option<Vec<usize>> = None;
        for w in q_bytes.windows(3) {
            let key = [w[0], w[1], w[2]];
            let Some(postings) = self.trigrams.get(&key) else {
                return Vec::new();
            };
            candidates = Some(match candidates {
                Some(prev) => intersect_sorted(&prev, postings),
                None => postings.clone(),
            });
            if candidates.as_ref().is_some_and(Vec::is_empty) {
                return Vec::new();
            }
        }

        candidates
            .unwrap_or_default()
            .into_iter()
            .filter_map(|idx| self.items.get(idx))
            .filter(|it| it.text.to_ascii_lowercase().contains(&q_lower))
            .take(limit)
            .collect()
    }

    /// Performs a `skim`-style subsequence fuzzy match, ranked by match tightness.
    pub fn fuzzy_search(&self, query: &str, limit: usize) -> Vec<&IndexedItem> {
        if query.is_empty() || limit == 0 {
            return Vec::new();
        }
        let q_lower = query.to_ascii_lowercase();
        let mut scored: Vec<(usize, &IndexedItem)> = self
            .items
            .iter()
            .filter_map(|it| fuzzy_score(&it.text.to_ascii_lowercase(), &q_lower).map(|s| (s, it)))
            .collect();
        scored.sort_by_key(|(s, _)| *s);
        scored.into_iter().take(limit).map(|(_, it)| it).collect()
    }
}

fn intersect_sorted(a: &[usize], b: &[usize]) -> Vec<usize> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

fn fuzzy_score(haystack: &str, needle: &str) -> Option<usize> {
    let mut n_chars = needle.chars();
    let mut cur = n_chars.next()?;
    let mut first_idx = None;

    for (idx, ch) in haystack.char_indices() {
        if ch == cur {
            if first_idx.is_none() {
                first_idx = Some(idx);
            }
            match n_chars.next() {
                Some(next) => cur = next,
                None => return Some(idx.saturating_sub(first_idx.unwrap_or(0))),
            }
        }
    }
    None
}

//! Structural failure fingerprinting and local Failure Corpus store.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use dedex_core::{Result, Tier};
use dedex_dalvik_ir::DecodedInsn;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Anonymized structural fingerprint of a method that hit Tier 2–5 or failed verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureEntry {
    pub fingerprint: String,
    pub tier_hit: Tier,
    pub block_count: usize,
    pub insn_count: usize,
    pub opcode_histogram: BTreeMap<u8, usize>,
    pub reason: String,
}

/// Computes a deterministic structural fingerprint (no PII or proprietary identifiers).
pub fn fingerprint_method(
    insns: &[DecodedInsn],
    block_count: usize,
    tier_hit: Tier,
    reason: impl Into<String>,
) -> FailureEntry {
    let mut hist: BTreeMap<u8, usize> = BTreeMap::new();
    for insn in insns {
        *hist.entry(insn.opcode).or_insert(0) += 1;
    }

    let mut hasher = Sha256::new();
    hasher.update(block_count.to_le_bytes());
    hasher.update(insns.len().to_le_bytes());
    for (op, count) in &hist {
        hasher.update([*op]);
        hasher.update(count.to_le_bytes());
    }
    let digest = hasher.finalize();
    let fingerprint = digest[..8].iter().map(|b| format!("{b:02x}")).collect();

    FailureEntry {
        fingerprint,
        tier_hit,
        block_count,
        insn_count: insns.len(),
        opcode_histogram: hist,
        reason: reason.into(),
    }
}

/// Local Failure Corpus persisted as JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FailureCorpus {
    pub entries: Vec<FailureEntry>,
}

impl FailureCorpus {
    /// Loads a Failure Corpus from disk, or returns an empty one if not found.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        let entries: Vec<FailureEntry> =
            serde_json::from_str(&raw).map_err(|e| dedex_core::DedexError::InvalidFormat {
                format: "FailureCorpus",
                reason: e.to_string(),
            })?;
        Ok(Self { entries })
    }

    /// Saves the Failure Corpus to disk.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(&self.entries).unwrap_or_else(|_| "[]".to_string());
        fs::write(path, json)?;
        Ok(())
    }

    /// Records a failure entry if its fingerprint is not yet present.
    pub fn record(&mut self, entry: FailureEntry) -> bool {
        if self
            .entries
            .iter()
            .any(|e| e.fingerprint == entry.fingerprint)
        {
            return false;
        }
        self.entries.push(entry);
        true
    }
}

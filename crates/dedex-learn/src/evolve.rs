//! Deterministic IR rewrite rule synthesis and zero-regression promotion gate.

use serde::{Deserialize, Serialize};

use crate::corpus::{FailureCorpus, FailureEntry};

/// A deterministic IR rewrite rule (`.dedex-rules`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteRule {
    pub id: String,
    pub target_fingerprint: String,
    pub pattern: String,
    pub replacement: String,
    pub promoted: bool,
}

/// Result of running the Corpus + A/A Speed Gate before promoting a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionGateResult {
    pub rule_id: String,
    pub corpus_regressions: usize,
    pub passed: bool,
}

/// Synthesizes candidate rewrite rules from recurring Failure Corpus entries.
pub fn synthesize_candidate_rules(corpus: &FailureCorpus) -> Vec<RewriteRule> {
    corpus.entries.iter().map(synthesize_for_entry).collect()
}

fn synthesize_for_entry(entry: &FailureEntry) -> RewriteRule {
    RewriteRule {
        id: format!("rule_{}", entry.fingerprint),
        target_fingerprint: entry.fingerprint.clone(),
        pattern: format!(
            "cfg_blocks={}&&insns={}",
            entry.block_count, entry.insn_count
        ),
        replacement: "fold_opaque_branch_and_re_structure".to_string(),
        promoted: false,
    }
}

/// Evaluates a candidate rule against a regression predicate; promotes only if 0 regressions.
pub fn evaluate_promotion_gate<F>(
    rule: &mut RewriteRule,
    corpus: &FailureCorpus,
    mut verify_no_regression: F,
) -> PromotionGateResult
where
    F: FnMut(&FailureEntry, &RewriteRule) -> bool,
{
    let mut regressions = 0;
    for entry in &corpus.entries {
        if !verify_no_regression(entry, rule) {
            regressions += 1;
        }
    }
    let passed = regressions == 0;
    if passed {
        rule.promoted = true;
    }
    PromotionGateResult {
        rule_id: rule.id.clone(),
        corpus_regressions: regressions,
        passed,
    }
}

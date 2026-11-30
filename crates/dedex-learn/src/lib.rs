//! Failure Corpus, structural fingerprinting, IR rule synthesis & regression gate.
#![forbid(unsafe_code)]

pub mod corpus;
pub mod evolve;

pub use corpus::{fingerprint_method, FailureCorpus, FailureEntry};
pub use evolve::{
    evaluate_promotion_gate, synthesize_candidate_rules, PromotionGateResult, RewriteRule,
};

#[cfg(test)]
mod tests {
    use super::*;
    use dedex_core::Tier;
    use dedex_dalvik_ir::decode_instructions;

    #[test]
    fn test_fingerprint_and_promotion_gate() {
        let insns = decode_instructions(&[0x5012u16, 0x000fu16], 100);
        let entry = fingerprint_method(&insns, 1, Tier::Tier2LinearizedGoto, "irreducible");
        let mut corpus = FailureCorpus::default();
        assert!(corpus.record(entry.clone()));
        assert!(!corpus.record(entry)); // deduplicated

        let mut rules = synthesize_candidate_rules(&corpus);
        assert_eq!(rules.len(), 1);
        let gate = evaluate_promotion_gate(&mut rules[0], &corpus, |_, _| true);
        assert!(gate.passed);
        assert!(rules[0].promoted);
    }
}

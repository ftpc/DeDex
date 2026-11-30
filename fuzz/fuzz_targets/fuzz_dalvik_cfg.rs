#![no_main]
use libfuzzer_sys::fuzz_target;
use dedex_core::BudgetConfig;
use dedex_dalvik_ir::{decode_instructions, ControlFlowGraph};

fuzz_target!(|data: &[u8]| {
    let words: Vec<u16> = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let budget = BudgetConfig::default();
    let insns = decode_instructions(&words, budget.max_instructions);
    let _ = ControlFlowGraph::build(&insns, &[], &budget);
});

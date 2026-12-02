//! Iterative Control-Flow Graph (CFG) builder with budget enforcement and `.dot` export.

use std::collections::{BTreeSet, HashMap};

use dedex_core::{BudgetConfig, DedexError, Result};
use dedex_dex::{CatchHandler, CodeItem, TryItem};
use serde::{Deserialize, Serialize};

use crate::decoder::{parse_switch_targets, DecodedInsn, InsnKind};

/// A single basic block in a Dalvik method CFG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicBlock {
    pub id: usize,
    pub start_offset: u32,
    pub insns: Vec<DecodedInsn>,
    pub succs: Vec<usize>,
    pub exception_succs: Vec<usize>,
    pub is_catch_handler: bool,
}

/// Method Control-Flow Graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlFlowGraph {
    pub blocks: Vec<BasicBlock>,
    pub has_irreducible_edges: bool,
}

impl ControlFlowGraph {
    /// Builds a CFG from decoded instructions and try/catch metadata.
    pub fn build(insns: &[DecodedInsn], tries: &[TryItem], budget: &BudgetConfig) -> Result<Self> {
        Self::build_internal(insns, tries, &[], &[], budget)
    }

    /// Builds a CFG with full `CodeItem` metadata (catch handlers and switch payloads).
    pub fn build_with_code_item(
        insns: &[DecodedInsn],
        code_item: &CodeItem,
        budget: &BudgetConfig,
    ) -> Result<Self> {
        Self::build_internal(
            insns,
            &code_item.tries,
            &code_item.catch_handlers,
            &code_item.insns,
            budget,
        )
    }

    fn build_internal(
        insns: &[DecodedInsn],
        tries: &[TryItem],
        catch_handlers: &[CatchHandler],
        raw_insns: &[u16],
        budget: &BudgetConfig,
    ) -> Result<Self> {
        if insns.is_empty() {
            return Ok(Self {
                blocks: Vec::new(),
                has_irreducible_edges: false,
            });
        }

        let mut leaders = BTreeSet::new();
        leaders.insert(insns[0].offset);

        for (i, insn) in insns.iter().enumerate() {
            match &insn.kind {
                InsnKind::Goto { target } => {
                    let dst = (insn.offset as i64 + *target as i64).max(0) as u32;
                    leaders.insert(dst);
                    if let Some(next) = insns.get(i + 1) {
                        leaders.insert(next.offset);
                    }
                }
                InsnKind::IfCmp { target, .. } => {
                    let dst = (insn.offset as i64 + *target as i64).max(0) as u32;
                    leaders.insert(dst);
                    if let Some(next) = insns.get(i + 1) {
                        leaders.insert(next.offset);
                    }
                }
                InsnKind::Switch {
                    payload_off,
                    sparse,
                    ..
                } => {
                    for (_, tgt) in
                        parse_switch_targets(raw_insns, insn.offset, *payload_off, *sparse)
                    {
                        leaders.insert(tgt);
                    }
                    if let Some(next) = insns.get(i + 1) {
                        leaders.insert(next.offset);
                    }
                }
                InsnKind::ReturnVoid | InsnKind::Return { .. } | InsnKind::Throw { .. } => {
                    if let Some(next) = insns.get(i + 1) {
                        leaders.insert(next.offset);
                    }
                }
                _ => {}
            }
        }

        for t in tries {
            leaders.insert(t.start_addr);
            leaders.insert(t.start_addr.saturating_add(t.insn_count as u32));
        }
        let mut catch_offsets = BTreeSet::new();
        for ch in catch_handlers {
            for h in &ch.handlers {
                leaders.insert(h.addr);
                catch_offsets.insert(h.addr);
            }
            if let Some(ca) = ch.catch_all_addr {
                leaders.insert(ca);
                catch_offsets.insert(ca);
            }
        }

        if leaders.len() > budget.max_basic_blocks {
            return Err(DedexError::BudgetExhausted {
                context: "CFG basic blocks".to_string(),
                detail: format!(
                    "{} blocks exceeds limit {}",
                    leaders.len(),
                    budget.max_basic_blocks
                ),
            });
        }

        let leader_vec: Vec<u32> = leaders.into_iter().collect();
        let mut offset_to_block = HashMap::with_capacity(leader_vec.len());
        for (id, &off) in leader_vec.iter().enumerate() {
            offset_to_block.insert(off, id);
        }

        let mut blocks: Vec<BasicBlock> = leader_vec
            .iter()
            .enumerate()
            .map(|(id, &start_offset)| BasicBlock {
                id,
                start_offset,
                insns: Vec::new(),
                succs: Vec::new(),
                exception_succs: Vec::new(),
                is_catch_handler: catch_offsets.contains(&start_offset),
            })
            .collect();

        let mut cur_block = 0;
        for insn in insns {
            if let Some(&b_id) = offset_to_block.get(&insn.offset) {
                cur_block = b_id;
            }
            blocks[cur_block].insns.push(insn.clone());
        }

        let mut has_back_edge_to_non_header = false;
        for b_idx in 0..blocks.len() {
            let Some(last) = blocks[b_idx].insns.last().cloned() else {
                continue;
            };
            match &last.kind {
                InsnKind::Goto { target } => {
                    let dst = (last.offset as i64 + *target as i64).max(0) as u32;
                    if let Some(&target_id) = offset_to_block.get(&dst) {
                        blocks[b_idx].succs.push(target_id);
                        if target_id < b_idx && b_idx.saturating_sub(target_id) > 16 {
                            has_back_edge_to_non_header = true;
                        }
                    }
                }
                InsnKind::IfCmp { target, .. } => {
                    let dst = (last.offset as i64 + *target as i64).max(0) as u32;
                    if b_idx + 1 < blocks.len() {
                        blocks[b_idx].succs.push(b_idx + 1);
                    }
                    if let Some(&target_id) = offset_to_block.get(&dst) {
                        if !blocks[b_idx].succs.contains(&target_id) {
                            blocks[b_idx].succs.push(target_id);
                        }
                    }
                }
                InsnKind::Switch {
                    payload_off,
                    sparse,
                    ..
                } => {
                    if b_idx + 1 < blocks.len() {
                        blocks[b_idx].succs.push(b_idx + 1);
                    }
                    for (_, tgt) in
                        parse_switch_targets(raw_insns, last.offset, *payload_off, *sparse)
                    {
                        if let Some(&target_id) = offset_to_block.get(&tgt) {
                            if !blocks[b_idx].succs.contains(&target_id) {
                                blocks[b_idx].succs.push(target_id);
                            }
                        }
                    }
                }
                InsnKind::ReturnVoid | InsnKind::Return { .. } | InsnKind::Throw { .. } => {}
                _ => {
                    if b_idx + 1 < blocks.len() {
                        blocks[b_idx].succs.push(b_idx + 1);
                    }
                }
            }

            let blk_start = blocks[b_idx].start_offset;
            for t in tries {
                if blk_start >= t.start_addr
                    && blk_start < t.start_addr.saturating_add(t.insn_count as u32)
                {
                    if let Some(ch) = catch_handlers
                        .iter()
                        .find(|c| c.offset_from_list == t.handler_off)
                    {
                        for h in &ch.handlers {
                            if let Some(&cid) = offset_to_block.get(&h.addr) {
                                if !blocks[b_idx].exception_succs.contains(&cid) {
                                    blocks[b_idx].exception_succs.push(cid);
                                }
                            }
                        }
                        if let Some(ca) = ch.catch_all_addr {
                            if let Some(&cid) = offset_to_block.get(&ca) {
                                if !blocks[b_idx].exception_succs.contains(&cid) {
                                    blocks[b_idx].exception_succs.push(cid);
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            blocks,
            has_irreducible_edges: has_back_edge_to_non_header && !tries.is_empty(),
        })
    }

    /// Exports the CFG in Graphviz `.dot` format (used by Tier 5 fallback & `dedex-ui`).
    pub fn to_dot(&self, method_name: &str) -> String {
        let mut out = format!(
            "digraph \"{}\" {{\n  node [shape=box, fontname=\"monospace\"];\n",
            method_name
        );
        for b in &self.blocks {
            out.push_str(&format!(
                "  B{} [label=\"B{} @ {:#x} ({} insns)\"];\n",
                b.id,
                b.id,
                b.start_offset,
                b.insns.len()
            ));
            for &s in &b.succs {
                out.push_str(&format!("  B{} -> B{};\n", b.id, s));
            }
        }
        out.push_str("}\n");
        out
    }
}

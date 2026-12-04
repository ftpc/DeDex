//! DREAM-inspired pattern-independent structured AST region recovery (`if/else`, `while`, `do-while`, `switch`, `try/catch`).

use std::collections::{HashMap, HashSet};

use dedex_dex::TryItem;
use serde::{Deserialize, Serialize};

use crate::ssa::{SsaBlock, SsaMethod, SsaRhs, SsaStmt, SsaStmtKind};

/// High-level structured control-flow region for Tier 1 AST emission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StructuredRegion {
    Seq(Vec<StructuredRegion>),
    Block(Vec<SsaStmt>),
    IfElse {
        cond_expr: String,
        then_branch: Box<StructuredRegion>,
        else_branch: Option<Box<StructuredRegion>>,
    },
    While {
        cond_expr: String,
        body: Box<StructuredRegion>,
    },
    DoWhile {
        body: Box<StructuredRegion>,
        cond_expr: String,
    },
    Switch {
        expr: String,
        cases: Vec<(i32, StructuredRegion)>,
        default: Option<Box<StructuredRegion>>,
    },
    TryCatch {
        try_body: Box<StructuredRegion>,
        catch_blocks: Vec<(String, StructuredRegion)>,
    },
}

/// Recovers structured regions from an `SsaMethod` and `TryItem` table using
/// reaching-condition merge detection and back-edge loop classification.
pub fn structure_ssa_regions(ssa: &SsaMethod, tries: &[TryItem]) -> StructuredRegion {
    let mut visited = HashSet::new();
    let mut regions = Vec::new();

    // Compute predecessor counts for diamond merge-point detection
    let mut pred_count: HashMap<usize, usize> = HashMap::new();
    for b in &ssa.blocks {
        for &s in &b.succs {
            *pred_count.entry(s).or_insert(0) += 1;
        }
    }

    // Identify natural back-edges (succ_id <= block_id)
    let mut loop_headers: HashSet<usize> = HashSet::new();
    let mut loop_tails: HashMap<usize, usize> = HashMap::new(); // header -> tail
    for b in &ssa.blocks {
        for &s in &b.succs {
            if s <= b.id {
                loop_headers.insert(s);
                loop_tails.insert(s, b.id);
            }
        }
    }

    let mut pending_try: Option<(u32, Vec<StructuredRegion>)> = None;

    let mut idx = 0;
    while idx < ssa.blocks.len() {
        if !visited.insert(idx) {
            idx += 1;
            continue;
        }
        let block = &ssa.blocks[idx];

        let active_try_start = tries
            .iter()
            .find(|t| {
                block.start_offset >= t.start_addr
                    && block.start_offset < t.start_addr.saturating_add(t.insn_count as u32)
            })
            .map(|t| t.start_addr);

        let last_cond = block.stmts.last().and_then(|s| match &s.kind {
            SsaStmtKind::CondBranch {
                cond,
                lhs,
                rhs,
                target_block,
                fallthrough_block,
            } => {
                let rhs_s = rhs
                    .map(|r| format!("v{r}"))
                    .unwrap_or_else(|| "0".to_string());
                Some((
                    format!("v{lhs} {} {rhs_s}", cond.as_java()),
                    *target_block,
                    *fallthrough_block,
                ))
            }
            _ => None,
        });

        let last_switch = block.stmts.last().and_then(|s| match &s.kind {
            SsaStmtKind::Switch {
                expr,
                cases,
                default_block,
            } => Some((*expr, cases.clone(), *default_block)),
            _ => None,
        });

        let region = if loop_headers.contains(&block.id) {
            let tail_id = loop_tails.get(&block.id).copied().unwrap_or(block.id);
            if tail_id == block.id {
                if let Some((cond_expr, _, _)) = last_cond {
                    StructuredRegion::DoWhile {
                        body: Box::new(StructuredRegion::Block(non_branch_stmts(block))),
                        cond_expr,
                    }
                } else {
                    StructuredRegion::Block(block.stmts.clone())
                }
            } else if let Some((cond_expr, _, _)) = last_cond {
                let mut body_stmts = non_branch_stmts(block);
                for b_id in (block.id + 1)..=tail_id {
                    if visited.insert(b_id) {
                        if let Some(body_blk) = ssa.blocks.get(b_id) {
                            body_stmts.extend(non_branch_stmts(body_blk));
                        }
                    }
                }
                StructuredRegion::While {
                    cond_expr,
                    body: Box::new(StructuredRegion::Block(body_stmts)),
                }
            } else {
                StructuredRegion::Block(block.stmts.clone())
            }
        } else if let Some((expr, cases, default_block)) = last_switch {
            let mut case_regions = Vec::with_capacity(cases.len());
            for (val, bid) in cases {
                let stmts = if pred_count.get(&bid).copied().unwrap_or(0) <= 1 {
                    collect_linear_chain(ssa, bid, &pred_count, &mut visited)
                } else {
                    Vec::new()
                };
                case_regions.push((val, StructuredRegion::Block(stmts)));
            }
            let default = default_block.and_then(|db| {
                if pred_count.get(&db).copied().unwrap_or(0) <= 1 {
                    let stmts = collect_linear_chain(ssa, db, &pred_count, &mut visited);
                    if stmts.is_empty() {
                        None
                    } else {
                        Some(Box::new(StructuredRegion::Block(stmts)))
                    }
                } else {
                    None
                }
            });
            StructuredRegion::Seq(vec![
                StructuredRegion::Block(non_branch_stmts(block)),
                StructuredRegion::Switch {
                    expr: format!("v{expr}"),
                    cases: case_regions,
                    default,
                },
            ])
        } else if let Some((cond_expr, target_b, fallthrough_b)) = last_cond {
            // Only inline branch targets that are not shared diamond merge points
            let target_is_merge = pred_count.get(&target_b).copied().unwrap_or(0) > 1;
            let fall_is_merge = pred_count.get(&fallthrough_b).copied().unwrap_or(0) > 1;

            let then_region = if !target_is_merge {
                collect_structured_region(ssa, target_b, &pred_count, &mut visited, 0)
            } else {
                StructuredRegion::Block(Vec::new())
            };

            let else_region = if !fall_is_merge && fallthrough_b != target_b {
                let reg =
                    collect_structured_region(ssa, fallthrough_b, &pred_count, &mut visited, 0);
                if region_is_empty(&reg) {
                    None
                } else {
                    Some(Box::new(reg))
                }
            } else {
                None
            };

            let (final_cond, final_then, final_else) = if region_is_empty(&then_region) {
                if let Some(eb) = else_region {
                    (invert_cond_expr(&cond_expr), eb, None)
                } else {
                    (cond_expr, Box::new(then_region), None)
                }
            } else {
                (cond_expr, Box::new(then_region), else_region)
            };

            StructuredRegion::Seq(vec![
                StructuredRegion::Block(non_branch_stmts(block)),
                StructuredRegion::IfElse {
                    cond_expr: final_cond,
                    then_branch: final_then,
                    else_branch: final_else,
                },
            ])
        } else {
            StructuredRegion::Block(block.stmts.clone())
        };

        match (pending_try.as_mut(), active_try_start) {
            (Some((cur_start, buf)), Some(t_start)) if *cur_start == t_start => {
                buf.push(region);
            }
            (Some((cur_start, buf)), new_try) => {
                let flushed = std::mem::take(buf);
                let try_end = tries
                    .iter()
                    .find(|t| t.start_addr == *cur_start)
                    .map(|t| t.start_addr.saturating_add(t.insn_count as u32))
                    .unwrap_or(0);
                let (catch_stmts, consumed_cur) =
                    collect_catch_handler(ssa, idx, try_end, &pred_count, &mut visited);
                regions.push(StructuredRegion::TryCatch {
                    try_body: Box::new(StructuredRegion::Seq(flushed)),
                    catch_blocks: vec![(
                        "Throwable".to_string(),
                        StructuredRegion::Block(catch_stmts),
                    )],
                });
                pending_try = new_try.map(|ts| (ts, vec![region.clone()]));
                if new_try.is_none() && !consumed_cur {
                    regions.push(region);
                }
            }
            (None, Some(t_start)) => {
                pending_try = Some((t_start, vec![region]));
            }
            (None, None) => {
                regions.push(region);
            }
        }

        idx += 1;
    }

    if let Some((cur_start, buf)) = pending_try {
        let try_end = tries
            .iter()
            .find(|t| t.start_addr == cur_start)
            .map(|t| t.start_addr.saturating_add(t.insn_count as u32))
            .unwrap_or(0);
        let (catch_stmts, _) =
            collect_catch_handler(ssa, ssa.blocks.len(), try_end, &pred_count, &mut visited);
        regions.push(StructuredRegion::TryCatch {
            try_body: Box::new(StructuredRegion::Seq(buf)),
            catch_blocks: vec![(
                "Throwable".to_string(),
                StructuredRegion::Block(catch_stmts),
            )],
        });
    }

    StructuredRegion::Seq(regions)
}

fn collect_catch_handler(
    ssa: &SsaMethod,
    search_from: usize,
    try_end: u32,
    pred_count: &HashMap<usize, usize>,
    visited: &mut HashSet<usize>,
) -> (Vec<SsaStmt>, bool) {
    for b in ssa.blocks.iter().skip(search_from.min(ssa.blocks.len())) {
        let is_cur = b.id == search_from;
        if b.start_offset >= try_end
            && (is_cur || !visited.contains(&b.id))
            && b.stmts.first().is_some_and(|s| {
                matches!(
                    s.kind,
                    SsaStmtKind::Assign {
                        rhs: SsaRhs::CaughtException,
                        ..
                    }
                )
            })
        {
            if is_cur {
                visited.remove(&b.id);
            }
            return (collect_linear_chain(ssa, b.id, pred_count, visited), is_cur);
        }
    }
    (Vec::new(), false)
}

fn region_is_empty(region: &StructuredRegion) -> bool {
    match region {
        StructuredRegion::Block(s) => s.is_empty(),
        StructuredRegion::Seq(items) => items.iter().all(region_is_empty),
        _ => false,
    }
}

fn invert_cond_expr(cond: &str) -> String {
    if let Some((l, r)) = cond.split_once(" == ") {
        format!("{l} != {r}")
    } else if let Some((l, r)) = cond.split_once(" != ") {
        format!("{l} == {r}")
    } else if let Some((l, r)) = cond.split_once(" < ") {
        format!("{l} >= {r}")
    } else if let Some((l, r)) = cond.split_once(" >= ") {
        format!("{l} < {r}")
    } else if let Some((l, r)) = cond.split_once(" > ") {
        format!("{l} <= {r}")
    } else if let Some((l, r)) = cond.split_once(" <= ") {
        format!("{l} > {r}")
    } else {
        format!("!({cond})")
    }
}

fn collect_structured_region(
    ssa: &SsaMethod,
    start_id: usize,
    pred_count: &HashMap<usize, usize>,
    visited: &mut HashSet<usize>,
    depth: usize,
) -> StructuredRegion {
    if depth >= 8 {
        return StructuredRegion::Block(collect_linear_chain(ssa, start_id, pred_count, visited));
    }
    let mut seq = Vec::new();
    let mut cur = Some(start_id);
    for _ in 0..16 {
        let Some(bid) = cur else { break };
        if !visited.insert(bid) {
            break;
        }
        let Some(blk) = ssa.blocks.get(bid) else {
            break;
        };
        let stmts = non_branch_stmts(blk);
        if !stmts.is_empty() {
            seq.push(StructuredRegion::Block(stmts));
        }
        let last_cond = blk.stmts.iter().rev().find_map(|s| match &s.kind {
            SsaStmtKind::CondBranch {
                cond,
                lhs,
                rhs,
                target_block,
                fallthrough_block,
            } => {
                let r = rhs.map(|id| format!("v{id}")).unwrap_or_else(|| "0".into());
                Some((
                    format!("v{lhs} {} {r}", cond.as_java()),
                    *target_block,
                    *fallthrough_block,
                ))
            }
            _ => None,
        });
        if let Some((cond_expr, target_b, fallthrough_b)) = last_cond {
            let target_is_merge = pred_count.get(&target_b).copied().unwrap_or(0) > 1;
            let fall_is_merge = pred_count.get(&fallthrough_b).copied().unwrap_or(0) > 1;
            let then_reg = if !target_is_merge {
                collect_structured_region(ssa, target_b, pred_count, visited, depth + 1)
            } else {
                StructuredRegion::Block(Vec::new())
            };
            let else_reg = if !fall_is_merge && fallthrough_b != target_b {
                let r =
                    collect_structured_region(ssa, fallthrough_b, pred_count, visited, depth + 1);
                if region_is_empty(&r) {
                    None
                } else {
                    Some(Box::new(r))
                }
            } else {
                None
            };
            let (final_cond, final_then, final_else) = if region_is_empty(&then_reg) {
                if let Some(eb) = else_reg {
                    (invert_cond_expr(&cond_expr), eb, None)
                } else {
                    (cond_expr, Box::new(then_reg), None)
                }
            } else {
                (cond_expr, Box::new(then_reg), else_reg)
            };
            seq.push(StructuredRegion::IfElse {
                cond_expr: final_cond,
                then_branch: final_then,
                else_branch: final_else,
            });
            break;
        }
        if blk.succs.len() == 1 {
            let next = blk.succs[0];
            if pred_count.get(&next).copied().unwrap_or(0) <= 1 {
                cur = Some(next);
                continue;
            }
        }
        break;
    }
    if seq.len() == 1 {
        seq.into_iter()
            .next()
            .unwrap_or_else(|| StructuredRegion::Block(Vec::new()))
    } else {
        StructuredRegion::Seq(seq)
    }
}

fn collect_linear_chain(
    ssa: &SsaMethod,
    start_id: usize,
    pred_count: &HashMap<usize, usize>,
    visited: &mut HashSet<usize>,
) -> Vec<SsaStmt> {
    let mut out = Vec::new();
    let mut cur = Some(start_id);
    for _ in 0..16 {
        let Some(bid) = cur else { break };
        if !visited.insert(bid) {
            break;
        }
        let Some(blk) = ssa.blocks.get(bid) else {
            break;
        };
        out.extend(non_branch_stmts(blk));
        if blk.succs.len() == 1 {
            let next = blk.succs[0];
            if pred_count.get(&next).copied().unwrap_or(0) <= 1 {
                cur = Some(next);
                continue;
            }
        }
        break;
    }
    out
}

fn non_branch_stmts(block: &SsaBlock) -> Vec<SsaStmt> {
    block
        .stmts
        .iter()
        .filter(|s| {
            !matches!(
                s.kind,
                SsaStmtKind::CondBranch { .. }
                    | SsaStmtKind::Switch { .. }
                    | SsaStmtKind::Goto { .. }
            )
        })
        .cloned()
        .collect()
}

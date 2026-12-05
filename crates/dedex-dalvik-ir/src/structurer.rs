//! DREAM-inspired pattern-independent structured AST region recovery (`if/else`, `while`, `do-while`, `switch`, `try/catch`).

use std::collections::{HashMap, HashSet};

use dedex_core::TypeDescriptor;
use dedex_dex::{CatchHandler, DexFile, TryItem};
use serde::{Deserialize, Serialize};

use crate::ssa::{SsaBlock, SsaId, SsaMethod, SsaRhs, SsaStmt, SsaStmtKind};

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
    Synchronized {
        lock_reg: SsaId,
        body: Box<StructuredRegion>,
    },
}

/// Recovers structured regions from an `SsaMethod` and `TryItem` table using
/// reaching-condition merge detection and back-edge loop classification.
pub fn structure_ssa_regions(ssa: &SsaMethod, tries: &[TryItem]) -> StructuredRegion {
    structure_ssa_regions_with_handlers(ssa, tries, &[], None)
}

/// Recovers structured regions with full typed `CatchHandler` & `finally` resolution.
pub fn structure_ssa_regions_with_handlers(
    ssa: &SsaMethod,
    tries: &[TryItem],
    catch_handlers: &[CatchHandler],
    dex: Option<&DexFile<'_>>,
) -> StructuredRegion {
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
                let try_item = tries.iter().find(|t| t.start_addr == *cur_start);
                let try_end = try_item
                    .map(|t| t.start_addr.saturating_add(t.insn_count as u32))
                    .unwrap_or(0);
                let (catch_blocks, consumed_cur) = resolve_try_catches(
                    ssa,
                    idx,
                    try_item,
                    try_end,
                    catch_handlers,
                    dex,
                    &pred_count,
                    &mut visited,
                );
                regions.push(StructuredRegion::TryCatch {
                    try_body: Box::new(StructuredRegion::Seq(flushed)),
                    catch_blocks,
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
        let try_item = tries.iter().find(|t| t.start_addr == cur_start);
        let try_end = try_item
            .map(|t| t.start_addr.saturating_add(t.insn_count as u32))
            .unwrap_or(0);
        let (catch_blocks, _) = resolve_try_catches(
            ssa,
            ssa.blocks.len(),
            try_item,
            try_end,
            catch_handlers,
            dex,
            &pred_count,
            &mut visited,
        );
        regions.push(StructuredRegion::TryCatch {
            try_body: Box::new(StructuredRegion::Seq(buf)),
            catch_blocks,
        });
    }

    refine_structured_region(StructuredRegion::Seq(regions))
}

#[allow(clippy::too_many_arguments)]
fn resolve_try_catches(
    ssa: &SsaMethod,
    search_from: usize,
    try_item: Option<&TryItem>,
    try_end: u32,
    catch_handlers: &[CatchHandler],
    dex: Option<&DexFile<'_>>,
    pred_count: &HashMap<usize, usize>,
    visited: &mut HashSet<usize>,
) -> (Vec<(String, StructuredRegion)>, bool) {
    if let Some(ti) = try_item {
        if let Some(ch) = catch_handlers
            .iter()
            .find(|c| c.offset_from_list == ti.handler_off)
        {
            let mut out = Vec::new();
            let mut consumed_cur = false;
            for h in &ch.handlers {
                let ty_name = h
                    .type_idx
                    .and_then(|idx| dex.and_then(|d| d.type_desc(idx).ok()))
                    .and_then(|desc| TypeDescriptor::parse(&desc).map(|td| td.to_java_name()))
                    .unwrap_or_else(|| "Exception".to_string());
                let (stmts, used_cur) =
                    collect_handler_at_addr(ssa, search_from, h.addr, pred_count, visited);
                consumed_cur |= used_cur;
                out.push((ty_name, StructuredRegion::Block(stmts)));
            }
            if let Some(all_addr) = ch.catch_all_addr {
                let (stmts, used_cur) =
                    collect_handler_at_addr(ssa, search_from, all_addr, pred_count, visited);
                consumed_cur |= used_cur;
                let label = if !out.is_empty()
                    || stmts
                        .last()
                        .is_some_and(|s| matches!(s.kind, SsaStmtKind::Throw(_)))
                {
                    "finally".to_string()
                } else {
                    "Throwable".to_string()
                };
                out.push((label, StructuredRegion::Block(stmts)));
            }
            if !out.is_empty() {
                return (out, consumed_cur);
            }
        }
    }

    let (catch_stmts, consumed_cur) =
        collect_catch_handler(ssa, search_from, try_end, pred_count, visited);
    (
        vec![(
            "Throwable".to_string(),
            StructuredRegion::Block(catch_stmts),
        )],
        consumed_cur,
    )
}

fn collect_handler_at_addr(
    ssa: &SsaMethod,
    search_from: usize,
    addr: u32,
    pred_count: &HashMap<usize, usize>,
    visited: &mut HashSet<usize>,
) -> (Vec<SsaStmt>, bool) {
    if let Some(b) = ssa.blocks.iter().find(|b| b.start_offset == addr) {
        let is_cur = b.id == search_from;
        if is_cur || !visited.contains(&b.id) {
            if is_cur {
                visited.remove(&b.id);
            }
            return (collect_linear_chain(ssa, b.id, pred_count, visited), is_cur);
        }
    }
    (Vec::new(), false)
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
    if depth >= 24 {
        return StructuredRegion::Block(collect_linear_chain(ssa, start_id, pred_count, visited));
    }
    let mut seq = Vec::new();
    let mut cur = Some(start_id);
    for _ in 0..64 {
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
    for _ in 0..64 {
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

fn unwrap_single_seq(reg: StructuredRegion) -> StructuredRegion {
    match reg {
        StructuredRegion::Seq(mut items) if items.len() == 1 => unwrap_single_seq(items.remove(0)),
        other => other,
    }
}

/// Refines structured regions by collapsing nested `if (a) { if (b) { ... } }`
/// into `if ((a) && (b)) { ... }` and lifting `Monitor` pairs into `Synchronized`.
fn refine_structured_region(reg: StructuredRegion) -> StructuredRegion {
    match reg {
        StructuredRegion::Seq(items) => {
            let refined: Vec<StructuredRegion> =
                items.into_iter().map(refine_structured_region).collect();
            StructuredRegion::Seq(refined)
        }
        StructuredRegion::Block(stmts) => lift_monitor_block(stmts),
        StructuredRegion::IfElse {
            cond_expr,
            then_branch,
            else_branch,
        } => {
            let then_ref = unwrap_single_seq(refine_structured_region(*then_branch));
            let else_ref = else_branch.map(|e| Box::new(refine_structured_region(*e)));
            if else_ref.is_none() {
                if let StructuredRegion::IfElse {
                    cond_expr: inner_cond,
                    then_branch: inner_then,
                    else_branch: None,
                } = then_ref
                {
                    return StructuredRegion::IfElse {
                        cond_expr: format!("({cond_expr}) && ({inner_cond})"),
                        then_branch: inner_then,
                        else_branch: None,
                    };
                }
            }
            StructuredRegion::IfElse {
                cond_expr,
                then_branch: Box::new(then_ref),
                else_branch: else_ref,
            }
        }
        StructuredRegion::While { cond_expr, body } => StructuredRegion::While {
            cond_expr,
            body: Box::new(refine_structured_region(*body)),
        },
        StructuredRegion::DoWhile { body, cond_expr } => StructuredRegion::DoWhile {
            body: Box::new(refine_structured_region(*body)),
            cond_expr,
        },
        StructuredRegion::Switch {
            expr,
            cases,
            default,
        } => StructuredRegion::Switch {
            expr,
            cases: cases
                .into_iter()
                .map(|(k, v)| (k, refine_structured_region(v)))
                .collect(),
            default: default.map(|d| Box::new(refine_structured_region(*d))),
        },
        StructuredRegion::TryCatch {
            try_body,
            catch_blocks,
        } => StructuredRegion::TryCatch {
            try_body: Box::new(refine_structured_region(*try_body)),
            catch_blocks: catch_blocks
                .into_iter()
                .map(|(ty, b)| (ty, refine_structured_region(b)))
                .collect(),
        },
        StructuredRegion::Synchronized { lock_reg, body } => StructuredRegion::Synchronized {
            lock_reg,
            body: Box::new(refine_structured_region(*body)),
        },
    }
}

fn lift_monitor_block(stmts: Vec<SsaStmt>) -> StructuredRegion {
    let enter_pos = stmts
        .iter()
        .position(|s| matches!(s.kind, SsaStmtKind::Monitor { enter: true, .. }));
    let Some(start) = enter_pos else {
        return StructuredRegion::Block(stmts);
    };
    let lock_reg = match stmts[start].kind {
        SsaStmtKind::Monitor { reg, .. } => reg,
        _ => return StructuredRegion::Block(stmts),
    };
    let Some(rel_end) = stmts[start + 1..].iter().position(|s| {
        matches!(
            s.kind,
            SsaStmtKind::Monitor {
                enter: false,
                reg
            } if reg == lock_reg
        )
    }) else {
        return StructuredRegion::Block(stmts);
    };
    let end = start + 1 + rel_end;
    let mut seq = Vec::new();
    if start > 0 {
        seq.push(StructuredRegion::Block(stmts[..start].to_vec()));
    }
    seq.push(StructuredRegion::Synchronized {
        lock_reg,
        body: Box::new(StructuredRegion::Block(stmts[start + 1..end].to_vec())),
    });
    if end + 1 < stmts.len() {
        seq.push(lift_monitor_block(stmts[end + 1..].to_vec()));
    }
    if seq.len() == 1 {
        seq.remove(0)
    } else {
        StructuredRegion::Seq(seq)
    }
}

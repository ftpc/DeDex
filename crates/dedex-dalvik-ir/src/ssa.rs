//! SSA-based Dalvik IR (DIR) lifter.

use std::collections::{BTreeMap, HashMap};

use dedex_dex::{CodeItem, DexFile, EncodedMethod};
use serde::{Deserialize, Serialize};

use crate::cfg::ControlFlowGraph;
use crate::decoder::{parse_switch_targets, CmpOp, InsnKind, InvokeKind};

/// SSA value identifier.
pub type SsaId = u32;

/// SSA Dalvik IR method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsaMethod {
    pub blocks: Vec<SsaBlock>,
    pub var_count: u32,
}

/// SSA basic block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsaBlock {
    pub id: usize,
    pub start_offset: u32,
    pub stmts: Vec<SsaStmt>,
    pub succs: Vec<usize>,
}

/// SSA IR statement anchored to a DEX code-unit offset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsaStmt {
    pub offset: u32,
    pub kind: SsaStmtKind,
}

/// SSA statement variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SsaStmtKind {
    Assign {
        dst: SsaId,
        rhs: SsaRhs,
    },
    InvokeVoid {
        kind: InvokeKind,
        owner: String,
        name: String,
        args: Vec<SsaId>,
    },
    InvokeCustomVoid {
        call_site_idx: u32,
        args: Vec<SsaId>,
    },
    FieldPut {
        obj: Option<SsaId>,
        owner: String,
        name: String,
        ty: String,
        val: SsaId,
    },
    ArrayPut {
        arr: SsaId,
        idx: SsaId,
        val: SsaId,
    },
    CondBranch {
        cond: CmpOp,
        lhs: SsaId,
        rhs: Option<SsaId>,
        target_block: usize,
        fallthrough_block: usize,
    },
    Switch {
        expr: SsaId,
        cases: Vec<(i32, usize)>,
        default_block: Option<usize>,
    },
    Goto {
        target_block: usize,
    },
    Return(Option<SsaId>),
    Throw(SsaId),
    Monitor {
        reg: SsaId,
        enter: bool,
    },
    RawComment(String),
}

/// SSA right-hand-side expression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SsaRhs {
    Var(SsaId),
    IntConst(i64, bool),
    StrConst(String),
    ClassConst(String),
    NewInstance(String),
    NewArray {
        elem_ty: String,
        len: SsaId,
    },
    CheckCast {
        val: SsaId,
        ty: String,
    },
    InstanceOf {
        val: SsaId,
        ty: String,
    },
    ArrayLength(SsaId),
    ArrayGet {
        arr: SsaId,
        idx: SsaId,
    },
    FieldGet {
        obj: Option<SsaId>,
        owner: String,
        name: String,
        ty: String,
    },
    Invoke {
        kind: InvokeKind,
        owner: String,
        name: String,
        ret_ty: String,
        args: Vec<SsaId>,
    },
    InvokeCustom {
        call_site_idx: u32,
        args: Vec<SsaId>,
    },
    Binary {
        #[serde(skip_deserializing)]
        op: &'static str,
        lhs: SsaId,
        rhs: SsaId,
    },
    BinaryLit {
        #[serde(skip_deserializing)]
        op: &'static str,
        lhs: SsaId,
        lit: i32,
    },
    Unary {
        #[serde(skip_deserializing)]
        op: &'static str,
        src: SsaId,
    },
    CaughtException,
    Param {
        name: String,
        ty: String,
    },
    Phi(Vec<(usize, SsaId)>),
    FilledNewArray {
        ty: String,
        args: Vec<SsaId>,
    },
    MethodHandle(u32),
    MethodType(u32),
}

fn alloc_var(reg: u16, map: &mut HashMap<u16, SsaId>, next: &mut u32) -> SsaId {
    let id = *next;
    *next += 1;
    map.insert(reg, id);
    id
}

fn read_var(reg: u16, map: &mut HashMap<u16, SsaId>, next: &mut u32) -> SsaId {
    if let Some(&id) = map.get(&reg) {
        id
    } else {
        let id = *next;
        *next += 1;
        map.insert(reg, id);
        id
    }
}

/// Lifts a Dalvik `ControlFlowGraph` into SSA Dalvik IR.
pub fn lift_to_ssa(cfg: &ControlFlowGraph, dex: &DexFile<'_>) -> SsaMethod {
    lift_to_ssa_with_params(cfg, dex, None, None)
}

/// Lifts a Dalvik `ControlFlowGraph` into SSA Dalvik IR with parameter binding and Phi insertion.
pub fn lift_to_ssa_with_params(
    cfg: &ControlFlowGraph,
    dex: &DexFile<'_>,
    code_item: Option<&CodeItem>,
    method: Option<&EncodedMethod>,
) -> SsaMethod {
    let mut next_id: u32 = 0;
    let offset_to_block: HashMap<u32, usize> =
        cfg.blocks.iter().map(|b| (b.start_offset, b.id)).collect();
    let mut exit_maps: Vec<Option<HashMap<u16, SsaId>>> = vec![None; cfg.blocks.len()];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); cfg.blocks.len()];
    for b in &cfg.blocks {
        for &s in &b.succs {
            if s < preds.len() {
                preds[s].push(b.id);
            }
        }
        for &s in &b.exception_succs {
            if s < preds.len() {
                preds[s].push(b.id);
            }
        }
    }

    let mut ssa_blocks = Vec::with_capacity(cfg.blocks.len());

    for block in &cfg.blocks {
        let mut stmts = Vec::new();
        let mut reg_map: HashMap<u16, SsaId> = HashMap::new();
        let mut last_invoke_result: Option<SsaRhs> = None;

        if block.id == 0 {
            if let (Some(ci), Some(m)) = (code_item, method) {
                if let Ok(mref) = dex.method_ref(m.method_idx) {
                    let mut p_reg = ci.registers_size.saturating_sub(ci.ins_size);
                    if !m.access_flags.has(dedex_core::AccessFlags::STATIC) {
                        let d = alloc_var(p_reg, &mut reg_map, &mut next_id);
                        stmts.push(SsaStmt {
                            offset: block.start_offset,
                            kind: SsaStmtKind::Assign {
                                dst: d,
                                rhs: SsaRhs::Param {
                                    name: "this".to_string(),
                                    ty: mref.class_desc.clone(),
                                },
                            },
                        });
                        p_reg = p_reg.saturating_add(1);
                    }
                    for (i, p_ty) in mref.params.iter().enumerate() {
                        let d = alloc_var(p_reg, &mut reg_map, &mut next_id);
                        stmts.push(SsaStmt {
                            offset: block.start_offset,
                            kind: SsaStmtKind::Assign {
                                dst: d,
                                rhs: SsaRhs::Param {
                                    name: format!("p{i}"),
                                    ty: p_ty.clone(),
                                },
                            },
                        });
                        let width = if matches!(p_ty.as_str(), "J" | "D") {
                            2
                        } else {
                            1
                        };
                        p_reg = p_reg.saturating_add(width);
                    }
                }
            }
        } else {
            let ready_preds: Vec<(usize, &HashMap<u16, SsaId>)> = preds[block.id]
                .iter()
                .filter_map(|&pid| {
                    exit_maps
                        .get(pid)
                        .and_then(|m| m.as_ref())
                        .map(|m| (pid, m))
                })
                .collect();
            if ready_preds.len() == 1 {
                reg_map = ready_preds[0].1.clone();
            } else if ready_preds.len() > 1 {
                let mut all_regs: BTreeMap<u16, Vec<(usize, SsaId)>> = BTreeMap::new();
                for &(pid, pmap) in &ready_preds {
                    for (&r, &sid) in pmap {
                        all_regs.entry(r).or_default().push((pid, sid));
                    }
                }
                for (r, incoming) in all_regs {
                    if let Some(&(_, first)) = incoming.first() {
                        if incoming.iter().all(|&(_, id)| id == first) {
                            reg_map.insert(r, first);
                        } else {
                            let d = alloc_var(r, &mut reg_map, &mut next_id);
                            stmts.push(SsaStmt {
                                offset: block.start_offset,
                                kind: SsaStmtKind::Assign {
                                    dst: d,
                                    rhs: SsaRhs::Phi(incoming),
                                },
                            });
                        }
                    }
                }
            }
        }

        for (insn_idx, insn) in block.insns.iter().enumerate() {
            let off = insn.offset;
            match &insn.kind {
                InsnKind::Nop => {}
                InsnKind::Move { dst, src, .. } => {
                    let s = read_var(*src, &mut reg_map, &mut next_id);
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::Var(s),
                        },
                    });
                }
                InsnKind::MoveResult { dst, .. } => {
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    let rhs = last_invoke_result
                        .take()
                        .unwrap_or(SsaRhs::IntConst(0, false));
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign { dst: d, rhs },
                    });
                }
                InsnKind::MoveException { dst } => {
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::CaughtException,
                        },
                    });
                }
                InsnKind::ConstInt {
                    dst,
                    value,
                    is_wide,
                } => {
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::IntConst(*value, *is_wide),
                        },
                    });
                }
                InsnKind::ConstString { dst, string_idx } => {
                    let s = dex
                        .string(*string_idx)
                        .unwrap_or_else(|_| format!("str#{string_idx}"));
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::StrConst(s),
                        },
                    });
                }
                InsnKind::ConstClass { dst, type_idx } => {
                    let t = dex
                        .type_desc(*type_idx)
                        .unwrap_or_else(|_| format!("type#{type_idx}"));
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::ClassConst(t),
                        },
                    });
                }
                InsnKind::NewInstance { dst, type_idx } => {
                    let t = dex
                        .type_desc(*type_idx)
                        .unwrap_or_else(|_| "Ljava/lang/Object;".to_string());
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::NewInstance(t),
                        },
                    });
                }
                InsnKind::NewArray { dst, len, type_idx } => {
                    let t = dex
                        .type_desc(*type_idx)
                        .unwrap_or_else(|_| "[Ljava/lang/Object;".to_string());
                    let l = read_var(*len, &mut reg_map, &mut next_id);
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::NewArray { elem_ty: t, len: l },
                        },
                    });
                }
                InsnKind::CheckCast { reg, type_idx } => {
                    let t = dex
                        .type_desc(*type_idx)
                        .unwrap_or_else(|_| "Ljava/lang/Object;".to_string());
                    let v = read_var(*reg, &mut reg_map, &mut next_id);
                    let d = alloc_var(*reg, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::CheckCast { val: v, ty: t },
                        },
                    });
                }
                InsnKind::InstanceOf { dst, obj, type_idx } => {
                    let t = dex
                        .type_desc(*type_idx)
                        .unwrap_or_else(|_| "Ljava/lang/Object;".to_string());
                    let v = read_var(*obj, &mut reg_map, &mut next_id);
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::InstanceOf { val: v, ty: t },
                        },
                    });
                }
                InsnKind::ArrayLength { dst, arr } => {
                    let a = read_var(*arr, &mut reg_map, &mut next_id);
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::ArrayLength(a),
                        },
                    });
                }
                InsnKind::ArrayGet { dst, arr, idx } => {
                    let a = read_var(*arr, &mut reg_map, &mut next_id);
                    let i = read_var(*idx, &mut reg_map, &mut next_id);
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::ArrayGet { arr: a, idx: i },
                        },
                    });
                }
                InsnKind::ArrayPut { src, arr, idx } => {
                    let s = read_var(*src, &mut reg_map, &mut next_id);
                    let a = read_var(*arr, &mut reg_map, &mut next_id);
                    let i = read_var(*idx, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::ArrayPut {
                            arr: a,
                            idx: i,
                            val: s,
                        },
                    });
                }
                InsnKind::InstanceGet {
                    dst,
                    obj,
                    field_idx,
                } => {
                    let o = read_var(*obj, &mut reg_map, &mut next_id);
                    let (owner, name, ty) = resolve_field(dex, *field_idx);
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::FieldGet {
                                obj: Some(o),
                                owner,
                                name,
                                ty,
                            },
                        },
                    });
                }
                InsnKind::StaticGet { dst, field_idx } => {
                    let (owner, name, ty) = resolve_field(dex, *field_idx);
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::FieldGet {
                                obj: None,
                                owner,
                                name,
                                ty,
                            },
                        },
                    });
                }
                InsnKind::InstancePut {
                    src,
                    obj,
                    field_idx,
                } => {
                    let s = read_var(*src, &mut reg_map, &mut next_id);
                    let o = read_var(*obj, &mut reg_map, &mut next_id);
                    let (owner, name, ty) = resolve_field(dex, *field_idx);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::FieldPut {
                            obj: Some(o),
                            owner,
                            name,
                            ty,
                            val: s,
                        },
                    });
                }
                InsnKind::StaticPut { src, field_idx } => {
                    let s = read_var(*src, &mut reg_map, &mut next_id);
                    let (owner, name, ty) = resolve_field(dex, *field_idx);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::FieldPut {
                            obj: None,
                            owner,
                            name,
                            ty,
                            val: s,
                        },
                    });
                }
                InsnKind::Invoke {
                    kind,
                    method_idx,
                    args,
                } => {
                    let arg_vars: Vec<SsaId> = args
                        .iter()
                        .map(|&r| read_var(r, &mut reg_map, &mut next_id))
                        .collect();
                    let (owner, name, ret_ty) = match dex.method_ref(*method_idx) {
                        Ok(m) => (m.class_desc, m.name, m.return_type),
                        Err(_) => (
                            "Ljava/lang/Object;".to_string(),
                            format!("method_{method_idx}"),
                            "V".to_string(),
                        ),
                    };
                    if ret_ty == "V" {
                        last_invoke_result = None;
                        stmts.push(SsaStmt {
                            offset: off,
                            kind: SsaStmtKind::InvokeVoid {
                                kind: *kind,
                                owner,
                                name,
                                args: arg_vars,
                            },
                        });
                    } else {
                        last_invoke_result = Some(SsaRhs::Invoke {
                            kind: *kind,
                            owner,
                            name,
                            ret_ty,
                            args: arg_vars,
                        });
                    }
                }
                InsnKind::InvokeCustom {
                    call_site_idx,
                    args,
                } => {
                    let arg_vars: Vec<SsaId> = args
                        .iter()
                        .map(|&r| read_var(r, &mut reg_map, &mut next_id))
                        .collect();
                    let next_is_move_result = insn_idx
                        .checked_add(1)
                        .and_then(|ni| block.insns.get(ni))
                        .is_some_and(|ni| matches!(ni.kind, InsnKind::MoveResult { .. }));
                    if next_is_move_result {
                        last_invoke_result = Some(SsaRhs::InvokeCustom {
                            call_site_idx: *call_site_idx,
                            args: arg_vars,
                        });
                    } else {
                        stmts.push(SsaStmt {
                            offset: off,
                            kind: SsaStmtKind::InvokeCustomVoid {
                                call_site_idx: *call_site_idx,
                                args: arg_vars,
                            },
                        });
                    }
                }
                InsnKind::Binary { op, dst, lhs, rhs } => {
                    let l = read_var(*lhs, &mut reg_map, &mut next_id);
                    let r = read_var(*rhs, &mut reg_map, &mut next_id);
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::Binary { op, lhs: l, rhs: r },
                        },
                    });
                }
                InsnKind::BinaryLit { op, dst, lhs, lit } => {
                    let l = read_var(*lhs, &mut reg_map, &mut next_id);
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::BinaryLit {
                                op,
                                lhs: l,
                                lit: *lit,
                            },
                        },
                    });
                }
                InsnKind::Unary { op, dst, src } => {
                    let s = read_var(*src, &mut reg_map, &mut next_id);
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::Unary { op, src: s },
                        },
                    });
                }
                InsnKind::ReturnVoid => {
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Return(None),
                    });
                }
                InsnKind::Return { reg, .. } => {
                    let r = read_var(*reg, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Return(Some(r)),
                    });
                }
                InsnKind::Throw { reg } => {
                    let r = read_var(*reg, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Throw(r),
                    });
                }
                InsnKind::Monitor { reg, enter } => {
                    let r = read_var(*reg, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Monitor {
                            reg: r,
                            enter: *enter,
                        },
                    });
                }
                InsnKind::Goto { .. } => {
                    if let Some(&target_block) = block.succs.first() {
                        stmts.push(SsaStmt {
                            offset: off,
                            kind: SsaStmtKind::Goto { target_block },
                        });
                    }
                }
                InsnKind::IfCmp { cond, a, b, .. } => {
                    let lhs = read_var(*a, &mut reg_map, &mut next_id);
                    let rhs = b.map(|rb| read_var(rb, &mut reg_map, &mut next_id));
                    let fallthrough_block = block.succs.first().copied().unwrap_or(block.id);
                    let target_block = block.succs.get(1).copied().unwrap_or(fallthrough_block);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::CondBranch {
                            cond: *cond,
                            lhs,
                            rhs,
                            target_block,
                            fallthrough_block,
                        },
                    });
                }
                InsnKind::FilledNewArray { type_idx, args } => {
                    let ty = dex
                        .type_desc(*type_idx)
                        .unwrap_or_else(|_| format!("type#{type_idx}"));
                    let arg_ids: Vec<SsaId> = args
                        .iter()
                        .map(|r| read_var(*r, &mut reg_map, &mut next_id))
                        .collect();
                    last_invoke_result = Some(SsaRhs::FilledNewArray { ty, args: arg_ids });
                }
                InsnKind::FillArrayData { reg, .. } => {
                    let r = read_var(*reg, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::RawComment(format!("fill-array-data v{r}")),
                    });
                }
                InsnKind::ConstMethodHandle { dst, handle_idx } => {
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::MethodHandle(*handle_idx),
                        },
                    });
                }
                InsnKind::ConstMethodType { dst, proto_idx } => {
                    let d = alloc_var(*dst, &mut reg_map, &mut next_id);
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Assign {
                            dst: d,
                            rhs: SsaRhs::MethodType(*proto_idx),
                        },
                    });
                }
                InsnKind::Switch {
                    reg,
                    payload_off,
                    sparse,
                } => {
                    let expr = read_var(*reg, &mut reg_map, &mut next_id);
                    let mut cases = Vec::new();
                    if let Some(ci) = code_item {
                        for (key, tgt_pc) in
                            parse_switch_targets(&ci.insns, off, *payload_off, *sparse)
                        {
                            if let Some(&bid) = offset_to_block.get(&tgt_pc) {
                                cases.push((key, bid));
                            }
                        }
                    }
                    let default_block = block.succs.first().copied();
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::Switch {
                            expr,
                            cases,
                            default_block,
                        },
                    });
                }
                InsnKind::Unknown { .. } => {
                    stmts.push(SsaStmt {
                        offset: off,
                        kind: SsaStmtKind::RawComment(format!("{} @ {off:#x}", insn.mnemonic)),
                    });
                }
            }
        }
        exit_maps[block.id] = Some(reg_map);
        ssa_blocks.push(SsaBlock {
            id: block.id,
            start_offset: block.start_offset,
            stmts,
            succs: block.succs.clone(),
        });
    }

    SsaMethod {
        blocks: ssa_blocks,
        var_count: next_id,
    }
}

fn resolve_field(dex: &DexFile<'_>, field_idx: u32) -> (String, String, String) {
    match dex.field_ref(field_idx) {
        Ok(f) => (f.class_desc, f.name, f.type_desc),
        Err(_) => (
            "Ljava/lang/Object;".to_string(),
            format!("field_{field_idx}"),
            "Ljava/lang/Object;".to_string(),
        ),
    }
}

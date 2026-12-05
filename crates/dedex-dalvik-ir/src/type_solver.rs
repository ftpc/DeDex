//! Constraint-based SSA type inference using embedded Android API stubs.

use std::collections::HashMap;

use dedex_core::{AndroidApiStubs, Assumption, AssumptionKind, TypeDescriptor};

use crate::ssa::{SsaId, SsaMethod, SsaRhs, SsaStmtKind};

/// Result of SSA type solving.
#[derive(Debug, Clone, Default)]
pub struct TypeSolveResult {
    /// Inferred Dalvik type descriptor per SSA variable ID.
    pub types: HashMap<SsaId, String>,
    /// Unproven or conflicting type assumptions.
    pub assumptions: Vec<Assumption>,
    /// True if an unresolvable type cycle/conflict occurred (triggers Tier 3 fallback).
    pub has_conflict: bool,
}

/// Solves types for an `SsaMethod` using forward constraint propagation.
pub fn solve_types(ssa: &SsaMethod) -> TypeSolveResult {
    let mut res = TypeSolveResult::default();
    let stubs = AndroidApiStubs;

    for _pass in 0..4 {
        let mut changed = false;
        for block in &ssa.blocks {
            for stmt in &block.stmts {
                if let SsaStmtKind::Assign { dst, rhs } = &stmt.kind {
                    let inferred = match rhs {
                        SsaRhs::Var(src) => res.types.get(src).cloned(),
                        SsaRhs::IntConst(0, false) => None,
                        SsaRhs::IntConst(1, false) => None,
                        SsaRhs::IntConst(_, true) => Some("J".to_string()),
                        SsaRhs::IntConst(_, false) => Some("I".to_string()),
                        SsaRhs::StrConst(_) => Some("Ljava/lang/String;".to_string()),
                        SsaRhs::ClassConst(_) => Some("Ljava/lang/Class;".to_string()),
                        SsaRhs::NewInstance(ty) | SsaRhs::CheckCast { ty, .. } => Some(ty.clone()),
                        SsaRhs::NewArray { elem_ty, .. } => Some(if elem_ty.starts_with('[') {
                            elem_ty.clone()
                        } else {
                            format!("[{elem_ty}")
                        }),
                        SsaRhs::FilledNewArray { ty, .. } => Some(ty.clone()),
                        SsaRhs::Param { ty, .. } => Some(ty.clone()),
                        SsaRhs::Phi(incoming) => {
                            let mut unified: Option<String> = None;
                            for (_, id) in incoming {
                                if let Some(t) = res.types.get(id) {
                                    unified = Some(match unified {
                                        None => t.clone(),
                                        Some(cur) if cur == *t => cur,
                                        Some(cur) if stubs.is_subtype_of(t, &cur) => cur,
                                        Some(cur) if stubs.is_subtype_of(&cur, t) => t.clone(),
                                        Some(_) => "Ljava/lang/Object;".to_string(),
                                    });
                                }
                            }
                            unified
                        }
                        SsaRhs::ArrayGet { arr, .. } => res
                            .types
                            .get(arr)
                            .and_then(|t| t.strip_prefix('['))
                            .map(str::to_string),
                        SsaRhs::Unary { op, src } => match *op {
                            "(long)" => Some("J".to_string()),
                            "(float)" => Some("F".to_string()),
                            "(double)" => Some("D".to_string()),
                            "(int)" => Some("I".to_string()),
                            "(byte)" => Some("B".to_string()),
                            "(char)" => Some("C".to_string()),
                            "(short)" => Some("S".to_string()),
                            _ => res.types.get(src).cloned(),
                        },
                        SsaRhs::MethodHandle(_) => {
                            Some("Ljava/lang/invoke/MethodHandle;".to_string())
                        }
                        SsaRhs::MethodType(_) => Some("Ljava/lang/invoke/MethodType;".to_string()),
                        SsaRhs::InstanceOf { .. } => Some("Z".to_string()),
                        SsaRhs::ArrayLength(_) => Some("I".to_string()),
                        SsaRhs::FieldGet { ty, .. } => Some(ty.clone()),
                        SsaRhs::Invoke { ret_ty, .. } => Some(ret_ty.clone()),
                        SsaRhs::CaughtException => Some("Ljava/lang/Throwable;".to_string()),
                        SsaRhs::Binary { op, lhs, .. } => {
                            if op.starts_with("cmp") {
                                Some("I".to_string())
                            } else {
                                res.types
                                    .get(lhs)
                                    .cloned()
                                    .or_else(|| Some("I".to_string()))
                            }
                        }
                        SsaRhs::BinaryLit { lhs, .. } => res
                            .types
                            .get(lhs)
                            .cloned()
                            .or_else(|| Some("I".to_string())),
                        _ => None,
                    };

                    if let Some(ty) = inferred {
                        if let Some(existing) = res.types.get(dst).cloned() {
                            if matches!(rhs, SsaRhs::Phi(_))
                                && existing != ty
                                && ty == "Ljava/lang/Object;"
                            {
                                res.types.insert(*dst, ty);
                                changed = true;
                            } else if existing != ty
                                && !stubs.is_subtype_of(&ty, &existing)
                                && !stubs.is_subtype_of(&existing, &ty)
                            {
                                // Only flag conflict between incompatible primitive/reference kinds
                                let ex_ref = TypeDescriptor::parse(&existing)
                                    .is_some_and(|t| t.is_reference());
                                let new_ref =
                                    TypeDescriptor::parse(&ty).is_some_and(|t| t.is_reference());
                                if ex_ref != new_ref {
                                    res.has_conflict = true;
                                    res.assumptions.push(Assumption {
                                        kind: AssumptionKind::UnprovenType,
                                        message: format!(
                                            "type conflict on v{dst}: {existing} vs {ty}"
                                        ),
                                        offset: Some(stmt.offset as u64),
                                    });
                                }
                            }
                        } else {
                            res.types.insert(*dst, ty);
                            changed = true;
                        }
                    }
                }
                // Backward / use-site constraints
                match &stmt.kind {
                    SsaStmtKind::InvokeVoid {
                        kind, owner, args, ..
                    }
                    | SsaStmtKind::Assign {
                        rhs:
                            SsaRhs::Invoke {
                                kind, owner, args, ..
                            },
                        ..
                    } => {
                        if !matches!(
                            kind,
                            crate::decoder::InvokeKind::Static
                                | crate::decoder::InvokeKind::Polymorphic
                        ) {
                            if let Some(&recv) = args.first() {
                                if let std::collections::hash_map::Entry::Vacant(e) =
                                    res.types.entry(recv)
                                {
                                    e.insert(owner.clone());
                                    changed = true;
                                }
                            }
                        }
                    }
                    SsaStmtKind::FieldPut {
                        obj,
                        owner,
                        ty,
                        val,
                        ..
                    } => {
                        if let Some(o) = obj {
                            if let std::collections::hash_map::Entry::Vacant(e) =
                                res.types.entry(*o)
                            {
                                e.insert(owner.clone());
                                changed = true;
                            }
                        }
                        if let std::collections::hash_map::Entry::Vacant(e) = res.types.entry(*val)
                        {
                            e.insert(ty.clone());
                            changed = true;
                        }
                    }
                    _ => {}
                }
            }
        }
        if !changed {
            break;
        }
    }

    res
}

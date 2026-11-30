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
                        SsaRhs::IntConst(0, false) => Some("I".to_string()),
                        SsaRhs::IntConst(_, true) => Some("J".to_string()),
                        SsaRhs::IntConst(_, false) => Some("I".to_string()),
                        SsaRhs::StrConst(_) => Some("Ljava/lang/String;".to_string()),
                        SsaRhs::ClassConst(_) => Some("Ljava/lang/Class;".to_string()),
                        SsaRhs::NewInstance(ty) | SsaRhs::CheckCast { ty, .. } => Some(ty.clone()),
                        SsaRhs::NewArray { elem_ty, .. } => Some(elem_ty.clone()),
                        SsaRhs::InstanceOf { .. } => Some("Z".to_string()),
                        SsaRhs::ArrayLength(_) => Some("I".to_string()),
                        SsaRhs::FieldGet { ty, .. } => Some(ty.clone()),
                        SsaRhs::Invoke { ret_ty, .. } => Some(ret_ty.clone()),
                        SsaRhs::CaughtException => Some("Ljava/lang/Throwable;".to_string()),
                        SsaRhs::Binary { lhs, .. } | SsaRhs::BinaryLit { lhs, .. } => res
                            .types
                            .get(lhs)
                            .cloned()
                            .or_else(|| Some("I".to_string())),
                        _ => None,
                    };

                    if let Some(ty) = inferred {
                        if let Some(existing) = res.types.get(dst) {
                            if existing != &ty
                                && !stubs.is_subtype_of(&ty, existing)
                                && !stubs.is_subtype_of(existing, &ty)
                            {
                                // Only flag conflict between incompatible primitive/reference kinds
                                let ex_ref = TypeDescriptor::parse(existing)
                                    .is_some_and(|t| t.is_reference());
                                let new_ref =
                                    TypeDescriptor::parse(&ty).is_some_and(|t| t.is_reference());
                                if ex_ref != new_ref {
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
            }
        }
        if !changed {
            break;
        }
    }

    res
}

//! Dalvik SSA IR and 5-Tier Never-Fail Cascade decompiler.
#![forbid(unsafe_code)]

pub mod cascade;
pub mod cfg;
pub mod decoder;
pub mod java_emit;
pub mod kotlin_sugar;
pub mod recompilable;
pub mod smali_emit;
pub mod ssa;
pub mod structurer;
pub mod type_solver;

pub use cascade::{decompile_class, decompile_method, DecompiledClass, DecompiledMethod};
pub use cfg::{BasicBlock, ControlFlowGraph};
pub use decoder::{decode_instructions, CmpOp, DecodedInsn, InsnKind, InvokeKind};
pub use java_emit::{emit_java_from_ssa_full, resolve_android_resources};
pub use kotlin_sugar::{detect_class_sugar, SugarPattern};
pub use recompilable::emit_recompilable_java_unit;
pub use ssa::{
    lift_to_ssa, lift_to_ssa_with_params, SsaBlock, SsaId, SsaMethod, SsaRhs, SsaStmt, SsaStmtKind,
};
pub use structurer::{structure_ssa_regions, StructuredRegion};
pub use type_solver::{solve_types, TypeSolveResult};

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use dedex_core::BudgetConfig;

    #[test]
    fn test_decode_const_and_return() {
        // const/4 v0, 5 (0x5012), return v0 (0x000f)
        let insns = [0x5012u16, 0x000fu16];
        let decoded = decode_instructions(&insns, 100);
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].mnemonic, "const/4");
        assert_eq!(decoded[1].mnemonic, "return");

        let cfg = ControlFlowGraph::build(&decoded, &[], &BudgetConfig::default()).expect("cfg");
        assert_eq!(cfg.blocks.len(), 1);
        assert!(cfg.to_dot("testMethod").contains("digraph"));
    }

    #[test]
    fn test_decode_unknown_opcode_never_panics() {
        let insns = [0x003eu16, 0x000eu16];
        let decoded = decode_instructions(&insns, 100);
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].mnemonic, "unknown");
        assert_eq!(decoded[1].mnemonic, "return-void");
    }

    #[test]
    fn test_dream_structurer_do_while_backedge() {
        let ssa = SsaMethod {
            blocks: vec![SsaBlock {
                id: 0,
                start_offset: 0,
                stmts: vec![SsaStmt {
                    offset: 0,
                    kind: SsaStmtKind::CondBranch {
                        cond: CmpOp::Lt,
                        lhs: 0,
                        rhs: Some(1),
                        target_block: 0,
                        fallthrough_block: 0,
                    },
                }],
                succs: vec![0],
            }],
            var_count: 2,
        };
        let region = structure_ssa_regions(&ssa, &[]);
        assert!(matches!(region, StructuredRegion::Seq(_)));
    }

    #[test]
    fn test_type_solver_backward_constraint_and_phi() {
        let ssa = SsaMethod {
            blocks: vec![SsaBlock {
                id: 0,
                start_offset: 0,
                stmts: vec![
                    SsaStmt {
                        offset: 0,
                        kind: SsaStmtKind::InvokeVoid {
                            kind: InvokeKind::Virtual,
                            owner: "Ljava/lang/StringBuilder;".to_string(),
                            name: "append".to_string(),
                            args: vec![0],
                        },
                    },
                    SsaStmt {
                        offset: 3,
                        kind: SsaStmtKind::Assign {
                            dst: 1,
                            rhs: SsaRhs::Phi(vec![(0, 0)]),
                        },
                    },
                ],
                succs: Vec::new(),
            }],
            var_count: 2,
        };
        let res = solve_types(&ssa);
        assert_eq!(
            res.types.get(&0).map(String::as_str),
            Some("Ljava/lang/StringBuilder;")
        );
        assert_eq!(
            res.types.get(&1).map(String::as_str),
            Some("Ljava/lang/StringBuilder;")
        );
    }

    #[test]
    fn test_try_catch_populates_catch_body() {
        let ssa = SsaMethod {
            blocks: vec![
                SsaBlock {
                    id: 0,
                    start_offset: 0,
                    stmts: vec![SsaStmt {
                        offset: 0,
                        kind: SsaStmtKind::Return(None),
                    }],
                    succs: Vec::new(),
                },
                SsaBlock {
                    id: 1,
                    start_offset: 4,
                    stmts: vec![
                        SsaStmt {
                            offset: 4,
                            kind: SsaStmtKind::Assign {
                                dst: 0,
                                rhs: SsaRhs::CaughtException,
                            },
                        },
                        SsaStmt {
                            offset: 5,
                            kind: SsaStmtKind::Return(None),
                        },
                    ],
                    succs: Vec::new(),
                },
            ],
            var_count: 1,
        };
        let tries = [dedex_dex::TryItem {
            start_addr: 0,
            insn_count: 4,
            handler_off: 0,
        }];
        let region = structure_ssa_regions(&ssa, &tries);
        let catch_len = match region {
            StructuredRegion::Seq(items) if items.len() == 1 => match &items[0] {
                StructuredRegion::TryCatch { catch_blocks, .. } => match &catch_blocks[0].1 {
                    StructuredRegion::Block(catch_stmts) => Some(catch_stmts.len()),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        };
        assert_eq!(catch_len, Some(2));
    }

    #[test]
    fn test_switch_structurer_and_java_emit() {
        let ssa = SsaMethod {
            blocks: vec![
                SsaBlock {
                    id: 0,
                    start_offset: 0,
                    stmts: vec![SsaStmt {
                        offset: 0,
                        kind: SsaStmtKind::Switch {
                            expr: 0,
                            cases: vec![(1, 1), (2, 2)],
                            default_block: Some(3),
                        },
                    }],
                    succs: vec![3, 1, 2],
                },
                SsaBlock {
                    id: 1,
                    start_offset: 3,
                    stmts: vec![SsaStmt {
                        offset: 3,
                        kind: SsaStmtKind::Return(None),
                    }],
                    succs: Vec::new(),
                },
                SsaBlock {
                    id: 2,
                    start_offset: 4,
                    stmts: vec![SsaStmt {
                        offset: 4,
                        kind: SsaStmtKind::Return(None),
                    }],
                    succs: Vec::new(),
                },
                SsaBlock {
                    id: 3,
                    start_offset: 5,
                    stmts: vec![SsaStmt {
                        offset: 5,
                        kind: SsaStmtKind::Return(None),
                    }],
                    succs: Vec::new(),
                },
            ],
            var_count: 1,
        };
        let java = crate::java_emit::emit_java_from_ssa(
            "void testSwitch(int p0)",
            &ssa,
            &Default::default(),
            dedex_core::Tier::Tier1Structured,
        );
        assert!(java.contains("switch (v0)"));
        assert!(java.contains("case 1:"));
        assert!(java.contains("case 2:"));
        assert!(java.contains("default:"));
    }

    #[test]
    fn test_resolve_android_resources_and_synchronized() {
        let mut res_map = std::collections::HashMap::new();
        res_map.insert(0x7f08_0042, "R.id.login_btn".to_string());
        let src = "setContentView(2131230786); // 0x7f080042\nString s = \"2131230786\";\nfindViewById(0x7f080042);";
        let resolved = resolve_android_resources(src, &res_map);
        assert!(resolved.contains("setContentView(R.id.login_btn);"));
        assert!(resolved.contains("findViewById(R.id.login_btn);"));
        assert!(resolved.contains("\"2131230786\""));

        let ssa = SsaMethod {
            blocks: vec![SsaBlock {
                id: 0,
                start_offset: 0,
                stmts: vec![
                    SsaStmt {
                        offset: 0,
                        kind: SsaStmtKind::Monitor {
                            reg: 1,
                            enter: true,
                        },
                    },
                    SsaStmt {
                        offset: 2,
                        kind: SsaStmtKind::Return(None),
                    },
                    SsaStmt {
                        offset: 4,
                        kind: SsaStmtKind::Monitor {
                            reg: 1,
                            enter: false,
                        },
                    },
                ],
                succs: Vec::new(),
            }],
            var_count: 2,
        };
        let java = emit_java_from_ssa_full(
            "void syncTest()",
            &ssa,
            &[],
            &[],
            None,
            &std::collections::HashMap::new(),
            dedex_core::Tier::Tier1Structured,
        );
        assert!(java.contains("synchronized ("));
    }
}

//! Differential behavioral reverification (Original Bytecode vs. Lifted SSA IR + optional compiler round-trip).

use std::collections::HashMap;
use std::process::Command;

use dedex_core::{DedexError, Result, VerificationStatus};
use dedex_dalvik_ir::{CmpOp, DecodedInsn, SsaId, SsaMethod, SsaRhs, SsaStmtKind};
use serde::{Deserialize, Serialize};

use crate::emu::{eval_binop, DalvikMicroEmulator, EmuValue};

/// Concrete behavioral mismatch between original bytecode and lifted IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Divergence {
    pub input_seed: i64,
    pub original_result: String,
    pub lifted_result: String,
    pub offset: Option<u32>,
}

/// Per-method reverification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodReverifyResult {
    pub method_name: String,
    pub status: VerificationStatus,
    pub tests_run: usize,
    pub divergences: Vec<Divergence>,
}

/// Aggregate reverification report across a class or package.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ReverificationReport {
    pub total_methods: usize,
    pub verified_methods: usize,
    pub diverged_methods: usize,
    pub equivalence_rate: f64,
    pub compiler_available: bool,
    pub recompiled_ok: Option<bool>,
    pub compiler_diagnostics: Option<String>,
    pub results: Vec<MethodReverifyResult>,
}

/// Zero-capability interpreter for lifted `SsaMethod` IR.
#[derive(Debug, Clone)]
pub struct SsaInterpreter {
    pub max_steps: usize,
}

impl Default for SsaInterpreter {
    fn default() -> Self {
        Self { max_steps: 10_000 }
    }
}

impl SsaInterpreter {
    /// Executes an `SsaMethod` with initial SSA variable bindings.
    pub fn execute(
        &self,
        ssa: &SsaMethod,
        initial_vars: &[(SsaId, EmuValue)],
    ) -> Result<(Option<EmuValue>, bool)> {
        if ssa.blocks.is_empty() {
            return Ok((None, false));
        }
        let mut env: HashMap<SsaId, EmuValue> = HashMap::new();
        for (id, val) in initial_vars {
            env.insert(*id, val.clone());
        }

        let mut block_idx = 0usize;
        let mut steps = 0usize;

        while let Some(block) = ssa.blocks.get(block_idx) {
            let mut jumped = false;
            for stmt in &block.stmts {
                if steps >= self.max_steps {
                    return Err(DedexError::BudgetExhausted {
                        context: "SsaInterpreter".to_string(),
                        detail: format!("step limit {} reached", self.max_steps),
                    });
                }
                steps += 1;

                match &stmt.kind {
                    SsaStmtKind::Assign { dst, rhs } => {
                        let Some(val) = eval_rhs(&env, *dst, rhs) else {
                            return Ok((None, true));
                        };
                        env.insert(*dst, val);
                    }
                    SsaStmtKind::Return(Some(id)) => {
                        return Ok((Some(env.get(id).cloned().unwrap_or(EmuValue::Null)), false));
                    }
                    SsaStmtKind::Return(None) => return Ok((None, false)),
                    SsaStmtKind::Goto { target_block } => {
                        block_idx = *target_block;
                        jumped = true;
                        break;
                    }
                    SsaStmtKind::CondBranch {
                        cond,
                        lhs,
                        rhs,
                        target_block,
                        fallthrough_block,
                    } => {
                        let va = as_int(env.get(lhs));
                        let vb = rhs
                            .and_then(|r| env.get(&r))
                            .map(|v| as_int(Some(v)))
                            .unwrap_or(0);
                        let taken = match cond {
                            CmpOp::Eq => va == vb,
                            CmpOp::Ne => va != vb,
                            CmpOp::Lt => va < vb,
                            CmpOp::Ge => va >= vb,
                            CmpOp::Gt => va > vb,
                            CmpOp::Le => va <= vb,
                        };
                        block_idx = if taken {
                            *target_block
                        } else {
                            *fallthrough_block
                        };
                        jumped = true;
                        break;
                    }
                    SsaStmtKind::InvokeVoid { .. }
                    | SsaStmtKind::InvokeCustomVoid { .. }
                    | SsaStmtKind::FieldPut { .. }
                    | SsaStmtKind::ArrayPut { .. }
                    | SsaStmtKind::Switch { .. }
                    | SsaStmtKind::Throw(_) => return Ok((None, true)),
                    SsaStmtKind::Monitor { .. } | SsaStmtKind::RawComment(_) => {}
                }
            }
            if !jumped {
                if let Some(&next) = block.succs.first() {
                    block_idx = next;
                } else {
                    break;
                }
            }
        }
        Ok((None, false))
    }
}

/// Runs differential behavioral reverification between original Dalvik bytecode and lifted SSA IR.
pub fn reverify_method_equivalence(
    method_name: &str,
    insns: &[DecodedInsn],
    ssa: &SsaMethod,
) -> MethodReverifyResult {
    let emu = DalvikMicroEmulator::default();
    let interp = SsaInterpreter::default();
    let seeds = [0i64, 1, -1, 42, i32::MAX as i64, i64::MAX];
    let mut divergences = Vec::new();
    let mut tests_run = 0usize;
    let mut any_unsupported = false;

    for &seed in &seeds {
        tests_run += 1;
        let orig = emu.execute(insns, &[(0, EmuValue::Int(seed))]);
        let lifted = interp.execute(ssa, &[(0, EmuValue::Int(seed))]);

        match (orig, lifted) {
            (Ok(o), Ok((l, l_unsupported))) => {
                if o.hit_unsupported || l_unsupported {
                    any_unsupported = true;
                }
                if o.return_value != l {
                    divergences.push(Divergence {
                        input_seed: seed,
                        original_result: format!("{:?}", o.return_value),
                        lifted_result: format!("{:?}", l),
                        offset: None,
                    });
                }
            }
            (Err(e1), Err(e2)) => {
                let _ = (e1, e2); // both hit budget deterministically
            }
            (r1, r2) => {
                divergences.push(Divergence {
                    input_seed: seed,
                    original_result: format!("{r1:?}"),
                    lifted_result: format!("{r2:?}"),
                    offset: None,
                });
            }
        }
    }

    let status = if divergences.is_empty() && !any_unsupported {
        VerificationStatus::Verified
    } else {
        VerificationStatus::Partial
    };

    MethodReverifyResult {
        method_name: method_name.to_string(),
        status,
        tests_run,
        divergences,
    }
}

/// Optionally invokes `javac` on emitted Java source to verify recompilability.
pub fn check_javac_recompilable(
    java_filename: &str,
    java_source: &str,
) -> (bool, Option<bool>, Option<String>) {
    let Ok(ver) = Command::new("javac").arg("-version").output() else {
        return (false, None, None);
    };
    if !ver.status.success() {
        return (false, None, None);
    }

    let tmp_dir = std::env::temp_dir().join("dedex_reverify");
    let _ = std::fs::create_dir_all(&tmp_dir);
    let src_path = tmp_dir.join(java_filename);
    if std::fs::write(&src_path, java_source).is_err() {
        return (
            true,
            Some(false),
            Some("failed to write temp java file".to_string()),
        );
    }

    match Command::new("javac").arg(&src_path).output() {
        Ok(out) => {
            let ok = out.status.success();
            let diag = if ok {
                None
            } else {
                Some(String::from_utf8_lossy(&out.stderr).into_owned())
            };
            (true, Some(ok), diag)
        }
        Err(e) => (true, Some(false), Some(e.to_string())),
    }
}

fn eval_rhs(env: &HashMap<SsaId, EmuValue>, dst: SsaId, rhs: &SsaRhs) -> Option<EmuValue> {
    match rhs {
        SsaRhs::Var(id) => Some(env.get(id).cloned().unwrap_or(EmuValue::Int(0))),
        SsaRhs::IntConst(v, _) => Some(EmuValue::Int(*v)),
        SsaRhs::StrConst(s) => Some(EmuValue::Str(s.clone())),
        SsaRhs::Binary { op, lhs, rhs } => {
            let l = as_int(env.get(lhs));
            let r = as_int(env.get(rhs));
            Some(EmuValue::Int(eval_binop(op, l, r)))
        }
        SsaRhs::BinaryLit { op, lhs, lit } => {
            let l = as_int(env.get(lhs));
            let res = if *op == "rsub" {
                (*lit as i64).wrapping_sub(l)
            } else {
                eval_binop(op, l, *lit as i64)
            };
            Some(EmuValue::Int(res))
        }
        SsaRhs::Unary { op, src } => {
            let v = as_int(env.get(src));
            let res = match *op {
                "-" => v.wrapping_neg(),
                "~" => !v,
                "(int)" => (v as i32) as i64,
                "(byte)" => (v as i8) as i64,
                "(char)" => (v as u16) as i64,
                "(short)" => (v as i16) as i64,
                _ => v,
            };
            Some(EmuValue::Int(res))
        }
        SsaRhs::Param { .. } => Some(env.get(&dst).cloned().unwrap_or(EmuValue::Int(0))),
        _ => None,
    }
}

fn as_int(val: Option<&EmuValue>) -> i64 {
    match val {
        Some(EmuValue::Int(i)) => *i,
        _ => 0,
    }
}

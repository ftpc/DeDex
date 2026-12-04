//! Zero-capability sandboxed Dalvik micro-emulator (no syscalls, no FS, no net).

use std::collections::HashMap;

use dedex_core::{DedexError, Result};
use dedex_dalvik_ir::{CmpOp, DecodedInsn, InsnKind};
use dedex_dex::DexFile;
use serde::{Deserialize, Serialize};

/// Sandboxed register value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EmuValue {
    Int(i64),
    Str(String),
    Null,
}

/// Execution result from the sandboxed micro-emulator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmuOutcome {
    pub return_value: Option<EmuValue>,
    pub steps_executed: usize,
    pub unfolded_strings: Vec<String>,
    #[serde(default)]
    pub hit_unsupported: bool,
}

/// Zero-capability Dalvik micro-emulator with deterministic fuel/step limit.
#[derive(Debug, Clone)]
pub struct DalvikMicroEmulator {
    pub max_steps: usize,
    pub max_registers: usize,
}

impl Default for DalvikMicroEmulator {
    fn default() -> Self {
        Self {
            max_steps: 10_000,
            max_registers: 256,
        }
    }
}

impl DalvikMicroEmulator {
    /// Executes a decoded Dalvik instruction slice with initial register values.
    pub fn execute(
        &self,
        insns: &[DecodedInsn],
        initial_regs: &[(u16, EmuValue)],
    ) -> Result<EmuOutcome> {
        self.execute_with_dex(insns, initial_regs, None)
    }

    /// Executes a decoded Dalvik instruction slice with optional `DexFile` string resolution.
    pub fn execute_with_dex(
        &self,
        insns: &[DecodedInsn],
        initial_regs: &[(u16, EmuValue)],
        dex: Option<&DexFile<'_>>,
    ) -> Result<EmuOutcome> {
        let mut regs: HashMap<u16, EmuValue> = HashMap::new();
        for (r, v) in initial_regs {
            regs.insert(*r, v.clone());
        }

        let offset_to_idx: HashMap<u32, usize> = insns
            .iter()
            .enumerate()
            .map(|(i, insn)| (insn.offset, i))
            .collect();

        let mut pc_idx: usize = 0;
        let mut steps: usize = 0;
        let mut unfolded_strings = Vec::new();

        while pc_idx < insns.len() {
            if steps >= self.max_steps {
                return Err(DedexError::BudgetExhausted {
                    context: "DalvikMicroEmulator".to_string(),
                    detail: format!("step limit {} reached", self.max_steps),
                });
            }
            if regs.len() > self.max_registers {
                return Err(DedexError::BudgetExhausted {
                    context: "DalvikMicroEmulator".to_string(),
                    detail: format!("register limit {} exceeded", self.max_registers),
                });
            }
            steps += 1;

            let insn = &insns[pc_idx];
            match &insn.kind {
                InsnKind::Nop => {
                    pc_idx += 1;
                }
                InsnKind::Move { dst, src, .. } => {
                    let v = regs.get(src).cloned().unwrap_or(EmuValue::Int(0));
                    regs.insert(*dst, v);
                    pc_idx += 1;
                }
                InsnKind::ConstInt { dst, value, .. } => {
                    regs.insert(*dst, EmuValue::Int(*value));
                    pc_idx += 1;
                }
                InsnKind::ConstString { dst, string_idx } => {
                    let s = dex
                        .and_then(|d| d.string(*string_idx).ok())
                        .unwrap_or_else(|| format!("str#{string_idx}"));
                    unfolded_strings.push(s.clone());
                    regs.insert(*dst, EmuValue::Str(s));
                    pc_idx += 1;
                }
                InsnKind::Binary { op, dst, lhs, rhs } => {
                    let l = as_int(regs.get(lhs));
                    let r = as_int(regs.get(rhs));
                    let res = eval_binop(op, l, r);
                    regs.insert(*dst, EmuValue::Int(res));
                    pc_idx += 1;
                }
                InsnKind::BinaryLit { op, dst, lhs, lit } => {
                    let l = as_int(regs.get(lhs));
                    let res = if *op == "rsub" {
                        (*lit as i64).wrapping_sub(l)
                    } else {
                        eval_binop(op, l, *lit as i64)
                    };
                    regs.insert(*dst, EmuValue::Int(res));
                    pc_idx += 1;
                }
                InsnKind::Goto { target } => {
                    let dst_off = (insn.offset as i64 + *target as i64).max(0) as u32;
                    if let Some(&next) = offset_to_idx.get(&dst_off) {
                        pc_idx = next;
                    } else {
                        break;
                    }
                }
                InsnKind::IfCmp { cond, a, b, target } => {
                    let va = as_int(regs.get(a));
                    let vb = b.as_ref().map(|rb| as_int(regs.get(rb))).unwrap_or(0);
                    let taken = match cond {
                        CmpOp::Eq => va == vb,
                        CmpOp::Ne => va != vb,
                        CmpOp::Lt => va < vb,
                        CmpOp::Ge => va >= vb,
                        CmpOp::Gt => va > vb,
                        CmpOp::Le => va <= vb,
                    };
                    if taken {
                        let dst_off = (insn.offset as i64 + *target as i64).max(0) as u32;
                        if let Some(&next) = offset_to_idx.get(&dst_off) {
                            pc_idx = next;
                            continue;
                        }
                    }
                    pc_idx += 1;
                }
                InsnKind::Unary { op, dst, src } => {
                    let v = as_int(regs.get(src));
                    let res = match *op {
                        "-" => v.wrapping_neg(),
                        "~" => !v,
                        "(int)" => (v as i32) as i64,
                        "(byte)" => (v as i8) as i64,
                        "(char)" => (v as u16) as i64,
                        "(short)" => (v as i16) as i64,
                        _ => v,
                    };
                    regs.insert(*dst, EmuValue::Int(res));
                    pc_idx += 1;
                }
                InsnKind::ReturnVoid => {
                    return Ok(EmuOutcome {
                        return_value: None,
                        steps_executed: steps,
                        unfolded_strings,
                        hit_unsupported: false,
                    });
                }
                InsnKind::Return { reg, .. } => {
                    return Ok(EmuOutcome {
                        return_value: Some(regs.get(reg).cloned().unwrap_or(EmuValue::Null)),
                        steps_executed: steps,
                        unfolded_strings,
                        hit_unsupported: false,
                    });
                }
                _ => {
                    // Unsupported/external side-effecting instruction stops differential run safely
                    return Ok(EmuOutcome {
                        return_value: None,
                        steps_executed: steps,
                        unfolded_strings,
                        hit_unsupported: true,
                    });
                }
            }
        }

        Ok(EmuOutcome {
            return_value: None,
            steps_executed: steps,
            unfolded_strings,
            hit_unsupported: false,
        })
    }
}

fn as_int(val: Option<&EmuValue>) -> i64 {
    match val {
        Some(EmuValue::Int(i)) => *i,
        _ => 0,
    }
}

pub(crate) fn eval_binop(op: &str, l: i64, r: i64) -> i64 {
    match op {
        "+" => l.wrapping_add(r),
        "-" => l.wrapping_sub(r),
        "*" => l.wrapping_mul(r),
        "/" => l.checked_div(r).unwrap_or(0),
        "%" => l.checked_rem(r).unwrap_or(0),
        "&" => l & r,
        "|" => l | r,
        "^" => l ^ r,
        "<<" => l.wrapping_shl((r & 0x3f) as u32),
        ">>" => l.wrapping_shr((r & 0x3f) as u32),
        ">>>" => ((l as u64).wrapping_shr((r & 0x3f) as u32)) as i64,
        _ => 0,
    }
}

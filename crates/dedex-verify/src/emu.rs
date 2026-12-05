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
    Obj(usize),
    Arr(usize),
    Null,
}

#[derive(Debug, Default)]
struct SandboxHeap {
    arrays: Vec<Vec<EmuValue>>,
    objects: Vec<HashMap<String, EmuValue>>,
    statics: HashMap<String, EmuValue>,
}

/// Single step snapshot recorded during traced micro-emulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugStep {
    pub step_index: usize,
    pub pc_idx: usize,
    pub offset: u32,
    pub insn_text: String,
    pub registers: Vec<(u16, EmuValue)>,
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
        let (outcome, _) = self.execute_internal(insns, initial_regs, dex, false)?;
        Ok(outcome)
    }

    /// Executes a decoded Dalvik instruction slice and records a step-by-step register trace.
    pub fn execute_with_dex_trace(
        &self,
        insns: &[DecodedInsn],
        initial_regs: &[(u16, EmuValue)],
        dex: Option<&DexFile<'_>>,
    ) -> Result<(EmuOutcome, Vec<DebugStep>)> {
        self.execute_internal(insns, initial_regs, dex, true)
    }

    fn execute_internal(
        &self,
        insns: &[DecodedInsn],
        initial_regs: &[(u16, EmuValue)],
        dex: Option<&DexFile<'_>>,
        record_trace: bool,
    ) -> Result<(EmuOutcome, Vec<DebugStep>)> {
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
        let mut heap = SandboxHeap::default();
        let mut trace = Vec::new();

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
            let step_pc = pc_idx;
            let step_off = insn.offset;
            let step_txt = if record_trace {
                format!("{:?}", insn.kind)
            } else {
                String::new()
            };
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
                    let va = regs.get(a);
                    let vb = b.as_ref().and_then(|rb| regs.get(rb));
                    let taken = eval_if_cmp_values(*cond, va, vb);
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
                InsnKind::NewInstance { dst, .. } => {
                    if heap.objects.len() >= 1024 {
                        return Ok((
                            EmuOutcome {
                                return_value: None,
                                steps_executed: steps,
                                unfolded_strings,
                                hit_unsupported: true,
                            },
                            trace,
                        ));
                    }
                    let id = heap.objects.len();
                    heap.objects.push(HashMap::new());
                    regs.insert(*dst, EmuValue::Obj(id));
                    pc_idx += 1;
                }
                InsnKind::NewArray { dst, len, .. } => {
                    let n = (as_int(regs.get(len)).max(0) as usize).min(4096);
                    if heap.arrays.len() >= 1024 {
                        return Ok((
                            EmuOutcome {
                                return_value: None,
                                steps_executed: steps,
                                unfolded_strings,
                                hit_unsupported: true,
                            },
                            trace,
                        ));
                    }
                    let id = heap.arrays.len();
                    heap.arrays.push(vec![EmuValue::Int(0); n]);
                    regs.insert(*dst, EmuValue::Arr(id));
                    pc_idx += 1;
                }
                InsnKind::ArrayLength { dst, arr } => {
                    let len = match regs.get(arr) {
                        Some(EmuValue::Arr(id)) => {
                            heap.arrays.get(*id).map_or(0, |a| a.len() as i64)
                        }
                        _ => 0,
                    };
                    regs.insert(*dst, EmuValue::Int(len));
                    pc_idx += 1;
                }
                InsnKind::ArrayGet { dst, arr, idx } => {
                    let i = as_int(regs.get(idx)).max(0) as usize;
                    let val = match regs.get(arr) {
                        Some(EmuValue::Arr(id)) => heap
                            .arrays
                            .get(*id)
                            .and_then(|a| a.get(i))
                            .cloned()
                            .unwrap_or(EmuValue::Int(0)),
                        _ => EmuValue::Int(0),
                    };
                    regs.insert(*dst, val);
                    pc_idx += 1;
                }
                InsnKind::ArrayPut { src, arr, idx } => {
                    let i = as_int(regs.get(idx)).max(0) as usize;
                    let v = regs.get(src).cloned().unwrap_or(EmuValue::Int(0));
                    if let Some(EmuValue::Arr(id)) = regs.get(arr).cloned() {
                        if let Some(a) = heap.arrays.get_mut(id) {
                            if i < a.len() {
                                a[i] = v;
                            }
                        }
                    }
                    pc_idx += 1;
                }
                InsnKind::InstanceGet {
                    dst,
                    obj,
                    field_idx,
                } => {
                    let key = field_key(dex, *field_idx);
                    let val = match regs.get(obj) {
                        Some(EmuValue::Obj(id)) => heap
                            .objects
                            .get(*id)
                            .and_then(|m| m.get(&key))
                            .cloned()
                            .unwrap_or(EmuValue::Int(0)),
                        _ => EmuValue::Int(0),
                    };
                    regs.insert(*dst, val);
                    pc_idx += 1;
                }
                InsnKind::InstancePut {
                    src,
                    obj,
                    field_idx,
                } => {
                    let key = field_key(dex, *field_idx);
                    let v = regs.get(src).cloned().unwrap_or(EmuValue::Int(0));
                    if let Some(EmuValue::Obj(id)) = regs.get(obj).cloned() {
                        if let Some(m) = heap.objects.get_mut(id) {
                            m.insert(key, v);
                        }
                    }
                    pc_idx += 1;
                }
                InsnKind::StaticGet { dst, field_idx } => {
                    let key = field_key(dex, *field_idx);
                    let val = heap.statics.get(&key).cloned().unwrap_or(EmuValue::Int(0));
                    regs.insert(*dst, val);
                    pc_idx += 1;
                }
                InsnKind::StaticPut { src, field_idx } => {
                    let key = field_key(dex, *field_idx);
                    let v = regs.get(src).cloned().unwrap_or(EmuValue::Int(0));
                    heap.statics.insert(key, v);
                    pc_idx += 1;
                }
                InsnKind::CheckCast { .. } | InsnKind::Monitor { .. } => {
                    pc_idx += 1;
                }
                InsnKind::InstanceOf { dst, obj, .. } => {
                    let is_obj = matches!(
                        regs.get(obj),
                        Some(EmuValue::Obj(_) | EmuValue::Arr(_) | EmuValue::Str(_))
                    );
                    regs.insert(*dst, EmuValue::Int(i64::from(is_obj)));
                    pc_idx += 1;
                }
                InsnKind::ReturnVoid => {
                    if record_trace {
                        trace.push(build_debug_step(steps, step_pc, step_off, step_txt, &regs));
                    }
                    return Ok((
                        EmuOutcome {
                            return_value: None,
                            steps_executed: steps,
                            unfolded_strings,
                            hit_unsupported: false,
                        },
                        trace,
                    ));
                }
                InsnKind::Return { reg, .. } => {
                    if record_trace {
                        trace.push(build_debug_step(steps, step_pc, step_off, step_txt, &regs));
                    }
                    return Ok((
                        EmuOutcome {
                            return_value: Some(regs.get(reg).cloned().unwrap_or(EmuValue::Null)),
                            steps_executed: steps,
                            unfolded_strings,
                            hit_unsupported: false,
                        },
                        trace,
                    ));
                }
                _ => {
                    if record_trace {
                        trace.push(build_debug_step(steps, step_pc, step_off, step_txt, &regs));
                    }
                    // Unsupported/external side-effecting instruction stops differential run safely
                    return Ok((
                        EmuOutcome {
                            return_value: None,
                            steps_executed: steps,
                            unfolded_strings,
                            hit_unsupported: true,
                        },
                        trace,
                    ));
                }
            }
            if record_trace {
                trace.push(build_debug_step(steps, step_pc, step_off, step_txt, &regs));
            }
        }

        Ok((
            EmuOutcome {
                return_value: None,
                steps_executed: steps,
                unfolded_strings,
                hit_unsupported: false,
            },
            trace,
        ))
    }
}

fn build_debug_step(
    step_index: usize,
    pc_idx: usize,
    offset: u32,
    insn_text: String,
    regs: &HashMap<u16, EmuValue>,
) -> DebugStep {
    let mut registers: Vec<(u16, EmuValue)> = regs.iter().map(|(k, v)| (*k, v.clone())).collect();
    registers.sort_by_key(|(k, _)| *k);
    DebugStep {
        step_index,
        pc_idx,
        offset,
        insn_text,
        registers,
    }
}

fn field_key(dex: Option<&DexFile<'_>>, field_idx: u32) -> String {
    dex.and_then(|d| d.field_ref(field_idx).ok())
        .map(|f| format!("{}::{}", f.class_desc, f.name))
        .unwrap_or_else(|| format!("field#{field_idx}"))
}

fn as_int(val: Option<&EmuValue>) -> i64 {
    match val {
        Some(EmuValue::Int(i)) => *i,
        _ => 0,
    }
}

fn is_ref_value(val: Option<&EmuValue>) -> bool {
    matches!(
        val,
        Some(EmuValue::Obj(_) | EmuValue::Arr(_) | EmuValue::Str(_))
    )
}

pub(crate) fn eval_if_cmp_values(
    cond: CmpOp,
    lhs: Option<&EmuValue>,
    rhs: Option<&EmuValue>,
) -> bool {
    if is_ref_value(lhs) || is_ref_value(rhs) {
        let eq = match (lhs, rhs) {
            (Some(EmuValue::Null), Some(EmuValue::Int(0)))
            | (Some(EmuValue::Int(0)), Some(EmuValue::Null))
            | (Some(EmuValue::Null), None)
            | (None, Some(EmuValue::Null))
            | (Some(EmuValue::Int(0)), None)
            | (None, Some(EmuValue::Int(0)))
            | (None, None) => true,
            (Some(l), Some(r)) => l == r,
            _ => false,
        };
        return match cond {
            CmpOp::Eq => eq,
            CmpOp::Ne => !eq,
            _ => false,
        };
    }
    let va = as_int(lhs);
    let vb = as_int(rhs);
    match cond {
        CmpOp::Eq => va == vb,
        CmpOp::Ne => va != vb,
        CmpOp::Lt => va < vb,
        CmpOp::Ge => va >= vb,
        CmpOp::Gt => va > vb,
        CmpOp::Le => va <= vb,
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
        "cmp-long" | "cmpl-float" | "cmpg-float" | "cmpl-double" | "cmpg-double" => {
            if l < r {
                -1
            } else if l > r {
                1
            } else {
                0
            }
        }
        _ => 0,
    }
}

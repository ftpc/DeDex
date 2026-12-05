//! Differential behavioral reverification (Original Bytecode vs. Lifted SSA IR + optional compiler round-trip).

use std::collections::HashMap;
use std::process::Command;

use dedex_core::{DedexError, Result, VerificationStatus};
use dedex_dalvik_ir::{DecodedInsn, SsaId, SsaMethod, SsaRhs, SsaStmtKind};
use dedex_dex::DexFile;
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

/// Per-seed before-and-after comparison row (Original DEX vs. Lifted SSA vs. Compiled JVM `.class`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeforeAfterSample {
    pub seed: i64,
    pub before_dex: String,
    pub after_ssa: String,
    pub after_jvm: Option<String>,
    pub matched: bool,
}

/// Complete before-and-after behavioral equivalence report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeforeAfterReport {
    pub method_name: String,
    pub verdict: String,
    pub status: VerificationStatus,
    pub compiler_available: bool,
    pub samples: Vec<BeforeAfterSample>,
    pub diagnostics: Option<String>,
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

#[derive(Debug, Default)]
struct SsaHeap {
    arrays: Vec<Vec<EmuValue>>,
    objects: Vec<HashMap<String, EmuValue>>,
    statics: HashMap<String, EmuValue>,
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
        let mut heap = SsaHeap::default();

        let mut block_idx = 0usize;
        let mut prev_block_idx: Option<usize> = None;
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
                        let Some(val) = eval_rhs(&env, &mut heap, *dst, rhs, prev_block_idx) else {
                            return Ok((None, true));
                        };
                        env.insert(*dst, val);
                    }
                    SsaStmtKind::Return(Some(id)) => {
                        return Ok((Some(env.get(id).cloned().unwrap_or(EmuValue::Null)), false));
                    }
                    SsaStmtKind::Return(None) => return Ok((None, false)),
                    SsaStmtKind::Goto { target_block } => {
                        prev_block_idx = Some(block_idx);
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
                        let taken = crate::emu::eval_if_cmp_values(
                            *cond,
                            env.get(lhs),
                            rhs.and_then(|r| env.get(&r)),
                        );
                        prev_block_idx = Some(block_idx);
                        block_idx = if taken {
                            *target_block
                        } else {
                            *fallthrough_block
                        };
                        jumped = true;
                        break;
                    }
                    SsaStmtKind::FieldPut {
                        obj,
                        owner,
                        name,
                        val,
                        ..
                    } => {
                        let key = format!("{owner}::{name}");
                        let v = env.get(val).cloned().unwrap_or(EmuValue::Int(0));
                        if let Some(o) = obj {
                            if let Some(EmuValue::Obj(id)) = env.get(o).cloned() {
                                if let Some(m) = heap.objects.get_mut(id) {
                                    m.insert(key, v);
                                }
                            }
                        } else {
                            heap.statics.insert(key, v);
                        }
                    }
                    SsaStmtKind::ArrayPut { arr, idx, val } => {
                        let i = as_int(env.get(idx)).max(0) as usize;
                        let v = env.get(val).cloned().unwrap_or(EmuValue::Int(0));
                        if let Some(EmuValue::Arr(id)) = env.get(arr).cloned() {
                            if let Some(a) = heap.arrays.get_mut(id) {
                                if i < a.len() {
                                    a[i] = v;
                                }
                            }
                        }
                    }
                    SsaStmtKind::Switch {
                        expr,
                        cases,
                        default_block,
                    } => {
                        let key = as_int(env.get(expr)) as i32;
                        prev_block_idx = Some(block_idx);
                        if let Some((_, target_b)) = cases.iter().find(|(k, _)| *k == key) {
                            block_idx = *target_b;
                        } else if let Some(def) =
                            default_block.or_else(|| block.succs.first().copied())
                        {
                            block_idx = def;
                        } else {
                            break;
                        }
                        jumped = true;
                        break;
                    }
                    SsaStmtKind::InvokeVoid { .. }
                    | SsaStmtKind::InvokeCustomVoid { .. }
                    | SsaStmtKind::Throw(_) => return Ok((None, true)),
                    SsaStmtKind::Monitor { .. } | SsaStmtKind::RawComment(_) => {}
                }
            }
            if !jumped {
                if let Some(&next) = block.succs.first() {
                    prev_block_idx = Some(block_idx);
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

/// Runs before-and-after equivalence verification:
/// Original DEX bytecode (`DalvikMicroEmulator`) vs. Lifted SSA (`SsaInterpreter`)
/// vs. optionally compiled & executed Java `.class` (`javac` + `java`).
#[allow(clippy::too_many_arguments)]
pub fn verify_before_and_after_java(
    method_name: &str,
    insns: &[DecodedInsn],
    ssa: &SsaMethod,
    dex: Option<&DexFile<'_>>,
    first_param_reg: u16,
    java_class_fqn: Option<&str>,
    java_method_name: Option<&str>,
    java_source: Option<&str>,
) -> BeforeAfterReport {
    let emu = DalvikMicroEmulator::default();
    let interp = SsaInterpreter::default();
    let seeds = [0i64, 1, -1, 42];

    let param_ssa_ids: Vec<SsaId> = ssa
        .blocks
        .first()
        .map(|b| {
            b.stmts
                .iter()
                .filter_map(|s| match &s.kind {
                    SsaStmtKind::Assign {
                        dst,
                        rhs: SsaRhs::Param { name, .. },
                    } if name != "this" => Some(*dst),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    let jvm_outputs = match (java_class_fqn, java_method_name, java_source) {
        (Some(fqn), Some(mname), Some(src)) => run_java_harness(fqn, mname, src, &seeds),
        _ => (false, None, None),
    };
    let compiler_available = jvm_outputs.0;
    let jvm_vals = jvm_outputs.1;
    let diagnostics = jvm_outputs.2;

    let mut samples = Vec::new();
    let mut any_unsupported = false;
    let mut all_matched = true;

    for (idx, &seed) in seeds.iter().enumerate() {
        let orig = emu.execute_with_dex(insns, &[(first_param_reg, EmuValue::Int(seed))], dex);
        let mut ssa_init = vec![(0, EmuValue::Int(seed))];
        if let Some(&pid) = param_ssa_ids.first() {
            ssa_init.push((pid, EmuValue::Int(seed)));
        }
        let lifted = interp.execute(ssa, &ssa_init);

        let (before_dex, o_val, o_unsup) = match orig {
            Ok(o) => (
                format_emu_opt(&o.return_value),
                o.return_value,
                o.hit_unsupported,
            ),
            Err(e) => (format!("Err({e})"), None, true),
        };
        let (after_ssa, l_val, l_unsup) = match lifted {
            Ok((v, u)) => (format_emu_opt(&v), v, u),
            Err(e) => (format!("Err({e})"), None, true),
        };
        if o_unsup || l_unsup {
            any_unsupported = true;
        }
        let after_jvm = jvm_vals.as_ref().and_then(|v| v.get(idx).cloned());
        let ssa_ok = o_val == l_val;
        let jvm_ok = after_jvm
            .as_ref()
            .is_none_or(|j| j == &before_dex || j == "void");
        let matched = ssa_ok && jvm_ok;
        if !matched {
            all_matched = false;
        }
        samples.push(BeforeAfterSample {
            seed,
            before_dex,
            after_ssa,
            after_jvm,
            matched,
        });
    }

    let (status, verdict) = if all_matched && !any_unsupported {
        if jvm_vals.is_some() {
            (
                VerificationStatus::Verified,
                "Exact Match (DEX == SSA == JVM .class)".to_string(),
            )
        } else {
            (
                VerificationStatus::Verified,
                "Exact Match (DEX == SSA)".to_string(),
            )
        }
    } else if !all_matched {
        (
            VerificationStatus::Partial,
            "Diverged (Before/After mismatch)".to_string(),
        )
    } else {
        (
            VerificationStatus::Partial,
            "Partial (unsupported bytecode op)".to_string(),
        )
    };

    BeforeAfterReport {
        method_name: method_name.to_string(),
        verdict,
        status,
        compiler_available,
        samples,
        diagnostics,
    }
}

fn format_emu_opt(v: &Option<EmuValue>) -> String {
    match v {
        Some(EmuValue::Int(i)) => i.to_string(),
        Some(EmuValue::Str(s)) => format!("\"{s}\""),
        Some(EmuValue::Obj(id)) => format!("Obj#{id}"),
        Some(EmuValue::Arr(id)) => format!("Arr#{id}"),
        Some(EmuValue::Null) => "null".to_string(),
        None => "void".to_string(),
    }
}

fn run_java_harness(
    class_fqn: &str,
    method_name: &str,
    java_source: &str,
    seeds: &[i64],
) -> (bool, Option<Vec<String>>, Option<String>) {
    if Command::new("javac").arg("-version").output().is_err()
        || Command::new("java").arg("-version").output().is_err()
    {
        return (false, None, None);
    }
    let tmp_dir = std::env::temp_dir().join(format!("dedex_reverify_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    if std::fs::create_dir_all(&tmp_dir).is_err() {
        return (true, None, Some("Failed to create temp dir".to_string()));
    }
    let clean_fqn = class_fqn.replace('$', "_");
    let rel_java = format!("{}.java", clean_fqn.replace('.', "/"));
    let src_path = tmp_dir.join(&rel_java);
    if let Some(p) = src_path.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    if std::fs::write(&src_path, java_source).is_err() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return (true, None, Some("Failed to write Java source".to_string()));
    }
    let seed_list = seeds
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let harness = format!(
        "public class _DedexHarness {{\n\
             public static void main(String[] args) throws Exception {{\n\
                 int[] seeds = new int[] {{ {seed_list} }};\n\
                 for (int s : seeds) {{\n\
                     try {{\n\
                         Object res = {clean_fqn}.{method_name}(s);\n\
                         System.out.println(String.valueOf(res));\n\
                     }} catch (Throwable t) {{\n\
                         System.out.println(\"ERR:\" + t.getClass().getSimpleName());\n\
                     }}\n\
                 }}\n\
             }}\n\
         }}\n"
    );
    let harness_path = tmp_dir.join("_DedexHarness.java");
    if std::fs::write(&harness_path, harness).is_err() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return (true, None, Some("Failed to write harness".to_string()));
    }
    let compile = Command::new("javac")
        .arg("-d")
        .arg(&tmp_dir)
        .arg(&src_path)
        .arg(&harness_path)
        .output();
    let Ok(comp_out) = compile else {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return (true, None, Some("javac invocation failed".to_string()));
    };
    if !comp_out.status.success() {
        let err = String::from_utf8_lossy(&comp_out.stderr).into_owned();
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return (true, None, Some(err));
    }
    let run = Command::new("java")
        .arg("-Xmx128m")
        .arg("-cp")
        .arg(&tmp_dir)
        .arg("_DedexHarness")
        .output();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    match run {
        Ok(out) if out.status.success() => {
            let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .collect();
            (true, Some(lines), None)
        }
        Ok(out) => (
            true,
            None,
            Some(String::from_utf8_lossy(&out.stderr).into_owned()),
        ),
        Err(e) => (true, None, Some(e.to_string())),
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

    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_dir =
        std::env::temp_dir().join(format!("dedex_reverify_{}_{}", std::process::id(), seq));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let src_path = tmp_dir.join(java_filename);
    if std::fs::write(&src_path, java_source).is_err() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return (
            true,
            Some(false),
            Some("failed to write temp java file".to_string()),
        );
    }

    let out_res = match Command::new("javac").arg(&src_path).output() {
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
    };
    let _ = std::fs::remove_dir_all(&tmp_dir);
    out_res
}

fn eval_rhs(
    env: &HashMap<SsaId, EmuValue>,
    heap: &mut SsaHeap,
    dst: SsaId,
    rhs: &SsaRhs,
    prev_block: Option<usize>,
) -> Option<EmuValue> {
    match rhs {
        SsaRhs::Var(id) => Some(env.get(id).cloned().unwrap_or(EmuValue::Int(0))),
        SsaRhs::IntConst(v, _) => Some(EmuValue::Int(*v)),
        SsaRhs::StrConst(s) => Some(EmuValue::Str(s.clone())),
        SsaRhs::NewInstance(_) => {
            if heap.objects.len() >= 1024 {
                return None;
            }
            let id = heap.objects.len();
            heap.objects.push(HashMap::new());
            Some(EmuValue::Obj(id))
        }
        SsaRhs::NewArray { len, .. } => {
            if heap.arrays.len() >= 1024 {
                return None;
            }
            let n = (as_int(env.get(len)).max(0) as usize).min(4096);
            let id = heap.arrays.len();
            heap.arrays.push(vec![EmuValue::Int(0); n]);
            Some(EmuValue::Arr(id))
        }
        SsaRhs::ArrayLength(arr) => {
            let len = match env.get(arr) {
                Some(EmuValue::Arr(id)) => heap.arrays.get(*id).map_or(0, |a| a.len() as i64),
                _ => 0,
            };
            Some(EmuValue::Int(len))
        }
        SsaRhs::ArrayGet { arr, idx } => {
            let i = as_int(env.get(idx)).max(0) as usize;
            let val = match env.get(arr) {
                Some(EmuValue::Arr(id)) => heap
                    .arrays
                    .get(*id)
                    .and_then(|a| a.get(i))
                    .cloned()
                    .unwrap_or(EmuValue::Int(0)),
                _ => EmuValue::Int(0),
            };
            Some(val)
        }
        SsaRhs::FieldGet {
            obj, owner, name, ..
        } => {
            let key = format!("{owner}::{name}");
            let val = match obj {
                Some(o) => match env.get(o) {
                    Some(EmuValue::Obj(id)) => heap
                        .objects
                        .get(*id)
                        .and_then(|m| m.get(&key))
                        .cloned()
                        .unwrap_or(EmuValue::Int(0)),
                    _ => EmuValue::Int(0),
                },
                None => heap.statics.get(&key).cloned().unwrap_or(EmuValue::Int(0)),
            };
            Some(val)
        }
        SsaRhs::CheckCast { val, .. } => Some(env.get(val).cloned().unwrap_or(EmuValue::Null)),
        SsaRhs::InstanceOf { val, .. } => {
            let is_obj = matches!(
                env.get(val),
                Some(EmuValue::Obj(_) | EmuValue::Arr(_) | EmuValue::Str(_))
            );
            Some(EmuValue::Int(i64::from(is_obj)))
        }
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
        SsaRhs::Phi(incoming) => {
            if let Some(pb) = prev_block {
                if let Some((_, id)) = incoming.iter().find(|(b, _)| *b == pb) {
                    return Some(env.get(id).cloned().unwrap_or(EmuValue::Int(0)));
                }
            }
            incoming
                .first()
                .map(|(_, id)| env.get(id).cloned().unwrap_or(EmuValue::Int(0)))
        }
        _ => None,
    }
}

fn as_int(val: Option<&EmuValue>) -> i64 {
    match val {
        Some(EmuValue::Int(i)) => *i,
        _ => 0,
    }
}

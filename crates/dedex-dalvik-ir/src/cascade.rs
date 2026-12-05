//! 5-Tier Never-Fail Cascade orchestrator with panic/budget isolation.

use dedex_core::{
    run_isolated, Assumption, AssumptionKind, BudgetConfig, DecompiledArtifact, EvidenceOffset,
    Tier, TypeDescriptor, VerificationStatus,
};
use dedex_dex::{ClassOutline, DexFile, EncodedMethod};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::cfg::ControlFlowGraph;
use crate::decoder::decode_instructions;
use crate::java_emit::emit_java_from_ssa_full;
use crate::smali_emit::emit_smali;
use crate::ssa::lift_to_ssa_with_params;
use crate::type_solver::solve_types;

/// Decompiled method payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompiledMethod {
    pub name: String,
    pub signature: String,
    pub code: String,
    pub smali: String,
    pub dot_cfg: Option<String>,
}

/// Decompiled class payload containing all methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompiledClass {
    pub descriptor: String,
    pub java_name: String,
    pub methods: Vec<DecompiledArtifact<DecompiledMethod>>,
}

/// Decompiles a single Dalvik method through the 5-Tier Never-Fail Cascade.
pub fn decompile_method(
    dex: &DexFile<'_>,
    method: &EncodedMethod,
    budget: &BudgetConfig,
) -> DecompiledArtifact<DecompiledMethod> {
    let mref = dex.method_ref(method.method_idx).ok();
    let name = mref
        .as_ref()
        .map(|m| m.name.clone())
        .unwrap_or_else(|| format!("method_{}", method.method_idx));

    let ret_java = mref
        .as_ref()
        .and_then(|m| TypeDescriptor::parse(&m.return_type))
        .map(|t| t.to_java_name())
        .unwrap_or_else(|| "void".to_string());

    let code_item_opt = if method.code_off != 0 {
        dex.code_item(method.code_off).ok()
    } else {
        None
    };
    let debug_param_names: Vec<Option<String>> = code_item_opt
        .as_ref()
        .and_then(|ci| {
            if ci.debug_info_off != 0 {
                dex.debug_info_header(ci.debug_info_off)
            } else {
                None
            }
        })
        .map(|dbg| dbg.1)
        .unwrap_or_default();

    let params_java = mref
        .as_ref()
        .map(|m| {
            m.params
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let ty = TypeDescriptor::parse(p)
                        .map(|t| t.to_java_name())
                        .unwrap_or_else(|| p.clone());
                    let short_ty = ty.rsplit('.').next().unwrap_or(&ty);
                    let pname = debug_param_names
                        .get(i)
                        .and_then(|opt| opt.as_ref())
                        .filter(|s| {
                            !s.is_empty()
                                && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        })
                        .cloned()
                        .unwrap_or_else(|| meaningful_param_name(short_ty, i));
                    format!("{short_ty} {pname}")
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();

    let ret_short = ret_java.rsplit('.').next().unwrap_or(&ret_java);
    let mods = method.access_flags.to_java_modifiers(true);
    let sig_header = if mods.is_empty() {
        format!("{ret_short} {name}({params_java})")
    } else {
        format!("{mods} {ret_short} {name}({params_java})")
    };

    if method.code_off == 0 {
        let abstract_code = format!("{sig_header};");
        return DecompiledArtifact::new(
            DecompiledMethod {
                name: name.clone(),
                signature: sig_header,
                code: abstract_code.clone(),
                smali: format!(".method {name}\n.end method\n"),
                dot_cfg: None,
            },
            Tier::Tier1Structured,
        );
    }

    let isolated = run_isolated(format!("decompile_method({name})"), || {
        let code_item = dex.code_item(method.code_off)?;
        let insns = decode_instructions(&code_item.insns, budget.max_instructions);
        let smali = emit_smali(&name, code_item.registers_size, &insns, Some(dex));
        let mut evidence = vec![EvidenceOffset {
            offset: method.code_off as u64,
            length: (code_item.insns.len() * 2) as u32,
            label: "code_item".to_string(),
        }];

        let cfg = match ControlFlowGraph::build_with_code_item(&insns, &code_item, budget) {
            Ok(c) => c,
            Err(err) => {
                // Tier 5 fallback when CFG budget is exceeded
                let mut art = DecompiledArtifact::new(
                    DecompiledMethod {
                        name: name.clone(),
                        signature: sig_header.clone(),
                        code: smali.clone(),
                        smali,
                        dot_cfg: None,
                    },
                    Tier::Tier5SmaliRaw,
                );
                art.assumptions.push(Assumption {
                    kind: AssumptionKind::BudgetFallback,
                    message: err.to_string(),
                    offset: Some(method.code_off as u64),
                });
                art.evidence_offsets = evidence;
                return Ok(art);
            }
        };

        let dot_cfg = Some(cfg.to_dot(&name));
        let ssa = lift_to_ssa_with_params(&cfg, dex, Some(&code_item), Some(method));
        let type_res = solve_types(&ssa);

        let chosen_tier = if cfg.has_irreducible_edges {
            Tier::Tier2LinearizedGoto
        } else if type_res.has_conflict {
            Tier::Tier3UntypedSsa
        } else {
            Tier::Tier1Structured
        };

        let code = emit_java_from_ssa_full(
            &sig_header,
            &ssa,
            &code_item.tries,
            &code_item.catch_handlers,
            Some(dex),
            &type_res.types,
            chosen_tier,
        );
        evidence.extend(ssa.blocks.iter().map(|b| EvidenceOffset {
            offset: method.code_off as u64 + (b.start_offset as u64) * 2,
            length: 2,
            label: format!("block_{}", b.id),
        }));

        Ok(DecompiledArtifact {
            data: DecompiledMethod {
                name: name.clone(),
                signature: sig_header.clone(),
                code,
                smali,
                dot_cfg,
            },
            tier_used: chosen_tier,
            verification_status: VerificationStatus::Partial,
            assumptions: type_res.assumptions,
            evidence_offsets: evidence,
        })
    });

    match isolated {
        Ok(art) => art,
        Err(err) => {
            // Guaranteed Tier 5 fallback even on internal panic
            let mut art = DecompiledArtifact::new(
                DecompiledMethod {
                    name: name.clone(),
                    signature: sig_header,
                    code: format!("/* Tier 5 Fallback: {err} */"),
                    smali: format!(".method {name}\n    # fallback: {err}\n.end method\n"),
                    dot_cfg: None,
                },
                Tier::Tier5SmaliRaw,
            );
            art.assumptions.push(Assumption {
                kind: AssumptionKind::BudgetFallback,
                message: err.to_string(),
                offset: Some(method.code_off as u64),
            });
            art
        }
    }
}

/// Decompiles all direct and virtual methods of a class in parallel via `rayon`.
pub fn decompile_class(
    dex: &DexFile<'_>,
    outline: &ClassOutline,
    budget: &BudgetConfig,
) -> DecompiledClass {
    let java_name = TypeDescriptor::parse(&outline.descriptor)
        .map(|t| t.to_java_name())
        .unwrap_or_else(|| outline.descriptor.clone());

    let all_methods: Vec<&EncodedMethod> = outline
        .direct_methods
        .iter()
        .chain(outline.virtual_methods.iter())
        .collect();

    let methods = all_methods
        .par_iter()
        .map(|m| decompile_method(dex, m, budget))
        .collect();

    DecompiledClass {
        descriptor: outline.descriptor.clone(),
        java_name,
        methods,
    }
}

fn meaningful_param_name(short_ty: &str, idx: usize) -> String {
    let base = match short_ty {
        "Context" => "context",
        "Intent" => "intent",
        "Bundle" => "savedInstanceState",
        "View" => "view",
        "String" => "text",
        "CharSequence" => "text",
        "Throwable" | "Exception" => "error",
        "boolean" => "enabled",
        "byte[]" => "data",
        "int" => "value",
        "long" => "id",
        "float" | "double" => "amount",
        _ => {
            let clean = short_ty.trim_end_matches("[]");
            let tail = clean.rsplit('$').next().unwrap_or(clean);
            if tail.is_empty() || tail.chars().next().is_none_or(|c| !c.is_ascii_alphabetic()) {
                "arg"
            } else {
                let mut chars = tail.chars();
                if let Some(first) = chars.next() {
                    let camel = format!("{}{}", first.to_ascii_lowercase(), chars.as_str());
                    return if idx == 0 {
                        camel
                    } else {
                        format!("{camel}{idx}")
                    };
                }
                "arg"
            }
        }
    };
    if idx == 0 {
        base.to_string()
    } else {
        format!("{base}{idx}")
    }
}

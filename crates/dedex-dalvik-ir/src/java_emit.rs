//! Java/Kotlin structured (Tier 1), linearized goto (Tier 2), and untyped SSA (Tier 3) emitters.

use std::collections::{HashMap, HashSet};

use dedex_core::{Tier, TypeDescriptor};

use crate::decoder::InvokeKind;
use crate::ssa::{SsaId, SsaMethod, SsaRhs, SsaStmt, SsaStmtKind};
use crate::structurer::{structure_ssa_regions, StructuredRegion};
use dedex_dex::TryItem;

/// Emits Java/Kotlin pseudocode from SSA IR at the requested tier.
pub fn emit_java_from_ssa(
    signature_header: &str,
    ssa: &SsaMethod,
    types: &HashMap<SsaId, String>,
    tier: Tier,
) -> String {
    emit_java_from_ssa_with_tries(signature_header, ssa, &[], types, tier)
}

/// Emits structured Java/Kotlin pseudocode using `TryItem` exception regions for Tier 1.
pub fn emit_java_from_ssa_with_tries(
    signature_header: &str,
    ssa: &SsaMethod,
    tries: &[TryItem],
    types: &HashMap<SsaId, String>,
    tier: Tier,
) -> String {
    let mut out = String::new();
    out.push_str(signature_header);
    out.push_str(" {\n");

    let use_types = matches!(tier, Tier::Tier1Structured | Tier::Tier2LinearizedGoto);
    let mut declared = HashSet::new();

    if matches!(tier, Tier::Tier1Structured) {
        let region = structure_ssa_regions(ssa, tries);
        emit_region(&mut out, &region, types, use_types, tier, 1, &mut declared);
    } else {
        for (b_idx, block) in ssa.blocks.iter().enumerate() {
            if matches!(tier, Tier::Tier2LinearizedGoto) && b_idx > 0 {
                out.push_str(&format!("  L_{:04x}:\n", block.start_offset));
            }
            for stmt in &block.stmts {
                emit_stmt(&mut out, stmt, types, use_types, tier, 1, &mut declared);
            }
        }
    }

    out.push_str("}\n");
    out
}

fn emit_region(
    out: &mut String,
    region: &StructuredRegion,
    types: &HashMap<SsaId, String>,
    use_types: bool,
    tier: Tier,
    indent: usize,
    declared: &mut HashSet<SsaId>,
) {
    let pad = "    ".repeat(indent);
    match region {
        StructuredRegion::Seq(items) => {
            for item in items {
                emit_region(out, item, types, use_types, tier, indent, declared);
            }
        }
        StructuredRegion::Block(stmts) => {
            for stmt in stmts {
                emit_stmt(out, stmt, types, use_types, tier, indent, declared);
            }
        }
        StructuredRegion::IfElse {
            cond_expr,
            then_branch,
            else_branch,
        } => {
            out.push_str(&format!("{pad}if ({cond_expr}) {{\n"));
            emit_region(
                out,
                then_branch,
                types,
                use_types,
                tier,
                indent + 1,
                declared,
            );
            if let Some(eb) = else_branch {
                out.push_str(&format!("{pad}}} else {{\n"));
                emit_region(out, eb, types, use_types, tier, indent + 1, declared);
            }
            out.push_str(&format!("{pad}}}\n"));
        }
        StructuredRegion::While { cond_expr, body } => {
            out.push_str(&format!("{pad}while ({cond_expr}) {{\n"));
            emit_region(out, body, types, use_types, tier, indent + 1, declared);
            out.push_str(&format!("{pad}}}\n"));
        }
        StructuredRegion::DoWhile { body, cond_expr } => {
            out.push_str(&format!("{pad}do {{\n"));
            emit_region(out, body, types, use_types, tier, indent + 1, declared);
            out.push_str(&format!("{pad}}} while ({cond_expr});\n"));
        }
        StructuredRegion::Switch {
            expr,
            cases,
            default,
        } => {
            out.push_str(&format!("{pad}switch ({expr}) {{\n"));
            for (val, body) in cases {
                out.push_str(&format!("{pad}    case {val}:\n"));
                emit_region(out, body, types, use_types, tier, indent + 2, declared);
                out.push_str(&format!("{pad}        break;\n"));
            }
            if let Some(def) = default {
                out.push_str(&format!("{pad}    default:\n"));
                emit_region(out, def, types, use_types, tier, indent + 2, declared);
            }
            out.push_str(&format!("{pad}}}\n"));
        }
        StructuredRegion::TryCatch {
            try_body,
            catch_blocks,
        } => {
            out.push_str(&format!("{pad}try {{\n"));
            emit_region(out, try_body, types, use_types, tier, indent + 1, declared);
            for (ex_ty, c_body) in catch_blocks {
                out.push_str(&format!("{pad}}} catch ({ex_ty} e) {{\n"));
                emit_region(out, c_body, types, use_types, tier, indent + 1, declared);
            }
            out.push_str(&format!("{pad}}}\n"));
        }
    }
}

fn emit_stmt(
    out: &mut String,
    stmt: &SsaStmt,
    types: &HashMap<SsaId, String>,
    use_types: bool,
    tier: Tier,
    indent: usize,
    declared: &mut HashSet<SsaId>,
) {
    let pad = "    ".repeat(indent);
    match &stmt.kind {
        SsaStmtKind::Assign { dst, rhs } => {
            let ty_prefix = if use_types && declared.insert(*dst) {
                types
                    .get(dst)
                    .and_then(|d| TypeDescriptor::parse(d))
                    .map(|t| format!("{} ", short_java_type(&t.to_java_name())))
                    .unwrap_or_else(|| "var ".to_string())
            } else {
                String::new()
            };
            out.push_str(&format!("{pad}{ty_prefix}v{dst} = {};\n", format_rhs(rhs)));
        }
        SsaStmtKind::InvokeVoid {
            kind,
            owner,
            name,
            args,
        } => {
            let short_cls = short_desc(owner);
            let call = format_invoke_expr(*kind, &short_cls, name, args);
            if *kind == InvokeKind::Direct && name == "<init>" {
                if let Some(&recv) = args.first() {
                    out.push_str(&format!("{pad}v{recv} = {call};\n"));
                    return;
                }
            }
            out.push_str(&format!("{pad}{call};\n"));
        }
        SsaStmtKind::InvokeCustomVoid {
            call_site_idx,
            args,
        } => {
            out.push_str(&format!(
                "{pad}/* invokedynamic #{call_site_idx} */ ({});\n",
                format_args(args)
            ));
        }
        SsaStmtKind::FieldPut {
            obj,
            owner,
            name,
            val,
            ..
        } => {
            let recv = match obj {
                Some(o) => format!("v{o}"),
                None => owner
                    .trim_start_matches('L')
                    .trim_end_matches(';')
                    .rsplit('/')
                    .next()
                    .unwrap_or("Class")
                    .to_string(),
            };
            out.push_str(&format!("{pad}{recv}.{name} = v{val};\n"));
        }
        SsaStmtKind::ArrayPut { arr, idx, val } => {
            out.push_str(&format!("{pad}v{arr}[v{idx}] = v{val};\n"));
        }
        SsaStmtKind::CondBranch {
            cond,
            lhs,
            rhs,
            target_block,
            ..
        } => {
            let rhs_str = match rhs {
                Some(r) => format!("v{r}"),
                None => "0".to_string(),
            };
            if matches!(tier, Tier::Tier2LinearizedGoto) {
                out.push_str(&format!(
                    "{pad}if (v{lhs} {} {rhs_str}) goto B{target_block};\n",
                    cond.as_java()
                ));
            } else {
                out.push_str(&format!(
                    "{pad}if (v{lhs} {} {rhs_str}) {{ /* -> B{target_block} */ }}\n",
                    cond.as_java()
                ));
            }
        }
        SsaStmtKind::Goto { target_block } => {
            if matches!(tier, Tier::Tier2LinearizedGoto) {
                out.push_str(&format!("{pad}goto B{target_block};\n"));
            }
        }
        SsaStmtKind::Switch { expr, .. } => {
            out.push_str(&format!("{pad}// switch (v{expr})\n"));
        }
        SsaStmtKind::Return(Some(v)) => out.push_str(&format!("{pad}return v{v};\n")),
        SsaStmtKind::Return(None) => out.push_str(&format!("{pad}return;\n")),
        SsaStmtKind::Throw(v) => out.push_str(&format!("{pad}throw v{v};\n")),
        SsaStmtKind::Monitor { reg, enter } => {
            let kw = if *enter {
                "monitorenter"
            } else {
                "monitorexit"
            };
            out.push_str(&format!("{pad}// {kw}(v{reg})\n"));
        }
        SsaStmtKind::RawComment(c) => out.push_str(&format!("{pad}// {c}\n")),
    }
}

fn format_rhs(rhs: &SsaRhs) -> String {
    match rhs {
        SsaRhs::Var(v) => format!("v{v}"),
        SsaRhs::IntConst(val, true) => format!("{val}L"),
        SsaRhs::IntConst(val, false) => val.to_string(),
        SsaRhs::StrConst(s) => format!("\"{}\"", s.escape_default()),
        SsaRhs::ClassConst(t) => format!("{}.class", short_desc(t)),
        SsaRhs::NewInstance(t) => format!("new {}()", short_desc(t)),
        SsaRhs::NewArray { elem_ty, len } => format!("new {}[v{len}]", short_desc(elem_ty)),
        SsaRhs::CheckCast { val, ty } => format!("({}) v{val}", short_desc(ty)),
        SsaRhs::InstanceOf { val, ty } => format!("(v{val} instanceof {})", short_desc(ty)),
        SsaRhs::ArrayLength(a) => format!("v{a}.length"),
        SsaRhs::ArrayGet { arr, idx } => format!("v{arr}[v{idx}]"),
        SsaRhs::FieldGet {
            obj, owner, name, ..
        } => match obj {
            Some(o) => format!("v{o}.{name}"),
            None => format!("{}.{name}", short_desc(owner)),
        },
        SsaRhs::Invoke {
            kind,
            owner,
            name,
            args,
            ..
        } => format_invoke_expr(*kind, &short_desc(owner), name, args),
        SsaRhs::InvokeCustom {
            call_site_idx,
            args,
        } => {
            format!("invokedynamic#{call_site_idx}({})", format_args(args))
        }
        SsaRhs::Binary { op, lhs, rhs } => format!("v{lhs} {op} v{rhs}"),
        SsaRhs::BinaryLit { op, lhs, lit } => {
            if *op == "rsub" {
                format!("{lit} - v{lhs}")
            } else {
                format!("v{lhs} {op} {lit}")
            }
        }
        SsaRhs::Unary { op, src } => format!("{op}(v{src})"),
        SsaRhs::CaughtException => "/* caught */ exception".to_string(),
        SsaRhs::Param { name, .. } => name.clone(),
        SsaRhs::Phi(incoming) => {
            let parts: Vec<String> = incoming.iter().map(|(_, id)| format!("v{id}")).collect();
            format!(
                "/* phi */ {}",
                parts.first().cloned().unwrap_or_else(|| "0".to_string())
            )
        }
        SsaRhs::FilledNewArray { ty, args } => {
            format!("new {}[] {{ {} }}", short_desc(ty), format_args(args))
        }
        SsaRhs::MethodHandle(idx) => format!("/* MethodHandle#{idx} */ null"),
        SsaRhs::MethodType(idx) => format!("/* MethodType#{idx} */ null"),
    }
}

fn format_invoke_expr(kind: InvokeKind, short_cls: &str, name: &str, args: &[SsaId]) -> String {
    match kind {
        InvokeKind::Static | InvokeKind::Polymorphic => {
            format!("{short_cls}.{name}({})", format_args(args))
        }
        InvokeKind::Direct if name == "<init>" => {
            let rest = if args.len() > 1 { &args[1..] } else { &[] };
            format!("new {short_cls}({})", format_args(rest))
        }
        _ => {
            if let Some((&recv, rest)) = args.split_first() {
                format!("v{recv}.{name}({})", format_args(rest))
            } else {
                format!("{short_cls}.{name}()")
            }
        }
    }
}

fn format_args(args: &[SsaId]) -> String {
    args.iter()
        .map(|a| format!("v{a}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn short_desc(desc: &str) -> String {
    TypeDescriptor::parse(desc)
        .map(|t| short_java_type(&t.to_java_name()))
        .unwrap_or_else(|| desc.to_string())
}

fn short_java_type(full: &str) -> String {
    full.rsplit('.').next().unwrap_or(full).to_string()
}

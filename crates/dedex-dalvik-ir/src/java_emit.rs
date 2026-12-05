//! Java/Kotlin structured (Tier 1), linearized goto (Tier 2), and untyped SSA (Tier 3) emitters.

use std::collections::{HashMap, HashSet};

use dedex_core::{Tier, TypeDescriptor};

use crate::decoder::InvokeKind;
use crate::ssa::{SsaId, SsaMethod, SsaRhs, SsaStmt, SsaStmtKind};
use crate::structurer::{structure_ssa_regions_with_handlers, StructuredRegion};
use dedex_dex::{CatchHandler, DexFile, TryItem};

/// Emits Java/Kotlin pseudocode from SSA IR at the requested tier.
pub fn emit_java_from_ssa(
    signature_header: &str,
    ssa: &SsaMethod,
    types: &HashMap<SsaId, String>,
    tier: Tier,
) -> String {
    emit_java_from_ssa_full(signature_header, ssa, &[], &[], None, types, tier)
}

/// Emits structured Java/Kotlin pseudocode using `TryItem` exception regions for Tier 1.
pub fn emit_java_from_ssa_with_tries(
    signature_header: &str,
    ssa: &SsaMethod,
    tries: &[TryItem],
    types: &HashMap<SsaId, String>,
    tier: Tier,
) -> String {
    emit_java_from_ssa_full(signature_header, ssa, tries, &[], None, types, tier)
}

/// Emits structured Java/Kotlin pseudocode with full `CatchHandler` types, `finally`, and DEX metadata.
pub fn emit_java_from_ssa_full(
    signature_header: &str,
    ssa: &SsaMethod,
    tries: &[TryItem],
    catch_handlers: &[CatchHandler],
    dex: Option<&DexFile<'_>>,
    types: &HashMap<SsaId, String>,
    tier: Tier,
) -> String {
    let mut out = String::new();
    out.push_str(signature_header);
    out.push_str(" {\n");

    let use_types = matches!(tier, Tier::Tier1Structured | Tier::Tier2LinearizedGoto);
    let mut declared = HashSet::new();

    let ctx = VarContext::build(signature_header, ssa, types);
    if matches!(tier, Tier::Tier1Structured) {
        let region = structure_ssa_regions_with_handlers(ssa, tries, catch_handlers, dex);
        emit_region(
            &mut out,
            &region,
            types,
            use_types,
            tier,
            1,
            &mut declared,
            Some(&ctx),
            dex,
        );
    } else {
        for (b_idx, block) in ssa.blocks.iter().enumerate() {
            if matches!(tier, Tier::Tier2LinearizedGoto) && b_idx > 0 {
                out.push_str(&format!("  B{}:\n", block.id));
            }
            for stmt in &block.stmts {
                emit_stmt(
                    &mut out,
                    stmt,
                    types,
                    use_types,
                    tier,
                    1,
                    &mut declared,
                    Some(&ctx),
                    dex,
                );
            }
        }
    }

    let is_void = signature_header.starts_with("void ") || signature_header.contains(" void ");
    if is_void && out.ends_with("    return;\n") {
        let new_len = out.len() - "    return;\n".len();
        out.truncate(new_len);
    }

    out.push_str("}\n");
    out
}

struct VarContext {
    names: HashMap<SsaId, String>,
    skip_assign: HashSet<SsaId>,
    inline_rhs: HashMap<SsaId, SsaRhs>,
    ctor_merged: HashMap<SsaId, SsaId>,
    /// Maps `StringBuilder.toString()` destination `SsaId` -> appended argument `SsaId`s.
    sb_chains: HashMap<SsaId, Vec<SsaId>>,
}

fn parse_sig_param_names(signature_header: &str) -> Vec<String> {
    let Some(open) = signature_header.find('(') else {
        return Vec::new();
    };
    let Some(close) = signature_header.rfind(')') else {
        return Vec::new();
    };
    if close <= open + 1 {
        return Vec::new();
    }
    signature_header[open + 1..close]
        .split(',')
        .filter_map(|part| part.split_whitespace().last().map(str::to_string))
        .collect()
}

impl VarContext {
    fn build(signature_header: &str, ssa: &SsaMethod, types: &HashMap<SsaId, String>) -> Self {
        let sig_params = parse_sig_param_names(signature_header);
        let mut names = HashMap::new();
        let mut skip_assign = HashSet::new();
        let mut alias: HashMap<SsaId, SsaId> = HashMap::new();
        let mut defs: HashMap<SsaId, &SsaRhs> = HashMap::new();
        let mut use_counts: HashMap<SsaId, usize> = HashMap::new();
        let mut new_insts: HashMap<SsaId, String> = HashMap::new();
        let mut ctor_merged = HashMap::new();

        for block in &ssa.blocks {
            for stmt in &block.stmts {
                match &stmt.kind {
                    SsaStmtKind::Assign { dst, rhs } => {
                        defs.insert(*dst, rhs);
                        match rhs {
                            SsaRhs::Param { name, .. } => {
                                let mapped = if let Some(idx_str) = name.strip_prefix('p') {
                                    idx_str
                                        .parse::<usize>()
                                        .ok()
                                        .and_then(|idx| sig_params.get(idx))
                                        .cloned()
                                        .unwrap_or_else(|| name.clone())
                                } else {
                                    name.clone()
                                };
                                names.insert(*dst, mapped);
                                skip_assign.insert(*dst);
                            }
                            SsaRhs::Var(src) => {
                                alias.insert(*dst, *src);
                                skip_assign.insert(*dst);
                            }
                            SsaRhs::NewInstance(ty) => {
                                new_insts.insert(*dst, ty.clone());
                            }
                            _ => {}
                        }
                        for u in rhs_uses(rhs) {
                            *use_counts.entry(u).or_insert(0) += 1;
                        }
                    }
                    SsaStmtKind::InvokeVoid {
                        kind,
                        owner,
                        name,
                        args,
                    } => {
                        if *kind == InvokeKind::Direct && name == "<init>" {
                            if let Some(&recv) = args.first() {
                                if new_insts.get(&recv).is_some_and(|t| t == owner) {
                                    skip_assign.insert(recv);
                                    ctor_merged.insert(recv, recv);
                                }
                            }
                        }
                        for &a in args {
                            *use_counts.entry(a).or_insert(0) += 1;
                        }
                    }
                    SsaStmtKind::InvokeCustomVoid { args, .. } => {
                        for &a in args {
                            *use_counts.entry(a).or_insert(0) += 1;
                        }
                    }
                    SsaStmtKind::FieldPut { obj, val, .. } => {
                        if let Some(o) = obj {
                            *use_counts.entry(*o).or_insert(0) += 1;
                        }
                        *use_counts.entry(*val).or_insert(0) += 1;
                    }
                    SsaStmtKind::ArrayPut { arr, idx, val } => {
                        *use_counts.entry(*arr).or_insert(0) += 1;
                        *use_counts.entry(*idx).or_insert(0) += 1;
                        *use_counts.entry(*val).or_insert(0) += 1;
                    }
                    SsaStmtKind::CondBranch { lhs, rhs, .. } => {
                        *use_counts.entry(*lhs).or_insert(0) += 1;
                        if let Some(r) = rhs {
                            *use_counts.entry(*r).or_insert(0) += 1;
                        }
                    }
                    SsaStmtKind::Switch { expr, .. } => {
                        *use_counts.entry(*expr).or_insert(0) += 1;
                    }
                    SsaStmtKind::Return(Some(v)) | SsaStmtKind::Throw(v) => {
                        *use_counts.entry(*v).or_insert(0) += 1;
                    }
                    SsaStmtKind::Monitor { reg, .. } => {
                        *use_counts.entry(*reg).or_insert(0) += 1;
                    }
                    SsaStmtKind::Goto { .. }
                    | SsaStmtKind::Return(None)
                    | SsaStmtKind::RawComment(_) => {}
                }
            }
        }

        // Resolve copy chains
        let resolve_alias = |mut id: SsaId| -> SsaId {
            for _ in 0..8 {
                if let Some(&next) = alias.get(&id) {
                    id = next;
                } else {
                    break;
                }
            }
            id
        };
        let all_ids: Vec<SsaId> = defs.keys().copied().collect();
        for id in all_ids {
            let root = resolve_alias(id);
            if root != id {
                if let Some(n) = names.get(&root).cloned() {
                    names.insert(id, n);
                }
            }
        }

        // Single-use pure expression inlining within same block (adjacent or simple constants)
        let mut inline_rhs = HashMap::new();
        for block in &ssa.blocks {
            for (idx, stmt) in block.stmts.iter().enumerate() {
                if let SsaStmtKind::Assign { dst, rhs } = &stmt.kind {
                    if skip_assign.contains(dst) {
                        continue;
                    }
                    let is_pure_inline = matches!(
                        rhs,
                        SsaRhs::IntConst(_, _) | SsaRhs::StrConst(_) | SsaRhs::ClassConst(_)
                    ) || (use_counts.get(dst).copied().unwrap_or(0) == 1
                        && idx + 1 < block.stmts.len()
                        && matches!(
                            rhs,
                            SsaRhs::Binary { .. }
                                | SsaRhs::BinaryLit { .. }
                                | SsaRhs::Unary { .. }
                                | SsaRhs::ArrayLength(_)
                        ));
                    if is_pure_inline && use_counts.get(dst).copied().unwrap_or(0) <= 2 {
                        inline_rhs.insert(*dst, rhs.clone());
                        skip_assign.insert(*dst);
                    }
                }
            }
        }

        // Assign readable names to remaining variables
        let mut used_names: HashSet<String> = names.values().cloned().collect();
        for block in &ssa.blocks {
            for stmt in &block.stmts {
                if let SsaStmtKind::Assign { dst, rhs } = &stmt.kind {
                    let root = resolve_alias(*dst);
                    if names.contains_key(&root) || skip_assign.contains(&root) {
                        if let Some(n) = names.get(&root).cloned() {
                            names.insert(*dst, n);
                        }
                        continue;
                    }
                    let base = suggest_var_name(types.get(&root).map(String::as_str), Some(rhs));
                    let candidate = unique_var_name(&base, &mut used_names);
                    names.insert(root, candidate.clone());
                    names.insert(*dst, candidate);
                }
            }
        }

        // Detect StringBuilder().append(...)...toString() chains within each block
        let mut sb_chains: HashMap<SsaId, Vec<SsaId>> = HashMap::new();
        for block in &ssa.blocks {
            let mut active_sb: HashMap<SsaId, Vec<SsaId>> = HashMap::new();
            for stmt in &block.stmts {
                match &stmt.kind {
                    SsaStmtKind::Assign {
                        dst,
                        rhs: SsaRhs::NewInstance(cls),
                    } if cls == "Ljava/lang/StringBuilder;" => {
                        active_sb.insert(*dst, Vec::new());
                    }
                    SsaStmtKind::InvokeVoid {
                        owner, name, args, ..
                    } if owner == "Ljava/lang/StringBuilder;" && name == "<init>" => {
                        if let Some(&sb) = args.first() {
                            if let Some(parts) = active_sb.get_mut(&sb) {
                                if let Some(&init_arg) = args.get(1) {
                                    parts.push(init_arg);
                                }
                            }
                        }
                    }
                    SsaStmtKind::Assign {
                        dst,
                        rhs:
                            SsaRhs::Invoke {
                                owner, name, args, ..
                            },
                    } if owner == "Ljava/lang/StringBuilder;" && name == "append" => {
                        if let (Some(&sb), Some(&arg)) = (args.first(), args.get(1)) {
                            if let Some(mut parts) = active_sb.remove(&sb) {
                                parts.push(arg);
                                active_sb.insert(*dst, parts);
                                active_sb
                                    .insert(sb, active_sb.get(dst).cloned().unwrap_or_default());
                            }
                        }
                    }
                    SsaStmtKind::Assign {
                        dst,
                        rhs:
                            SsaRhs::Invoke {
                                owner, name, args, ..
                            },
                    } if owner == "Ljava/lang/StringBuilder;" && name == "toString" => {
                        if let Some(&sb) = args.first() {
                            if let Some(parts) = active_sb.get(&sb) {
                                if !parts.is_empty() {
                                    sb_chains.insert(*dst, parts.clone());
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        Self {
            names,
            skip_assign,
            inline_rhs,
            ctor_merged,
            sb_chains,
        }
    }

    fn var_str(&self, id: SsaId, depth: usize) -> String {
        if depth < 3 {
            if let Some(rhs) = self.inline_rhs.get(&id) {
                return format_rhs_ctx(rhs, Some(self), depth + 1);
            }
        }
        self.names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("v{id}"))
    }

    fn rewrite_expr(&self, expr: &str) -> String {
        let mut out = String::with_capacity(expr.len());
        let bytes = expr.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'v'
                && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                if end > start
                    && (end == bytes.len()
                        || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_'))
                {
                    if let Ok(id) = expr[start..end].parse::<SsaId>() {
                        out.push_str(&self.var_str(id, 0));
                        i = end;
                        continue;
                    }
                }
            }
            out.push(bytes[i] as char);
            i += 1;
        }
        out
    }
}

fn rhs_uses(rhs: &SsaRhs) -> Vec<SsaId> {
    match rhs {
        SsaRhs::Var(v) | SsaRhs::ArrayLength(v) | SsaRhs::Unary { src: v, .. } => vec![*v],
        SsaRhs::NewArray { len, .. } => vec![*len],
        SsaRhs::CheckCast { val, .. } | SsaRhs::InstanceOf { val, .. } => vec![*val],
        SsaRhs::ArrayGet { arr, idx } => vec![*arr, *idx],
        SsaRhs::FieldGet { obj: Some(o), .. } => vec![*o],
        SsaRhs::Invoke { args, .. }
        | SsaRhs::InvokeCustom { args, .. }
        | SsaRhs::FilledNewArray { args, .. } => args.clone(),
        SsaRhs::Binary { lhs, rhs, .. } => vec![*lhs, *rhs],
        SsaRhs::BinaryLit { lhs, .. } => vec![*lhs],
        SsaRhs::Phi(inc) => inc.iter().map(|(_, id)| *id).collect(),
        _ => Vec::new(),
    }
}

fn suggest_var_name(desc_opt: Option<&str>, rhs_opt: Option<&SsaRhs>) -> String {
    if let Some(rhs) = rhs_opt {
        match rhs {
            SsaRhs::Invoke { name, .. } => {
                if let Some(rest) = name.strip_prefix("get").filter(|r| !r.is_empty()) {
                    return to_safe_camel(rest);
                }
                if let Some(rest) = name.strip_prefix("is").filter(|r| !r.is_empty()) {
                    return to_safe_camel(rest);
                }
                if name == "findViewById" {
                    return "view".to_string();
                }
            }
            SsaRhs::FieldGet { name, .. } => {
                let trimmed = name
                    .strip_prefix("m")
                    .filter(|r| r.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
                    .unwrap_or(name);
                if !trimmed.is_empty() && !trimmed.contains('$') {
                    return to_safe_camel(trimmed);
                }
            }
            _ => {}
        }
    }
    let Some(desc) = desc_opt else {
        return "value".to_string();
    };
    if desc.starts_with('[') {
        return match desc {
            "[B" => "bytes".to_string(),
            "[C" => "chars".to_string(),
            "[I" => "ints".to_string(),
            "[Ljava/lang/String;" => "strings".to_string(),
            _ => "items".to_string(),
        };
    }
    match desc {
        "I" => "count".to_string(),
        "J" => "timestamp".to_string(),
        "F" => "floatVal".to_string(),
        "D" => "doubleVal".to_string(),
        "Z" => "enabled".to_string(),
        "B" => "byteVal".to_string(),
        "C" => "ch".to_string(),
        "S" => "shortVal".to_string(),
        "Ljava/lang/String;" => "text".to_string(),
        "Ljava/lang/StringBuilder;" => "sb".to_string(),
        "Landroid/content/Context;" => "context".to_string(),
        "Landroid/content/Intent;" => "intent".to_string(),
        "Landroid/os/Bundle;" => "bundle".to_string(),
        "Landroid/view/View;" => "view".to_string(),
        "Ljava/util/List;" | "Ljava/util/ArrayList;" => "list".to_string(),
        "Ljava/util/Map;" | "Ljava/util/HashMap;" => "map".to_string(),
        _ => {
            let simple = desc
                .trim_start_matches('L')
                .trim_end_matches(';')
                .rsplit('/')
                .next()
                .unwrap_or("obj");
            let clean = simple.rsplit('$').next().unwrap_or(simple);
            to_safe_camel(clean)
        }
    }
}

fn to_safe_camel(s: &str) -> String {
    let clean: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let mut chars = clean.chars();
    let Some(first) = chars.next() else {
        return "value".to_string();
    };
    if !first.is_ascii_alphabetic() {
        return "value".to_string();
    }
    let camel = format!("{}{}", first.to_ascii_lowercase(), chars.as_str());
    match camel.as_str() {
        "class" | "return" | "int" | "long" | "boolean" | "float" | "double" | "byte" | "char"
        | "short" | "void" | "default" | "switch" | "case" | "package" | "import" | "null"
        | "true" | "false" | "this" | "super" | "new" | "try" | "catch" | "throw" | "if"
        | "else" | "while" | "do" | "for" | "break" | "continue" => format!("{camel}Val"),
        _ => camel,
    }
}

fn unique_var_name(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    for n in 2..1000 {
        let cand = format!("{base}{n}");
        if used.insert(cand.clone()) {
            return cand;
        }
    }
    format!("{base}_x")
}

#[allow(clippy::too_many_arguments)]
fn emit_region(
    out: &mut String,
    region: &StructuredRegion,
    types: &HashMap<SsaId, String>,
    use_types: bool,
    tier: Tier,
    indent: usize,
    declared: &mut HashSet<SsaId>,
    ctx: Option<&VarContext>,
    dex: Option<&DexFile<'_>>,
) {
    let pad = "    ".repeat(indent);
    match region {
        StructuredRegion::Seq(items) => {
            for item in items {
                emit_region(
                    out, item, types, use_types, tier, indent, declared, ctx, dex,
                );
            }
        }
        StructuredRegion::Block(stmts) => {
            for stmt in stmts {
                emit_stmt(
                    out, stmt, types, use_types, tier, indent, declared, ctx, dex,
                );
            }
        }
        StructuredRegion::IfElse {
            cond_expr,
            then_branch,
            else_branch,
        } => {
            let cond = ctx
                .map(|c| c.rewrite_expr(cond_expr))
                .unwrap_or_else(|| cond_expr.clone());
            out.push_str(&format!("{pad}if ({cond}) {{\n"));
            emit_region(
                out,
                then_branch,
                types,
                use_types,
                tier,
                indent + 1,
                declared,
                ctx,
                dex,
            );
            if let Some(eb) = else_branch {
                out.push_str(&format!("{pad}}} else {{\n"));
                emit_region(
                    out,
                    eb,
                    types,
                    use_types,
                    tier,
                    indent + 1,
                    declared,
                    ctx,
                    dex,
                );
            }
            out.push_str(&format!("{pad}}}\n"));
        }
        StructuredRegion::While { cond_expr, body } => {
            let cond = ctx
                .map(|c| c.rewrite_expr(cond_expr))
                .unwrap_or_else(|| cond_expr.clone());
            out.push_str(&format!("{pad}while ({cond}) {{\n"));
            emit_region(
                out,
                body,
                types,
                use_types,
                tier,
                indent + 1,
                declared,
                ctx,
                dex,
            );
            out.push_str(&format!("{pad}}}\n"));
        }
        StructuredRegion::DoWhile { body, cond_expr } => {
            let cond = ctx
                .map(|c| c.rewrite_expr(cond_expr))
                .unwrap_or_else(|| cond_expr.clone());
            out.push_str(&format!("{pad}do {{\n"));
            emit_region(
                out,
                body,
                types,
                use_types,
                tier,
                indent + 1,
                declared,
                ctx,
                dex,
            );
            out.push_str(&format!("{pad}}} while ({cond});\n"));
        }
        StructuredRegion::Switch {
            expr,
            cases,
            default,
        } => {
            let sw_expr = ctx
                .map(|c| c.rewrite_expr(expr))
                .unwrap_or_else(|| expr.clone());
            out.push_str(&format!("{pad}switch ({sw_expr}) {{\n"));
            for (val, body) in cases {
                out.push_str(&format!("{pad}    case {val}:\n"));
                emit_region(
                    out,
                    body,
                    types,
                    use_types,
                    tier,
                    indent + 2,
                    declared,
                    ctx,
                    dex,
                );
                if !ends_with_terminator(body) {
                    out.push_str(&format!("{pad}        break;\n"));
                }
            }
            if let Some(def) = default {
                out.push_str(&format!("{pad}    default:\n"));
                emit_region(
                    out,
                    def,
                    types,
                    use_types,
                    tier,
                    indent + 2,
                    declared,
                    ctx,
                    dex,
                );
            }
            out.push_str(&format!("{pad}}}\n"));
        }
        StructuredRegion::TryCatch {
            try_body,
            catch_blocks,
        } => {
            out.push_str(&format!("{pad}try {{\n"));
            emit_region(
                out,
                try_body,
                types,
                use_types,
                tier,
                indent + 1,
                declared,
                ctx,
                dex,
            );
            for (ex_ty, c_body) in catch_blocks {
                if ex_ty == "finally" {
                    out.push_str(&format!("{pad}}} finally {{\n"));
                } else {
                    out.push_str(&format!("{pad}}} catch ({ex_ty} e) {{\n"));
                }
                emit_region(
                    out,
                    c_body,
                    types,
                    use_types,
                    tier,
                    indent + 1,
                    declared,
                    ctx,
                    dex,
                );
            }
            out.push_str(&format!("{pad}}}\n"));
        }
        StructuredRegion::Synchronized { lock_reg, body } => {
            let lock_name = ctx
                .map(|c| c.var_str(*lock_reg, 0))
                .unwrap_or_else(|| format!("v{lock_reg}"));
            out.push_str(&format!("{pad}synchronized ({lock_name}) {{\n"));
            emit_region(
                out,
                body,
                types,
                use_types,
                tier,
                indent + 1,
                declared,
                ctx,
                dex,
            );
            out.push_str(&format!("{pad}}}\n"));
        }
    }
}

fn ends_with_terminator(region: &StructuredRegion) -> bool {
    match region {
        StructuredRegion::Block(stmts) => matches!(
            stmts.last().map(|s| &s.kind),
            Some(SsaStmtKind::Return(_) | SsaStmtKind::Throw(_))
        ),
        StructuredRegion::Seq(items) => items.last().is_some_and(ends_with_terminator),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_stmt(
    out: &mut String,
    stmt: &SsaStmt,
    types: &HashMap<SsaId, String>,
    use_types: bool,
    tier: Tier,
    indent: usize,
    declared: &mut HashSet<SsaId>,
    ctx: Option<&VarContext>,
    dex: Option<&DexFile<'_>>,
) {
    let pad = "    ".repeat(indent);
    let vname = |id: SsaId| -> String {
        ctx.map(|c| c.var_str(id, 0))
            .unwrap_or_else(|| format!("v{id}"))
    };
    match &stmt.kind {
        SsaStmtKind::Assign { dst, rhs } => {
            if ctx.is_some_and(|c| c.skip_assign.contains(dst)) {
                return;
            }
            let var_name = vname(*dst);
            let ty_prefix = if use_types && declared.insert(*dst) {
                types
                    .get(dst)
                    .and_then(|d| TypeDescriptor::parse(d))
                    .map(|t| format!("{} ", short_java_type(&t.to_java_name())))
                    .unwrap_or_else(|| "var ".to_string())
            } else {
                String::new()
            };
            let rhs_str = if let Some(parts) = ctx.and_then(|c| c.sb_chains.get(dst)) {
                parts
                    .iter()
                    .map(|id| vname(*id))
                    .collect::<Vec<_>>()
                    .join(" + ")
            } else {
                match rhs {
                    SsaRhs::IntConst(0, false)
                        if types
                            .get(dst)
                            .is_some_and(|t| t.starts_with('L') || t.starts_with('[')) =>
                    {
                        "null".to_string()
                    }
                    SsaRhs::IntConst(v, false)
                        if types.get(dst).is_some_and(|t| t == "Z") && (*v == 0 || *v == 1) =>
                    {
                        if *v == 1 {
                            "true".to_string()
                        } else {
                            "false".to_string()
                        }
                    }
                    _ => format_rhs_ctx_dex(rhs, ctx, dex, 0),
                }
            };
            out.push_str(&format!("{pad}{ty_prefix}{var_name} = {rhs_str};\n"));
        }
        SsaStmtKind::InvokeVoid {
            kind,
            owner,
            name,
            args,
        } => {
            if matches!(tier, Tier::Tier1Structured)
                && owner == "Lkotlin/jvm/internal/Intrinsics;"
                && name.starts_with("check")
            {
                return;
            }
            let short_cls = short_desc(owner);
            let call = format_invoke_expr(*kind, &short_cls, name, args, ctx);
            if *kind == InvokeKind::Direct && name == "<init>" {
                if let Some(&recv) = args.first() {
                    let recv_name = vname(recv);
                    if recv_name == "this" {
                        if owner == "Ljava/lang/Object;" && args.len() == 1 {
                            return;
                        }
                        let rest = if args.len() > 1 { &args[1..] } else { &[] };
                        out.push_str(&format!("{pad}super({});\n", format_args(rest, ctx)));
                        return;
                    }
                    let ty_prefix = if use_types
                        && ctx.is_some_and(|c| c.ctor_merged.contains_key(&recv))
                        && declared.insert(recv)
                    {
                        format!("{short_cls} ")
                    } else {
                        String::new()
                    };
                    out.push_str(&format!("{pad}{ty_prefix}{recv_name} = {call};\n"));
                    return;
                }
            }
            out.push_str(&format!("{pad}{call};\n"));
        }
        SsaStmtKind::InvokeCustomVoid {
            call_site_idx,
            args,
        } => {
            if let Some(cs) = dex.and_then(|d| d.call_site(*call_site_idx)) {
                out.push_str(&format!(
                    "{pad}/* invokedynamic {} */ ({});\n",
                    cs.method_name,
                    format_args(args, ctx)
                ));
            } else {
                out.push_str(&format!(
                    "{pad}/* invokedynamic #{call_site_idx} */ ({});\n",
                    format_args(args, ctx)
                ));
            }
        }
        SsaStmtKind::FieldPut {
            obj,
            owner,
            name,
            val,
            ..
        } => {
            let recv = match obj {
                Some(o) => vname(*o),
                None => owner
                    .trim_start_matches('L')
                    .trim_end_matches(';')
                    .rsplit('/')
                    .next()
                    .unwrap_or("Class")
                    .to_string(),
            };
            out.push_str(&format!("{pad}{recv}.{name} = {};\n", vname(*val)));
        }
        SsaStmtKind::ArrayPut { arr, idx, val } => {
            out.push_str(&format!(
                "{pad}{}[{}] = {};\n",
                vname(*arr),
                vname(*idx),
                vname(*val)
            ));
        }
        SsaStmtKind::CondBranch {
            cond,
            lhs,
            rhs,
            target_block,
            ..
        } => {
            let rhs_str = match rhs {
                Some(r) => vname(*r),
                None => "0".to_string(),
            };
            if matches!(tier, Tier::Tier2LinearizedGoto) {
                out.push_str(&format!(
                    "{pad}if ({} {} {rhs_str}) goto B{target_block};\n",
                    vname(*lhs),
                    cond.as_java()
                ));
            } else {
                out.push_str(&format!(
                    "{pad}if ({} {} {rhs_str}) {{ /* -> B{target_block} */ }}\n",
                    vname(*lhs),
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
            out.push_str(&format!("{pad}// switch ({})\n", vname(*expr)));
        }
        SsaStmtKind::Return(Some(v)) => out.push_str(&format!("{pad}return {};\n", vname(*v))),
        SsaStmtKind::Return(None) => out.push_str(&format!("{pad}return;\n")),
        SsaStmtKind::Throw(v) => out.push_str(&format!("{pad}throw {};\n", vname(*v))),
        SsaStmtKind::Monitor { reg, enter } => {
            let kw = if *enter {
                "monitorenter"
            } else {
                "monitorexit"
            };
            out.push_str(&format!("{pad}// {kw}({})\n", vname(*reg)));
        }
        SsaStmtKind::RawComment(c) => out.push_str(&format!("{pad}// {c}\n")),
    }
}

fn format_rhs_ctx(rhs: &SsaRhs, ctx: Option<&VarContext>, depth: usize) -> String {
    format_rhs_ctx_dex(rhs, ctx, None, depth)
}

fn format_rhs_ctx_dex(
    rhs: &SsaRhs,
    ctx: Option<&VarContext>,
    dex: Option<&DexFile<'_>>,
    depth: usize,
) -> String {
    let vname = |id: SsaId| -> String {
        ctx.map(|c| c.var_str(id, depth))
            .unwrap_or_else(|| format!("v{id}"))
    };
    match rhs {
        SsaRhs::Var(v) => vname(*v),
        SsaRhs::IntConst(val, true) => format!("{val}L"),
        SsaRhs::IntConst(val, false) => val.to_string(),
        SsaRhs::StrConst(s) => format!("\"{}\"", s.escape_default()),
        SsaRhs::ClassConst(t) => format!("{}.class", short_desc(t)),
        SsaRhs::NewInstance(t) => format!("new {}()", short_desc(t)),
        SsaRhs::NewArray { elem_ty, len } => {
            let elem = elem_ty.strip_prefix('[').unwrap_or(elem_ty);
            format!("new {}[{}]", short_desc(elem), vname(*len))
        }
        SsaRhs::CheckCast { val, ty } => format!("({}) {}", short_desc(ty), vname(*val)),
        SsaRhs::InstanceOf { val, ty } => {
            format!("({} instanceof {})", vname(*val), short_desc(ty))
        }
        SsaRhs::ArrayLength(a) => format!("{}.length", vname(*a)),
        SsaRhs::ArrayGet { arr, idx } => format!("{}[{}]", vname(*arr), vname(*idx)),
        SsaRhs::FieldGet {
            obj, owner, name, ..
        } => match obj {
            Some(o) => format!("{}.{name}", vname(*o)),
            None => format!("{}.{name}", short_desc(owner)),
        },
        SsaRhs::Invoke {
            kind,
            owner,
            name,
            args,
            ..
        } => format_invoke_expr(*kind, &short_desc(owner), name, args, ctx),
        SsaRhs::InvokeCustom {
            call_site_idx,
            args,
        } => {
            if let Some(cs) = dex.and_then(|d| d.call_site(*call_site_idx)) {
                if cs.method_name == "makeConcatWithConstants" {
                    args.iter()
                        .map(|a| vname(*a))
                        .collect::<Vec<_>>()
                        .join(" + ")
                } else {
                    format!(
                        "/* lambda: {} */ ({}) -> {{ /* ... */ }}",
                        cs.method_name,
                        format_args(args, ctx)
                    )
                }
            } else {
                format!("invokedynamic#{call_site_idx}({})", format_args(args, ctx))
            }
        }
        SsaRhs::Binary { op, lhs, rhs } => format!("({} {op} {})", vname(*lhs), vname(*rhs)),
        SsaRhs::BinaryLit { op, lhs, lit } => {
            if *op == "rsub" {
                format!("({lit} - {})", vname(*lhs))
            } else {
                format!("({} {op} {lit})", vname(*lhs))
            }
        }
        SsaRhs::Unary { op, src } => format!("{op}({})", vname(*src)),
        SsaRhs::CaughtException => "e".to_string(),
        SsaRhs::Param { name, .. } => name.clone(),
        SsaRhs::Phi(incoming) => incoming
            .first()
            .map(|(_, id)| vname(*id))
            .unwrap_or_else(|| "0".to_string()),
        SsaRhs::FilledNewArray { ty, args } => {
            let elem = ty.strip_prefix('[').unwrap_or(ty);
            format!(
                "new {}[] {{ {} }}",
                short_desc(elem),
                format_args(args, ctx)
            )
        }
        SsaRhs::MethodHandle(idx) => format!("/* MethodHandle#{idx} */ null"),
        SsaRhs::MethodType(idx) => format!("/* MethodType#{idx} */ null"),
    }
}

fn format_invoke_expr(
    kind: InvokeKind,
    short_cls: &str,
    name: &str,
    args: &[SsaId],
    ctx: Option<&VarContext>,
) -> String {
    match kind {
        InvokeKind::Static | InvokeKind::Polymorphic => {
            format!("{short_cls}.{name}({})", format_args(args, ctx))
        }
        InvokeKind::Direct if name == "<init>" => {
            let rest = if args.len() > 1 { &args[1..] } else { &[] };
            format!("new {short_cls}({})", format_args(rest, ctx))
        }
        _ => {
            if let Some((&recv, rest)) = args.split_first() {
                let recv_str = ctx
                    .map(|c| c.var_str(recv, 0))
                    .unwrap_or_else(|| format!("v{recv}"));
                format!("{recv_str}.{name}({})", format_args(rest, ctx))
            } else {
                format!("{short_cls}.{name}()")
            }
        }
    }
}

fn format_args(args: &[SsaId], ctx: Option<&VarContext>) -> String {
    args.iter()
        .map(|a| {
            ctx.map(|c| c.var_str(*a, 0))
                .unwrap_or_else(|| format!("v{a}"))
        })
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

/// Replaces Android `0x7f......` or decimal `2130706432..=2147483647` resource IDs
/// in emitted Java source with symbolic `R.<type>.<name>` references outside string literals.
#[must_use]
pub fn resolve_android_resources(java_src: &str, res_map: &HashMap<u32, String>) -> String {
    if res_map.is_empty() {
        return java_src.to_string();
    }
    let mut out = String::with_capacity(java_src.len());
    let bytes = java_src.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
            in_str = !in_str;
            out.push('"');
            i += 1;
            continue;
        }
        if !in_str && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_') {
            // Check 0x7f......
            if bytes[i..].starts_with(b"0x7f") || bytes[i..].starts_with(b"0X7f") {
                let mut end = i + 2;
                while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                    end += 1;
                }
                if end - (i + 2) == 8 {
                    if let Ok(id) = u32::from_str_radix(&java_src[i + 2..end], 16) {
                        if let Some(sym) = res_map.get(&id) {
                            out.push_str(sym);
                            i = end;
                            continue;
                        }
                    }
                }
            }
            // Check 10-digit decimal 213... (0x7f000000 = 2130706432)
            if bytes[i..].starts_with(b"213") {
                let mut end = i;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                if end - i == 10 && (end == bytes.len() || !bytes[end].is_ascii_alphanumeric()) {
                    if let Ok(id) = java_src[i..end].parse::<u32>() {
                        if (0x7f00_0000..=0x7fff_ffff).contains(&id) {
                            if let Some(sym) = res_map.get(&id) {
                                out.push_str(sym);
                                i = end;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        if let Some(ch) = java_src[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

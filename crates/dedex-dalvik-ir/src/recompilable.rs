//! Recompilable Java compilation-unit emitter for round-trip verification.

use std::collections::{BTreeSet, HashMap};

use dedex_core::TypeDescriptor;
use dedex_dex::{
    extract_generic_signature, extract_kotlin_metadata, ClassAnnotations, ClassOutline,
    DexAnnotation, DexFile,
};

use crate::cascade::DecompiledClass;
use crate::kotlin_sugar::detect_class_sugar;

fn find_class_annotations(dex: &DexFile<'_>, descriptor: &str) -> ClassAnnotations {
    for idx in 0..dex.class_count() {
        if let Ok(outline) = dex.class_outline(idx) {
            if outline.descriptor == descriptor {
                return dex.class_annotations(idx).unwrap_or_default();
            }
        }
    }
    ClassAnnotations::default()
}

fn format_java_annotations(anns: &[DexAnnotation], indent: &str) -> String {
    let mut out = String::new();
    for ann in anns {
        if ann.type_desc.starts_with("Ldalvik/annotation/") || ann.type_desc == "Lkotlin/Metadata;"
        {
            continue;
        }
        if let Some(td) = TypeDescriptor::parse(&ann.type_desc) {
            let name = td.to_java_name();
            let simple = name.rsplit('.').next().unwrap_or(&name);
            out.push_str(&format!("{indent}@{simple}\n"));
        }
    }
    out
}

fn collect_import(
    desc: &str,
    current_pkg: &str,
    imports: &mut BTreeSet<String>,
    seen_simple: &mut HashMap<String, String>,
) {
    if let Some(td) = TypeDescriptor::parse(desc) {
        let java_ty = td.to_java_name();
        let base = java_ty.trim_end_matches("[]");
        if let Some((pkg, simple)) = base.rsplit_once('.') {
            if pkg != "java.lang" && pkg != current_pkg && !simple.is_empty() {
                let clean = base.replace('$', ".");
                if let Some(prev) = seen_simple.get(simple) {
                    if prev != &clean {
                        return;
                    }
                } else {
                    seen_simple.insert(simple.to_string(), clean.clone());
                }
                imports.insert(clean);
            }
        }
    }
}

/// Emits a complete, syntactically valid `.java` compilation unit for a `DecompiledClass`.
pub fn emit_recompilable_java_unit(
    dex: &DexFile<'_>,
    outline: &ClassOutline,
    cls: &DecompiledClass,
) -> String {
    let mut out = String::new();
    let full_name = cls.java_name.replace('$', "_");
    let current_pkg = full_name.rsplit_once('.').map(|(pkg, _)| pkg).unwrap_or("");
    if !current_pkg.is_empty() {
        out.push_str(&format!("package {current_pkg};\n\n"));
    }

    let mut imports = BTreeSet::new();
    let mut seen_simple = HashMap::new();
    if let Some(ref sup) = outline.superclass {
        collect_import(sup, current_pkg, &mut imports, &mut seen_simple);
    }
    for iface in &outline.interfaces {
        collect_import(iface, current_pkg, &mut imports, &mut seen_simple);
    }
    for f in outline
        .static_fields
        .iter()
        .chain(outline.instance_fields.iter())
    {
        if let Ok(fref) = dex.field_ref(f.field_idx) {
            collect_import(&fref.type_desc, current_pkg, &mut imports, &mut seen_simple);
        }
    }
    for m in outline
        .direct_methods
        .iter()
        .chain(outline.virtual_methods.iter())
    {
        if let Ok(mref) = dex.method_ref(m.method_idx) {
            collect_import(
                &mref.return_type,
                current_pkg,
                &mut imports,
                &mut seen_simple,
            );
            for p in &mref.params {
                collect_import(p, current_pkg, &mut imports, &mut seen_simple);
            }
        }
    }
    if !imports.is_empty() {
        for imp in &imports {
            out.push_str(&format!("import {imp};\n"));
        }
        out.push('\n');
    }

    let class_anns = find_class_annotations(dex, &outline.descriptor);
    if let Some(km) = extract_kotlin_metadata(&class_anns.class_annotations) {
        out.push_str(&format!(
            "// Kotlin class (metadata v{:?}, kind={})\n",
            km.metadata_version, km.kind
        ));
    }
    let sugar = detect_class_sugar(dex, outline);
    if !sugar.is_empty() {
        out.push_str(&format!("// Sugar patterns: {:?}\n", sugar));
    }
    if let Some(sig) = extract_generic_signature(&class_anns.class_annotations) {
        out.push_str(&format!("// Generic Signature: {sig}\n"));
    }
    out.push_str(&format_java_annotations(&class_anns.class_annotations, ""));

    let simple_name = full_name.rsplit('.').next().unwrap_or(&full_name);
    let mods = outline.access_flags.to_java_modifiers(false);
    let kind_kw = if outline.access_flags.has(dedex_core::AccessFlags::INTERFACE) {
        "interface"
    } else {
        "class"
    };

    if mods.is_empty() {
        out.push_str(&format!("{kind_kw} {simple_name}"));
    } else {
        out.push_str(&format!("{mods} {kind_kw} {simple_name}"));
    }

    if let Some(ref sup) = outline.superclass {
        if sup != "Ljava/lang/Object;" {
            if let Some(td) = TypeDescriptor::parse(sup) {
                out.push_str(&format!(" extends {}", td.to_java_name()));
            }
        }
    }
    if !outline.interfaces.is_empty() {
        let iface_names: Vec<String> = outline
            .interfaces
            .iter()
            .filter_map(|i| TypeDescriptor::parse(i).map(|td| td.to_java_name()))
            .collect();
        if !iface_names.is_empty() {
            let kw = if outline.access_flags.has(dedex_core::AccessFlags::INTERFACE) {
                "extends"
            } else {
                "implements"
            };
            out.push_str(&format!(" {kw} {}", iface_names.join(", ")));
        }
    }
    out.push_str(" {\n");

    for f in outline
        .static_fields
        .iter()
        .chain(outline.instance_fields.iter())
    {
        if let Ok(fref) = dex.field_ref(f.field_idx) {
            if let Some(f_anns) = class_anns.field_annotations.get(&f.field_idx) {
                out.push_str(&format_java_annotations(f_anns, "    "));
            }
            let f_mods = f.access_flags.to_java_modifiers(false);
            let f_ty = TypeDescriptor::parse(&fref.type_desc)
                .map(|t| t.to_java_name())
                .unwrap_or_else(|| "Object".to_string());
            if f_mods.is_empty() {
                out.push_str(&format!("    {f_ty} {};\n", fref.name));
            } else {
                out.push_str(&format!("    {f_mods} {f_ty} {};\n", fref.name));
            }
        }
    }

    for m in &cls.methods {
        out.push('\n');
        for line in m.data.code.lines() {
            out.push_str("    ");
            out.push_str(line);
            out.push('\n');
        }
    }

    out.push_str("}\n");
    out
}

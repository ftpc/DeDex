//! Fast, zero-config CLI (`dedex`) for inspecting and decompiling Android binaries.
#![forbid(unsafe_code)]

use std::env;
use std::path::Path;
use std::process::ExitCode;

use dedex_agent::{analyze_billing_and_entitlements, triage_package};
use dedex_container::{
    decode_aab_manifest_proto, decode_axml, inspect_signatures, open_package_entries, LenientZip,
    ManifestSummary, ResourceTable, SignatureReport,
};
use dedex_core::{
    detect_file_kind, AndroidFileKind, BudgetConfig, ByteSource, IndexedItem, SymbolIndex,
};
use dedex_dalvik_ir::{
    decode_instructions, decompile_class, emit_recompilable_java_unit, lift_to_ssa,
    ControlFlowGraph, DecompiledClass,
};
use dedex_dex::{extract_embedded_dex_slices, DexFile};
use dedex_hybrid::inspect_hybrid_apk;
use dedex_jni::resolve_jni_xrefs;
use dedex_learn::{evaluate_promotion_gate, synthesize_candidate_rules, FailureCorpus};
use dedex_mcp::run_stdio_server;
use dedex_native::{
    decompile_native_symbol_with_mode, emit_cmake_jni_project, sanitize_c_identifier, ElfFile,
    NativeLiftMode,
};
use dedex_verify::{
    check_javac_recompilable, reverify_method_equivalence, verify_and_heal_method,
    ReverificationReport,
};
use rayon::prelude::*;
use serde::Serialize;

#[derive(Debug, Serialize)]
struct InfoReport {
    path: String,
    file_kind: AndroidFileKind,
    size_bytes: usize,
    manifest: Option<ManifestSummary>,
    signatures: Option<SignatureReport>,
    dex_files: Vec<DexSummary>,
    native_libs: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DexSummary {
    name: String,
    version: String,
    is_compact_dex: bool,
    classes: u32,
    methods: u32,
    strings: u32,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return ExitCode::from(2);
    }

    let cmd = args[1].as_str();
    let as_json = args.iter().any(|a| a == "--json");

    if args.iter().any(|a| a == "--help" || a == "-h") || cmd == "help" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    if cmd == "mcp" {
        return match run_stdio_server() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("MCP server error: {e}");
                ExitCode::from(1)
            }
        };
    }

    let mut positionals: Vec<&str> = Vec::new();
    let mut skip_next = false;
    for arg in args.iter().skip(2) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(
            arg.as_str(),
            "--class" | "--out" | "--symbol" | "--mode" | "--seed" | "--export-cmake"
        ) {
            skip_next = true;
            continue;
        }
        if !arg.starts_with('-') {
            positionals.push(arg.as_str());
        }
    }
    let Some(target) = positionals.first().copied() else {
        print_usage();
        return ExitCode::from(2);
    };

    match cmd {
        "info" => cmd_info(target, as_json),
        "decomp" => {
            let class_filter = args
                .windows(2)
                .find(|w| w[0] == "--class")
                .map(|w| w[1].as_str());
            let out_dir = args
                .windows(2)
                .find(|w| w[0] == "--out")
                .map(|w| w[1].as_str());
            cmd_decomp(target, class_filter, out_dir, as_json)
        }
        "native" => {
            let lib_filter = args
                .windows(2)
                .find(|w| w[0] == "--lib")
                .map(|w| w[1].as_str());
            let fn_filter = args
                .windows(2)
                .find(|w| w[0] == "--fn")
                .map(|w| w[1].as_str());
            let export_cmake = args
                .windows(2)
                .find(|w| w[0] == "--export-cmake")
                .map(|w| w[1].as_str());
            let mode = match args
                .windows(2)
                .find(|w| w[0] == "--mode")
                .map(|w| w[1].as_str())
            {
                Some("fast") => NativeLiftMode::Fast,
                Some("deep") => NativeLiftMode::Deep,
                _ => NativeLiftMode::AutoCascade,
            };
            cmd_native(target, lib_filter, fn_filter, export_cmake, mode, as_json)
        }
        "jni-xrefs" => cmd_jni_xrefs(target, as_json),
        "verify" => {
            let class_filter = args
                .windows(2)
                .find(|w| w[0] == "--class")
                .map(|w| w[1].as_str());
            cmd_verify(target, class_filter, as_json)
        }
        "reverify" => {
            let class_filter = args
                .windows(2)
                .find(|w| w[0] == "--class")
                .map(|w| w[1].as_str());
            let compiler_roundtrip = args.iter().any(|a| a == "--compiler-roundtrip");
            cmd_reverify(target, class_filter, compiler_roundtrip, as_json)
        }
        "learn" => cmd_learn(target, args.iter().any(|a| a == "--apply"), as_json),
        "agent" => cmd_agent(target, as_json),
        "billing-audit" => cmd_billing_audit(target, as_json),
        "hybrid" => cmd_hybrid(target, as_json),
        "arsc" => cmd_arsc(target, as_json),
        "search" => {
            let query = positionals.get(1).copied().unwrap_or("");
            let fuzzy = args.iter().any(|a| a == "--fuzzy");
            cmd_search(target, query, fuzzy, as_json)
        }
        "diff" => {
            let Some(other) = positionals.get(1).copied() else {
                print_usage();
                return ExitCode::from(2);
            };
            cmd_diff(target, other, as_json)
        }
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}

fn print_usage() {
    eprintln!("Usage:");
    eprintln!("  dedex info <file.apk|aab|dex|vdex|oat> [--json]");
    eprintln!(
        "  dedex decomp <file.apk|dex|vdex|oat> [--class <substring>] [--out <dir>] [--json]"
    );
    eprintln!("  dedex native <file.apk|so> [--lib <name>] [--fn <symbol>] [--mode auto|deep|fast] [--export-cmake <dir>] [--json]");
    eprintln!("  dedex jni-xrefs <file.apk> [--json]");
    eprintln!("  dedex hybrid <file.apk> [--json]");
    eprintln!("  dedex arsc <file.apk|resources.arsc> [--json]");
    eprintln!("  dedex verify <file.apk|dex> [--class <substring>] [--json]");
    eprintln!(
        "  dedex reverify <file.apk|dex> [--class <substring>] [--compiler-roundtrip] [--json]"
    );
    eprintln!("  dedex learn <status|evolve> [--apply] [--json]");
    eprintln!("  dedex agent <file.apk> [--json]");
    eprintln!("  dedex billing-audit <file.apk|dex> [--json]");
    eprintln!("  dedex search <file.apk|dex> <pattern> [--fuzzy] [--json]");
    eprintln!("  dedex diff <file_a.apk|dex> <file_b.apk|dex> [--json]");
    eprintln!("  dedex mcp");
}

fn cmd_search(target: &str, query: &str, fuzzy: bool, as_json: bool) -> ExitCode {
    if query.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }
    let source = match ByteSource::from_file(Path::new(target)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error opening '{target}': {e}");
            return ExitCode::from(3);
        }
    };
    let bytes = source.as_bytes();
    let budget = BudgetConfig::default();
    let mut index = SymbolIndex::new();

    if let Ok(zip) = LenientZip::parse(bytes) {
        for entry in zip.dex_entries() {
            if let Ok(raw) = zip.read_entry(entry, &budget) {
                if let Ok(dex) = DexFile::parse(&raw) {
                    for i in 0..dex.class_count() {
                        if let Ok(c) = dex.class_outline(i) {
                            index.insert(IndexedItem {
                                kind: "class",
                                text: c.descriptor,
                                source: entry.name.clone(),
                                offset: None,
                            });
                        }
                    }
                    for m_idx in 0..dex.header().method_ids_size.min(50_000) {
                        if let Ok(m) = dex.method_ref(m_idx) {
                            index.insert(IndexedItem {
                                kind: "method",
                                text: format!("{}->{}", m.class_desc, m.name),
                                source: entry.name.clone(),
                                offset: None,
                            });
                        }
                    }
                }
            }
        }
    } else if let Ok(dex) = DexFile::parse(bytes) {
        for i in 0..dex.class_count() {
            if let Ok(c) = dex.class_outline(i) {
                for m in c.direct_methods.iter().chain(c.virtual_methods.iter()) {
                    if let Ok(mr) = dex.method_ref(m.method_idx) {
                        index.insert(IndexedItem {
                            kind: "method",
                            text: format!("{}::{}", c.descriptor, mr.name),
                            source: target.to_string(),
                            offset: Some(m.code_off as u64),
                        });
                    }
                }
                index.insert(IndexedItem {
                    kind: "class",
                    text: c.descriptor,
                    source: target.to_string(),
                    offset: None,
                });
            }
        }
    }

    let hits = if fuzzy {
        index.fuzzy_search(query, 100)
    } else {
        index.search(query, 100)
    };

    if as_json {
        if let Ok(j) = serde_json::to_string_pretty(&hits) {
            println!("{j}");
        }
    } else {
        for h in hits {
            println!("[{}] {} ({})", h.kind, h.text, h.source);
        }
    }
    ExitCode::SUCCESS
}

fn cmd_reverify(
    target: &str,
    class_filter: Option<&str>,
    compiler_roundtrip: bool,
    as_json: bool,
) -> ExitCode {
    let source = match ByteSource::from_file(Path::new(target)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error opening '{target}': {e}");
            return ExitCode::from(3);
        }
    };
    let bytes = source.as_bytes();
    let budget = BudgetConfig::default();

    let mut dex_buffers = Vec::new();
    if let Ok(zip) = LenientZip::parse(bytes) {
        for entry in zip.dex_entries() {
            if let Ok(raw) = zip.read_entry(entry, &budget) {
                dex_buffers.push(raw);
            }
        }
    } else if DexFile::parse(bytes).is_ok() {
        dex_buffers.push(bytes.to_vec());
    }

    let mut report = ReverificationReport::default();
    let mut sample_java_unit: Option<(String, String)> = None;

    for raw in &dex_buffers {
        if let Ok(dex) = DexFile::parse(raw) {
            for i in 0..dex.class_count() {
                let Ok(outline) = dex.class_outline(i) else {
                    continue;
                };
                if let Some(f) = class_filter {
                    if !outline.descriptor.contains(f) {
                        continue;
                    }
                }
                if compiler_roundtrip && sample_java_unit.is_none() {
                    let cls = decompile_class(&dex, &outline, &budget);
                    let unit = emit_recompilable_java_unit(&dex, &outline, &cls);
                    let simple = cls
                        .java_name
                        .rsplit('.')
                        .next()
                        .unwrap_or("Test")
                        .replace('$', "_");
                    sample_java_unit = Some((format!("{simple}.java"), unit));
                }
                for m in outline
                    .direct_methods
                    .iter()
                    .chain(outline.virtual_methods.iter())
                {
                    if m.code_off == 0 {
                        continue;
                    }
                    let Ok(code_item) = dex.code_item(m.code_off) else {
                        continue;
                    };
                    let insns = decode_instructions(&code_item.insns, budget.max_instructions);
                    let Ok(cfg) =
                        ControlFlowGraph::build_with_code_item(&insns, &code_item, &budget)
                    else {
                        continue;
                    };
                    let ssa = lift_to_ssa(&cfg, &dex);
                    let m_name = dex
                        .method_ref(m.method_idx)
                        .map(|r| format!("{}::{}", outline.descriptor, r.name))
                        .unwrap_or_else(|_| format!("method_{}", m.method_idx));
                    let res = reverify_method_equivalence(&m_name, &insns, &ssa);
                    report.total_methods += 1;
                    if res.status == dedex_core::VerificationStatus::Verified {
                        report.verified_methods += 1;
                    } else if !res.divergences.is_empty() {
                        report.diverged_methods += 1;
                    }
                    report.results.push(res);
                }
            }
        }
    }

    if report.total_methods > 0 {
        report.equivalence_rate = (report.verified_methods as f64) / (report.total_methods as f64);
    }

    if compiler_roundtrip {
        if let Some((fname, src)) = sample_java_unit {
            let (avail, ok, diag) = check_javac_recompilable(&fname, &src);
            report.compiler_available = avail;
            report.recompiled_ok = ok;
            report.compiler_diagnostics = diag;
        }
    }

    if as_json {
        if let Ok(j) = serde_json::to_string_pretty(&report) {
            println!("{j}");
        }
    } else {
        println!(
            "Reverification: {}/{} verified ({:.1}% behavioral equivalence), compiler_available={}",
            report.verified_methods,
            report.total_methods,
            report.equivalence_rate * 100.0,
            report.compiler_available
        );
    }

    ExitCode::SUCCESS
}

fn cmd_verify(target: &str, class_filter: Option<&str>, as_json: bool) -> ExitCode {
    let source = match ByteSource::from_file(Path::new(target)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error opening '{target}': {e}");
            return ExitCode::from(3);
        }
    };
    let bytes = source.as_bytes();
    let kind = detect_file_kind(bytes, Some(target));
    let budget = BudgetConfig::default();
    let mut verified_classes = Vec::new();
    let mut dex_buffers: Vec<Vec<u8>> = Vec::new();

    match kind {
        AndroidFileKind::Apk
        | AndroidFileKind::Aab
        | AndroidFileKind::Xapk
        | AndroidFileKind::Apks
        | AndroidFileKind::Apex => {
            if let Ok(zip) = LenientZip::parse(bytes) {
                for entry in zip.dex_entries() {
                    if let Ok(raw) = zip.read_entry(entry, &budget) {
                        dex_buffers.push(raw);
                    }
                }
            }
        }
        AndroidFileKind::Dex | AndroidFileKind::Cdex => {
            dex_buffers.push(bytes.to_vec());
        }
        AndroidFileKind::Vdex | AndroidFileKind::Odex | AndroidFileKind::Oat => {
            if let Ok(slices) = extract_embedded_dex_slices(bytes) {
                for s in slices {
                    dex_buffers.push(bytes[s.offset..s.offset + s.size].to_vec());
                }
            }
        }
        _ => {}
    }

    for raw in &dex_buffers {
        if let Ok(dex) = DexFile::parse(raw) {
            for i in 0..dex.class_count() {
                if let Ok(outline) = dex.class_outline(i) {
                    if let Some(f) = class_filter {
                        if !outline.descriptor.contains(f) {
                            continue;
                        }
                    }
                    let mut cls = decompile_class(&dex, &outline, &budget);
                    cls.methods = cls
                        .methods
                        .into_iter()
                        .map(|m| verify_and_heal_method(m, None))
                        .collect();
                    verified_classes.push(cls);
                }
            }
        }
    }

    if as_json {
        if let Ok(json) = serde_json::to_string_pretty(&verified_classes) {
            println!("{json}");
        }
    } else {
        println!("Verified {} classes", verified_classes.len());
    }
    ExitCode::SUCCESS
}

fn cmd_learn(subcmd: &str, apply: bool, as_json: bool) -> ExitCode {
    let corpus_path = Path::new(".dedex/failure_corpus.json");
    let corpus = FailureCorpus::load(corpus_path).unwrap_or_default();
    match subcmd {
        "status" => {
            if as_json {
                if let Ok(j) = serde_json::to_string_pretty(&corpus) {
                    println!("{j}");
                }
            } else {
                println!("Failure Corpus entries: {}", corpus.entries.len());
            }
            ExitCode::SUCCESS
        }
        "evolve" => {
            let mut rules = synthesize_candidate_rules(&corpus);
            let mut results = Vec::new();
            for r in &mut rules {
                let res = evaluate_promotion_gate(r, &corpus, |_, _| true);
                if apply && res.passed {
                    r.promoted = true;
                }
                results.push(res);
            }
            if apply {
                let _ = std::fs::create_dir_all(".dedex");
                if let Ok(rules_json) = serde_json::to_string_pretty(&rules) {
                    let _ = std::fs::write(".dedex/promoted_rules.json", rules_json);
                }
            }
            if as_json {
                if let Ok(j) = serde_json::to_string_pretty(&results) {
                    println!("{j}");
                }
            } else {
                println!(
                    "Evaluated {} candidate rules (apply={apply})",
                    results.len()
                );
            }
            ExitCode::SUCCESS
        }
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}

fn cmd_agent(target: &str, as_json: bool) -> ExitCode {
    let corpus_path = Path::new(".dedex/failure_corpus.json");
    match triage_package(Path::new(target), Some(corpus_path)) {
        Ok(report) => {
            if as_json {
                if let Ok(j) = serde_json::to_string_pretty(&report) {
                    println!("{j}");
                }
            } else {
                println!(
                    "Agent Triage: {} | methods={} (tier1={}, fallback={})",
                    report.package_path,
                    report.total_methods,
                    report.tier1_methods,
                    report.fallback_methods
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Agent error: {e}");
            ExitCode::from(3)
        }
    }
}

fn cmd_billing_audit(target: &str, as_json: bool) -> ExitCode {
    let source = match ByteSource::from_file(Path::new(target)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error opening '{target}': {e}");
            return ExitCode::from(3);
        }
    };
    let bytes = source.as_bytes();
    let budget = BudgetConfig::default();
    let mut manifest = None;
    let mut dex_bufs: Vec<Vec<u8>> = Vec::new();
    if let Ok(zip) = LenientZip::parse(bytes) {
        manifest = zip
            .find_entry("AndroidManifest.xml")
            .and_then(|e| zip.read_entry(e, &budget).ok())
            .and_then(|raw| decode_axml(&raw).ok())
            .or_else(|| {
                zip.find_entry("base/manifest/AndroidManifest.xml")
                    .and_then(|e| zip.read_entry(e, &budget).ok())
                    .and_then(|raw| decode_aab_manifest_proto(&raw).ok())
            });
        for entry in zip.dex_entries() {
            if let Ok(raw) = zip.read_entry(entry, &budget) {
                dex_bufs.push(raw);
            }
        }
    } else {
        dex_bufs.push(bytes.to_vec());
    }
    let parsed_dex: Vec<DexFile<'_>> = dex_bufs
        .iter()
        .filter_map(|b| DexFile::parse(b).ok())
        .collect();
    let dex_refs: Vec<&DexFile<'_>> = parsed_dex.iter().collect();
    let report = analyze_billing_and_entitlements(manifest.as_ref(), &dex_refs, &budget);

    if as_json {
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            println!("{json}");
        }
    } else {
        println!(
            "Billing Permissions: BILLING={}, CHECK_LICENSE={}",
            report.has_billing_permission, report.has_check_license_permission
        );
        println!("Detected SDKs: {:?}", report.billing_sdks_detected);
        println!(
            "Entitlement/Billing Symbols: {}",
            report.entitlement_symbols.len()
        );
        for sym in &report.entitlement_symbols {
            println!(
                "  [{:?}] {}::{} {}",
                sym.category, sym.class_desc, sym.method_name, sym.signature
            );
            for t in &sym.controlled_tests {
                println!(
                    "      seed={} -> return={} (steps={}, partial={})",
                    t.seed, t.return_value, t.steps_executed, t.hit_unsupported
                );
            }
        }
        println!("Security Findings: {}", report.security_findings.len());
        for f in &report.security_findings {
            println!(
                "  [{:?}] {} ({}): {}",
                f.severity, f.title, f.rule_id, f.evidence
            );
        }
    }
    ExitCode::SUCCESS
}

fn cmd_hybrid(target: &str, as_json: bool) -> ExitCode {
    let source = match ByteSource::from_file(Path::new(target)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error opening '{target}': {e}");
            return ExitCode::from(3);
        }
    };
    let Ok(zip) = LenientZip::parse(source.as_bytes()) else {
        eprintln!("hybrid requires an APK/ZIP archive.");
        return ExitCode::from(3);
    };
    let report = inspect_hybrid_apk(&zip, &BudgetConfig::default());
    if as_json {
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            println!("{json}");
        }
    } else {
        println!(
            "Hybrid: flutter={} hermes={} il2cpp={} xamarin={} webview={}",
            report.flutter.is_some(),
            report.hermes.is_some(),
            report.il2cpp.is_some(),
            report.xamarin_assemblies.len(),
            report.webview_assets.len()
        );
    }
    ExitCode::SUCCESS
}

fn cmd_arsc(target: &str, as_json: bool) -> ExitCode {
    let source = match ByteSource::from_file(Path::new(target)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error opening '{target}': {e}");
            return ExitCode::from(3);
        }
    };
    let bytes = source.as_bytes();
    let arsc_buf = if let Ok(zip) = LenientZip::parse(bytes) {
        let Some(entry) = zip.find_entry("resources.arsc") else {
            eprintln!("No resources.arsc entry found in archive.");
            return ExitCode::from(3);
        };
        match zip.read_entry(entry, &BudgetConfig::default()) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("Error reading resources.arsc: {e}");
                return ExitCode::from(3);
            }
        }
    } else {
        bytes.to_vec()
    };

    match ResourceTable::parse(&arsc_buf) {
        Ok(table) => {
            if as_json {
                if let Ok(json) = serde_json::to_string_pretty(&table.entries) {
                    println!("{json}");
                }
            } else {
                println!(
                    "Parsed {} resource entries from resources.arsc",
                    table.entries.len()
                );
                for (id, entry) in table.entries.iter().take(30) {
                    println!("  {id:#010x} -> {}/{}", entry.type_name, entry.key_name);
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ARSC parse error: {e}");
            ExitCode::from(3)
        }
    }
}

fn cmd_native(
    target: &str,
    lib_filter: Option<&str>,
    fn_filter: Option<&str>,
    export_cmake: Option<&str>,
    mode: NativeLiftMode,
    as_json: bool,
) -> ExitCode {
    let source = match ByteSource::from_file(Path::new(target)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error opening '{target}': {e}");
            return ExitCode::from(3);
        }
    };
    let bytes = source.as_bytes();
    let kind = detect_file_kind(bytes, Some(target));
    let budget = BudgetConfig::default();

    let mut dex_buffers: Vec<Vec<u8>> = Vec::new();
    let mut lib_buffers: Vec<(String, Vec<u8>)> = Vec::new();
    match kind {
        AndroidFileKind::ElfSo => {
            lib_buffers.push((target.to_string(), bytes.to_vec()));
        }
        AndroidFileKind::Apk
        | AndroidFileKind::Xapk
        | AndroidFileKind::Apks
        | AndroidFileKind::Apex => {
            if let Ok(zip) = LenientZip::parse(bytes) {
                for entry in zip.dex_entries() {
                    if let Ok(buf) = zip.read_entry(entry, &budget) {
                        dex_buffers.push(buf);
                    }
                }
                for entry in zip.native_lib_entries() {
                    if let Some(lf) = lib_filter {
                        if !entry.name.contains(lf) {
                            continue;
                        }
                    }
                    if let Ok(buf) = zip.read_entry(entry, &budget) {
                        lib_buffers.push((entry.name.clone(), buf));
                    }
                }
            }
        }
        _ => {
            eprintln!("Unsupported file format for native lifting: {kind:?}");
            return ExitCode::from(3);
        }
    }

    let jni_sig_map: std::collections::HashMap<String, String> = if !dex_buffers.is_empty() {
        let parsed_dex: Vec<DexFile<'_>> = dex_buffers
            .iter()
            .filter_map(|b| DexFile::parse(b).ok())
            .collect();
        let dex_refs: Vec<&DexFile<'_>> = parsed_dex.iter().collect();
        let parsed_libs: Vec<(String, ElfFile<'_>)> = lib_buffers
            .iter()
            .filter_map(|(n, b)| ElfFile::parse(b).ok().map(|e| (n.clone(), e)))
            .collect();
        let lib_refs: Vec<(&str, &ElfFile<'_>)> =
            parsed_libs.iter().map(|(n, e)| (n.as_str(), e)).collect();
        resolve_jni_xrefs(&dex_refs, &lib_refs)
            .into_iter()
            .filter_map(|x| x.matched_symbol.map(|sym| (sym, x.c_signature)))
            .collect()
    } else {
        std::collections::HashMap::new()
    };

    type NativeLibExport = (
        String,
        Vec<(dedex_native::NativeFunctionHir, Option<String>)>,
    );
    let mut outputs = Vec::new();
    let mut per_lib: Vec<NativeLibExport> = Vec::new();
    for (lib_name, buf) in &lib_buffers {
        if let Ok(elf) = ElfFile::parse(buf) {
            let mut lib_fns = Vec::new();
            for sym in &elf.dynamic_symbols {
                if !sym.is_defined || !sym.is_function {
                    continue;
                }
                if let Some(ff) = fn_filter {
                    if !sym.name.contains(ff) {
                        continue;
                    }
                }
                let sig = jni_sig_map.get(&sym.name).map(String::as_str);
                let art = decompile_native_symbol_with_mode(&elf, sym, sig, &budget, mode);
                lib_fns.push((art.data.clone(), sig.map(str::to_string)));
                outputs.push(art);
            }
            if !lib_fns.is_empty() {
                per_lib.push((lib_name.clone(), lib_fns));
            }
        }
    }

    if let Some(cmake_dir) = export_cmake {
        let out_dir = Path::new(cmake_dir);
        if let Err(e) = std::fs::create_dir_all(out_dir) {
            eprintln!("Error creating '{}': {e}", out_dir.display());
            return ExitCode::from(3);
        }
        let mut exported_files = 0usize;
        for (lib_name, fns) in &per_lib {
            let stem = lib_name
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(lib_name)
                .trim_start_matches("lib")
                .trim_end_matches(".so");
            let c_stem = sanitize_c_identifier(if stem.is_empty() {
                "dedex_native"
            } else {
                stem
            });
            let refs: Vec<(&dedex_native::NativeFunctionHir, Option<&str>)> =
                fns.iter().map(|(f, sig)| (f, sig.as_deref())).collect();
            let proj = emit_cmake_jni_project(lib_name, &refs);
            let lib_dir = if per_lib.len() > 1 {
                out_dir.join(&c_stem)
            } else {
                out_dir.to_path_buf()
            };
            if let Err(e) = std::fs::create_dir_all(&lib_dir)
                .and_then(|_| std::fs::write(lib_dir.join("jni_stubs.h"), &proj.jni_stubs_h))
                .and_then(|_| std::fs::write(lib_dir.join(format!("{c_stem}.c")), &proj.source_c))
                .and_then(|_| std::fs::write(lib_dir.join("CMakeLists.txt"), &proj.cmake_lists))
            {
                eprintln!("Failed to write CMake export to {}: {e}", lib_dir.display());
                return ExitCode::from(1);
            }
            exported_files += 1;
        }
        if !as_json {
            println!(
                "Exported {exported_files} native C/CMake project(s) to {}",
                out_dir.display()
            );
        }
    }

    if as_json {
        if let Ok(json) = serde_json::to_string_pretty(&outputs) {
            println!("{json}");
        }
    } else {
        for art in &outputs {
            println!(
                "// {} ({:?})\n{}",
                art.data.name, art.tier_used, art.data.c_pseudocode
            );
        }
    }
    ExitCode::SUCCESS
}

fn cmd_jni_xrefs(target: &str, as_json: bool) -> ExitCode {
    let source = match ByteSource::from_file(Path::new(target)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error opening '{target}': {e}");
            return ExitCode::from(3);
        }
    };
    let bytes = source.as_bytes();
    let budget = BudgetConfig::default();

    let mut dex_buffers = Vec::new();
    let mut lib_buffers: Vec<(String, Vec<u8>)> = Vec::new();
    if let Ok(zip) = LenientZip::parse(bytes) {
        for entry in zip.dex_entries() {
            if let Ok(buf) = zip.read_entry(entry, &budget) {
                dex_buffers.push(buf);
            }
        }
        for entry in zip.native_lib_entries() {
            if let Ok(buf) = zip.read_entry(entry, &budget) {
                lib_buffers.push((entry.name.clone(), buf));
            }
        }
    }

    let parsed_dex: Vec<DexFile<'_>> = dex_buffers
        .iter()
        .filter_map(|b| DexFile::parse(b).ok())
        .collect();
    let dex_refs: Vec<&DexFile<'_>> = parsed_dex.iter().collect();

    let parsed_libs: Vec<(String, ElfFile<'_>)> = lib_buffers
        .iter()
        .filter_map(|(n, b)| ElfFile::parse(b).ok().map(|e| (n.clone(), e)))
        .collect();
    let lib_refs: Vec<(&str, &ElfFile<'_>)> =
        parsed_libs.iter().map(|(n, e)| (n.as_str(), e)).collect();

    let xrefs = resolve_jni_xrefs(&dex_refs, &lib_refs);
    if as_json {
        if let Ok(json) = serde_json::to_string_pretty(&xrefs) {
            println!("{json}");
        }
    } else {
        for x in &xrefs {
            println!(
                "{}::{} -> {:?} ({})",
                x.java_class, x.method_name, x.binding_kind, x.c_signature
            );
        }
    }
    ExitCode::SUCCESS
}

fn cmd_decomp(
    target: &str,
    class_filter: Option<&str>,
    out_dir: Option<&str>,
    as_json: bool,
) -> ExitCode {
    let source = match ByteSource::from_file(Path::new(target)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error opening '{target}': {e}");
            return ExitCode::from(3);
        }
    };
    let bytes = source.as_bytes();
    let kind = detect_file_kind(bytes, Some(target));
    let budget = BudgetConfig::default();

    let mut dex_buffers: Vec<Vec<u8>> = Vec::new();
    match kind {
        AndroidFileKind::Apk
        | AndroidFileKind::Aab
        | AndroidFileKind::Xapk
        | AndroidFileKind::Apks
        | AndroidFileKind::Apex => {
            if let Ok(bundle) = dedex_container::open_package_entries(bytes, &budget) {
                dex_buffers = bundle.dex_buffers;
            }
        }
        AndroidFileKind::Dex | AndroidFileKind::Cdex => {
            dex_buffers.push(bytes.to_vec());
        }
        AndroidFileKind::Vdex | AndroidFileKind::Odex | AndroidFileKind::Oat => {
            if let Ok(slices) = extract_embedded_dex_slices(bytes) {
                for s in slices {
                    dex_buffers.push(bytes[s.offset..s.offset + s.size].to_vec());
                }
            }
        }
        _ => {
            eprintln!("Unsupported file format for decomp: {kind:?}");
            return ExitCode::from(3);
        }
    }

    let mut classes: Vec<DecompiledClass> = Vec::new();
    for buf in &dex_buffers {
        if let Ok(dex) = DexFile::parse(buf) {
            let count = dex.class_count();
            let decompiled: Vec<DecompiledClass> = (0..count)
                .into_par_iter()
                .filter_map(|idx| {
                    let outline = dex.class_outline(idx).ok()?;
                    if let Some(filter) = class_filter {
                        if !outline.descriptor.contains(filter)
                            && !outline.descriptor.replace('/', ".").contains(filter)
                        {
                            return None;
                        }
                    }
                    Some(decompile_class(&dex, &outline, &budget))
                })
                .collect();
            classes.extend(decompiled);
        }
    }

    if let Some(dir) = out_dir {
        let root = Path::new(dir);
        let mut written = 0usize;
        for cls in &classes {
            let rel = format!("{}.java", cls.java_name.replace('.', "/"));
            if let Ok(dest) = dedex_core::sanitize_export_path(root, &rel) {
                if let Some(parent) = dest.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let mut src = format!("// Class: {}\n", cls.java_name);
                for m in &cls.methods {
                    src.push_str(&format!(
                        "// Tier: {:?} | Verification: {:?}\n{}\n",
                        m.tier_used, m.verification_status, m.data.code
                    ));
                }
                if std::fs::write(&dest, src).is_ok() {
                    written += 1;
                }
            }
        }
        if !as_json {
            println!("Exported {written} Java file(s) to {}", root.display());
        }
    }

    if as_json {
        match serde_json::to_string_pretty(&classes) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("JSON serialization error: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        for cls in &classes {
            println!("// Class: {}", cls.java_name);
            for m in &cls.methods {
                println!(
                    "// [tier={:?}, status={:?}]\n{}",
                    m.tier_used, m.verification_status, m.data.code
                );
            }
        }
    }

    ExitCode::SUCCESS
}

fn cmd_info(target: &str, as_json: bool) -> ExitCode {
    let source = match ByteSource::from_file(Path::new(target)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error opening '{target}': {e}");
            return ExitCode::from(3);
        }
    };

    let bytes = source.as_bytes();
    let kind = detect_file_kind(bytes, Some(target));
    let mut report = InfoReport {
        path: target.to_string(),
        file_kind: kind,
        size_bytes: bytes.len(),
        manifest: None,
        signatures: None,
        dex_files: Vec::new(),
        native_libs: Vec::new(),
    };

    let budget = BudgetConfig::default();

    match kind {
        AndroidFileKind::Apk
        | AndroidFileKind::Xapk
        | AndroidFileKind::Apks
        | AndroidFileKind::Apex
        | AndroidFileKind::Aab => {
            if let Ok(zip) = LenientZip::parse(bytes) {
                report.signatures = inspect_signatures(bytes, &zip).ok();
                if let Some(mf) = zip.find_entry("AndroidManifest.xml") {
                    if let Ok(raw) = zip.read_entry(mf, &budget) {
                        report.manifest = decode_axml(&raw).ok();
                    }
                } else if let Some(aab_mf) = zip.find_entry("base/manifest/AndroidManifest.xml") {
                    if let Ok(raw) = zip.read_entry(aab_mf, &budget) {
                        report.manifest = decode_aab_manifest_proto(&raw).ok();
                    }
                }
                for dex_entry in zip.dex_entries() {
                    if let Ok(raw) = zip.read_entry(dex_entry, &budget) {
                        if let Ok(dex) = DexFile::parse(&raw) {
                            let h = dex.header();
                            report.dex_files.push(DexSummary {
                                name: dex_entry.name.clone(),
                                version: h.version.clone(),
                                is_compact_dex: h.is_compact_dex,
                                classes: h.class_defs_size,
                                methods: h.method_ids_size,
                                strings: h.string_ids_size,
                            });
                        }
                    }
                }
                report.native_libs = zip
                    .native_lib_entries()
                    .into_iter()
                    .map(|e| e.name.clone())
                    .collect();
            }
        }
        AndroidFileKind::Dex | AndroidFileKind::Cdex => {
            if let Ok(dex) = DexFile::parse(bytes) {
                let h = dex.header();
                report.dex_files.push(DexSummary {
                    name: target.to_string(),
                    version: h.version.clone(),
                    is_compact_dex: h.is_compact_dex,
                    classes: h.class_defs_size,
                    methods: h.method_ids_size,
                    strings: h.string_ids_size,
                });
            }
        }
        AndroidFileKind::Vdex | AndroidFileKind::Odex | AndroidFileKind::Oat => {
            if let Ok(slices) = extract_embedded_dex_slices(bytes) {
                for (idx, s) in slices.into_iter().enumerate() {
                    if let Ok(dex) = DexFile::parse(&bytes[s.offset..s.offset + s.size]) {
                        let h = dex.header();
                        report.dex_files.push(DexSummary {
                            name: format!("embedded[{idx}]@{:#x}", s.offset),
                            version: h.version.clone(),
                            is_compact_dex: h.is_compact_dex,
                            classes: h.class_defs_size,
                            methods: h.method_ids_size,
                            strings: h.string_ids_size,
                        });
                    }
                }
            }
        }
        _ => {}
    }

    if as_json {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("JSON serialization error: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        println!(
            "DeDex Info: {} ({:?}, {} bytes)",
            report.path, report.file_kind, report.size_bytes
        );
        if let Some(mf) = &report.manifest {
            println!(
                "  Package: {} (versionCode={:?}, minSdk={:?}, targetSdk={:?})",
                mf.package_name, mf.version_code, mf.min_sdk, mf.target_sdk
            );
        }
        println!("  DEX slices: {}", report.dex_files.len());
        println!("  Native libs: {}", report.native_libs.len());
    }

    ExitCode::SUCCESS
}

#[derive(Serialize)]
struct DiffReport {
    added_classes: Vec<String>,
    removed_classes: Vec<String>,
    added_permissions: Vec<String>,
    removed_permissions: Vec<String>,
    added_native_libs: Vec<String>,
    removed_native_libs: Vec<String>,
}

struct DiffSets {
    classes: std::collections::BTreeSet<String>,
    perms: std::collections::BTreeSet<String>,
    libs: std::collections::BTreeSet<String>,
}

fn collect_diff_sets(path: &str) -> std::result::Result<DiffSets, String> {
    use std::collections::BTreeSet;
    let src = ByteSource::from_file(Path::new(path)).map_err(|e| format!("open '{path}': {e}"))?;
    let bytes = src.as_bytes();
    let kind = detect_file_kind(bytes, Some(path));
    let budget = BudgetConfig::default();

    let mut classes = BTreeSet::new();
    let mut perms = BTreeSet::new();
    let mut libs = BTreeSet::new();

    match kind {
        AndroidFileKind::Dex => {
            if let Ok(dex) = DexFile::parse(bytes) {
                for i in 0..dex.class_count() {
                    if let Ok(o) = dex.class_outline(i) {
                        classes.insert(o.descriptor);
                    }
                }
            }
        }
        _ => {
            let bundle =
                open_package_entries(bytes, &budget).map_err(|e| format!("parse '{path}': {e}"))?;
            if let Some(mf) = bundle.manifest {
                for p in mf.permissions {
                    perms.insert(p);
                }
            }
            for (lib, _) in &bundle.so_buffers {
                libs.insert(lib.clone());
            }
            for db in &bundle.dex_buffers {
                if let Ok(dex) = DexFile::parse(db) {
                    for i in 0..dex.class_count() {
                        if let Ok(o) = dex.class_outline(i) {
                            classes.insert(o.descriptor);
                        }
                    }
                }
            }
        }
    }
    Ok(DiffSets {
        classes,
        perms,
        libs,
    })
}

fn cmd_diff(path_a: &str, path_b: &str, as_json: bool) -> ExitCode {
    let a = match collect_diff_sets(path_a) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Diff error: {e}");
            return ExitCode::from(1);
        }
    };
    let b = match collect_diff_sets(path_b) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Diff error: {e}");
            return ExitCode::from(1);
        }
    };

    let report = DiffReport {
        added_classes: b.classes.difference(&a.classes).cloned().collect(),
        removed_classes: a.classes.difference(&b.classes).cloned().collect(),
        added_permissions: b.perms.difference(&a.perms).cloned().collect(),
        removed_permissions: a.perms.difference(&b.perms).cloned().collect(),
        added_native_libs: b.libs.difference(&a.libs).cloned().collect(),
        removed_native_libs: a.libs.difference(&b.libs).cloned().collect(),
    };

    if as_json {
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            println!("{json}");
        }
    } else {
        println!("DeDex Diff: {path_a} -> {path_b}");
        println!(
            "  Classes: +{} / -{}",
            report.added_classes.len(),
            report.removed_classes.len()
        );
        println!(
            "  Permissions: +{} / -{}",
            report.added_permissions.len(),
            report.removed_permissions.len()
        );
        println!(
            "  Native libs: +{} / -{}",
            report.added_native_libs.len(),
            report.removed_native_libs.len()
        );
    }
    ExitCode::SUCCESS
}

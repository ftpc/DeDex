//! Import/Export for DeDex projects (`.dedex.json`), Android Studio/Gradle Java projects, and Security reports.

use std::fs;
use std::path::Path;

use dedex_agent::playbook::AuditFinding;
use dedex_container::{ManifestSummary, SignatureReport};
use dedex_core::{sanitize_export_path, BudgetConfig};
use dedex_dalvik_ir::{decompile_class, emit_recompilable_java_unit};
use dedex_dex::DexFile;
use dedex_hybrid::HybridReport;
use dedex_jni::JniXref;
use dedex_native::{
    decompile_native_symbol, emit_cmake_jni_project, sanitize_c_identifier, ElfFile,
    NativeFunctionHir,
};
use dedex_verify::verify_and_heal_method;
use serde::{Deserialize, Serialize};

/// Serializable DeDex workspace snapshot (`.dedex.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedexProject {
    pub version: String,
    pub source_package: String,
    pub manifest: Option<ManifestSummary>,
    pub signatures: Option<SignatureReport>,
    pub hybrid: HybridReport,
    pub classes: Vec<String>,
    pub jni_xrefs: Vec<JniXref>,
    pub security_findings: Vec<AuditFinding>,
}

/// Saves a `DedexProject` snapshot to JSON.
pub fn export_dedex_project(path: &Path, project: &DedexProject) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(project).unwrap_or_else(|_| "{}".to_string());
    fs::write(path, json)
}

/// Loads a `DedexProject` snapshot from JSON.
pub fn import_dedex_project(path: &Path) -> Result<DedexProject, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}

/// Summary counts produced by whole-package decompilation.
#[derive(Debug, Clone, Default)]
pub struct WholeDecompileStats {
    pub classes_written: usize,
    pub smali_written: usize,
    pub native_libs_written: usize,
}

fn export_dex_classes<F>(
    java_dir: &Path,
    smali_dir: Option<&Path>,
    dex_buffers: &[Vec<u8>],
    max_classes_per_dex: u32,
    budget: &BudgetConfig,
    mut on_progress: F,
) -> std::io::Result<(usize, usize)>
where
    F: FnMut(f32, String),
{
    let mut classes_written = 0usize;
    let mut smali_written = 0usize;
    let parsed: Vec<DexFile<'_>> = dex_buffers
        .iter()
        .filter_map(|raw| DexFile::parse(raw).ok())
        .collect();
    let total_classes: usize = parsed
        .iter()
        .map(|d| d.class_count().min(max_classes_per_dex) as usize)
        .sum();
    let mut processed = 0usize;

    for (dex_idx, dex) in parsed.iter().enumerate() {
        let count = dex.class_count().min(max_classes_per_dex);
        for i in 0..count {
            processed += 1;
            if processed == 1 || processed.is_multiple_of(150) || processed == total_classes {
                let frac = if total_classes == 0 {
                    0.8
                } else {
                    0.05 + 0.75 * (processed as f32 / total_classes as f32)
                };
                on_progress(
                    frac,
                    format!(
                        "Decompiling DEX {}/{} ({processed}/{total_classes} classes)...",
                        dex_idx + 1,
                        parsed.len()
                    ),
                );
            }
            if let Ok(outline) = dex.class_outline(i) {
                let mut cls = decompile_class(dex, &outline, budget);
                cls.methods = cls
                    .methods
                    .into_iter()
                    .map(|m| verify_and_heal_method(m, None))
                    .collect();
                let java_src = emit_recompilable_java_unit(dex, &outline, &cls);
                let rel = cls.java_name.replace('.', "/").replace('$', "_");
                if let Ok(dest) = sanitize_export_path(java_dir, &format!("{rel}.java")) {
                    if let Some(p) = dest.parent() {
                        fs::create_dir_all(p)?;
                    }
                    fs::write(dest, java_src)?;
                    classes_written += 1;
                }
                if let Some(s_dir) = smali_dir {
                    let mut smali_all = String::new();
                    for m in &cls.methods {
                        if !m.data.smali.is_empty() {
                            smali_all.push_str(&m.data.smali);
                            smali_all.push('\n');
                        }
                    }
                    if !smali_all.is_empty() {
                        if let Ok(s_dest) = sanitize_export_path(s_dir, &format!("{rel}.smali")) {
                            if let Some(p) = s_dest.parent() {
                                fs::create_dir_all(p)?;
                            }
                            fs::write(s_dest, smali_all)?;
                            smali_written += 1;
                        }
                    }
                }
            }
        }
    }
    Ok((classes_written, smali_written))
}

fn export_native_cpp_tree(
    cpp_dir: &Path,
    lib_buffers: &[(String, Vec<u8>)],
    jni_xrefs: &[JniXref],
    budget: &BudgetConfig,
) -> std::io::Result<usize> {
    if lib_buffers.is_empty() {
        return Ok(0);
    }
    let mut written = 0usize;
    let mut cmake_all = String::from(
        "cmake_minimum_required(VERSION 3.22.1)\nproject(\"dedex_native\" C)\nset(CMAKE_C_STANDARD 99)\nset(CMAKE_C_STANDARD_REQUIRED ON)\n\n",
    );
    for (lib_name, buf) in lib_buffers {
        if let Ok(elf) = ElfFile::parse(buf) {
            let mut fns: Vec<(NativeFunctionHir, Option<String>)> = Vec::new();
            for sym in elf
                .dynamic_symbols
                .iter()
                .filter(|s| s.is_defined && s.is_function)
                .take(200)
            {
                let sig = jni_xrefs
                    .iter()
                    .find(|x| x.matched_symbol.as_deref() == Some(sym.name.as_str()))
                    .map(|x| x.c_signature.clone());
                let art = decompile_native_symbol(&elf, sym, sig.as_deref(), budget);
                fns.push((art.data, sig));
            }
            if fns.is_empty() {
                continue;
            }
            fs::create_dir_all(cpp_dir)?;
            let refs: Vec<(&NativeFunctionHir, Option<&str>)> =
                fns.iter().map(|(h, s)| (h, s.as_deref())).collect();
            let proj = emit_cmake_jni_project(lib_name, &refs);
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
            fs::write(cpp_dir.join("jni_stubs.h"), &proj.jni_stubs_h)?;
            fs::write(cpp_dir.join(format!("{c_stem}.c")), &proj.source_c)?;
            cmake_all.push_str(&format!(
                "add_library({c_stem} SHARED {c_stem}.c)\ntarget_include_directories({c_stem} PRIVATE ${{CMAKE_CURRENT_SOURCE_DIR}})\n"
            ));
            written += 1;
        }
    }
    if written > 0 {
        fs::write(cpp_dir.join("CMakeLists.txt"), cmake_all)?;
    }
    Ok(written)
}

/// Decompiles all loaded DEX classes, Smali units, native `.so` C99/CMake files, manifest, and hybrid report.
#[allow(clippy::too_many_arguments)]
pub fn decompile_whole_package_with_progress<F>(
    out_root: &Path,
    manifest: Option<&ManifestSummary>,
    hybrid: &HybridReport,
    dex_buffers: &[Vec<u8>],
    lib_buffers: &[(String, Vec<u8>)],
    jni_xrefs: &[JniXref],
    budget: &BudgetConfig,
    mut on_progress: F,
) -> std::io::Result<WholeDecompileStats>
where
    F: FnMut(f32, String),
{
    let java_dir = out_root.join("java");
    let smali_dir = out_root.join("smali");
    let native_dir = out_root.join("native");
    fs::create_dir_all(&java_dir)?;

    let (classes_written, smali_written) = export_dex_classes(
        &java_dir,
        Some(&smali_dir),
        dex_buffers,
        10_000,
        budget,
        &mut on_progress,
    )?;
    on_progress(
        0.85,
        format!("Decompiling {} native .so libraries...", lib_buffers.len()),
    );
    let native_libs_written = export_native_cpp_tree(&native_dir, lib_buffers, jni_xrefs, budget)?;

    on_progress(0.95, "Writing manifest and hybrid report...".to_string());
    if let Some(mf) = manifest {
        if !mf.xml_text.is_empty() {
            fs::write(out_root.join("AndroidManifest.xml"), &mf.xml_text)?;
        }
    }
    let hybrid_json = serde_json::to_string_pretty(hybrid).unwrap_or_else(|_| "{}".to_string());
    fs::write(out_root.join("hybrid_report.json"), hybrid_json)?;

    Ok(WholeDecompileStats {
        classes_written,
        smali_written,
        native_libs_written,
    })
}

/// Decompiles all loaded DEX classes, Smali units, native `.so` C99/CMake files, manifest, and hybrid report.
#[allow(dead_code, clippy::too_many_arguments)]
pub fn decompile_whole_package(
    out_root: &Path,
    manifest: Option<&ManifestSummary>,
    hybrid: &HybridReport,
    dex_buffers: &[Vec<u8>],
    lib_buffers: &[(String, Vec<u8>)],
    jni_xrefs: &[JniXref],
    budget: &BudgetConfig,
) -> std::io::Result<WholeDecompileStats> {
    decompile_whole_package_with_progress(
        out_root,
        manifest,
        hybrid,
        dex_buffers,
        lib_buffers,
        jni_xrefs,
        budget,
        |_, _| {},
    )
}

/// Exports a buildable Android Studio / Gradle project layout from loaded DEX and `.so` buffers.
pub fn export_gradle_project(
    out_root: &Path,
    manifest: Option<&ManifestSummary>,
    dex_buffers: &[Vec<u8>],
    lib_buffers: &[(String, Vec<u8>)],
    jni_xrefs: &[JniXref],
    budget: &BudgetConfig,
) -> std::io::Result<usize> {
    let app_dir = out_root.join("app");
    let main_dir = app_dir.join("src").join("main");
    let java_dir = main_dir.join("java");
    fs::create_dir_all(&java_dir)?;

    let pkg_id = manifest
        .map(|m| m.package_name.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("com.dedex.exported");
    let min_sdk = manifest.and_then(|m| m.min_sdk).unwrap_or(24);
    let target_sdk = manifest.and_then(|m| m.target_sdk).unwrap_or(35);

    fs::write(
        out_root.join("settings.gradle"),
        "rootProject.name = \"DeDexExport\"\ninclude(\":app\")\n",
    )?;

    let (exported, _) = export_dex_classes(&java_dir, None, dex_buffers, 200, budget, |_, _| {})?;
    let cpp_dir = main_dir.join("cpp");
    let native_cnt = export_native_cpp_tree(&cpp_dir, lib_buffers, jni_xrefs, budget)?;
    let has_native_cmake = native_cnt > 0;

    let native_gradle_block = if has_native_cmake {
        "\n    externalNativeBuild {\n        cmake {\n            path \"src/main/cpp/CMakeLists.txt\"\n        }\n    }"
    } else {
        ""
    };
    fs::write(
        app_dir.join("build.gradle"),
        format!(
            "plugins {{\n    id 'com.android.application'\n}}\n\nandroid {{\n    namespace '{pkg_id}'\n    compileSdk {target_sdk}\n    defaultConfig {{\n        applicationId '{pkg_id}'\n        minSdk {min_sdk}\n        targetSdk {target_sdk}\n    }}{native_gradle_block}\n}}\n"
        ),
    )?;

    let mf_xml = manifest
        .map(|m| m.xml_text.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"{pkg_id}\">\n    <application android:label=\"DeDexExport\" />\n</manifest>\n"
            )
        });
    fs::write(main_dir.join("AndroidManifest.xml"), mf_xml)?;

    Ok(exported)
}

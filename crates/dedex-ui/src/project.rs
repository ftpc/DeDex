//! Import/Export for DeDex projects (`.dedex.json`), Android Studio/Gradle Java projects, and Security reports.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use dedex_agent::playbook::AuditFinding;
use dedex_container::{LenientZip, ManifestSummary, SignatureReport};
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

/// Detected third-party or AndroidX library mapped to a Gradle coordinate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedLibrary {
    pub package_prefix: String,
    pub gradle_coord: String,
    pub class_count: usize,
}

/// Result of verifying all `import` packages and libraries in a decompiled Gradle project.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClasspathVerificationReport {
    pub total_imports_checked: usize,
    pub resolved_in_project: usize,
    pub resolved_in_sdk: usize,
    pub resolved_via_gradle: Vec<DetectedLibrary>,
    pub local_jars: Vec<String>,
    pub missing_imports: Vec<String>,
}

/// Summary counts produced by whole-package decompilation.
#[derive(Debug, Clone, Default)]
pub struct WholeDecompileStats {
    pub classes_written: usize,
    pub smali_written: usize,
    pub native_libs_written: usize,
    pub extracted_files_written: usize,
    pub libraries_detected: usize,
    pub imports_verified: usize,
    pub missing_imports: usize,
    pub cancelled: bool,
}

const KNOWN_LIBRARY_MAP: &[(&str, &str)] = &[
    ("androidx.appcompat.", "androidx.appcompat:appcompat:1.7.0"),
    ("androidx.core.", "androidx.core:core-ktx:1.13.1"),
    ("androidx.fragment.", "androidx.fragment:fragment-ktx:1.8.2"),
    ("androidx.activity.", "androidx.activity:activity-ktx:1.9.1"),
    (
        "androidx.lifecycle.",
        "androidx.lifecycle:lifecycle-runtime-ktx:2.8.4",
    ),
    (
        "androidx.recyclerview.",
        "androidx.recyclerview:recyclerview:1.3.2",
    ),
    (
        "androidx.constraintlayout.",
        "androidx.constraintlayout:constraintlayout:2.1.4",
    ),
    ("androidx.compose.", "androidx.compose.ui:ui:1.6.8"),
    (
        "androidx.navigation.",
        "androidx.navigation:navigation-fragment-ktx:2.7.7",
    ),
    ("androidx.room.", "androidx.room:room-runtime:2.6.1"),
    ("androidx.work.", "androidx.work:work-runtime-ktx:2.9.1"),
    (
        "com.google.android.material.",
        "com.google.android.material:material:1.12.0",
    ),
    ("com.google.gson.", "com.google.code.gson:gson:2.11.0"),
    (
        "com.google.firebase.",
        "com.google.firebase:firebase-bom:33.1.2",
    ),
    (
        "com.google.android.gms.",
        "com.google.android.gms:play-services-base:18.5.0",
    ),
    (
        "com.android.billingclient.",
        "com.android.billingclient:billing:7.0.0",
    ),
    ("okhttp3.", "com.squareup.okhttp3:okhttp:4.12.0"),
    ("okio.", "com.squareup.okio:okio:3.9.0"),
    ("retrofit2.", "com.squareup.retrofit2:retrofit:2.11.0"),
    (
        "com.bumptech.glide.",
        "com.github.bumptech.glide:glide:4.16.0",
    ),
    ("io.reactivex.", "io.reactivex.rxjava3:rxjava:3.1.8"),
    (
        "kotlinx.coroutines.",
        "org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1",
    ),
    ("kotlin.", "org.jetbrains.kotlin:kotlin-stdlib:2.0.0"),
];

fn is_sdk_import(import_fqn: &str) -> bool {
    import_fqn.starts_with("java.")
        || import_fqn.starts_with("javax.")
        || import_fqn.starts_with("android.")
        || import_fqn.starts_with("dalvik.")
        || import_fqn.starts_with("org.json.")
        || import_fqn.starts_with("org.w3c.")
        || import_fqn.starts_with("org.xml.")
        || import_fqn.starts_with("org.apache.")
}

fn match_known_library(fqn: &str) -> Option<(&'static str, &'static str)> {
    KNOWN_LIBRARY_MAP
        .iter()
        .find(|(prefix, _)| fqn.starts_with(prefix))
        .copied()
}

fn collect_java_files_and_imports(java_dir: &Path) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut project_classes = BTreeSet::new();
    let mut imports = BTreeSet::new();
    let mut stack: Vec<PathBuf> = vec![java_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("java") {
                if let Ok(rel) = path.strip_prefix(java_dir) {
                    let fqn = rel
                        .to_string_lossy()
                        .replace(['/', '\\'], ".")
                        .trim_end_matches(".java")
                        .to_string();
                    project_classes.insert(fqn);
                }
                if let Ok(src) = fs::read_to_string(&path) {
                    for line in src.lines() {
                        let trimmed = line.trim();
                        if let Some(rest) = trimmed.strip_prefix("import ") {
                            let clean = rest
                                .trim_start_matches("static ")
                                .trim_end_matches(';')
                                .trim();
                            if !clean.is_empty() {
                                imports.insert(clean.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    (project_classes, imports)
}

/// Verifies all `import` packages in decompiled Java sources against project classes,
/// Android/Java SDK packages, local `libs/*.jar`, and mapped Gradle libraries.
pub fn verify_decompiled_classpath(
    java_dir: &Path,
    libs_dir: &Path,
    dex_buffers: &[Vec<u8>],
) -> ClasspathVerificationReport {
    let (mut project_classes, imports) = collect_java_files_and_imports(java_dir);

    for raw in dex_buffers {
        if let Ok(dex) = DexFile::parse(raw) {
            for i in 0..dex.class_count() {
                if let Ok(outline) = dex.class_outline(i) {
                    let fqn = outline
                        .descriptor
                        .trim_start_matches('L')
                        .trim_end_matches(';')
                        .replace(['/', '$'], ".");
                    project_classes.insert(fqn);
                }
            }
        }
    }

    let mut local_jars = Vec::new();
    if let Ok(entries) = fs::read_dir(libs_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("jar") {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    local_jars.push(name.to_string());
                }
            }
        }
    }
    local_jars.sort();

    let mut lib_counts: BTreeMap<(&'static str, &'static str), usize> = BTreeMap::new();
    for cls in &project_classes {
        if let Some(lib) = match_known_library(cls) {
            *lib_counts.entry(lib).or_insert(0) += 1;
        }
    }

    let mut resolved_in_project = 0usize;
    let mut resolved_in_sdk = 0usize;
    let mut missing_imports = Vec::new();

    for imp in &imports {
        let base_imp = imp.trim_end_matches(".*");
        if project_classes.contains(imp) || project_classes.iter().any(|c| c.starts_with(base_imp))
        {
            resolved_in_project += 1;
        } else if is_sdk_import(imp) {
            resolved_in_sdk += 1;
        } else if let Some(lib) = match_known_library(imp) {
            *lib_counts.entry(lib).or_insert(0) += 1;
        } else if local_jars.is_empty() {
            missing_imports.push(imp.clone());
        }
    }

    let resolved_via_gradle = lib_counts
        .into_iter()
        .map(|((prefix, coord), class_count)| DetectedLibrary {
            package_prefix: prefix.to_string(),
            gradle_coord: coord.to_string(),
            class_count,
        })
        .collect();

    ClasspathVerificationReport {
        total_imports_checked: imports.len(),
        resolved_in_project,
        resolved_in_sdk,
        resolved_via_gradle,
        local_jars,
        missing_imports,
    }
}

pub fn build_maven_pom_file(pkg_id: &str, classpath: &ClasspathVerificationReport) -> String {
    let (group_id, artifact_id) = pkg_id.rsplit_once('.').unwrap_or(("com.dedex", pkg_id));
    let mut deps_xml = String::new();
    for lib in &classpath.resolved_via_gradle {
        let mut parts = lib.gradle_coord.splitn(3, ':');
        if let (Some(g), Some(a), Some(v)) = (parts.next(), parts.next(), parts.next()) {
            deps_xml.push_str(&format!(
                "        <dependency>\n            <groupId>{g}</groupId>\n            <artifactId>{a}</artifactId>\n            <version>{v}</version>\n        </dependency>\n"
            ));
        }
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\"\n         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n         xsi:schemaLocation=\"http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd\">\n    <modelVersion>4.0.0</modelVersion>\n    <groupId>{group_id}</groupId>\n    <artifactId>{artifact_id}</artifactId>\n    <version>1.0.0</version>\n    <packaging>jar</packaging>\n    <properties>\n        <maven.compiler.source>11</maven.compiler.source>\n        <maven.compiler.target>11</maven.compiler.target>\n        <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>\n    </properties>\n    <repositories>\n        <repository>\n            <id>google</id>\n            <url>https://maven.google.com</url>\n        </repository>\n        <repository>\n            <id>central</id>\n            <url>https://repo.maven.apache.org/maven2</url>\n        </repository>\n    </repositories>\n    <build>\n        <sourceDirectory>app/src/main/java</sourceDirectory>\n    </build>\n    <dependencies>\n{deps_xml}    </dependencies>\n</project>\n"
    )
}

pub fn build_app_gradle_file(
    pkg_id: &str,
    min_sdk: u32,
    target_sdk: u32,
    native_libs_written: usize,
    classpath: &ClasspathVerificationReport,
) -> String {
    let native_gradle_block = if native_libs_written > 0 {
        "\n    externalNativeBuild {\n        cmake {\n            path \"src/main/cpp/CMakeLists.txt\"\n        }\n    }"
    } else {
        ""
    };
    let mut deps = String::from("    implementation fileTree(dir: 'libs', include: ['*.jar'])\n");
    for lib in &classpath.resolved_via_gradle {
        deps.push_str(&format!("    implementation '{}'\n", lib.gradle_coord));
    }
    let missing_note = if classpath.missing_imports.is_empty() {
        String::new()
    } else {
        format!(
            "\n// Unresolved imports not matched to SDK or known Maven coordinates ({}):\n// {}\n",
            classpath.missing_imports.len(),
            classpath
                .missing_imports
                .iter()
                .take(15)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    format!(
        "plugins {{\n    id 'com.android.application'\n}}\n\nandroid {{\n    namespace '{pkg_id}'\n    compileSdk {target_sdk}\n    defaultConfig {{\n        applicationId '{pkg_id}'\n        minSdk {min_sdk}\n        targetSdk {target_sdk}\n    }}{native_gradle_block}\n}}\n\nrepositories {{\n    google()\n    mavenCentral()\n}}\n\ndependencies {{\n{deps}}}\n{missing_note}"
    )
}

fn export_dex_classes<F>(
    java_dir: &Path,
    smali_dir: Option<&Path>,
    dex_buffers: &[Vec<u8>],
    max_classes_per_dex: u32,
    budget: &BudgetConfig,
    cancel: Option<&AtomicBool>,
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
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Ok((classes_written, smali_written));
            }
            processed += 1;
            if processed == 1 || processed.is_multiple_of(150) || processed == total_classes {
                let frac = if total_classes == 0 {
                    0.65
                } else {
                    0.05 + 0.60 * (processed as f32 / total_classes as f32)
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
            let parts: Vec<&str> = lib_name.split(['/', '\\']).collect();
            let abi = if parts.len() >= 2 {
                sanitize_c_identifier(parts[parts.len() - 2])
            } else {
                "default".to_string()
            };
            let abi_dir = cpp_dir.join(&abi);
            fs::create_dir_all(&abi_dir)?;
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
            fs::write(abi_dir.join("jni_stubs.h"), &proj.jni_stubs_h)?;
            fs::write(abi_dir.join(format!("{c_stem}.c")), &proj.source_c)?;
            let target_name = format!("{c_stem}_{abi}");
            cmake_all.push_str(&format!(
                "add_library({target_name} SHARED {abi}/{c_stem}.c)\ntarget_include_directories({target_name} PRIVATE ${{CMAKE_CURRENT_SOURCE_DIR}}/{abi})\n"
            ));
            written += 1;
        }
    }
    if written > 0 {
        fs::write(cpp_dir.join("CMakeLists.txt"), cmake_all)?;
    }
    Ok(written)
}

/// Decompiles all loaded DEX classes, Smali units, native `.so` C99/CMake files,
/// extracts all archive resources/assets/libraries into a proper technology-based project layout,
/// and supports cancellation via `AtomicBool`.
#[allow(clippy::too_many_arguments)]
pub fn decompile_whole_package_with_archive<F>(
    out_root: &Path,
    manifest: Option<&ManifestSummary>,
    hybrid: &HybridReport,
    dex_buffers: &[Vec<u8>],
    lib_buffers: &[(String, Vec<u8>)],
    jni_xrefs: &[JniXref],
    archive_raw: Option<&[u8]>,
    budget: &BudgetConfig,
    cancel: Option<&AtomicBool>,
    mut on_progress: F,
) -> std::io::Result<WholeDecompileStats>
where
    F: FnMut(f32, String),
{
    let app_dir = out_root.join("app");
    let main_dir = app_dir.join("src").join("main");
    let java_dir = main_dir.join("java");
    let smali_dir = main_dir.join("smali");
    let cpp_dir = main_dir.join("cpp");
    let jni_libs_dir = main_dir.join("jniLibs");
    let res_dir = main_dir.join("res");
    let assets_dir = main_dir.join("assets");
    let resources_dir = main_dir.join("resources");
    fs::create_dir_all(&java_dir)?;

    let (classes_written, smali_written) = export_dex_classes(
        &java_dir,
        Some(&smali_dir),
        dex_buffers,
        10_000,
        budget,
        cancel,
        &mut on_progress,
    )?;
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Ok(WholeDecompileStats {
            classes_written,
            smali_written,
            cancelled: true,
            ..Default::default()
        });
    }

    on_progress(
        0.68,
        format!("Decompiling {} native .so libraries...", lib_buffers.len()),
    );
    let native_libs_written = export_native_cpp_tree(&cpp_dir, lib_buffers, jni_xrefs, budget)?;
    for (lib_name, raw) in lib_buffers {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Ok(WholeDecompileStats {
                classes_written,
                smali_written,
                native_libs_written,
                cancelled: true,
                ..Default::default()
            });
        }
        let rel = lib_name.strip_prefix("lib/").unwrap_or(lib_name.as_str());
        if let Ok(dest) = sanitize_export_path(&jni_libs_dir, rel) {
            if let Some(p) = dest.parent() {
                let _ = fs::create_dir_all(p);
            }
            let _ = fs::write(dest, raw);
        }
    }

    let mut extracted_files_written = 0usize;
    if let Some(raw_bytes) = archive_raw {
        if let Ok(zip) = LenientZip::parse(raw_bytes) {
            let entries = zip.entries();
            let total_entries = entries.len().max(1);
            for (idx, entry) in entries.iter().enumerate() {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return Ok(WholeDecompileStats {
                        classes_written,
                        smali_written,
                        native_libs_written,
                        extracted_files_written,
                        cancelled: true,
                        ..Default::default()
                    });
                }
                if idx == 0 || idx % 200 == 0 {
                    let frac = 0.72 + 0.20 * (idx as f32 / total_entries as f32);
                    on_progress(
                        frac,
                        format!(
                            "Extracting archive files ({}/{})...",
                            idx + 1,
                            entries.len()
                        ),
                    );
                }
                // Skip raw .dex/.so already placed into java/smali/jniLibs
                if entry.name.ends_with(".dex")
                    || (entry.name.ends_with(".so")
                        && (entry.name.starts_with("lib/") || entry.name.contains("/lib/")))
                    || entry.name == "AndroidManifest.xml"
                {
                    continue;
                }
                if let Ok(data) = zip.read_entry(entry, budget) {
                    let target = if let Some(rel) = entry.name.strip_prefix("res/") {
                        sanitize_export_path(&res_dir, rel)
                    } else if let Some(rel) = entry.name.strip_prefix("assets/") {
                        sanitize_export_path(&assets_dir, rel)
                    } else if let Some(rel) = entry.name.strip_prefix("assemblies/") {
                        sanitize_export_path(&out_root.join("xamarin").join("assemblies"), rel)
                    } else {
                        sanitize_export_path(&resources_dir, &entry.name)
                    };
                    if let Ok(dest) = target {
                        if let Some(p) = dest.parent() {
                            let _ = fs::create_dir_all(p);
                        }
                        if fs::write(&dest, &data).is_ok() {
                            extracted_files_written += 1;
                        }
                    }
                    // Technology-specific React Native / Hermes copy
                    if entry.name.ends_with("index.android.bundle") || entry.name.ends_with(".hbc")
                    {
                        let rn_dir = out_root.join("react-native");
                        let _ = fs::create_dir_all(&rn_dir);
                        if let Some(fname) = Path::new(&entry.name).file_name() {
                            let _ = fs::write(rn_dir.join(fname), &data);
                        }
                    }
                }
            }
        }
    }

    on_progress(
        0.92,
        "Verifying library imports & classpath dependencies...".to_string(),
    );
    let libs_dir = app_dir.join("libs");
    let classpath_report = verify_decompiled_classpath(&java_dir, &libs_dir, dex_buffers);
    let classpath_json =
        serde_json::to_string_pretty(&classpath_report).unwrap_or_else(|_| "{}".to_string());
    fs::write(out_root.join("classpath_report.json"), classpath_json)?;

    on_progress(
        0.94,
        "Writing AndroidManifest.xml, Gradle & tech metadata...".to_string(),
    );
    let pkg_id = manifest
        .map(|m| m.package_name.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("com.dedex.extracted");
    let min_sdk = manifest.and_then(|m| m.min_sdk).unwrap_or(24);
    let target_sdk = manifest.and_then(|m| m.target_sdk).unwrap_or(35);

    if let Some(mf) = manifest {
        if !mf.xml_text.is_empty() {
            fs::write(main_dir.join("AndroidManifest.xml"), &mf.xml_text)?;
        }
    }
    fs::write(
        out_root.join("settings.gradle"),
        "rootProject.name = \"DeDexProject\"\ninclude(\":app\")\n",
    )?;
    fs::write(
        app_dir.join("build.gradle"),
        build_app_gradle_file(
            pkg_id,
            min_sdk,
            target_sdk,
            native_libs_written,
            &classpath_report,
        ),
    )?;
    fs::write(
        out_root.join("pom.xml"),
        build_maven_pom_file(pkg_id, &classpath_report),
    )?;

    // Technology-specific project folders
    if let Some(fl) = &hybrid.flutter {
        let fl_dir = out_root.join("flutter");
        fs::create_dir_all(&fl_dir)?;
        let fl_json = serde_json::to_string_pretty(fl).unwrap_or_else(|_| "{}".to_string());
        fs::write(fl_dir.join("snapshot_info.json"), fl_json)?;
        if !fl.dart_strings_sample.is_empty() {
            fs::write(
                fl_dir.join("dart_strings_sample.txt"),
                fl.dart_strings_sample.join("\n"),
            )?;
        }
    }
    if let Some(hm) = &hybrid.hermes {
        let rn_dir = out_root.join("react-native");
        fs::create_dir_all(&rn_dir)?;
        let hm_json = serde_json::to_string_pretty(hm).unwrap_or_else(|_| "{}".to_string());
        fs::write(rn_dir.join("hermes_info.json"), hm_json)?;
    }
    if let Some(il) = &hybrid.il2cpp {
        let il_dir = out_root.join("unity-il2cpp");
        fs::create_dir_all(&il_dir)?;
        let il_json = serde_json::to_string_pretty(il).unwrap_or_else(|_| "{}".to_string());
        fs::write(il_dir.join("il2cpp_metadata.json"), il_json)?;
    }
    if !hybrid.xamarin_assemblies.is_empty() {
        let xm_dir = out_root.join("xamarin");
        fs::create_dir_all(&xm_dir)?;
        let xm_json = serde_json::to_string_pretty(&hybrid.xamarin_assemblies)
            .unwrap_or_else(|_| "[]".to_string());
        fs::write(xm_dir.join("dotnet_info.json"), xm_json)?;
    }
    if !hybrid.webview_assets.is_empty() {
        let wv_dir = out_root.join("webview");
        fs::create_dir_all(&wv_dir)?;
        let wv_json = serde_json::to_string_pretty(&hybrid.webview_assets)
            .unwrap_or_else(|_| "[]".to_string());
        fs::write(wv_dir.join("webview_assets.json"), wv_json)?;
    }

    let hybrid_json = serde_json::to_string_pretty(hybrid).unwrap_or_else(|_| "{}".to_string());
    fs::write(out_root.join("hybrid_report.json"), hybrid_json)?;

    Ok(WholeDecompileStats {
        classes_written,
        smali_written,
        native_libs_written,
        extracted_files_written,
        libraries_detected: classpath_report.resolved_via_gradle.len(),
        imports_verified: classpath_report.resolved_in_project
            + classpath_report.resolved_in_sdk
            + classpath_report.resolved_via_gradle.len(),
        missing_imports: classpath_report.missing_imports.len(),
        cancelled: false,
    })
}

/// Decompiles all loaded DEX classes, Smali units, native `.so` C99/CMake files, manifest, and hybrid report.
#[allow(dead_code, clippy::too_many_arguments)]
pub fn decompile_whole_package_with_progress<F>(
    out_root: &Path,
    manifest: Option<&ManifestSummary>,
    hybrid: &HybridReport,
    dex_buffers: &[Vec<u8>],
    lib_buffers: &[(String, Vec<u8>)],
    jni_xrefs: &[JniXref],
    budget: &BudgetConfig,
    on_progress: F,
) -> std::io::Result<WholeDecompileStats>
where
    F: FnMut(f32, String),
{
    decompile_whole_package_with_archive(
        out_root,
        manifest,
        hybrid,
        dex_buffers,
        lib_buffers,
        jni_xrefs,
        None,
        budget,
        None,
        on_progress,
    )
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

    let (exported, _) =
        export_dex_classes(&java_dir, None, dex_buffers, 200, budget, None, |_, _| {})?;
    let cpp_dir = main_dir.join("cpp");
    let native_cnt = export_native_cpp_tree(&cpp_dir, lib_buffers, jni_xrefs, budget)?;
    let has_native_cmake = native_cnt > 0;

    let libs_dir = app_dir.join("libs");
    let classpath_report = verify_decompiled_classpath(&java_dir, &libs_dir, dex_buffers);
    let classpath_json =
        serde_json::to_string_pretty(&classpath_report).unwrap_or_else(|_| "{}".to_string());
    fs::write(out_root.join("classpath_report.json"), classpath_json)?;

    fs::write(
        app_dir.join("build.gradle"),
        build_app_gradle_file(
            pkg_id,
            min_sdk,
            target_sdk,
            usize::from(has_native_cmake),
            &classpath_report,
        ),
    )?;
    fs::write(
        out_root.join("pom.xml"),
        build_maven_pom_file(pkg_id, &classpath_report),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classpath_verifier_detects_gradle_sdk_and_missing_imports() {
        let tmp = std::env::temp_dir().join("dedex_cp_verify_test");
        let _ = fs::remove_dir_all(&tmp);
        let java_dir = tmp.join("app/src/main/java/com/example/app");
        let libs_dir = tmp.join("app/libs");
        fs::create_dir_all(&java_dir).ok();
        fs::create_dir_all(&libs_dir).ok();
        let src = "package com.example.app;\nimport android.os.Bundle;\nimport androidx.appcompat.app.AppCompatActivity;\nimport okhttp3.OkHttpClient;\nimport com.custom.missing.Foo;\npublic class MainActivity {}\n";
        fs::write(java_dir.join("MainActivity.java"), src).ok();

        let report = verify_decompiled_classpath(&tmp.join("app/src/main/java"), &libs_dir, &[]);
        assert_eq!(report.total_imports_checked, 4);
        assert_eq!(report.resolved_in_sdk, 1);
        assert_eq!(report.resolved_via_gradle.len(), 2);
        assert_eq!(
            report.missing_imports,
            vec!["com.custom.missing.Foo".to_string()]
        );
        let gradle = build_app_gradle_file("com.example.app", 24, 35, 0, &report);
        assert!(gradle.contains("androidx.appcompat:appcompat:1.7.0"));
        assert!(gradle.contains("com.squareup.okhttp3:okhttp:4.12.0"));
        let pom = build_maven_pom_file("com.example.app", &report);
        assert!(pom.contains("<groupId>androidx.appcompat</groupId>"));
        assert!(pom.contains("<artifactId>okhttp</artifactId>"));
        let _ = fs::remove_dir_all(&tmp);
    }
}

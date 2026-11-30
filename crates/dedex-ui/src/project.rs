//! Import/Export for DeDex projects (`.dedex.json`), Android Studio/Gradle Java projects, and Security reports.

use std::fs;
use std::path::Path;

use dedex_agent::playbook::AuditFinding;
use dedex_container::{ManifestSummary, SignatureReport};
use dedex_core::BudgetConfig;
use dedex_dalvik_ir::{decompile_class, emit_recompilable_java_unit};
use dedex_dex::DexFile;
use dedex_hybrid::HybridReport;
use dedex_jni::JniXref;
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

/// Exports a buildable Android Studio / Gradle project layout from loaded DEX buffers.
pub fn export_gradle_project(
    out_root: &Path,
    manifest: Option<&ManifestSummary>,
    dex_buffers: &[Vec<u8>],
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
    fs::write(
        app_dir.join("build.gradle"),
        format!(
            "plugins {{\n    id 'com.android.application'\n}}\n\nandroid {{\n    namespace '{pkg_id}'\n    compileSdk {target_sdk}\n    defaultConfig {{\n        applicationId '{pkg_id}'\n        minSdk {min_sdk}\n        targetSdk {target_sdk}\n    }}\n}}\n"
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

    let mut exported = 0usize;
    for raw in dex_buffers {
        if let Ok(dex) = DexFile::parse(raw) {
            for i in 0..dex.class_count().min(200) {
                if let Ok(outline) = dex.class_outline(i) {
                    let cls = decompile_class(&dex, &outline, budget);
                    let java_src = emit_recompilable_java_unit(&dex, &outline, &cls);
                    let rel = cls.java_name.replace('.', "/").replace('$', "_");
                    let dest = java_dir.join(format!("{rel}.java"));
                    if let Some(p) = dest.parent() {
                        fs::create_dir_all(p)?;
                    }
                    fs::write(dest, java_src)?;
                    exported += 1;
                }
            }
        }
    }

    Ok(exported)
}

//! Autonomous Android reverse-engineering & self-healing agent orchestrator.
#![forbid(unsafe_code)]

pub mod billing_audit;
pub mod cve_scan;
pub mod playbook;

pub use billing_audit::{
    analyze_billing_and_entitlements, BillingEntitlementReport, ControlledTestResult,
    EntitlementCategory, EntitlementSymbol,
};

use std::path::Path;

use dedex_container::{
    decode_axml, inspect_signatures, LenientZip, ManifestSummary, SignatureReport,
};
use dedex_core::{BudgetConfig, ByteSource, Result, Tier};
use dedex_dalvik_ir::decompile_class;
use dedex_dex::DexFile;
use dedex_hybrid::{inspect_hybrid_apk, HybridReport};
use dedex_learn::{fingerprint_method, FailureCorpus};
use dedex_verify::verify_and_heal_method;
use playbook::{run_security_playbook, AuditFinding};
use serde::{Deserialize, Serialize};

/// Automated triage summary produced by `dedex agent`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    pub package_path: String,
    pub manifest: Option<ManifestSummary>,
    pub signatures: Option<SignatureReport>,
    pub hybrid: HybridReport,
    pub security_findings: Vec<AuditFinding>,
    pub total_methods: usize,
    pub tier1_methods: usize,
    pub fallback_methods: usize,
    pub corpus_recorded: usize,
}

/// Runs automated APK triage, self-healing verification, and Failure Corpus recording.
pub fn triage_package(path: &Path, corpus_path: Option<&Path>) -> Result<TriageReport> {
    let source = ByteSource::from_file(path)?;
    let bytes = source.as_bytes();
    let budget = BudgetConfig::default();

    let zip = LenientZip::parse(bytes)?;
    let signatures = inspect_signatures(bytes, &zip).ok();
    let manifest = zip
        .find_entry("AndroidManifest.xml")
        .and_then(|e| zip.read_entry(e, &budget).ok())
        .and_then(|raw| decode_axml(&raw).ok());
    let hybrid = inspect_hybrid_apk(&zip, &budget);

    let mut total_methods = 0;
    let mut tier1_methods = 0;
    let mut fallback_methods = 0;
    let mut corpus_recorded = 0;

    let mut corpus = match corpus_path {
        Some(p) => FailureCorpus::load(p).unwrap_or_default(),
        None => FailureCorpus::default(),
    };
    let mut observed_strings: Vec<String> = Vec::new();

    for entry in zip.dex_entries() {
        if let Ok(raw) = zip.read_entry(entry, &budget) {
            if let Ok(dex) = DexFile::parse(&raw) {
                for s_idx in 0..dex.header().string_ids_size.min(20_000) {
                    if let Ok(s) = dex.string(s_idx) {
                        if s.contains("AES")
                            || s.contains("DexClassLoader")
                            || s.contains("InMemoryDexClassLoader")
                            || s.contains("http://")
                            || s.contains("TrustManager")
                            || s.contains("ALLOW_ALL_HOSTNAME_VERIFIER")
                            || s.contains("addJavascriptInterface")
                        {
                            observed_strings.push(s);
                        }
                    }
                }
                for idx in 0..dex.class_count() {
                    if let Ok(outline) = dex.class_outline(idx) {
                        let all_encoded: Vec<_> = outline
                            .direct_methods
                            .iter()
                            .chain(outline.virtual_methods.iter())
                            .collect();
                        let cls = decompile_class(&dex, &outline, &budget);
                        for (m_pos, m) in cls.methods.into_iter().enumerate() {
                            total_methods += 1;
                            let healed = verify_and_heal_method(m, None);
                            if healed.tier_used == Tier::Tier1Structured {
                                tier1_methods += 1;
                            } else {
                                fallback_methods += 1;
                                let decoded = all_encoded
                                    .get(m_pos)
                                    .and_then(|em| {
                                        if em.code_off != 0 {
                                            dex.code_item(em.code_off).ok().map(|ci| {
                                                dedex_dalvik_ir::decode_instructions(
                                                    &ci.insns,
                                                    budget.max_instructions,
                                                )
                                            })
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or_default();
                                let fp = fingerprint_method(
                                    &decoded,
                                    decoded.len().max(1),
                                    healed.tier_used,
                                    format!("fallback in {}", healed.data.name),
                                );
                                if corpus.record(fp) {
                                    corpus_recorded += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(p) = corpus_path {
        let _ = corpus.save(p);
    }

    let mut security_findings = run_security_playbook(manifest.as_ref(), &observed_strings);
    for lib_entry in zip.native_lib_entries() {
        if let Ok(lib_bytes) = zip.read_entry(lib_entry, &budget) {
            if let Ok(elf) = dedex_native::ElfFile::parse(&lib_bytes) {
                if let Some(rodata) = elf.section_bytes(".rodata") {
                    security_findings
                        .extend(cve_scan::scan_rodata_advisories(&lib_entry.name, rodata));
                }
            }
        }
    }

    Ok(TriageReport {
        package_path: path.display().to_string(),
        manifest,
        signatures,
        hybrid,
        security_findings,
        total_methods,
        tier1_methods,
        fallback_methods,
        corpus_recorded,
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_security_playbook_and_rodata_cve_scan() {
        let mut mf = ManifestSummary {
            package_name: "com.test.app".to_string(),
            debuggable: true,
            ..Default::default()
        };
        mf.permissions
            .push("android.permission.BIND_ACCESSIBILITY_SERVICE".to_string());
        let findings = run_security_playbook(Some(&mf), &["AES/ECB/PKCS5Padding".to_string()]);
        assert_eq!(findings.len(), 3);

        let cve = cve_scan::scan_rodata_advisories("libcrypto.so", b"OpenSSL 1.0.2u");
        assert_eq!(cve.len(), 1);
    }

    #[test]
    fn test_billing_and_entitlement_analysis() {
        let mut mf = ManifestSummary {
            package_name: "com.test.billing".to_string(),
            ..Default::default()
        };
        mf.permissions
            .push("com.android.vending.BILLING".to_string());
        mf.permissions
            .push("com.android.vending.CHECK_LICENSE".to_string());
        let report = analyze_billing_and_entitlements(Some(&mf), &[], &BudgetConfig::default());
        assert!(report.has_billing_permission);
        assert!(report.has_check_license_permission);
        assert!(report
            .security_findings
            .iter()
            .any(|f| f.rule_id == "MASVS-AUTH-BILLING-SERVER"));
    }
}

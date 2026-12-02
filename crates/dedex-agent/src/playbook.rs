//! Structured Android security audit playbooks (OWASP MASVS / MITRE Mobile / CVE checks).

use dedex_container::ManifestSummary;
use serde::{Deserialize, Serialize};

/// Severity rating for automated audit findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

/// Evidence-backed security finding produced by `dedex-agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    pub rule_id: String,
    pub masvs_or_mitre: String,
    pub severity: Severity,
    pub title: String,
    pub evidence: String,
}

/// Evaluates manifest & API surface against Android security playbooks.
pub fn run_security_playbook(
    manifest: Option<&ManifestSummary>,
    observed_strings: &[String],
) -> Vec<AuditFinding> {
    let mut findings = Vec::new();

    if let Some(mf) = manifest {
        if mf.debuggable {
            findings.push(AuditFinding {
                rule_id: "MASVS-RESILIENCE-1".to_string(),
                masvs_or_mitre: "MSTG-RESILIENCE-2".to_string(),
                severity: Severity::High,
                title: "Application is debuggable (android:debuggable=true)".to_string(),
                evidence: format!("package={}", mf.package_name),
            });
        }
        if mf.allow_backup == Some(true) {
            findings.push(AuditFinding {
                rule_id: "MASVS-STORAGE-8".to_string(),
                masvs_or_mitre: "MSTG-STORAGE-8".to_string(),
                severity: Severity::Medium,
                title: "ADB backup enabled (android:allowBackup=true)".to_string(),
                evidence: format!("package={}", mf.package_name),
            });
        }
        if !mf.exported_components.is_empty() {
            findings.push(AuditFinding {
                rule_id: "MASVS-PLATFORM-1".to_string(),
                masvs_or_mitre: "MSTG-PLATFORM-1".to_string(),
                severity: Severity::Medium,
                title: format!(
                    "{} exported Android components detected",
                    mf.exported_components.len()
                ),
                evidence: mf.exported_components.join(", "),
            });
        }
        if mf.xml_text.contains("usesCleartextTraffic=\"true\"") {
            findings.push(AuditFinding {
                rule_id: "MASVS-NETWORK-1".to_string(),
                masvs_or_mitre: "CWE-319".to_string(),
                severity: Severity::Medium,
                title: "Cleartext HTTP traffic permitted (usesCleartextTraffic=true)".to_string(),
                evidence: format!("package={}", mf.package_name),
            });
        }
        for perm in &mf.permissions {
            if perm.ends_with("BIND_ACCESSIBILITY_SERVICE")
                || perm.ends_with("SYSTEM_ALERT_WINDOW")
                || perm.ends_with("REQUEST_INSTALL_PACKAGES")
            {
                findings.push(AuditFinding {
                    rule_id: "MITRE-MOBILE-T1453".to_string(),
                    masvs_or_mitre: "T1453 / T1417".to_string(),
                    severity: Severity::High,
                    title: "High-risk Android permission requested".to_string(),
                    evidence: perm.clone(),
                });
            }
        }
    }

    for s in observed_strings {
        if s.contains("AES/ECB") {
            findings.push(AuditFinding {
                rule_id: "MASVS-CRYPTO-2".to_string(),
                masvs_or_mitre: "CWE-327".to_string(),
                severity: Severity::High,
                title: "Weak ECB block cipher mode detected".to_string(),
                evidence: s.clone(),
            });
        } else if s.contains("DexClassLoader") || s.contains("dalvik/system/InMemoryDexClassLoader")
        {
            findings.push(AuditFinding {
                rule_id: "MITRE-MOBILE-T1407".to_string(),
                masvs_or_mitre: "T1407 Dynamic Code Loading".to_string(),
                severity: Severity::Medium,
                title: "Dynamic DEX class loading API referenced".to_string(),
                evidence: s.clone(),
            });
        } else if s.contains("http://")
            && !s.starts_with("http://schemas.android.com")
            && !s.starts_with("http://www.w3.org")
        {
            findings.push(AuditFinding {
                rule_id: "MASVS-NETWORK-1-URL".to_string(),
                masvs_or_mitre: "CWE-319".to_string(),
                severity: Severity::Low,
                title: "Hardcoded cleartext HTTP URL in DEX strings".to_string(),
                evidence: s.clone(),
            });
        } else if s.contains("X509TrustManager") || s.contains("ALLOW_ALL_HOSTNAME_VERIFIER") {
            findings.push(AuditFinding {
                rule_id: "MASVS-NETWORK-3".to_string(),
                masvs_or_mitre: "CWE-295".to_string(),
                severity: Severity::High,
                title: "Custom TrustManager / hostname verifier pattern detected".to_string(),
                evidence: s.clone(),
            });
        } else if s.contains("addJavascriptInterface") {
            findings.push(AuditFinding {
                rule_id: "MASVS-PLATFORM-2".to_string(),
                masvs_or_mitre: "CWE-749".to_string(),
                severity: Severity::Medium,
                title: "WebView JavaScript bridge (addJavascriptInterface) referenced".to_string(),
                evidence: s.clone(),
            });
        }
    }

    findings
}

//! Offline native `.so` CVE banner & hardcoded secret scanner.

use crate::playbook::{AuditFinding, Severity};

/// Scans `.rodata` / string literals for known vulnerable library banners & embedded secrets.
pub fn scan_rodata_advisories(lib_name: &str, rodata: &[u8]) -> Vec<AuditFinding> {
    let text = String::from_utf8_lossy(rodata);
    let mut findings = Vec::new();

    if text.contains("OpenSSL 1.0.") || text.contains("OpenSSL 1.1.0") {
        findings.push(AuditFinding {
            rule_id: "CVE-NATIVE-OPENSSL-EOL".to_string(),
            masvs_or_mitre: "CWE-1104".to_string(),
            severity: Severity::High,
            title: "End-of-life OpenSSL 1.0.x/1.1.0 bundled in native library".to_string(),
            evidence: lib_name.to_string(),
        });
    }
    if text.contains("libpng version 1.2.") || text.contains("libpng version 1.5.") {
        findings.push(AuditFinding {
            rule_id: "CVE-NATIVE-LIBPNG-LEGACY".to_string(),
            masvs_or_mitre: "CWE-119".to_string(),
            severity: Severity::Medium,
            title: "Legacy libpng 1.2/1.5 detected in native library".to_string(),
            evidence: lib_name.to_string(),
        });
    }
    if text.contains("-----BEGIN PRIVATE KEY-----")
        || text.contains("-----BEGIN RSA PRIVATE KEY-----")
    {
        findings.push(AuditFinding {
            rule_id: "MASVS-STORAGE-SECRET-KEY".to_string(),
            masvs_or_mitre: "CWE-798".to_string(),
            severity: Severity::Critical,
            title: "Embedded PEM private key found in native .rodata".to_string(),
            evidence: lib_name.to_string(),
        });
    }
    if text.contains("libcurl/7.") {
        findings.push(AuditFinding {
            rule_id: "CVE-NATIVE-CURL-LEGACY".to_string(),
            masvs_or_mitre: "CWE-1104".to_string(),
            severity: Severity::Medium,
            title: "Legacy libcurl 7.x detected in native library".to_string(),
            evidence: lib_name.to_string(),
        });
    }
    if text
        .lines()
        .any(|l| l.contains("inflate 1.2.") && !l.contains("1.2.13"))
    {
        findings.push(AuditFinding {
            rule_id: "CVE-NATIVE-ZLIB-LEGACY".to_string(),
            masvs_or_mitre: "CWE-787".to_string(),
            severity: Severity::Medium,
            title: "Older zlib 1.2.x (< 1.2.13) banner detected in native library".to_string(),
            evidence: lib_name.to_string(),
        });
    }

    findings
}

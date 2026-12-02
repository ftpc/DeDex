//! Subscription, billing, license verification, and entitlement security analyzer.
//!
//! Performs read-only static inspection of manifest permissions, billing SDKs,
//! and entitlement/verification methods, plus sandboxed micro-emulation under
//! controlled register inputs to observe behavior without modifying the APK.

use std::collections::BTreeSet;

use dedex_container::ManifestSummary;
use dedex_core::BudgetConfig;
use dedex_dalvik_ir::decode_instructions;
use dedex_dex::DexFile;
use dedex_verify::{DalvikMicroEmulator, EmuValue};
use serde::{Deserialize, Serialize};

use crate::playbook::{AuditFinding, Severity};

/// Classification of a detected billing/license/entitlement symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntitlementCategory {
    BillingClient,
    LicenseCheck,
    EntitlementGate,
    SignatureVerify,
}

/// Outcome of running a method in the zero-capability micro-emulator under a controlled seed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlledTestResult {
    pub seed: i64,
    pub return_value: String,
    pub steps_executed: usize,
    pub hit_unsupported: bool,
    pub unfolded_strings: Vec<String>,
}

/// A detected billing, license, or entitlement method with optional controlled-emulation results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementSymbol {
    pub class_desc: String,
    pub method_name: String,
    pub signature: String,
    pub category: EntitlementCategory,
    pub controlled_tests: Vec<ControlledTestResult>,
}

/// Comprehensive subscription, billing, and license verification audit report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingEntitlementReport {
    pub has_billing_permission: bool,
    pub has_check_license_permission: bool,
    pub billing_sdks_detected: Vec<String>,
    pub entitlement_symbols: Vec<EntitlementSymbol>,
    pub security_findings: Vec<AuditFinding>,
}

/// Analyzes an APK/DEX's subscription, billing, license verification, and entitlement
/// surface and tests candidate gate/verification methods under controlled sandboxed inputs.
pub fn analyze_billing_and_entitlements(
    manifest: Option<&ManifestSummary>,
    dex_files: &[&DexFile<'_>],
    budget: &BudgetConfig,
) -> BillingEntitlementReport {
    let mut report = BillingEntitlementReport::default();
    let mut sdks = BTreeSet::new();

    if let Some(mf) = manifest {
        for perm in &mf.permissions {
            if perm == "com.android.vending.BILLING" {
                report.has_billing_permission = true;
            } else if perm == "com.android.vending.CHECK_LICENSE" {
                report.has_check_license_permission = true;
            }
        }
    }

    let emu = DalvikMicroEmulator::default();
    let mut has_server_verify_hint = false;
    let mut has_client_gate = false;
    let mut has_signature_verify = false;

    for dex in dex_files {
        for s_idx in 0..dex.header().string_ids_size.min(25_000) {
            if let Ok(s) = dex.string(s_idx) {
                if s.contains("com/android/billingclient/") {
                    sdks.insert("Google Play Billing Library".to_string());
                } else if s.contains("com/android/vending/licensing/") {
                    sdks.insert("Google Play Licensing (LVL)".to_string());
                } else if s.contains("com/revenuecat/purchases/") {
                    sdks.insert("RevenueCat Purchases SDK".to_string());
                } else if s.contains("com/adapty/") {
                    sdks.insert("Adapty SDK".to_string());
                } else if s.contains("com/qonversion/") {
                    sdks.insert("Qonversion SDK".to_string());
                } else if s.contains("com/amazon/device/iap/") {
                    sdks.insert("Amazon Appstore IAP".to_string());
                } else if s.contains("com/huawei/hms/iap/") {
                    sdks.insert("Huawei HMS IAP".to_string());
                }
                if s.contains("androidpublisher.googleapis.com")
                    || s.contains("verifyReceipt")
                    || s.contains("getPurchaseToken")
                {
                    has_server_verify_hint = true;
                }
            }
        }

        for c_idx in 0..dex.class_count() {
            let Ok(outline) = dex.class_outline(c_idx) else {
                continue;
            };
            let is_sdk_pkg = outline
                .descriptor
                .starts_with("Lcom/android/billingclient/")
                || outline
                    .descriptor
                    .starts_with("Lcom/android/vending/licensing/")
                || outline.descriptor.starts_with("Lcom/revenuecat/");

            for m in outline
                .direct_methods
                .iter()
                .chain(outline.virtual_methods.iter())
            {
                let Ok(mref) = dex.method_ref(m.method_idx) else {
                    continue;
                };
                let cat = classify_method(&outline.descriptor, &mref.name);
                let Some(category) = cat else {
                    continue;
                };

                match category {
                    EntitlementCategory::EntitlementGate => has_client_gate = true,
                    EntitlementCategory::SignatureVerify => has_signature_verify = true,
                    _ => {}
                }

                // Skip noisy internal SDK methods once SDK is recorded, unless it's app code or key API
                if is_sdk_pkg && report.entitlement_symbols.len() >= 40 {
                    continue;
                }
                if report.entitlement_symbols.len() >= 60 {
                    break;
                }

                let sig = format!("({}){}", mref.params.join(""), mref.return_type);
                let mut controlled_tests = Vec::new();
                if !is_sdk_pkg && m.code_off != 0 && controlled_tests.is_empty() {
                    if let Ok(ci) = dex.code_item(m.code_off) {
                        let insns = decode_instructions(&ci.insns, budget.max_instructions);
                        for seed in [0i64, 1i64] {
                            if let Ok(out) = emu.execute(&insns, &[(0, EmuValue::Int(seed))]) {
                                controlled_tests.push(ControlledTestResult {
                                    seed,
                                    return_value: format!("{:?}", out.return_value),
                                    steps_executed: out.steps_executed,
                                    hit_unsupported: out.hit_unsupported,
                                    unfolded_strings: out.unfolded_strings,
                                });
                            }
                        }
                    }
                }

                report.entitlement_symbols.push(EntitlementSymbol {
                    class_desc: outline.descriptor.clone(),
                    method_name: mref.name,
                    signature: sig,
                    category,
                    controlled_tests,
                });
            }
        }
    }

    report.billing_sdks_detected = sdks.into_iter().collect();

    if (report.has_billing_permission || !report.billing_sdks_detected.is_empty())
        && !has_server_verify_hint
    {
        report.security_findings.push(AuditFinding {
            rule_id: "MASVS-AUTH-BILLING-SERVER".to_string(),
            masvs_or_mitre: "MSTG-AUTH-1 / CWE-602".to_string(),
            severity: Severity::Medium,
            title: "Billing SDK present without obvious server-side purchase token endpoint"
                .to_string(),
            evidence: format!(
                "sdks=[{}], billing_perm={}, license_perm={}",
                report.billing_sdks_detected.join(", "),
                report.has_billing_permission,
                report.has_check_license_permission
            ),
        });
    }

    if has_client_gate && !has_signature_verify && !has_server_verify_hint {
        report.security_findings.push(AuditFinding {
            rule_id: "MASVS-RESILIENCE-ENTITLEMENT".to_string(),
            masvs_or_mitre: "CWE-602 Client-Side Enforcement".to_string(),
            severity: Severity::High,
            title: "Client-side entitlement gate methods detected without local signature or server verification markers".to_string(),
            evidence: format!(
                "{} entitlement/billing methods identified",
                report.entitlement_symbols.len()
            ),
        });
    }

    report
}

fn classify_method(class_desc: &str, method_name: &str) -> Option<EntitlementCategory> {
    let cls_l = class_desc.to_ascii_lowercase();
    let m_l = method_name.to_ascii_lowercase();

    if m_l == "verifypurchase"
        || m_l == "verifysignature"
        || m_l == "generatesignature"
        || m_l.contains("verifyreceipt")
        || cls_l.contains("security") && m_l.contains("verify")
    {
        return Some(EntitlementCategory::SignatureVerify);
    }

    if cls_l.contains("vending/licensing")
        || m_l == "checklicense"
        || m_l == "verifylicense"
        || m_l == "islicensed"
        || m_l == "allowaccess"
    {
        return Some(EntitlementCategory::LicenseCheck);
    }

    if cls_l.contains("billingclient")
        || m_l == "onpurchasesupdated"
        || m_l == "querypurchasesasync"
        || m_l == "acknowledgepurchase"
        || m_l == "launchbillingflow"
    {
        return Some(EntitlementCategory::BillingClient);
    }

    if m_l == "ispremium"
        || m_l == "ispro"
        || m_l == "issubscribed"
        || m_l == "hasentitlement"
        || m_l == "hasactivesubscription"
        || m_l == "ispaid"
        || m_l == "isunlocked"
    {
        return Some(EntitlementCategory::EntitlementGate);
    }

    None
}

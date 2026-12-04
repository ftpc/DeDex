//! Hybrid runtime extractors: Flutter, React Native Hermes, Unity IL2CPP, Xamarin/.NET.
#![forbid(unsafe_code)]

pub mod flutter;
pub mod hermes;
pub mod il2cpp;
pub mod xamarin;

use dedex_container::LenientZip;
use dedex_core::BudgetConfig;
use dedex_native::ElfFile;
use serde::{Deserialize, Serialize};

pub use flutter::{inspect_flutter_libapp, FlutterSnapshotInfo};
pub use hermes::{parse_hermes_header, HermesBundleInfo};
pub use il2cpp::{parse_il2cpp_metadata, Il2CppMetadataInfo};
pub use xamarin::{parse_dotnet_assembly, DotNetAssemblyInfo};

/// Detected hybrid framework artifacts inside an Android package.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridReport {
    pub flutter: Option<FlutterSnapshotInfo>,
    pub hermes: Option<HermesBundleInfo>,
    pub il2cpp: Option<Il2CppMetadataInfo>,
    pub xamarin_assemblies: Vec<(String, DotNetAssemblyInfo)>,
    pub webview_assets: Vec<String>,
}

/// Auto-detects and extracts hybrid framework metadata from an APK/AAB/XAPK archive.
pub fn inspect_hybrid_apk(zip: &LenientZip<'_>, budget: &BudgetConfig) -> HybridReport {
    let mut report = HybridReport::default();

    for entry in zip.entries() {
        if entry.name.ends_with("libapp.so") && report.flutter.is_none() {
            if let Ok(buf) = zip.read_entry(entry, budget) {
                if let Ok(elf) = ElfFile::parse(&buf) {
                    report.flutter = inspect_flutter_libapp(&elf);
                }
            }
        } else if entry.name.ends_with("index.android.bundle") || entry.name.ends_with(".hbc") {
            if report.hermes.is_none() {
                if let Ok(buf) = zip.read_entry(entry, budget) {
                    if let Ok(hbc) = parse_hermes_header(&buf) {
                        report.hermes = Some(hbc);
                        continue;
                    }
                }
            }
            report.webview_assets.push(entry.name.clone());
        } else if entry.name.ends_with("global-metadata.dat") && report.il2cpp.is_none() {
            if let Ok(buf) = zip.read_entry(entry, budget) {
                if let Ok(meta) = parse_il2cpp_metadata(&buf) {
                    report.il2cpp = Some(meta);
                }
            }
        } else if entry.name.starts_with("assemblies/") && entry.name.ends_with(".dll") {
            if let Ok(buf) = zip.read_entry(entry, budget) {
                if let Ok(asm) = parse_dotnet_assembly(&buf) {
                    report.xamarin_assemblies.push((entry.name.clone(), asm));
                }
            }
        } else if entry.name.starts_with("assets/")
            && (entry.name.ends_with(".html") || entry.name.ends_with(".js"))
        {
            report.webview_assets.push(entry.name.clone());
        }
    }

    report
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_hermes_and_il2cpp_headers() {
        let mut hbc = vec![0u8; 128];
        hbc[0..8].copy_from_slice(&0x1f19_03c1_03bc_1fc6u64.to_le_bytes());
        hbc[8..12].copy_from_slice(&94u32.to_le_bytes());
        let parsed = parse_hermes_header(&hbc).expect("hermes");
        assert_eq!(parsed.version, 94);

        let mut meta = vec![0u8; 256];
        meta[0..4].copy_from_slice(&0xfab1_1bafu32.to_le_bytes());
        meta[4..8].copy_from_slice(&29u32.to_le_bytes());
        let il2cpp = parse_il2cpp_metadata(&meta).expect("il2cpp");
        assert_eq!(il2cpp.version, 29);
    }
}

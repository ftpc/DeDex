//! Pure-Rust Android container, manifest, resource, and signature parsers.
#![forbid(unsafe_code)]

pub mod aab_proto;
pub mod arsc;
pub mod axml;
pub mod sig;
pub mod string_pool;
pub mod zip;

pub use aab_proto::decode_aab_manifest_proto;

pub use arsc::{ResourceEntry, ResourceTable};
pub use axml::{decode_axml, ManifestSummary};
pub use sig::{inspect_signatures, CertFingerprint, SignatureReport};
pub use zip::{CompressionMethod, LenientZip, ZipEntry};

/// Unified extracted contents from an `.apk`, `.aab`, `.xapk`, `.apks`, or `.apkm` archive.
#[derive(Debug, Clone, Default)]
pub struct PackageBundle {
    pub dex_buffers: Vec<Vec<u8>>,
    pub so_buffers: Vec<(String, Vec<u8>)>,
    pub manifest: Option<ManifestSummary>,
    pub signatures: Option<SignatureReport>,
    pub archive_files: Vec<String>,
}

/// Parses an `.apk`, `.aab`, `.xapk`, `.apks`, or `.apkm` archive, recursing into nested `.apk` splits if present.
pub fn open_package_entries(
    bytes: &[u8],
    budget: &dedex_core::BudgetConfig,
) -> dedex_core::Result<PackageBundle> {
    let zip = LenientZip::parse(bytes)?;
    let mut bundle = PackageBundle {
        archive_files: zip.entries().iter().map(|e| e.name.clone()).collect(),
        signatures: inspect_signatures(bytes, &zip).ok(),
        ..PackageBundle::default()
    };

    for entry in zip.dex_entries() {
        if let Ok(raw) = zip.read_entry(entry, budget) {
            bundle.dex_buffers.push(raw);
        }
    }
    for entry in zip.native_lib_entries() {
        if let Ok(raw) = zip.read_entry(entry, budget) {
            bundle.so_buffers.push((entry.name.clone(), raw));
        }
    }
    bundle.manifest = zip
        .find_entry("AndroidManifest.xml")
        .and_then(|e| zip.read_entry(e, budget).ok())
        .and_then(|raw| decode_axml(&raw).ok())
        .or_else(|| {
            zip.find_entry("base/manifest/AndroidManifest.xml")
                .and_then(|e| zip.read_entry(e, budget).ok())
                .and_then(|raw| decode_aab_manifest_proto(&raw).ok())
        });

    // Handle split bundles (.xapk / .apks / .apkm) containing nested .apk files.
    let nested_apks: Vec<&ZipEntry> = zip
        .entries()
        .iter()
        .filter(|e| e.name.to_ascii_lowercase().ends_with(".apk"))
        .collect();
    for apk_entry in nested_apks {
        if let Ok(apk_bytes) = zip.read_entry(apk_entry, budget) {
            if let Ok(inner_zip) = LenientZip::parse(&apk_bytes) {
                for e in inner_zip.dex_entries() {
                    if let Ok(raw) = inner_zip.read_entry(e, budget) {
                        bundle.dex_buffers.push(raw);
                    }
                }
                for e in inner_zip.native_lib_entries() {
                    if let Ok(raw) = inner_zip.read_entry(e, budget) {
                        bundle
                            .so_buffers
                            .push((format!("{}/{}", apk_entry.name, e.name), raw));
                    }
                }
                if bundle.manifest.is_none() {
                    bundle.manifest = inner_zip
                        .find_entry("AndroidManifest.xml")
                        .and_then(|e| inner_zip.read_entry(e, budget).ok())
                        .and_then(|raw| decode_axml(&raw).ok());
                }
                if bundle
                    .signatures
                    .as_ref()
                    .is_none_or(|s| s.certificates.is_empty())
                {
                    if let Ok(inner_sig) = inspect_signatures(&apk_bytes, &inner_zip) {
                        if !inner_sig.certificates.is_empty() {
                            bundle.signatures = Some(inner_sig);
                        }
                    }
                }
            }
        }
    }

    Ok(bundle)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use dedex_core::BudgetConfig;

    #[test]
    fn test_lenient_zip_stored_entry() {
        // Minimal valid ZIP containing one stored file "classes.dex" with payload b"dex\n039\0".
        let payload = b"dex\n039\0";
        let name = b"classes.dex";
        let crc = crc32fast::hash(payload);

        let mut buf = Vec::new();
        // Local File Header
        buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&0x0001u16.to_le_bytes()); // spoofed encrypted bit (malware trick)
        buf.extend_from_slice(&0u16.to_le_bytes()); // stored
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(name);
        buf.extend_from_slice(payload);

        let cd_offset = buf.len() as u32;
        // Central Directory Header
        buf.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&0x0001u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // local header offset = 0
        buf.extend_from_slice(name);
        let cd_size = (buf.len() as u32) - cd_offset;

        // EOCD
        buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());

        let zip = LenientZip::parse(&buf).expect("parse zip");
        assert_eq!(zip.dex_entries().len(), 1);
        let entry = zip.find_entry("classes.dex").expect("entry");
        let extracted = zip
            .read_entry(entry, &BudgetConfig::default())
            .expect("read entry");
        assert_eq!(extracted, payload);
    }
}

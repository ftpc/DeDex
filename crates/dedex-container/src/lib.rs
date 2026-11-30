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

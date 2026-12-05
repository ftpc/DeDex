//! APK Signature Scheme v1, v2, v3, v3.1, and v4 detection and certificate fingerprinting.

use dedex_core::Result;
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::zip::{read_u32_le, read_u64_le, LenientZip};

const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const V2_BLOCK_ID: u32 = 0x7109_871a;
const V3_BLOCK_ID: u32 = 0xf053_68c0;
const V3_1_BLOCK_ID: u32 = 0x1b93_ad61;
const SOURCE_STAMP_BLOCK_ID: u32 = 0x6dff_800d;

/// Signing certificate fingerprint hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertFingerprint {
    /// Hex-encoded SHA-256 of DER-encoded X.509 certificate.
    pub sha256: String,
    /// Hex-encoded SHA-1.
    pub sha1: String,
    /// Hex-encoded MD5.
    pub md5: String,
}

/// Summary of APK signature schemes present in an archive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureReport {
    /// True if JAR v1 signature files (`META-INF/*.RSA`/`.DSA`/`.EC`) are present.
    pub has_v1: bool,
    /// True if APK Signature Scheme v2 block (`0x7109871a`) is present.
    pub has_v2: bool,
    /// True if APK Signature Scheme v3 block (`0xf05368c0`) is present.
    pub has_v3: bool,
    /// True if APK Signature Scheme v3.1 block (`0x1b93ad61`) is present.
    pub has_v3_1: bool,
    /// True if Play Source Stamp block (`0x6dff800d`) is present.
    pub has_source_stamp: bool,
    /// True if a v4 `.idsig` companion is referenced/detected.
    pub has_v4: bool,
    /// Extracted signer certificate fingerprints (when v2/v3 blocks are present).
    pub certificates: Vec<CertFingerprint>,
}

/// Inspects an APK's v1–v3.1 signature schemes and extracts certificate fingerprints.
pub fn inspect_signatures(data: &[u8], zip: &LenientZip<'_>) -> Result<SignatureReport> {
    let mut report = SignatureReport::default();

    // Check v1 JAR signatures in META-INF/
    for entry in zip.entries() {
        let upper = entry.name.to_ascii_uppercase();
        if upper.starts_with("META-INF/")
            && (upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC"))
        {
            report.has_v1 = true;
        }
        if upper.ends_with(".IDSIG") {
            report.has_v4 = true;
        }
    }

    // Check APK Signing Block immediately before Central Directory
    let cd_off = zip.central_dir_offset();
    if cd_off < 24 {
        return Ok(report);
    }
    let footer_magic_off = cd_off - 16;
    if &data[footer_magic_off..cd_off] != APK_SIG_BLOCK_MAGIC {
        return Ok(report);
    }
    let size_of_block_footer = read_u64_le(data, cd_off - 24)? as usize;
    let block_total = match size_of_block_footer.checked_add(8) {
        Some(v) => v,
        None => return Ok(report),
    };
    let block_start = match cd_off.checked_sub(block_total) {
        Some(s) => s,
        None => return Ok(report),
    };
    if block_start + 8 > cd_off - 24 {
        return Ok(report);
    }
    let size_of_block_header = read_u64_le(data, block_start)? as usize;
    if size_of_block_header != size_of_block_footer {
        return Ok(report);
    }

    let mut cursor = block_start + 8;
    let pairs_end = cd_off - 24;
    while cursor + 12 <= pairs_end {
        let pair_len = read_u64_le(data, cursor)? as usize;
        let Some(pair_end) = cursor.checked_add(8).and_then(|v| v.checked_add(pair_len)) else {
            break;
        };
        if pair_len < 4 || pair_end > pairs_end {
            break;
        }
        let id = read_u32_le(data, cursor + 8)?;
        let value = &data[cursor + 12..pair_end];
        match id {
            V2_BLOCK_ID => {
                report.has_v2 = true;
                extract_v2_v3_certs(value, false, &mut report.certificates);
            }
            V3_BLOCK_ID => {
                report.has_v3 = true;
                extract_v2_v3_certs(value, true, &mut report.certificates);
            }
            V3_1_BLOCK_ID => {
                report.has_v3_1 = true;
                extract_v2_v3_certs(value, true, &mut report.certificates);
            }
            SOURCE_STAMP_BLOCK_ID => {
                report.has_source_stamp = true;
            }
            _ => {}
        }
        cursor += 8 + pair_len;
    }

    Ok(report)
}

/// Computes SHA-256, SHA-1, and MD5 hex fingerprints for a DER-encoded certificate.
pub fn fingerprint_der(der: &[u8]) -> CertFingerprint {
    CertFingerprint {
        sha256: hex_lower(&Sha256::digest(der)),
        sha1: hex_lower(&Sha1::digest(der)),
        md5: hex_lower(&Md5::digest(der)),
    }
}

fn extract_v2_v3_certs(block: &[u8], is_v3: bool, out: &mut Vec<CertFingerprint>) {
    // Length-prefixed sequence of signers
    let Ok(signers_len) = read_u32_le(block, 0).map(|v| v as usize) else {
        return;
    };
    let mut pos = 4;
    let end = (4 + signers_len).min(block.len());
    while pos + 4 <= end {
        let Ok(signer_len) = read_u32_le(block, pos).map(|v| v as usize) else {
            break;
        };
        pos += 4;
        if pos + signer_len > end {
            break;
        }
        let signer = &block[pos..pos + signer_len];
        pos += signer_len;

        // Inside signer: signed-data (len-prefixed) -> digests -> certificates
        let Ok(signed_data_len) = read_u32_le(signer, 0).map(|v| v as usize) else {
            continue;
        };
        if 4 + signed_data_len > signer.len() {
            continue;
        }
        let sd = &signer[4..4 + signed_data_len];
        let Ok(digests_len) = read_u32_le(sd, 0).map(|v| v as usize) else {
            continue;
        };
        let certs_len_off = 4 + digests_len;
        // v3 has minSdk(4) + maxSdk(4) after digests? Actually in v3 signed_data:
        // digests(len-prefixed), certificates(len-prefixed), minSdk(4), maxSdk(4), additional_attrs
        let _ = is_v3;
        let Ok(certs_len) = read_u32_le(sd, certs_len_off).map(|v| v as usize) else {
            continue;
        };
        let mut cpos = certs_len_off + 4;
        let cend = (cpos + certs_len).min(sd.len());
        while cpos + 4 <= cend {
            let Ok(cert_len) = read_u32_le(sd, cpos).map(|v| v as usize) else {
                break;
            };
            cpos += 4;
            if cpos + cert_len > cend {
                break;
            }
            let fp = fingerprint_der(&sd[cpos..cpos + cert_len]);
            if !out.contains(&fp) {
                out.push(fp);
            }
            cpos += cert_len;
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

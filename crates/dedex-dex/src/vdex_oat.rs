//! VDEX, ODEX, and ART OAT container extractors for Android 5–15+.

use dedex_core::{DedexError, Result};
use serde::{Deserialize, Serialize};

use crate::dex::DexFile;

/// Metadata for an extracted DEX/CDEX slice inside a VDEX, ODEX, or OAT container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedDexSlice {
    /// Byte offset inside the parent container.
    pub offset: usize,
    /// Declared DEX/CDEX file size in bytes.
    pub size: usize,
    /// DEX/CDEX version string.
    pub version: String,
    /// True if Compact DEX (`cdex`).
    pub is_compact_dex: bool,
}

/// Scans a VDEX, ODEX (`dey\n`), or OAT ELF buffer for valid embedded DEX/CDEX payloads.
pub fn extract_embedded_dex_slices(data: &[u8]) -> Result<Vec<EmbeddedDexSlice>> {
    if data.len() < 112 {
        return Err(DedexError::InvalidFormat {
            format: "VDEX/OAT",
            reason: "input smaller than minimum DEX header".to_string(),
        });
    }

    let mut slices = Vec::new();
    let mut pos = 0;

    // Scan 4-byte aligned offsets for `dex\n` or `cdex` headers and validate each candidate.
    while pos + 112 <= data.len() {
        let window = &data[pos..pos + 8];
        let is_candidate = (window.starts_with(b"dex\n") && window[7] == 0)
            || (window.starts_with(b"cdex") && window[7] == 0);

        if is_candidate {
            if let Ok(dex) = DexFile::parse(&data[pos..]) {
                let size = (dex.header().file_size as usize).min(data.len() - pos);
                slices.push(EmbeddedDexSlice {
                    offset: pos,
                    size,
                    version: dex.header().version.clone(),
                    is_compact_dex: dex.header().is_compact_dex,
                });
                pos = pos.saturating_add(size.max(112));
                // Align next scan to 4 bytes
                pos = (pos + 3) & !3;
                continue;
            }
        }
        pos += 4;
    }

    Ok(slices)
}

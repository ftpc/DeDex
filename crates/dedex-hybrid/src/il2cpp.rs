//! Unity IL2CPP `global-metadata.dat` parser (v24–v31+).

use dedex_core::{DedexError, Result};
use serde::{Deserialize, Serialize};

const IL2CPP_METADATA_MAGIC: u32 = 0xfab1_1baf;

/// Parsed Unity IL2CPP `global-metadata.dat` summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Il2CppMetadataInfo {
    pub version: u32,
    pub string_literal_count: usize,
    pub type_def_count: usize,
    pub method_def_count: usize,
    pub sample_strings: Vec<String>,
}

/// Parses `global-metadata.dat` header and extracts sample string literals.
pub fn parse_il2cpp_metadata(data: &[u8]) -> Result<Il2CppMetadataInfo> {
    if data.len() < 256 {
        return Err(DedexError::InvalidFormat {
            format: "IL2CPP global-metadata.dat",
            reason: "file smaller than 256-byte header".to_string(),
        });
    }
    let read_u32 = |off: usize| -> u32 {
        u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
    };

    let magic = read_u32(0);
    if magic != IL2CPP_METADATA_MAGIC {
        return Err(DedexError::InvalidFormat {
            format: "IL2CPP global-metadata.dat",
            reason: format!("invalid magic {magic:#010x}"),
        });
    }

    let version = read_u32(4);
    let string_literal_size = read_u32(12) as usize;
    let string_literal_data_off = read_u32(16) as usize;
    let string_literal_data_size = read_u32(20) as usize;

    // Method & TypeDefinition counts sit at standard offsets in v24-v31 headers
    let method_def_size = read_u32(108) as usize;
    let type_def_size = read_u32(164) as usize;

    let mut sample_strings = Vec::new();
    if string_literal_data_off < data.len() {
        let end = string_literal_data_off
            .saturating_add(string_literal_data_size)
            .min(data.len());
        sample_strings =
            crate::flutter::extract_printable_strings(&data[string_literal_data_off..end], 4, 32);
    }

    Ok(Il2CppMetadataInfo {
        version,
        string_literal_count: string_literal_size / 8,
        type_def_count: type_def_size / 88,
        method_def_count: method_def_size / 32,
        sample_strings,
    })
}

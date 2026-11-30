//! React Native Hermes bytecode (`.hbc`) header & string table parser.

use dedex_core::{DedexError, Result};
use serde::{Deserialize, Serialize};

const HERMES_MAGIC: u64 = 0x1f19_03c1_03bc_1fc6;

/// Parsed Hermes bytecode bundle summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HermesBundleInfo {
    pub version: u32,
    pub file_length: u32,
    pub function_count: u32,
    pub string_count: u32,
    pub overflow_string_count: u32,
    pub cjs_module_count: u32,
}

/// Parses a Hermes `.hbc` file header.
pub fn parse_hermes_header(data: &[u8]) -> Result<HermesBundleInfo> {
    if data.len() < 128 {
        return Err(DedexError::InvalidFormat {
            format: "Hermes HBC",
            reason: "file smaller than 128-byte header".to_string(),
        });
    }
    let magic = u64::from_le_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ]);
    if magic != HERMES_MAGIC {
        return Err(DedexError::InvalidFormat {
            format: "Hermes HBC",
            reason: format!("invalid Hermes magic {magic:#018x}"),
        });
    }

    let read_u32 = |off: usize| -> u32 {
        u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
    };

    Ok(HermesBundleInfo {
        version: read_u32(8),
        // sha1 source hash sits at 12..32
        file_length: read_u32(32),
        function_count: read_u32(40),
        string_count: read_u32(44),
        overflow_string_count: read_u32(48),
        cjs_module_count: read_u32(60),
    })
}

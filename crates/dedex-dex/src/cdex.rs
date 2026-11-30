//! Compact DEX (`cdex`) extended header parser & ART/ODEX quickened opcode mapping.

use dedex_core::{DedexError, Result};
use serde::{Deserialize, Serialize};

/// Extended `cdex` header fields (Android 9–13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdexHeaderExt {
    pub feature_flags: u32,
    pub debug_info_offsets_pos: u32,
    pub debug_info_offsets_table_offset: u32,
    pub debug_info_base: u32,
    pub owned_data_begin: u32,
    pub owned_data_end: u32,
}

impl CdexHeaderExt {
    /// Parses the 24-byte `cdex` extended header starting at byte offset 112.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if !data.starts_with(b"cdex") || data.len() < 136 {
            return Err(DedexError::InvalidFormat {
                format: "CDEX",
                reason: "missing cdex magic or truncated 136-byte header".to_string(),
            });
        }
        let r32 = |off: usize| -> u32 {
            u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
        };
        Ok(Self {
            feature_flags: r32(112),
            debug_info_offsets_pos: r32(116),
            debug_info_offsets_table_offset: r32(120),
            debug_info_base: r32(124),
            owned_data_begin: r32(128),
            owned_data_end: r32(132),
        })
    }
}

/// Maps ART/ODEX quickened Dalvik opcodes back to standard Dalvik mnemonics.
pub const fn unquicken_opcode_name(opcode: u8) -> Option<&'static str> {
    match opcode {
        0x73 => Some("return-void-no-barrier"),
        0xe3 => Some("iget-quick"),
        0xe4 => Some("iget-wide-quick"),
        0xe5 => Some("iget-object-quick"),
        0xe6 => Some("iput-quick"),
        0xe7 => Some("iput-wide-quick"),
        0xe8 => Some("iput-object-quick"),
        0xe9 => Some("invoke-virtual-quick"),
        0xea => Some("invoke-virtual/range-quick"),
        0xeb => Some("iput-boolean-quick"),
        0xec => Some("iput-byte-quick"),
        0xed => Some("iput-char-quick"),
        0xee => Some("iput-short-quick"),
        0xef => Some("iget-boolean-quick"),
        0xf0 => Some("iget-byte-quick"),
        0xf1 => Some("iget-char-quick"),
        0xf2 => Some("iget-short-quick"),
        _ => None,
    }
}

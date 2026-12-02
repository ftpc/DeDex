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

/// Decoded Compact DEX (`cdex`) `code_item` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CdexCodeHeader {
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub tries_size: usize,
    pub insns_size: usize,
    pub insns_start: usize,
}

/// Parses a Compact DEX (`cdex`) `code_item` header (including optional preheaders before `off`).
pub fn parse_cdex_code_item_header(data: &[u8], off: usize) -> Result<CdexCodeHeader> {
    if off + 4 > data.len() {
        return Err(DedexError::BoundsExceeded {
            context: "CDEX code_item",
            offset: off,
            needed: 4,
        });
    }
    let r16 = |p: usize| u16::from_le_bytes([data[p], data[p + 1]]);
    let fields = r16(off);
    let insns_count_and_flags = r16(off + 2);

    let mut registers_size = (fields >> 12) & 0x0f;
    let mut ins_size = (fields >> 8) & 0x0f;
    let mut outs_size = (fields >> 4) & 0x0f;
    let mut tries_size = (fields & 0x0f) as usize;
    let mut insns_size = (insns_count_and_flags >> 5) as usize;
    let preheader_flags = insns_count_and_flags & 0x1f;

    let mut pre = off;
    let mut pop_pre = || -> Result<u16> {
        if pre < 2 {
            return Err(DedexError::BoundsExceeded {
                context: "CDEX code_item preheader",
                offset: 0,
                needed: 2,
            });
        }
        pre -= 2;
        Ok(r16(pre))
    };

    if preheader_flags & 0x01 != 0 {
        registers_size = registers_size.saturating_add(pop_pre()?);
    }
    if preheader_flags & 0x02 != 0 {
        ins_size = ins_size.saturating_add(pop_pre()?);
    }
    if preheader_flags & 0x04 != 0 {
        outs_size = outs_size.saturating_add(pop_pre()?);
    }
    if preheader_flags & 0x08 != 0 {
        tries_size = tries_size.saturating_add(pop_pre()? as usize);
    }
    if preheader_flags & 0x10 != 0 {
        let lo = pop_pre()? as usize;
        let hi = pop_pre()? as usize;
        insns_size = insns_size.saturating_add(lo | (hi << 16));
    }
    // In Compact DEX, `fields >> 12` encodes (registers_size - ins_size).
    registers_size = registers_size.saturating_add(ins_size);

    Ok(CdexCodeHeader {
        registers_size,
        ins_size,
        outs_size,
        tries_size,
        insns_size,
        insns_start: off + 4,
    })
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

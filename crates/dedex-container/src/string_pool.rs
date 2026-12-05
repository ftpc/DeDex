//! Shared Android binary ResStringPool parser (used by both AXML and ARSC).

use dedex_core::{DedexError, Result};

use crate::zip::{read_u16_le, read_u32_le};

pub(crate) const RES_STRING_POOL_TYPE: u16 = 0x0001;
const UTF8_FLAG: u32 = 1 << 8;

/// Decoded Android binary string pool.
#[derive(Debug, Clone, Default)]
pub struct StringPool {
    strings: Vec<String>,
}

impl StringPool {
    /// Parses a `ResStringPool` chunk starting at `chunk_start`.
    pub fn parse(data: &[u8], chunk_start: usize) -> Result<(Self, usize)> {
        let chunk_type = read_u16_le(data, chunk_start)?;
        if chunk_type != RES_STRING_POOL_TYPE {
            return Err(DedexError::InvalidFormat {
                format: "ResStringPool",
                reason: format!("expected type 0x0001, got {chunk_type:#06x}"),
            });
        }
        let header_size = read_u16_le(data, chunk_start + 2)? as usize;
        let chunk_size = read_u32_le(data, chunk_start + 4)? as usize;
        let string_count = read_u32_le(data, chunk_start + 8)? as usize;
        let flags = read_u32_le(data, chunk_start + 16)?;
        let strings_start = read_u32_le(data, chunk_start + 20)? as usize;

        let chunk_end = chunk_start
            .checked_add(chunk_size)
            .ok_or(DedexError::BoundsExceeded {
                context: "ResStringPool chunk_size",
                offset: chunk_start,
                needed: chunk_size,
            })?;
        if chunk_end > data.len() {
            return Err(DedexError::BoundsExceeded {
                context: "ResStringPool chunk_end",
                offset: chunk_start,
                needed: chunk_size,
            });
        }

        let is_utf8 = (flags & UTF8_FLAG) != 0;
        let offsets_base = chunk_start + header_size;
        let strings_base = chunk_start + strings_start;
        let mut strings = Vec::with_capacity(string_count.min(131_072));

        for i in 0..string_count {
            let off_pos = offsets_base + i * 4;
            if off_pos + 4 > chunk_end {
                break;
            }
            let rel_off = read_u32_le(data, off_pos)? as usize;
            let str_pos = strings_base.saturating_add(rel_off);
            if str_pos >= chunk_end {
                strings.push(String::new());
                continue;
            }
            let decoded = if is_utf8 {
                decode_utf8_entry(&data[str_pos..chunk_end])
            } else {
                decode_utf16_entry(&data[str_pos..chunk_end])
            };
            strings.push(decoded);
        }

        Ok((Self { strings }, chunk_end))
    }

    /// Returns a string by pool index.
    #[inline]
    pub fn get(&self, idx: u32) -> Option<&str> {
        self.strings.get(idx as usize).map(String::as_str)
    }

    /// Returns all strings in the pool.
    pub fn as_slice(&self) -> &[String] {
        &self.strings
    }
}

fn decode_utf8_entry(slice: &[u8]) -> String {
    let mut pos: usize = 0;
    // Skip UTF-16 length prefix (1 or 2 bytes)
    pos = pos.saturating_add(varint_len(slice, pos)).min(slice.len());
    // Read UTF-8 byte length (1 or 2 bytes)
    let (byte_len, used) = read_utf8_len(slice, pos);
    pos = pos.saturating_add(used).min(slice.len());
    let end = pos.saturating_add(byte_len).min(slice.len());
    String::from_utf8_lossy(&slice[pos..end]).into_owned()
}

fn decode_utf16_entry(slice: &[u8]) -> String {
    if slice.len() < 2 {
        return String::new();
    }
    let first = u16::from_le_bytes([slice[0], slice[1]]) as usize;
    let (char_len, mut pos) = if (first & 0x8000) != 0 && slice.len() >= 4 {
        let low = u16::from_le_bytes([slice[2], slice[3]]) as usize;
        (((first & 0x7fff) << 16) | low, 4)
    } else {
        (first, 2)
    };
    let mut units = Vec::with_capacity(char_len.min(4096));
    for _ in 0..char_len {
        if pos + 2 > slice.len() {
            break;
        }
        units.push(u16::from_le_bytes([slice[pos], slice[pos + 1]]));
        pos += 2;
    }
    String::from_utf16_lossy(&units)
}

fn varint_len(slice: &[u8], pos: usize) -> usize {
    match slice.get(pos) {
        Some(&b) if (b & 0x80) != 0 => 2,
        Some(_) => 1,
        None => 0,
    }
}

fn read_utf8_len(slice: &[u8], pos: usize) -> (usize, usize) {
    let Some(&b0) = slice.get(pos) else {
        return (0, 0);
    };
    if (b0 & 0x80) != 0 {
        let b1 = slice.get(pos + 1).copied().unwrap_or(0) as usize;
        ((((b0 & 0x7f) as usize) << 8) | b1, 2)
    } else {
        (b0 as usize, 1)
    }
}

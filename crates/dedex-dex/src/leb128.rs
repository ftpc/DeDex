//! Bounds-checked ULEB128, ULEB128p1, SLEB128, and MUTF-8 decoders.

use dedex_core::{DedexError, Result};

/// Reads an unsigned LEB128 integer (up to 5 bytes / 32 bits) and advances `cursor`.
pub fn read_uleb128(data: &[u8], cursor: &mut usize) -> Result<u32> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;

    for i in 0..5 {
        let byte = *data.get(*cursor).ok_or(DedexError::BoundsExceeded {
            context: "ULEB128",
            offset: *cursor,
            needed: 1,
        })?;
        *cursor += 1;

        result |= ((byte & 0x7f) as u32) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if i == 4 {
            return Err(DedexError::InvalidFormat {
                format: "DEX",
                reason: "ULEB128 exceeds 5 bytes".to_string(),
            });
        }
    }
    unreachable!()
}

/// Reads an unsigned LEB128p1 integer (encoded as `value + 1`, where `-1` represents `NO_INDEX`).
pub fn read_uleb128p1(data: &[u8], cursor: &mut usize) -> Result<Option<u32>> {
    let raw = read_uleb128(data, cursor)?;
    Ok(raw.checked_sub(1))
}

/// Reads a signed LEB128 integer (up to 5 bytes / 32 bits) and advances `cursor`.
pub fn read_sleb128(data: &[u8], cursor: &mut usize) -> Result<i32> {
    let mut result: i32 = 0;
    let mut shift: u32 = 0;

    for i in 0..5 {
        let byte = *data.get(*cursor).ok_or(DedexError::BoundsExceeded {
            context: "SLEB128",
            offset: *cursor,
            needed: 1,
        })?;
        *cursor += 1;

        result |= ((byte & 0x7f) as i32) << shift;
        shift += 7;
        if (byte & 0x80) == 0 {
            if shift < 32 && (byte & 0x40) != 0 {
                result |= !0i32 << shift;
            }
            return Ok(result);
        }
        if i == 4 {
            return Err(DedexError::InvalidFormat {
                format: "DEX",
                reason: "SLEB128 exceeds 5 bytes".to_string(),
            });
        }
    }
    unreachable!()
}

/// Decodes a Dalvik MUTF-8 byte slice into a Rust `String`.
pub fn decode_mutf8(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let a = bytes[i];
        if a == 0 {
            break;
        }
        if a < 0x80 {
            out.push(a as char);
            i += 1;
        } else if (a & 0xe0) == 0xc0 {
            if i + 1 >= bytes.len() {
                break;
            }
            let b = bytes[i + 1];
            let cp = (((a & 0x1f) as u32) << 6) | ((b & 0x3f) as u32);
            out.push(char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER));
            i += 2;
        } else if (a & 0xf0) == 0xe0 {
            if i + 2 >= bytes.len() {
                break;
            }
            let b = bytes[i + 1];
            let c = bytes[i + 2];
            let cp = (((a & 0x0f) as u32) << 12) | (((b & 0x3f) as u32) << 6) | ((c & 0x3f) as u32);
            if (0xD800..=0xDBFF).contains(&cp)
                && i + 5 < bytes.len()
                && (bytes[i + 3] & 0xf0) == 0xe0
            {
                let d = bytes[i + 3];
                let e = bytes[i + 4];
                let f = bytes[i + 5];
                let cp2 =
                    (((d & 0x0f) as u32) << 12) | (((e & 0x3f) as u32) << 6) | ((f & 0x3f) as u32);
                if (0xDC00..=0xDFFF).contains(&cp2) {
                    let combined = 0x10000 + (((cp - 0xD800) << 10) | (cp2 - 0xDC00));
                    out.push(char::from_u32(combined).unwrap_or(char::REPLACEMENT_CHARACTER));
                    i += 6;
                    continue;
                }
            }
            out.push(char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER));
            i += 3;
        } else {
            out.push(char::REPLACEMENT_CHARACTER);
            i += 1;
        }
    }
    out
}

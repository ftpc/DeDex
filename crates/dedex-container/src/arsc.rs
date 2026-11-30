//! Pure-Rust resources.arsc (ARSC) decoder supporting standard, sparse, and compact entries.

use std::collections::HashMap;

use dedex_core::{DedexError, Result};
use serde::{Deserialize, Serialize};

use crate::string_pool::{StringPool, RES_STRING_POOL_TYPE};
use crate::zip::{read_u16_le, read_u32_le};

const RES_TABLE_TYPE: u16 = 0x0002;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;

/// Resolved Android resource entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceEntry {
    /// Resource ID (e.g., `0x7f080001`).
    pub id: u32,
    /// Resource type name (e.g., `"string"`, `"layout"`, `"drawable"`).
    pub type_name: String,
    /// Resource key name (e.g., `"app_name"`).
    pub key_name: String,
}

/// Parsed `resources.arsc` table.
#[derive(Debug, Clone, Default)]
pub struct ResourceTable {
    /// Global string pool.
    pub global_strings: StringPool,
    /// Map of `0xPPTTEEEE` resource IDs to resolved metadata.
    pub entries: HashMap<u32, ResourceEntry>,
}

impl ResourceTable {
    /// Parses a `resources.arsc` binary buffer.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 12 {
            return Err(DedexError::InvalidFormat {
                format: "ARSC",
                reason: "file smaller than 12-byte header".to_string(),
            });
        }
        let root_type = read_u16_le(data, 0)?;
        if root_type != RES_TABLE_TYPE {
            return Err(DedexError::InvalidFormat {
                format: "ARSC",
                reason: format!("expected RES_TABLE_TYPE (0x0002), got {root_type:#06x}"),
            });
        }
        let header_size = read_u16_le(data, 2)? as usize;
        let total_size = (read_u32_le(data, 4)? as usize).min(data.len());

        let mut table = Self::default();
        let mut cursor = header_size;

        while cursor + 8 <= total_size {
            let chunk_type = read_u16_le(data, cursor)?;
            let chunk_size = read_u32_le(data, cursor + 4)? as usize;
            if chunk_size < 8 || cursor + chunk_size > total_size {
                break;
            }
            match chunk_type {
                RES_STRING_POOL_TYPE => {
                    let (pool, _) = StringPool::parse(data, cursor)?;
                    table.global_strings = pool;
                }
                RES_TABLE_PACKAGE_TYPE => {
                    parse_package_chunk(data, cursor, cursor + chunk_size, &mut table.entries)?;
                }
                _ => {}
            }
            cursor += chunk_size;
        }

        Ok(table)
    }

    /// Resolves a resource ID (`0x7f......`) to its type & key name.
    pub fn resolve(&self, res_id: u32) -> Option<&ResourceEntry> {
        self.entries.get(&res_id)
    }
}

fn parse_package_chunk(
    data: &[u8],
    pkg_start: usize,
    pkg_end: usize,
    out: &mut HashMap<u32, ResourceEntry>,
) -> Result<()> {
    if pkg_start + 288 > pkg_end {
        return Ok(());
    }
    let header_size = read_u16_le(data, pkg_start + 2)? as usize;
    let pkg_id = read_u32_le(data, pkg_start + 8)?;
    let type_strings_off = read_u32_le(data, pkg_start + 268)? as usize;
    let key_strings_off = read_u32_le(data, pkg_start + 276)? as usize;

    let type_strings = if type_strings_off > 0 && pkg_start + type_strings_off < pkg_end {
        StringPool::parse(data, pkg_start + type_strings_off)?.0
    } else {
        StringPool::default()
    };
    let key_strings = if key_strings_off > 0 && pkg_start + key_strings_off < pkg_end {
        StringPool::parse(data, pkg_start + key_strings_off)?.0
    } else {
        StringPool::default()
    };

    let mut cursor = pkg_start + header_size;
    while cursor + 8 <= pkg_end {
        let chunk_type = read_u16_le(data, cursor)?;
        let hdr_size = read_u16_le(data, cursor + 2)? as usize;
        let chunk_size = read_u32_le(data, cursor + 4)? as usize;
        if chunk_size < 8 || cursor + chunk_size > pkg_end {
            break;
        }

        if chunk_type == RES_TABLE_TYPE_TYPE && cursor + 20 <= pkg_end {
            let type_id = data[cursor + 8] as u32;
            let flags = data[cursor + 9];
            let entry_count = read_u32_le(data, cursor + 12)? as usize;
            let entries_start = read_u32_le(data, cursor + 16)? as usize;
            let offsets_base = cursor + hdr_size;
            let entries_base = cursor + entries_start;
            let type_name = type_strings
                .get(type_id.saturating_sub(1))
                .unwrap_or("unknown")
                .to_string();

            let is_sparse = (flags & 0x01) != 0;
            let is_offset16 = (flags & 0x02) != 0;

            for i in 0..entry_count.min(65_536) {
                let (entry_idx, rel_off) = if is_sparse {
                    let pos = offsets_base + i * 4;
                    if pos + 4 > cursor + chunk_size {
                        break;
                    }
                    let idx = read_u16_le(data, pos)? as u32;
                    let off = (read_u16_le(data, pos + 2)? as usize) * 4;
                    (idx, off)
                } else if is_offset16 {
                    let pos = offsets_base + i * 2;
                    if pos + 2 > cursor + chunk_size {
                        break;
                    }
                    let raw = read_u16_le(data, pos)?;
                    if raw == 0xffff {
                        continue;
                    }
                    (i as u32, (raw as usize) * 4)
                } else {
                    let pos = offsets_base + i * 4;
                    if pos + 4 > cursor + chunk_size {
                        break;
                    }
                    let raw = read_u32_le(data, pos)?;
                    if raw == 0xffff_ffff {
                        continue;
                    }
                    (i as u32, raw as usize)
                };

                let entry_pos = entries_base + rel_off;
                if entry_pos + 8 > cursor + chunk_size {
                    continue;
                }
                let key_idx = read_u32_le(data, entry_pos + 4)?;
                let key_name = key_strings.get(key_idx).unwrap_or("unknown").to_string();
                let res_id = (pkg_id << 24) | (type_id << 16) | (entry_idx & 0xffff);
                out.insert(
                    res_id,
                    ResourceEntry {
                        id: res_id,
                        type_name: type_name.clone(),
                        key_name,
                    },
                );
            }
        }
        cursor += chunk_size;
    }

    Ok(())
}

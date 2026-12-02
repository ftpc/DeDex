//! Lenient, zero-copy ZIP/APK/AAB/XAPK/APEX reader with zip-bomb protection.

use std::io::Read;

use dedex_core::{BudgetConfig, DedexError, Result};
use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};

const LOCAL_FILE_HEADER_SIG: u32 = 0x0403_4b50;
const CENTRAL_DIR_HEADER_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;

/// Compression method in a ZIP entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompressionMethod {
    /// Stored uncompressed (method 0).
    Stored,
    /// Deflate compressed (method 8).
    Deflated,
    /// Other/unsupported method ID.
    Other(u16),
}

impl From<u16> for CompressionMethod {
    fn from(v: u16) -> Self {
        match v {
            0 => Self::Stored,
            8 => Self::Deflated,
            other => Self::Other(other),
        }
    }
}

/// Metadata for a single entry in the ZIP Central Directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZipEntry {
    /// Entry path inside the archive.
    pub name: String,
    /// Compression method.
    pub method: CompressionMethod,
    /// Compressed byte size.
    pub compressed_size: u64,
    /// Declared uncompressed byte size.
    pub uncompressed_size: u64,
    /// CRC-32 checksum from header.
    pub crc32: u32,
    /// Offset of the Local File Header (`PK\x03\x04`).
    pub local_header_offset: u64,
    /// General-purpose bit flags (e.g., bit 0 = encrypted flag, sometimes spoofed by malware).
    pub flags: u16,
}

/// Lenient memory-mapped ZIP archive reader.
#[derive(Debug, Clone)]
pub struct LenientZip<'a> {
    data: &'a [u8],
    eocd_offset: usize,
    cd_offset: usize,
    cd_size: usize,
    entries: Vec<ZipEntry>,
}

impl<'a> LenientZip<'a> {
    /// Parses the EOCD and Central Directory without decompressing any entries.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let eocd_offset = find_eocd(data)?;
        let total_entries = read_u16_le(data, eocd_offset + 10)? as usize;
        let cd_size = read_u32_le(data, eocd_offset + 12)? as usize;
        let cd_offset = read_u32_le(data, eocd_offset + 16)? as usize;

        if cd_offset.saturating_add(cd_size) > data.len() {
            return Err(DedexError::BoundsExceeded {
                context: "ZIP Central Directory",
                offset: cd_offset,
                needed: cd_size,
            });
        }

        let mut entries = Vec::with_capacity(total_entries.min(65_536));
        let mut cursor = cd_offset;
        let cd_end = cd_offset + cd_size;

        while cursor + 46 <= cd_end {
            let sig = read_u32_le(data, cursor)?;
            if sig != CENTRAL_DIR_HEADER_SIG {
                break;
            }
            let flags = read_u16_le(data, cursor + 8)?;
            let method = CompressionMethod::from(read_u16_le(data, cursor + 10)?);
            let crc32 = read_u32_le(data, cursor + 16)?;
            let compressed_size = read_u32_le(data, cursor + 20)? as u64;
            let uncompressed_size = read_u32_le(data, cursor + 24)? as u64;
            let name_len = read_u16_le(data, cursor + 28)? as usize;
            let extra_len = read_u16_le(data, cursor + 30)? as usize;
            let comment_len = read_u16_le(data, cursor + 32)? as usize;
            let local_header_offset = read_u32_le(data, cursor + 42)? as u64;

            let name_start = cursor + 46;
            let name_end = name_start
                .checked_add(name_len)
                .ok_or(DedexError::BoundsExceeded {
                    context: "ZIP entry name",
                    offset: name_start,
                    needed: name_len,
                })?;
            if name_end > cd_end {
                return Err(DedexError::BoundsExceeded {
                    context: "ZIP entry name",
                    offset: name_start,
                    needed: name_len,
                });
            }
            let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();

            entries.push(ZipEntry {
                name,
                method,
                compressed_size,
                uncompressed_size,
                crc32,
                local_header_offset,
                flags,
            });

            cursor = name_end
                .saturating_add(extra_len)
                .saturating_add(comment_len);
        }

        Ok(Self {
            data,
            eocd_offset,
            cd_offset,
            cd_size,
            entries,
        })
    }

    /// Returns all Central Directory entries.
    pub fn entries(&self) -> &[ZipEntry] {
        &self.entries
    }

    /// Returns the Central Directory byte offset (used by APK Signature Block v2/v3 lookup).
    pub fn central_dir_offset(&self) -> usize {
        self.cd_offset
    }

    /// Returns the Central Directory size in bytes.
    pub fn central_dir_size(&self) -> usize {
        self.cd_size
    }

    /// Returns the EOCD byte offset.
    pub fn eocd_offset(&self) -> usize {
        self.eocd_offset
    }

    /// Finds an entry by exact path.
    pub fn find_entry(&self, name: &str) -> Option<&ZipEntry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// Lists all `.dex` entries (`classes.dex`, `classes2.dex`, etc.).
    pub fn dex_entries(&self) -> Vec<&ZipEntry> {
        self.entries
            .iter()
            .filter(|e| e.name.ends_with(".dex"))
            .collect()
    }

    /// Lists all native `.so` libraries under `lib/` (including AAB `*/lib/`).
    pub fn native_lib_entries(&self) -> Vec<&ZipEntry> {
        self.entries
            .iter()
            .filter(|e| {
                e.name.ends_with(".so") && (e.name.starts_with("lib/") || e.name.contains("/lib/"))
            })
            .collect()
    }

    /// Reads and decompresses an entry with strict zip-bomb bounds.
    pub fn read_entry(&self, entry: &ZipEntry, budget: &BudgetConfig) -> Result<Vec<u8>> {
        let lfh =
            usize::try_from(entry.local_header_offset).map_err(|_| DedexError::BoundsExceeded {
                context: "ZIP local header offset",
                offset: usize::MAX,
                needed: 30,
            })?;
        if lfh + 30 > self.data.len() {
            return Err(DedexError::BoundsExceeded {
                context: "ZIP local file header",
                offset: lfh,
                needed: 30,
            });
        }
        let sig = read_u32_le(self.data, lfh)?;
        if sig != LOCAL_FILE_HEADER_SIG {
            return Err(DedexError::InvalidFormat {
                format: "ZIP",
                reason: format!("bad local header signature {sig:#x} for '{}'", entry.name),
            });
        }
        let name_len = read_u16_le(self.data, lfh + 26)? as usize;
        let extra_len = read_u16_le(self.data, lfh + 28)? as usize;
        let data_start = lfh
            .checked_add(30)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .ok_or(DedexError::BoundsExceeded {
                context: "ZIP entry data start",
                offset: lfh,
                needed: 30 + name_len + extra_len,
            })?;
        let comp_len = usize::try_from(entry.compressed_size).unwrap_or(usize::MAX);
        let data_end = data_start
            .checked_add(comp_len)
            .ok_or(DedexError::BoundsExceeded {
                context: "ZIP entry compressed data",
                offset: data_start,
                needed: comp_len,
            })?;
        if data_end > self.data.len() {
            return Err(DedexError::BoundsExceeded {
                context: "ZIP entry compressed data",
                offset: data_start,
                needed: comp_len,
            });
        }
        let compressed = &self.data[data_start..data_end];
        let limit = budget.max_entry_uncompressed_bytes;

        match entry.method {
            CompressionMethod::Stored => {
                if (compressed.len() as u64) > limit {
                    return Err(DedexError::Decompression(format!(
                        "entry '{}' exceeds max uncompressed limit ({limit} bytes)",
                        entry.name
                    )));
                }
                Ok(compressed.to_vec())
            }
            CompressionMethod::Deflated => {
                let decoder = DeflateDecoder::new(compressed);
                let mut limited = decoder.take(limit.saturating_add(1));
                let mut out = Vec::with_capacity(
                    usize::try_from(entry.uncompressed_size.min(limit)).unwrap_or(0),
                );
                limited.read_to_end(&mut out)?;
                if (out.len() as u64) > limit {
                    return Err(DedexError::Decompression(format!(
                        "zip-bomb guard: '{}' exceeded {limit} bytes during inflate",
                        entry.name
                    )));
                }
                Ok(out)
            }
            CompressionMethod::Other(m) => Err(DedexError::UnsupportedVersion {
                format: "ZIP compression method",
                version: m.to_string(),
            }),
        }
    }
}

fn find_eocd(data: &[u8]) -> Result<usize> {
    if data.len() < 22 {
        return Err(DedexError::InvalidFormat {
            format: "ZIP",
            reason: "file smaller than 22-byte EOCD".to_string(),
        });
    }
    let min_offset = data.len().saturating_sub(22 + 65_535);
    let mut pos = data.len() - 22;
    loop {
        if read_u32_le(data, pos)? == EOCD_SIG {
            return Ok(pos);
        }
        if pos <= min_offset {
            break;
        }
        pos -= 1;
    }
    Err(DedexError::InvalidFormat {
        format: "ZIP",
        reason: "End-of-Central-Directory signature not found".to_string(),
    })
}

#[inline]
pub(crate) fn read_u16_le(data: &[u8], offset: usize) -> Result<u16> {
    let slice = data
        .get(offset..offset + 2)
        .ok_or(DedexError::BoundsExceeded {
            context: "read_u16_le",
            offset,
            needed: 2,
        })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
pub(crate) fn read_u32_le(data: &[u8], offset: usize) -> Result<u32> {
    let slice = data
        .get(offset..offset + 4)
        .ok_or(DedexError::BoundsExceeded {
            context: "read_u32_le",
            offset,
            needed: 4,
        })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
pub(crate) fn read_u64_le(data: &[u8], offset: usize) -> Result<u64> {
    let slice = data
        .get(offset..offset + 8)
        .ok_or(DedexError::BoundsExceeded {
            context: "read_u64_le",
            offset,
            needed: 8,
        })?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

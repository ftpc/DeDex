//! Xamarin / .NET MAUI ECMA-335 `.dll` metadata parser.

use dedex_core::{DedexError, Result};
use serde::{Deserialize, Serialize};

const ECMA335_BSJB_MAGIC: &[u8; 4] = b"BSJB";

/// Parsed ECMA-335 `.dll` CLI metadata summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DotNetAssemblyInfo {
    pub runtime_version: String,
    pub stream_names: Vec<String>,
}

/// Scans a `.dll` PE binary for the ECMA-335 `BSJB` CLR metadata header.
pub fn parse_dotnet_assembly(data: &[u8]) -> Result<DotNetAssemblyInfo> {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return Err(DedexError::InvalidFormat {
            format: "ECMA-335 PE/.NET",
            reason: "missing MZ header".to_string(),
        });
    }

    let pos = data
        .windows(4)
        .position(|w| w == ECMA335_BSJB_MAGIC)
        .ok_or_else(|| DedexError::InvalidFormat {
            format: "ECMA-335 PE/.NET",
            reason: "BSJB CLR metadata root not found".to_string(),
        })?;

    if pos + 16 > data.len() {
        return Err(DedexError::BoundsExceeded {
            context: "BSJB header",
            offset: pos,
            needed: 16,
        });
    }

    let ver_len = u32::from_le_bytes([
        data[pos + 12],
        data[pos + 13],
        data[pos + 14],
        data[pos + 15],
    ]) as usize;
    let ver_start = pos + 16;
    let ver_end = ver_start.saturating_add(ver_len).min(data.len());
    let runtime_version = String::from_utf8_lossy(&data[ver_start..ver_end])
        .trim_end_matches('\0')
        .to_string();

    let mut stream_names = Vec::new();
    let hdr_off = ver_start.saturating_add((ver_len + 3) & !3);
    if hdr_off + 4 <= data.len() {
        let stream_count = u16::from_le_bytes([data[hdr_off + 2], data[hdr_off + 3]]) as usize;
        let mut cur = hdr_off + 4;
        for _ in 0..stream_count.min(32) {
            if cur + 8 >= data.len() {
                break;
            }
            cur += 8; // skip offset + size
            let name_start = cur;
            while cur < data.len() && data[cur] != 0 && cur - name_start < 64 {
                cur += 1;
            }
            if cur > name_start {
                stream_names.push(String::from_utf8_lossy(&data[name_start..cur]).into_owned());
            }
            // Advance past null terminator and align to 4-byte boundary relative to BSJB root
            cur += 1;
            cur = pos + (((cur - pos) + 3) & !3);
        }
    }

    Ok(DotNetAssemblyInfo {
        runtime_version,
        stream_names,
    })
}

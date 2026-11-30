//! Flutter `libapp.so` Dart AOT snapshot extractor.

use dedex_native::ElfFile;
use serde::{Deserialize, Serialize};

const DART_SNAPSHOT_MAGIC: u32 = 0xdcdc_f5f5;

/// Extracted Flutter Dart AOT snapshot metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlutterSnapshotInfo {
    pub snapshot_hash: Option<String>,
    pub vm_data_addr: Option<u64>,
    pub isolate_data_addr: Option<u64>,
    pub isolate_insns_addr: Option<u64>,
    pub dart_strings_sample: Vec<String>,
}

/// Inspects a `libapp.so` ELF binary for Dart AOT snapshot symbols and strings.
pub fn inspect_flutter_libapp(elf: &ElfFile<'_>) -> Option<FlutterSnapshotInfo> {
    let mut vm_data_addr = None;
    let mut isolate_data_addr = None;
    let mut isolate_insns_addr = None;

    for sym in &elf.dynamic_symbols {
        match sym.name.as_str() {
            "_kDartVmSnapshotData" => vm_data_addr = Some(sym.addr),
            "_kDartIsolateSnapshotData" => isolate_data_addr = Some(sym.addr),
            "_kDartIsolateSnapshotInstructions" => isolate_insns_addr = Some(sym.addr),
            _ => {}
        }
    }

    if vm_data_addr.is_none() && isolate_data_addr.is_none() && isolate_insns_addr.is_none() {
        return None;
    }

    let mut snapshot_hash = None;
    if let Some(addr) = vm_data_addr {
        if let Some(off) = elf.vaddr_to_offset(addr) {
            let bytes = elf.as_bytes();
            if off + 52 <= bytes.len() {
                let magic = u32::from_le_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                ]);
                if magic == DART_SNAPSHOT_MAGIC {
                    // Snapshot version hash is a 32-byte ASCII hex string at offset +20
                    let hash_bytes = &bytes[off + 20..off + 52];
                    let s = String::from_utf8_lossy(hash_bytes)
                        .trim_end_matches('\0')
                        .to_string();
                    if !s.is_empty() {
                        snapshot_hash = Some(s);
                    }
                }
            }
        }
    }

    let dart_strings_sample = elf
        .section_bytes(".rodata")
        .map(|ro| extract_printable_strings(ro, 6, 64))
        .unwrap_or_default();

    Some(FlutterSnapshotInfo {
        snapshot_hash,
        vm_data_addr,
        isolate_data_addr,
        isolate_insns_addr,
        dart_strings_sample,
    })
}

pub(crate) fn extract_printable_strings(
    data: &[u8],
    min_len: usize,
    max_count: usize,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, &b) in data.iter().enumerate() {
        if (0x20..=0x7e).contains(&b) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s >= min_len {
                out.push(String::from_utf8_lossy(&data[s..i]).into_owned());
                if out.len() >= max_count {
                    break;
                }
            }
        }
    }
    out
}

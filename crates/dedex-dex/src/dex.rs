//! Zero-copy DEX (035-041) and Compact DEX (cdex) parser.

use dedex_core::{AccessFlags, DedexError, Result};
use serde::{Deserialize, Serialize};

use crate::leb128::{decode_mutf8, read_sleb128, read_uleb128, read_uleb128p1};

const ENDIAN_CONSTANT: u32 = 0x1234_5678;

/// Parsed DEX / Compact DEX header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexHeader {
    /// DEX version string (e.g., `"035"`, `"039"`, `"041"`, or `"001"` for `cdex`).
    pub version: String,
    /// True if this is a Compact DEX (`cdex`) file.
    pub is_compact_dex: bool,
    /// Adler32 checksum.
    pub checksum: u32,
    /// Total file size declared in header.
    pub file_size: u32,
    pub string_ids_size: u32,
    pub string_ids_off: u32,
    pub type_ids_size: u32,
    pub type_ids_off: u32,
    pub proto_ids_size: u32,
    pub proto_ids_off: u32,
    pub field_ids_size: u32,
    pub field_ids_off: u32,
    pub method_ids_size: u32,
    pub method_ids_off: u32,
    pub class_defs_size: u32,
    pub class_defs_off: u32,
    pub data_size: u32,
    pub data_off: u32,
}

/// Method reference metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodRef {
    pub class_desc: String,
    pub name: String,
    pub return_type: String,
    pub params: Vec<String>,
}

/// Field reference metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldRef {
    pub class_desc: String,
    pub name: String,
    pub type_desc: String,
}

/// Encoded field inside a `class_data_item`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncodedField {
    pub field_idx: u32,
    pub access_flags: AccessFlags,
}

/// Encoded method inside a `class_data_item`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncodedMethod {
    pub method_idx: u32,
    pub access_flags: AccessFlags,
    pub code_off: u32,
}

/// Decoded class outline without eager method body lifting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassOutline {
    pub descriptor: String,
    pub access_flags: AccessFlags,
    pub superclass: Option<String>,
    pub source_file: Option<String>,
    pub interfaces: Vec<String>,
    pub static_fields: Vec<EncodedField>,
    pub instance_fields: Vec<EncodedField>,
    pub direct_methods: Vec<EncodedMethod>,
    pub virtual_methods: Vec<EncodedMethod>,
}

/// Exception try-range in a `code_item`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TryItem {
    pub start_addr: u32,
    pub insn_count: u16,
    pub handler_off: u16,
}

/// Decoded catch handler entry (`type_idx == None` represents catch-all / `finally`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatchTypeAddr {
    pub type_idx: Option<u32>,
    pub addr: u32,
}

/// Decoded `encoded_catch_handler` list entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatchHandler {
    pub offset_from_list: u16,
    pub handlers: Vec<CatchTypeAddr>,
    pub catch_all_addr: Option<u32>,
}

/// Decoded method `code_item` bytecode & try/catch metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeItem {
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub debug_info_off: u32,
    pub insns: Vec<u16>,
    pub tries: Vec<TryItem>,
    pub catch_handlers: Vec<CatchHandler>,
}

/// Zero-copy DEX file view.
#[derive(Debug, Clone)]
pub struct DexFile<'a> {
    data: &'a [u8],
    header: DexHeader,
}

impl<'a> DexFile<'a> {
    /// Parses and validates a DEX or Compact DEX (`cdex`) header.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < 112 {
            return Err(DedexError::InvalidFormat {
                format: "DEX",
                reason: "file smaller than 112-byte DEX header".to_string(),
            });
        }

        let is_compact_dex = if data.starts_with(b"dex\n") {
            false
        } else if data.starts_with(b"cdex") {
            true
        } else {
            return Err(DedexError::InvalidFormat {
                format: "DEX",
                reason: "invalid DEX/CDEX magic".to_string(),
            });
        };

        let version = String::from_utf8_lossy(&data[4..7]).into_owned();
        if !is_compact_dex
            && !matches!(
                version.as_str(),
                "035" | "037" | "038" | "039" | "040" | "041"
            )
        {
            return Err(DedexError::UnsupportedVersion {
                format: "DEX",
                version,
            });
        }

        let endian_tag = read_u32(data, 40)?;
        if endian_tag != ENDIAN_CONSTANT {
            return Err(DedexError::InvalidFormat {
                format: "DEX",
                reason: format!("unexpected endian_tag {endian_tag:#010x}"),
            });
        }

        let header = DexHeader {
            version,
            is_compact_dex,
            checksum: read_u32(data, 8)?,
            file_size: read_u32(data, 32)?,
            string_ids_size: read_u32(data, 56)?,
            string_ids_off: read_u32(data, 60)?,
            type_ids_size: read_u32(data, 64)?,
            type_ids_off: read_u32(data, 68)?,
            proto_ids_size: read_u32(data, 72)?,
            proto_ids_off: read_u32(data, 76)?,
            field_ids_size: read_u32(data, 80)?,
            field_ids_off: read_u32(data, 84)?,
            method_ids_size: read_u32(data, 88)?,
            method_ids_off: read_u32(data, 92)?,
            class_defs_size: read_u32(data, 96)?,
            class_defs_off: read_u32(data, 100)?,
            data_size: read_u32(data, 104)?,
            data_off: read_u32(data, 108)?,
        };

        Ok(Self { data, header })
    }

    /// Returns the parsed DEX header.
    pub fn header(&self) -> &DexHeader {
        &self.header
    }

    /// Returns the underlying raw DEX bytes.
    pub(crate) fn raw_bytes(&self) -> &[u8] {
        self.data
    }

    /// Returns the number of classes in `class_defs`.
    pub fn class_count(&self) -> u32 {
        self.header.class_defs_size
    }

    /// Reads a string from `string_ids[idx]`.
    pub fn string(&self, idx: u32) -> Result<String> {
        if idx >= self.header.string_ids_size {
            return Err(DedexError::BoundsExceeded {
                context: "DEX string_ids",
                offset: idx as usize,
                needed: 4,
            });
        }
        let id_off = self.header.string_ids_off as usize + (idx as usize) * 4;
        let data_off = read_u32(self.data, id_off)? as usize;
        let mut cursor = data_off;
        let _utf16_len = read_uleb128(self.data, &mut cursor)?;
        let end = self.data[cursor..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| cursor + p)
            .unwrap_or(self.data.len());
        Ok(decode_mutf8(&self.data[cursor..end]))
    }

    /// Reads a type descriptor string from `type_ids[idx]`.
    pub fn type_desc(&self, idx: u32) -> Result<String> {
        if idx >= self.header.type_ids_size {
            return Err(DedexError::BoundsExceeded {
                context: "DEX type_ids",
                offset: idx as usize,
                needed: 4,
            });
        }
        let off = self.header.type_ids_off as usize + (idx as usize) * 4;
        let str_idx = read_u32(self.data, off)?;
        self.string(str_idx)
    }

    /// Reads a `field_ids[idx]` reference.
    pub fn field_ref(&self, idx: u32) -> Result<FieldRef> {
        if idx >= self.header.field_ids_size {
            return Err(DedexError::BoundsExceeded {
                context: "DEX field_ids",
                offset: idx as usize,
                needed: 8,
            });
        }
        let off = self.header.field_ids_off as usize + (idx as usize) * 8;
        let class_idx = read_u16(self.data, off)? as u32;
        let type_idx = read_u16(self.data, off + 2)? as u32;
        let name_idx = read_u32(self.data, off + 4)?;
        Ok(FieldRef {
            class_desc: self.type_desc(class_idx)?,
            name: self.string(name_idx)?,
            type_desc: self.type_desc(type_idx)?,
        })
    }

    /// Reads a `method_ids[idx]` reference.
    pub fn method_ref(&self, idx: u32) -> Result<MethodRef> {
        if idx >= self.header.method_ids_size {
            return Err(DedexError::BoundsExceeded {
                context: "DEX method_ids",
                offset: idx as usize,
                needed: 8,
            });
        }
        let off = self.header.method_ids_off as usize + (idx as usize) * 8;
        let class_idx = read_u16(self.data, off)? as u32;
        let proto_idx = read_u16(self.data, off + 2)? as u32;
        let name_idx = read_u32(self.data, off + 4)?;
        let (return_type, params) = self.proto(proto_idx)?;
        Ok(MethodRef {
            class_desc: self.type_desc(class_idx)?,
            name: self.string(name_idx)?,
            return_type,
            params,
        })
    }

    /// Reads `(return_type, param_types)` from `proto_ids[idx]`.
    pub fn proto(&self, idx: u32) -> Result<(String, Vec<String>)> {
        if idx >= self.header.proto_ids_size {
            return Err(DedexError::BoundsExceeded {
                context: "DEX proto_ids",
                offset: idx as usize,
                needed: 12,
            });
        }
        let off = self.header.proto_ids_off as usize + (idx as usize) * 12;
        let ret_idx = read_u32(self.data, off + 4)?;
        let params_off = read_u32(self.data, off + 8)? as usize;
        let return_type = self.type_desc(ret_idx)?;
        let mut params = Vec::new();
        if params_off != 0 {
            let count = read_u32(self.data, params_off)? as usize;
            for i in 0..count.min(256) {
                let type_idx = read_u16(self.data, params_off + 4 + i * 2)? as u32;
                params.push(self.type_desc(type_idx)?);
            }
        }
        Ok((return_type, params))
    }

    /// Reads class-level annotation type descriptors from `class_defs[idx].annotations_off`.
    pub fn class_annotation_types(&self, idx: u32) -> Result<Vec<String>> {
        if idx >= self.header.class_defs_size {
            return Err(DedexError::BoundsExceeded {
                context: "DEX class_defs",
                offset: idx as usize,
                needed: 32,
            });
        }
        let off = self.header.class_defs_off as usize + (idx as usize) * 32;
        let annotations_off = read_u32(self.data, off + 20)? as usize;
        if annotations_off == 0 || annotations_off + 16 > self.data.len() {
            return Ok(Vec::new());
        }
        let class_ann_set_off = read_u32(self.data, annotations_off)? as usize;
        if class_ann_set_off == 0 || class_ann_set_off + 4 > self.data.len() {
            return Ok(Vec::new());
        }
        let size = read_u32(self.data, class_ann_set_off)? as usize;
        let mut out = Vec::new();
        for i in 0..size.min(256) {
            let item_ptr_off = class_ann_set_off + 4 + i * 4;
            if item_ptr_off + 4 > self.data.len() {
                break;
            }
            let ann_item_off = read_u32(self.data, item_ptr_off)? as usize;
            if ann_item_off + 1 < self.data.len() {
                let mut cur = ann_item_off + 1; // skip visibility byte
                if let Ok(type_idx) = read_uleb128(self.data, &mut cur) {
                    if let Ok(desc) = self.type_desc(type_idx) {
                        out.push(desc);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Reads `class_defs[idx]` into a `ClassOutline`.
    pub fn class_outline(&self, idx: u32) -> Result<ClassOutline> {
        if idx >= self.header.class_defs_size {
            return Err(DedexError::BoundsExceeded {
                context: "DEX class_defs",
                offset: idx as usize,
                needed: 32,
            });
        }
        let off = self.header.class_defs_off as usize + (idx as usize) * 32;
        let class_idx = read_u32(self.data, off)?;
        let access_flags = AccessFlags(read_u32(self.data, off + 4)?);
        let superclass_idx = read_u32(self.data, off + 8)?;
        let interfaces_off = read_u32(self.data, off + 12)? as usize;
        let source_file_idx = read_u32(self.data, off + 16)?;
        let class_data_off = read_u32(self.data, off + 24)? as usize;

        let descriptor = self.type_desc(class_idx)?;
        let superclass = if superclass_idx == u32::MAX {
            None
        } else {
            Some(self.type_desc(superclass_idx)?)
        };
        let source_file = if source_file_idx == u32::MAX {
            None
        } else {
            Some(self.string(source_file_idx)?)
        };

        let mut interfaces = Vec::new();
        if interfaces_off != 0 {
            let count = read_u32(self.data, interfaces_off)? as usize;
            for i in 0..count.min(256) {
                let tidx = read_u16(self.data, interfaces_off + 4 + i * 2)? as u32;
                interfaces.push(self.type_desc(tidx)?);
            }
        }

        let mut static_fields = Vec::new();
        let mut instance_fields = Vec::new();
        let mut direct_methods = Vec::new();
        let mut virtual_methods = Vec::new();

        if class_data_off != 0 {
            let mut cursor = class_data_off;
            let sf_count = read_uleb128(self.data, &mut cursor)?;
            let if_count = read_uleb128(self.data, &mut cursor)?;
            let dm_count = read_uleb128(self.data, &mut cursor)?;
            let vm_count = read_uleb128(self.data, &mut cursor)?;

            parse_encoded_fields(self.data, &mut cursor, sf_count, &mut static_fields)?;
            parse_encoded_fields(self.data, &mut cursor, if_count, &mut instance_fields)?;
            parse_encoded_methods(self.data, &mut cursor, dm_count, &mut direct_methods)?;
            parse_encoded_methods(self.data, &mut cursor, vm_count, &mut virtual_methods)?;
        }

        Ok(ClassOutline {
            descriptor,
            access_flags,
            superclass,
            source_file,
            interfaces,
            static_fields,
            instance_fields,
            direct_methods,
            virtual_methods,
        })
    }

    /// Reads a method `code_item` at `code_off`.
    pub fn code_item(&self, code_off: u32) -> Result<CodeItem> {
        let off = code_off as usize;
        let (
            registers_size,
            ins_size,
            outs_size,
            tries_size,
            debug_info_off,
            insns_size,
            insns_start,
        ) = if self.header.is_compact_dex {
            let hdr = crate::cdex::parse_cdex_code_item_header(self.data, off)?;
            (
                hdr.registers_size,
                hdr.ins_size,
                hdr.outs_size,
                hdr.tries_size,
                0u32,
                hdr.insns_size,
                hdr.insns_start,
            )
        } else {
            if off + 16 > self.data.len() {
                return Err(DedexError::BoundsExceeded {
                    context: "DEX code_item",
                    offset: off,
                    needed: 16,
                });
            }
            (
                read_u16(self.data, off)?,
                read_u16(self.data, off + 2)?,
                read_u16(self.data, off + 4)?,
                read_u16(self.data, off + 6)? as usize,
                read_u32(self.data, off + 8)?,
                read_u32(self.data, off + 12)? as usize,
                off + 16,
            )
        };
        let insns_bytes = insns_size.saturating_mul(2);
        if insns_start.saturating_add(insns_bytes) > self.data.len() {
            return Err(DedexError::BoundsExceeded {
                context: "DEX code_item insns",
                offset: insns_start,
                needed: insns_bytes,
            });
        }

        let mut insns = Vec::with_capacity(insns_size);
        for i in 0..insns_size {
            insns.push(read_u16(self.data, insns_start + i * 2)?);
        }

        let mut tries = Vec::new();
        let mut catch_handlers = Vec::new();
        if tries_size > 0 {
            let mut tries_off = insns_start + insns_bytes;
            if insns_size % 2 == 1 {
                tries_off += 2; // 4-byte alignment padding before tries
            }
            for i in 0..tries_size {
                let t_off = tries_off + i * 8;
                if t_off + 8 > self.data.len() {
                    break;
                }
                tries.push(TryItem {
                    start_addr: read_u32(self.data, t_off)?,
                    insn_count: read_u16(self.data, t_off + 4)?,
                    handler_off: read_u16(self.data, t_off + 6)?,
                });
            }
            let handlers_base = tries_off + tries_size * 8;
            if handlers_base < self.data.len() {
                let mut cur = handlers_base;
                if let Ok(list_size) = read_uleb128(self.data, &mut cur) {
                    for _ in 0..list_size.min(4096) {
                        let rel_off = cur.saturating_sub(handlers_base) as u16;
                        let Ok(size_sleb) = read_sleb128(self.data, &mut cur) else {
                            break;
                        };
                        let total_count = size_sleb.unsigned_abs();
                        let count = total_count.min(256);
                        let mut handlers = Vec::with_capacity(count as usize);
                        for idx in 0..total_count {
                            let Ok(ty_idx) = read_uleb128(self.data, &mut cur) else {
                                break;
                            };
                            let Ok(addr) = read_uleb128(self.data, &mut cur) else {
                                break;
                            };
                            if idx < 256 {
                                handlers.push(CatchTypeAddr {
                                    type_idx: Some(ty_idx),
                                    addr,
                                });
                            }
                        }
                        let catch_all_addr = if size_sleb <= 0 {
                            read_uleb128(self.data, &mut cur).ok()
                        } else {
                            None
                        };
                        catch_handlers.push(CatchHandler {
                            offset_from_list: rel_off,
                            handlers,
                            catch_all_addr,
                        });
                    }
                }
            }
            let _ = read_uleb128p1;
        }

        Ok(CodeItem {
            registers_size,
            ins_size,
            outs_size,
            debug_info_off,
            insns,
            tries,
            catch_handlers,
        })
    }

    /// Reads `(line_start, param_names)` from a DEX `debug_info_item` at `debug_info_off`.
    pub fn debug_info_header(&self, debug_info_off: u32) -> Option<(u32, Vec<Option<String>>)> {
        if debug_info_off == 0 || (debug_info_off as usize) >= self.data.len() {
            return None;
        }
        let mut cur = debug_info_off as usize;
        let line_start = read_uleb128(self.data, &mut cur).ok()?;
        let params_size = read_uleb128(self.data, &mut cur).ok()?.min(256);
        let mut param_names = Vec::with_capacity(params_size as usize);
        for _ in 0..params_size {
            let idx = read_uleb128p1(self.data, &mut cur).ok()?;
            param_names.push(idx.and_then(|i| self.string(i).ok()));
        }
        Some((line_start, param_names))
    }
}

fn parse_encoded_fields(
    data: &[u8],
    cursor: &mut usize,
    count: u32,
    out: &mut Vec<EncodedField>,
) -> Result<()> {
    let mut prev_idx: u32 = 0;
    for _ in 0..count.min(65_536) {
        let diff = read_uleb128(data, cursor)?;
        prev_idx = prev_idx.saturating_add(diff);
        let flags = read_uleb128(data, cursor)?;
        out.push(EncodedField {
            field_idx: prev_idx,
            access_flags: AccessFlags(flags),
        });
    }
    Ok(())
}

fn parse_encoded_methods(
    data: &[u8],
    cursor: &mut usize,
    count: u32,
    out: &mut Vec<EncodedMethod>,
) -> Result<()> {
    let mut prev_idx: u32 = 0;
    for _ in 0..count.min(65_536) {
        let diff = read_uleb128(data, cursor)?;
        prev_idx = prev_idx.saturating_add(diff);
        let flags = read_uleb128(data, cursor)?;
        let code_off = read_uleb128(data, cursor)?;
        out.push(EncodedMethod {
            method_idx: prev_idx,
            access_flags: AccessFlags(flags),
            code_off,
        });
    }
    Ok(())
}

#[inline]
fn read_u16(data: &[u8], offset: usize) -> Result<u16> {
    let slice = data
        .get(offset..offset + 2)
        .ok_or(DedexError::BoundsExceeded {
            context: "DEX read_u16",
            offset,
            needed: 2,
        })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32(data: &[u8], offset: usize) -> Result<u32> {
    let slice = data
        .get(offset..offset + 4)
        .ok_or(DedexError::BoundsExceeded {
            context: "DEX read_u32",
            offset,
            needed: 4,
        })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

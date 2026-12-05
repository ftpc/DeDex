//! DEX annotations (`annotations_directory_item`), generic signatures,
//! `debug_info_item` line/local state machine, `MethodHandle`, and `CallSite` parsing.

use std::collections::BTreeMap;

use dedex_core::{DedexError, Result};
use serde::{Deserialize, Serialize};

use crate::dex::DexFile;
use crate::kotlin::KotlinMetadata;
use crate::leb128::{read_sleb128, read_uleb128, read_uleb128p1};

const MAX_ENCODED_DEPTH: usize = 32;
const MAX_ARRAY_ELEMS: usize = 4096;
const MAX_DEBUG_OPS: usize = 65_536;

/// Decoded DEX `encoded_value` item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncodedValue {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(u32),
    Double(u64),
    MethodType(u32),
    MethodHandle(u32),
    String(String),
    Type(String),
    Field(u32),
    Method(u32),
    Enum(u32),
    Array(Vec<EncodedValue>),
    Annotation(DexAnnotation),
    Null,
    Boolean(bool),
}

/// Decoded DEX `encoded_annotation` / `annotation_item`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexAnnotation {
    /// Visibility (`0` = BUILD, `1` = RUNTIME, `2` = SYSTEM, `0xff` = nested).
    pub visibility: u8,
    pub type_desc: String,
    pub elements: Vec<(String, EncodedValue)>,
}

/// All annotations attached to a class, its fields, its methods, and their parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassAnnotations {
    pub class_annotations: Vec<DexAnnotation>,
    pub field_annotations: BTreeMap<u32, Vec<DexAnnotation>>,
    pub method_annotations: BTreeMap<u32, Vec<DexAnnotation>>,
    pub parameter_annotations: BTreeMap<u32, Vec<Vec<DexAnnotation>>>,
}

/// Local variable scope decoded from `debug_info_item`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugLocalVar {
    pub reg: u16,
    pub name: String,
    pub type_desc: String,
    pub signature: Option<String>,
    pub start_pc: u32,
    pub end_pc: Option<u32>,
}

/// Decoded `debug_info_item` including line table and local variable scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugInfo {
    pub line_start: u32,
    pub param_names: Vec<Option<String>>,
    /// `(pc_addr, source_line)` pairs.
    pub line_table: Vec<(u32, u32)>,
    pub locals: Vec<DebugLocalVar>,
}

/// Decoded `method_handle_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodHandleInfo {
    /// `0..=3` = field access, `4..=8` = method invocation.
    pub kind: u16,
    /// `field_idx` or `method_idx` depending on `kind`.
    pub target_idx: u32,
}

/// Decoded `call_site_id_item` (`encoded_array_item`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSiteInfo {
    pub method_handle_idx: u32,
    pub method_name: String,
    pub method_type_idx: u32,
    pub extra_args: Vec<EncodedValue>,
}

/// Extracts a generic `dalvik.annotation.Signature` string if present in `anns`.
#[must_use]
pub fn extract_generic_signature(anns: &[DexAnnotation]) -> Option<String> {
    let ann = anns
        .iter()
        .find(|a| a.type_desc == "Ldalvik/annotation/Signature;")?;
    for (name, val) in &ann.elements {
        if name == "value" {
            if let EncodedValue::Array(items) = val {
                let mut out = String::new();
                for item in items {
                    if let EncodedValue::String(s) = item {
                        out.push_str(s);
                    }
                }
                if !out.is_empty() {
                    return Some(out);
                }
            }
        }
    }
    None
}

/// Extracts `@kotlin.Metadata` from `anns` if present.
#[must_use]
pub fn extract_kotlin_metadata(anns: &[DexAnnotation]) -> Option<KotlinMetadata> {
    let ann = anns.iter().find(|a| a.type_desc == "Lkotlin/Metadata;")?;
    let mut meta = KotlinMetadata {
        kind: 1,
        ..KotlinMetadata::default()
    };

    for (name, val) in &ann.elements {
        match (name.as_str(), val) {
            ("k", EncodedValue::Int(k)) => meta.kind = *k as u32,
            ("xi", EncodedValue::Int(xi)) => meta.extra_int = *xi as u32,
            ("xs", EncodedValue::String(s)) => meta.extra_string = Some(s.clone()),
            ("pn", EncodedValue::String(s)) => meta.package_name = Some(s.clone()),
            ("mv", EncodedValue::Array(arr)) => {
                meta.metadata_version = arr
                    .iter()
                    .filter_map(|v| match v {
                        EncodedValue::Int(i) => Some(*i as u32),
                        _ => None,
                    })
                    .collect();
            }
            ("bv", EncodedValue::Array(arr)) => {
                meta.bytecode_version = arr
                    .iter()
                    .filter_map(|v| match v {
                        EncodedValue::Int(i) => Some(*i as u32),
                        _ => None,
                    })
                    .collect();
            }
            ("d1", EncodedValue::Array(arr)) => {
                for item in arr {
                    if let EncodedValue::String(s) = item {
                        meta.data1.push(s.clone());
                    }
                }
            }
            ("d2", EncodedValue::Array(arr)) => {
                for item in arr {
                    if let EncodedValue::String(s) = item {
                        meta.data2.push(s.clone());
                    }
                }
            }
            _ => {}
        }
    }

    Some(meta)
}

fn read_u16_at(data: &[u8], off: usize) -> Option<u16> {
    let bytes = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32_at(data: &[u8], off: usize) -> Option<u32> {
    let bytes = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_le_unsigned(data: &[u8], cur: &mut usize, count: usize) -> Option<u64> {
    if count == 0 || count > 8 {
        return None;
    }
    let end = cur.checked_add(count)?;
    let slice = data.get(*cur..end)?;
    *cur = end;
    let mut val = 0u64;
    for (i, &b) in slice.iter().enumerate() {
        val |= u64::from(b) << (i * 8);
    }
    Some(val)
}

fn read_le_signed(data: &[u8], cur: &mut usize, count: usize) -> Option<i64> {
    let raw = read_le_unsigned(data, cur, count)?;
    let shift = (8 - count) * 8;
    Some(((raw << shift) as i64) >> shift)
}

fn read_le_high_zero(
    data: &[u8],
    cur: &mut usize,
    count: usize,
    total_bytes: usize,
) -> Option<u64> {
    if count == 0 || count > total_bytes || total_bytes > 8 {
        return None;
    }
    let end = cur.checked_add(count)?;
    let slice = data.get(*cur..end)?;
    *cur = end;
    let mut buf = [0u8; 8];
    let start = total_bytes - count;
    buf[start..total_bytes].copy_from_slice(slice);
    Some(u64::from_le_bytes(buf))
}

fn parse_encoded_value(dex: &DexFile<'_>, cur: &mut usize, depth: usize) -> Option<EncodedValue> {
    if depth >= MAX_ENCODED_DEPTH {
        return None;
    }
    let data = dex.raw_bytes();
    let hdr = *data.get(*cur)?;
    *cur += 1;
    let val_type = hdr & 0x1f;
    let val_arg = usize::from(hdr >> 5);
    let size = val_arg + 1;

    match val_type {
        0x00 => Some(EncodedValue::Byte(read_le_signed(data, cur, 1)? as i8)),
        0x02 => Some(EncodedValue::Short(read_le_signed(data, cur, size)? as i16)),
        0x03 => Some(EncodedValue::Char(read_le_unsigned(data, cur, size)? as u16)),
        0x04 => Some(EncodedValue::Int(read_le_signed(data, cur, size)? as i32)),
        0x06 => Some(EncodedValue::Long(read_le_signed(data, cur, size)?)),
        0x10 => Some(EncodedValue::Float(
            read_le_high_zero(data, cur, size, 4)? as u32
        )),
        0x11 => Some(EncodedValue::Double(read_le_high_zero(data, cur, size, 8)?)),
        0x15 => Some(EncodedValue::MethodType(
            read_le_unsigned(data, cur, size)? as u32
        )),
        0x16 => Some(EncodedValue::MethodHandle(
            read_le_unsigned(data, cur, size)? as u32,
        )),
        0x17 => {
            let idx = read_le_unsigned(data, cur, size)? as u32;
            Some(EncodedValue::String(dex.string(idx).ok()?))
        }
        0x18 => {
            let idx = read_le_unsigned(data, cur, size)? as u32;
            Some(EncodedValue::Type(dex.type_desc(idx).ok()?))
        }
        0x19 => Some(EncodedValue::Field(
            read_le_unsigned(data, cur, size)? as u32
        )),
        0x1a => Some(EncodedValue::Method(
            read_le_unsigned(data, cur, size)? as u32
        )),
        0x1b => Some(EncodedValue::Enum(read_le_unsigned(data, cur, size)? as u32)),
        0x1c => {
            let len = (read_uleb128(data, cur).ok()? as usize).min(MAX_ARRAY_ELEMS);
            let mut items = Vec::with_capacity(len.min(64));
            for _ in 0..len {
                items.push(parse_encoded_value(dex, cur, depth + 1)?);
            }
            Some(EncodedValue::Array(items))
        }
        0x1d => {
            let ann = parse_encoded_annotation(dex, cur, 0xff, depth + 1)?;
            Some(EncodedValue::Annotation(ann))
        }
        0x1e => Some(EncodedValue::Null),
        0x1f => Some(EncodedValue::Boolean(val_arg != 0)),
        _ => None,
    }
}

fn parse_encoded_annotation(
    dex: &DexFile<'_>,
    cur: &mut usize,
    visibility: u8,
    depth: usize,
) -> Option<DexAnnotation> {
    if depth >= MAX_ENCODED_DEPTH {
        return None;
    }
    let data = dex.raw_bytes();
    let type_idx = read_uleb128(data, cur).ok()?;
    let type_desc = dex.type_desc(type_idx).ok()?;
    let size = (read_uleb128(data, cur).ok()? as usize).min(256);
    let mut elements = Vec::with_capacity(size.min(32));
    for _ in 0..size {
        let name_idx = read_uleb128(data, cur).ok()?;
        let name = dex.string(name_idx).ok()?;
        let value = parse_encoded_value(dex, cur, depth + 1)?;
        elements.push((name, value));
    }
    Some(DexAnnotation {
        visibility,
        type_desc,
        elements,
    })
}

fn parse_annotation_set(dex: &DexFile<'_>, set_off: usize) -> Vec<DexAnnotation> {
    if set_off == 0 {
        return Vec::new();
    }
    let data = dex.raw_bytes();
    let Some(size) = read_u32_at(data, set_off) else {
        return Vec::new();
    };
    let count = (size as usize).min(256);
    let mut out = Vec::new();
    for i in 0..count {
        let Some(ptr_off) = set_off.checked_add(4 + i * 4) else {
            break;
        };
        let Some(ann_off) = read_u32_at(data, ptr_off).map(|v| v as usize) else {
            break;
        };
        let Some(&vis) = data.get(ann_off) else {
            continue;
        };
        let mut cur = ann_off + 1;
        if let Some(ann) = parse_encoded_annotation(dex, &mut cur, vis, 0) {
            out.push(ann);
        }
    }
    out
}

impl<'a> DexFile<'a> {
    /// Returns all class, field, method, and parameter annotations for `class_defs[idx]`.
    pub fn class_annotations(&self, idx: u32) -> Result<ClassAnnotations> {
        if idx >= self.header().class_defs_size {
            return Err(DedexError::BoundsExceeded {
                context: "DEX class_defs",
                offset: idx as usize,
                needed: 32,
            });
        }
        let data = self.raw_bytes();
        let off = self.header().class_defs_off as usize + (idx as usize) * 32;
        let annotations_off = read_u32_at(data, off + 20).unwrap_or(0) as usize;
        if annotations_off == 0 || annotations_off.saturating_add(16) > data.len() {
            return Ok(ClassAnnotations::default());
        }

        let class_ann_off = read_u32_at(data, annotations_off).unwrap_or(0) as usize;
        let fields_size = read_u32_at(data, annotations_off + 4).unwrap_or(0) as usize;
        let methods_size = read_u32_at(data, annotations_off + 8).unwrap_or(0) as usize;
        let params_size = read_u32_at(data, annotations_off + 12).unwrap_or(0) as usize;

        let mut out = ClassAnnotations {
            class_annotations: parse_annotation_set(self, class_ann_off),
            ..ClassAnnotations::default()
        };

        let mut cur = annotations_off + 16;
        for _ in 0..fields_size.min(65_536) {
            let (Some(field_idx), Some(ann_off)) =
                (read_u32_at(data, cur), read_u32_at(data, cur + 4))
            else {
                break;
            };
            cur += 8;
            let anns = parse_annotation_set(self, ann_off as usize);
            if !anns.is_empty() {
                out.field_annotations.insert(field_idx, anns);
            }
        }

        for _ in 0..methods_size.min(65_536) {
            let (Some(method_idx), Some(ann_off)) =
                (read_u32_at(data, cur), read_u32_at(data, cur + 4))
            else {
                break;
            };
            cur += 8;
            let anns = parse_annotation_set(self, ann_off as usize);
            if !anns.is_empty() {
                out.method_annotations.insert(method_idx, anns);
            }
        }

        for _ in 0..params_size.min(65_536) {
            let (Some(method_idx), Some(set_ref_off)) =
                (read_u32_at(data, cur), read_u32_at(data, cur + 4))
            else {
                break;
            };
            cur += 8;
            let set_ref = set_ref_off as usize;
            if let Some(param_count) = read_u32_at(data, set_ref) {
                let mut per_param = Vec::with_capacity((param_count as usize).min(64));
                for p in 0..(param_count as usize).min(256) {
                    let set_off = read_u32_at(data, set_ref + 4 + p * 4).unwrap_or(0) as usize;
                    per_param.push(parse_annotation_set(self, set_off));
                }
                out.parameter_annotations.insert(method_idx, per_param);
            }
        }

        Ok(out)
    }

    /// Decodes the full `debug_info_item` state machine (line numbers & local variable scopes).
    pub fn debug_info(&self, debug_info_off: u32) -> Option<DebugInfo> {
        if debug_info_off == 0 || (debug_info_off as usize) >= self.raw_bytes().len() {
            return None;
        }
        let data = self.raw_bytes();
        let mut cur = debug_info_off as usize;
        let line_start = read_uleb128(data, &mut cur).ok()?;
        let params_size = read_uleb128(data, &mut cur).ok()?.min(256);
        let mut param_names = Vec::with_capacity(params_size as usize);
        for _ in 0..params_size {
            let idx = read_uleb128p1(data, &mut cur).ok()?;
            param_names.push(idx.and_then(|i| self.string(i).ok()));
        }

        let mut address: u32 = 0;
        let mut line: i64 = i64::from(line_start);
        let mut line_table = Vec::new();
        let mut active_locals: BTreeMap<u16, usize> = BTreeMap::new();
        let mut locals: Vec<DebugLocalVar> = Vec::new();

        for _ in 0..MAX_DEBUG_OPS {
            let Some(&op) = data.get(cur) else {
                break;
            };
            cur += 1;
            match op {
                0x00 => break, // DBG_END_SEQUENCE
                0x01 => {
                    // DBG_ADVANCE_PC
                    let addr_diff = read_uleb128(data, &mut cur).ok()?;
                    address = address.saturating_add(addr_diff);
                }
                0x02 => {
                    // DBG_ADVANCE_LINE
                    let line_diff = read_sleb128(data, &mut cur).ok()?;
                    line += i64::from(line_diff);
                }
                0x03 | 0x04 => {
                    // DBG_START_LOCAL / DBG_START_LOCAL_EXTENDED
                    let reg = read_uleb128(data, &mut cur).ok()? as u16;
                    let name_idx = read_uleb128p1(data, &mut cur).ok()?;
                    let type_idx = read_uleb128p1(data, &mut cur).ok()?;
                    let sig_idx = if op == 0x04 {
                        read_uleb128p1(data, &mut cur).ok()?
                    } else {
                        None
                    };
                    if let (Some(ni), Some(ti)) = (name_idx, type_idx) {
                        if let (Ok(name), Ok(type_desc)) = (self.string(ni), self.type_desc(ti)) {
                            let signature = sig_idx.and_then(|si| self.string(si).ok());
                            let idx = locals.len();
                            locals.push(DebugLocalVar {
                                reg,
                                name,
                                type_desc,
                                signature,
                                start_pc: address,
                                end_pc: None,
                            });
                            active_locals.insert(reg, idx);
                        }
                    }
                }
                0x05 => {
                    // DBG_END_LOCAL
                    let reg = read_uleb128(data, &mut cur).ok()? as u16;
                    if let Some(idx) = active_locals.remove(&reg) {
                        if let Some(local) = locals.get_mut(idx) {
                            local.end_pc = Some(address);
                        }
                    }
                }
                0x06 => {
                    // DBG_RESTART_LOCAL
                    let reg = read_uleb128(data, &mut cur).ok()? as u16;
                    if let Some(prev) = locals.iter().rfind(|l| l.reg == reg).cloned() {
                        let idx = locals.len();
                        locals.push(DebugLocalVar {
                            start_pc: address,
                            end_pc: None,
                            ..prev
                        });
                        active_locals.insert(reg, idx);
                    }
                }
                0x07 | 0x08 => {} // DBG_SET_PROLOGUE_END / DBG_SET_EPILOGUE_BEGIN
                0x09 => {
                    // DBG_SET_FILE
                    let _ = read_uleb128p1(data, &mut cur).ok()?;
                }
                special => {
                    // Special opcode: adjusted = op - 0x0a
                    let adjusted = i32::from(special) - 0x0a;
                    let line_diff = -4 + (adjusted % 15);
                    let addr_diff = (adjusted / 15) as u32;
                    line += i64::from(line_diff);
                    address = address.saturating_add(addr_diff);
                    if line >= 0 {
                        line_table.push((address, line as u32));
                    }
                }
            }
        }

        Some(DebugInfo {
            line_start,
            param_names,
            line_table,
            locals,
        })
    }

    fn find_map_section(&self, item_type: u16) -> Option<(u32, u32)> {
        let data = self.raw_bytes();
        let map_off = read_u32_at(data, 52)? as usize;
        if map_off == 0 {
            return None;
        }
        let count = read_u32_at(data, map_off)? as usize;
        for i in 0..count.min(128) {
            let item_off = map_off.checked_add(4 + i * 12)?;
            let ty = read_u16_at(data, item_off)?;
            if ty == item_type {
                let size = read_u32_at(data, item_off + 4)?;
                let off = read_u32_at(data, item_off + 8)?;
                return Some((size, off));
            }
        }
        None
    }

    /// Reads `method_handle_item[idx]` from DEX `map_list` (`TYPE_METHOD_HANDLE_ITEM = 0x0008`).
    pub fn method_handle(&self, idx: u32) -> Option<MethodHandleInfo> {
        let (size, base) = self.find_map_section(0x0008)?;
        if idx >= size {
            return None;
        }
        let off = (base as usize).checked_add((idx as usize) * 8)?;
        let data = self.raw_bytes();
        let kind = read_u16_at(data, off)?;
        let target_idx = read_u16_at(data, off + 4)? as u32;
        Some(MethodHandleInfo { kind, target_idx })
    }

    /// Reads `call_site_id_item[idx]` from DEX `map_list` (`TYPE_CALL_SITE_ID_ITEM = 0x0007`).
    pub fn call_site(&self, idx: u32) -> Option<CallSiteInfo> {
        let (size, base) = self.find_map_section(0x0007)?;
        if idx >= size {
            return None;
        }
        let ptr_off = (base as usize).checked_add((idx as usize) * 4)?;
        let arr_off = read_u32_at(self.raw_bytes(), ptr_off)? as usize;
        let mut cur = arr_off;
        let len = read_uleb128(self.raw_bytes(), &mut cur).ok()? as usize;
        if len < 3 {
            return None;
        }
        let EncodedValue::MethodHandle(method_handle_idx) = parse_encoded_value(self, &mut cur, 0)?
        else {
            return None;
        };
        let EncodedValue::String(method_name) = parse_encoded_value(self, &mut cur, 0)? else {
            return None;
        };
        let EncodedValue::MethodType(method_type_idx) = parse_encoded_value(self, &mut cur, 0)?
        else {
            return None;
        };
        let mut extra_args = Vec::new();
        for _ in 3..len.min(64) {
            extra_args.push(parse_encoded_value(self, &mut cur, 0)?);
        }
        Some(CallSiteInfo {
            method_handle_idx,
            method_name,
            method_type_idx,
            extra_args,
        })
    }
}

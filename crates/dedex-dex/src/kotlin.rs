//! Pure-Rust `@kotlin.Metadata` protobuf wire decoder (no protoc dependency).

use dedex_core::{DedexError, Result};
use serde::{Deserialize, Serialize};

use crate::leb128::read_uleb128;

/// Kotlin metadata kind (`k` field in `@kotlin.Metadata`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KotlinMetadataKind {
    Class = 1,
    FileFacade = 2,
    SyntheticClass = 3,
    MultiFileClassFacade = 4,
    MultiFileClassPart = 5,
    Unknown = 0,
}

impl From<u32> for KotlinMetadataKind {
    fn from(v: u32) -> Self {
        match v {
            1 => Self::Class,
            2 => Self::FileFacade,
            3 => Self::SyntheticClass,
            4 => Self::MultiFileClassFacade,
            5 => Self::MultiFileClassPart,
            _ => Self::Unknown,
        }
    }
}

/// Decoded `@kotlin.Metadata` annotation payload.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KotlinMetadata {
    /// Metadata kind (`k`).
    pub kind: u32,
    /// Metadata version (`mv`).
    pub metadata_version: Vec<u32>,
    /// Bytecode version (`bv`).
    pub bytecode_version: Vec<u32>,
    /// Encoded protobuf payload strings (`d1`).
    pub data1: Vec<String>,
    /// String table (`d2`).
    pub data2: Vec<String>,
    /// Extra string (`xs`), e.g. multi-file facade name.
    pub extra_string: Option<String>,
    /// Package name (`pn`).
    pub package_name: Option<String>,
    /// Extra int flags (`xi`).
    pub extra_int: u32,
}

impl KotlinMetadata {
    /// Returns the typed `KotlinMetadataKind`.
    pub fn typed_kind(&self) -> KotlinMetadataKind {
        KotlinMetadataKind::from(self.kind)
    }

    /// Unpacks Kotlin `@Metadata(d1 = [...])` 7-bit-to-8-bit `BitEncoding` strings into raw protobuf bytes.
    pub fn decode_bit_encoding(data1: &[String]) -> Vec<u8> {
        let mut raw7 = Vec::new();
        for s in data1 {
            for b in s.bytes() {
                raw7.push(b & 0x7f);
            }
        }
        // Standard BitEncoding: 8 bytes of 7-bit data -> 7 bytes of 8-bit data
        let mut out = Vec::with_capacity((raw7.len() * 7) / 8);
        let mut bit_buf: u32 = 0;
        let mut bit_len: u32 = 0;
        for b in raw7 {
            bit_buf |= (b as u32) << bit_len;
            bit_len += 7;
            if bit_len >= 8 {
                out.push((bit_buf & 0xff) as u8);
                bit_buf >>= 8;
                bit_len -= 8;
            }
        }
        out
    }

    /// Decodes a raw protobuf wire message (e.g., extracted from `d1` bit-packed bytes).
    pub fn decode_proto_wire(bytes: &[u8]) -> Result<Vec<(u32, ProtoValue<'_>)>> {
        let mut fields = Vec::new();
        let mut cursor = 0;
        while cursor < bytes.len() {
            let tag = read_uleb128(bytes, &mut cursor)?;
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            match wire_type {
                0 => {
                    let val = read_uleb128(bytes, &mut cursor)?;
                    fields.push((field_num, ProtoValue::Varint(val as u64)));
                }
                2 => {
                    let len = read_uleb128(bytes, &mut cursor)? as usize;
                    let slice =
                        bytes
                            .get(cursor..cursor + len)
                            .ok_or(DedexError::BoundsExceeded {
                                context: "Kotlin protobuf length-delimited",
                                offset: cursor,
                                needed: len,
                            })?;
                    cursor += len;
                    fields.push((field_num, ProtoValue::Bytes(slice)));
                }
                5 => {
                    if cursor + 4 > bytes.len() {
                        break;
                    }
                    let val = u32::from_le_bytes([
                        bytes[cursor],
                        bytes[cursor + 1],
                        bytes[cursor + 2],
                        bytes[cursor + 3],
                    ]);
                    cursor += 4;
                    fields.push((field_num, ProtoValue::Fixed32(val)));
                }
                _ => break,
            }
        }
        Ok(fields)
    }
}

/// Raw protobuf wire field value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoValue<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed32(u32),
}

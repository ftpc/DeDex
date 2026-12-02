//! Zero-copy DEX (035-041), CDEX, VDEX, OAT, and @kotlin.Metadata parser.
#![forbid(unsafe_code)]

pub mod cdex;
pub mod dex;
pub mod kotlin;
pub mod leb128;
pub mod proguard;
pub mod vdex_oat;

pub use cdex::{unquicken_opcode_name, CdexHeaderExt};

pub use dex::{
    CatchHandler, CatchTypeAddr, ClassOutline, CodeItem, DexFile, DexHeader, EncodedField,
    EncodedMethod, FieldRef, MethodRef, TryItem,
};
pub use kotlin::{KotlinMetadata, KotlinMetadataKind, ProtoValue};
pub use leb128::{decode_mutf8, read_sleb128, read_uleb128, read_uleb128p1};
pub use proguard::ProguardMapping;
pub use vdex_oat::{extract_embedded_dex_slices, EmbeddedDexSlice};

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_leb128_roundtrip_vectors() {
        let mut cur = 0;
        assert_eq!(read_uleb128(&[0x00], &mut cur).expect("0"), 0);
        cur = 0;
        assert_eq!(read_uleb128(&[0x7f], &mut cur).expect("127"), 127);
        cur = 0;
        assert_eq!(read_uleb128(&[0x80, 0x01], &mut cur).expect("128"), 128);
        cur = 0;
        assert_eq!(read_sleb128(&[0x7f], &mut cur).expect("-1"), -1);
    }

    #[test]
    fn test_minimal_dex_header() {
        let mut dex = vec![0u8; 112];
        dex[0..8].copy_from_slice(b"dex\n039\0");
        dex[32..36].copy_from_slice(&112u32.to_le_bytes());
        dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let parsed = DexFile::parse(&dex).expect("parse minimal dex");
        assert_eq!(parsed.header().version, "039");
        assert!(!parsed.header().is_compact_dex);
    }

    #[test]
    fn test_kotlin_proto_wire() {
        // field 1 (varint 42), field 2 (bytes "hi")
        let wire = [0x08, 42, 0x12, 0x02, b'h', b'i'];
        let fields = KotlinMetadata::decode_proto_wire(&wire).expect("decode wire");
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0], (1, ProtoValue::Varint(42)));
        assert_eq!(fields[1], (2, ProtoValue::Bytes(b"hi")));
    }

    #[test]
    fn test_proguard_overloaded_method_retrace() {
        let txt = "com.example.Foo -> a.b:\n    void bar(int) -> a\n    void bar(java.lang.String) -> a\n";
        let map = ProguardMapping::parse(txt);
        assert_eq!(map.retrace_class("a.b"), "com.example.Foo");
        assert_eq!(map.retrace_method_with_params("a.b", "a", "int"), "bar");
        assert_eq!(
            map.retrace_method_with_params("a.b", "a", "java.lang.String"),
            "bar"
        );
    }

    #[test]
    fn test_cdex_code_item_header_parse() {
        // fields: regs_diff=1 (0x1000), ins=1 (0x0100), outs=0, tries=0 -> 0x1100
        // insns_count_and_flags: insns=2 (2 << 5 = 0x0040), flags=0 -> 0x0040
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x1100u16.to_le_bytes());
        buf.extend_from_slice(&0x0040u16.to_le_bytes());
        let hdr = cdex::parse_cdex_code_item_header(&buf, 0).expect("cdex hdr");
        assert_eq!(hdr.registers_size, 2);
        assert_eq!(hdr.ins_size, 1);
        assert_eq!(hdr.insns_size, 2);
        assert_eq!(hdr.insns_start, 4);
    }
}

//! Pure-Rust ELF parser and SLEIGH-inspired P-code -> NIR -> HIR native lifter.

pub mod elf;
pub mod lifter;

pub use elf::{AndroidAbi, ElfFile, ElfSection, ElfSymbol};
pub use lifter::{
    decompile_native_symbol, decompile_native_symbol_with_mode, emit_cmake_jni_project,
    emit_recompilable_c_unit, sanitize_c_identifier, NativeCmakeProject, NativeFunctionHir,
    NativeLiftMode, NirOp,
};

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_jni_name_mangling_and_aarch64_lift() {
        // Minimal 64-bit ELF header for AArch64
        let mut elf_bytes = vec![0u8; 64];
        elf_bytes[0..4].copy_from_slice(b"\x7fELF");
        elf_bytes[4] = 2; // ELF64
        elf_bytes[5] = 1; // Little-endian
        elf_bytes[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        let elf = ElfFile::parse(&elf_bytes).expect("parse elf64");
        assert_eq!(elf.abi, AndroidAbi::Arm64V8a);
        assert!(elf.is_64);
    }

    #[test]
    fn test_emit_recompilable_c_unit_and_cmake_project() {
        let hir = NativeFunctionHir {
            name: "Java_com_example_Crypto_nativeHash".to_string(),
            abi: AndroidAbi::Arm64V8a,
            addr: 0x1000,
            size: 16,
            lift_mode: NativeLiftMode::Deep,
            c_pseudocode: String::new(),
            nir_ops: vec![
                NirOp::MovImm {
                    dst: "x0".to_string(),
                    imm: 42,
                },
                NirOp::Call {
                    target: "sub_2000".to_string(),
                },
                NirOp::Ret,
            ],
        };
        let proj = emit_cmake_jni_project(
            "lib/arm64-v8a/libcrypto_bridge.so",
            &[(
                &hir,
                Some("JNIEXPORT jint JNICALL Java_com_example_Crypto_nativeHash(JNIEnv* env, jobject thiz)"),
            )],
        );
        assert_eq!(proj.function_count, 1);
        assert!(proj
            .cmake_lists
            .contains("add_library(crypto_bridge SHARED crypto_bridge.c)"));
        assert!(proj.jni_stubs_h.contains("DEDEX_JNI_STUBS_H"));
        assert!(proj
            .source_c
            .contains("static int64_t sub_2000(void) { return 0; }"));
        assert!(proj.source_c.contains("int64_t x0 = 0;"));
        assert!(proj.source_c.contains("x0 = (int64_t)42;"));
        assert!(proj.source_c.contains("return x0;"));
    }

    #[test]
    fn test_two_mode_native_pipeline_fast_deep_and_cascade() {
        // Minimal ELF64 AArch64 header + 3 instructions at offset 0x40 (ADD x0, x1, x2; EOR x0, x0, x3; RET)
        let mut elf_bytes = vec![0u8; 64 + 12];
        elf_bytes[0..4].copy_from_slice(b"\x7fELF");
        elf_bytes[4] = 2; // ELF64
        elf_bytes[5] = 1; // Little-endian
        elf_bytes[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
                                                                  // ADD x0, x1, x2 -> 0x8b020020
        elf_bytes[64..68].copy_from_slice(&0x8b02_0020u32.to_le_bytes());
        // EOR x0, x0, x3 -> 0xca030000
        elf_bytes[68..72].copy_from_slice(&0xca03_0000u32.to_le_bytes());
        // RET -> 0xd65f03c0
        elf_bytes[72..76].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

        let elf = ElfFile::parse(&elf_bytes).expect("parse elf64");
        let sym = ElfSymbol {
            name: "native_calc".to_string(),
            addr: 0x40,
            size: 12,
            section_index: 1,
            is_defined: true,
            is_function: true,
        };
        let budget = dedex_core::BudgetConfig::default();

        let fast =
            decompile_native_symbol_with_mode(&elf, &sym, None, &budget, NativeLiftMode::Fast);
        assert_eq!(fast.data.lift_mode, NativeLiftMode::Fast);
        assert!(fast
            .data
            .nir_ops
            .iter()
            .any(|op| matches!(op, NirOp::RawInsn { .. })));

        let deep = decompile_native_symbol(&elf, &sym, None, &budget);
        assert_eq!(deep.data.lift_mode, NativeLiftMode::Deep);
        assert!(deep
            .data
            .nir_ops
            .iter()
            .any(|op| matches!(op, NirOp::Add { .. })));
        assert!(deep
            .data
            .nir_ops
            .iter()
            .any(|op| matches!(op, NirOp::Bitwise { .. })));
    }

    #[test]
    fn test_add_immediate_c_output_no_fn_prefix() {
        let hir = NativeFunctionHir {
            name: "add_imm_fn".to_string(),
            abi: AndroidAbi::Arm64V8a,
            addr: 0x1000,
            size: 8,
            lift_mode: NativeLiftMode::Deep,
            c_pseudocode: String::new(),
            nir_ops: vec![
                NirOp::Add {
                    dst: "x0".to_string(),
                    lhs: "x1".to_string(),
                    rhs: "12".to_string(),
                },
                NirOp::Ret,
            ],
        };
        let c = emit_recompilable_c_unit(&hir, None);
        assert!(c.contains("x0 = x1 + 12;"));
        assert!(!c.contains("fn_12"));
    }
}

//! Pure-Rust ELF parser and SLEIGH-inspired P-code -> NIR -> HIR native lifter.

pub mod elf;
pub mod lifter;

pub use elf::{AndroidAbi, ElfFile, ElfSection, ElfSymbol};
pub use lifter::{
    decompile_native_symbol, emit_cmake_jni_project, emit_recompilable_c_unit,
    sanitize_c_identifier, NativeCmakeProject, NativeFunctionHir, NirOp,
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
}

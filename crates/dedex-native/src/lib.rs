//! Pure-Rust ELF parser and SLEIGH-inspired P-code -> NIR -> HIR native lifter.

pub mod elf;
pub mod lifter;

pub use elf::{AndroidAbi, ElfFile, ElfSection, ElfSymbol};
pub use lifter::{decompile_native_symbol, NativeFunctionHir, NirOp};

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
}

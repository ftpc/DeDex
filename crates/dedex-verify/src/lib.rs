//! Sandboxed Dalvik micro-emulator and 3-stage self-healing verifier.
#![forbid(unsafe_code)]

pub mod emu;
pub mod healer;
pub mod reverify;

pub use emu::{DalvikMicroEmulator, DebugStep, EmuOutcome, EmuValue};
pub use healer::verify_and_heal_method;
pub use reverify::{
    check_javac_recompilable, reverify_method_equivalence, verify_before_and_after_java,
    BeforeAfterReport, BeforeAfterSample, Divergence, MethodReverifyResult, ReverificationReport,
    SsaInterpreter,
};

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use dedex_core::{BudgetConfig, VerificationStatus};
    use dedex_dalvik_ir::{decode_instructions, lift_to_ssa, ControlFlowGraph};
    use dedex_dex::DexFile;

    #[test]
    fn test_micro_emulator_const_and_return() {
        let insns = decode_instructions(&[0x5012u16, 0x000fu16], 100);
        let emu = DalvikMicroEmulator::default();
        let out = emu.execute(&insns, &[]).expect("emu ok");
        assert_eq!(out.return_value, Some(EmuValue::Int(5)));
    }

    #[test]
    fn test_micro_emulator_step_trace() {
        let insns = decode_instructions(&[0x7012u16, 0x01d8u16, 0x0300u16, 0x010fu16], 100);
        let emu = DalvikMicroEmulator::default();
        let (out, trace) = emu
            .execute_with_dex_trace(&insns, &[], None)
            .expect("trace ok");
        assert_eq!(out.return_value, Some(EmuValue::Int(10)));
        assert_eq!(trace.len(), 3);
        assert_eq!(trace[0].registers, vec![(0, EmuValue::Int(7))]);
        assert_eq!(
            trace[2].registers,
            vec![(0, EmuValue::Int(7)), (1, EmuValue::Int(10))]
        );
    }

    #[test]
    fn test_differential_reverify_arithmetic_and_branch() {
        // Dalvik program:
        // 0000: const/4 v0, 7        (0x7012)
        // 0001: add-int/lit8 v1, v0, 3  (0x01d8, 0x0300)
        // 0003: return v1            (0x010f)
        let words = [0x7012u16, 0x01d8u16, 0x0300u16, 0x010fu16];
        let insns = decode_instructions(&words, 100);
        let cfg = ControlFlowGraph::build(&insns, &[], &BudgetConfig::default()).expect("cfg");

        let mut min_dex = vec![0u8; 112];
        min_dex[0..8].copy_from_slice(b"dex\n039\0");
        min_dex[32..36].copy_from_slice(&112u32.to_le_bytes());
        min_dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let dex = DexFile::parse(&min_dex).expect("dex");

        let ssa = lift_to_ssa(&cfg, &dex);
        let res = reverify_method_equivalence("compute()", &insns, &ssa);
        assert_eq!(res.status, VerificationStatus::Verified);
        assert!(res.divergences.is_empty());
        assert_eq!(res.tests_run, 6);
    }

    #[test]
    fn test_unsupported_op_reports_partial_not_verified() {
        // 0000: invoke-static {}, method#0 (0x0071, 0x0000, 0x0000)
        // 0003: return-void (0x000e)
        let words = [0x0071u16, 0x0000u16, 0x0000u16, 0x000eu16];
        let insns = decode_instructions(&words, 100);
        let cfg = ControlFlowGraph::build(&insns, &[], &BudgetConfig::default()).expect("cfg");
        let mut min_dex = vec![0u8; 112];
        min_dex[0..8].copy_from_slice(b"dex\n039\0");
        min_dex[32..36].copy_from_slice(&112u32.to_le_bytes());
        min_dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let dex = DexFile::parse(&min_dex).expect("dex");
        let ssa = lift_to_ssa(&cfg, &dex);
        let res = reverify_method_equivalence("callExternal()", &insns, &ssa);
        assert_eq!(res.status, VerificationStatus::Partial);
    }

    #[test]
    fn test_before_and_after_equivalence_report() {
        // add-int/lit8 v0, v0, 7; return v0
        let words = [0x00d8u16, 0x0700u16, 0x000fu16];
        let insns = decode_instructions(&words, 100);
        let cfg = ControlFlowGraph::build(&insns, &[], &BudgetConfig::default()).expect("cfg");
        let mut min_dex = vec![0u8; 112];
        min_dex[0..8].copy_from_slice(b"dex\n039\0");
        min_dex[32..36].copy_from_slice(&112u32.to_le_bytes());
        min_dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let dex = DexFile::parse(&min_dex).expect("dex");
        let ssa = lift_to_ssa(&cfg, &dex);
        let ba =
            verify_before_and_after_java("addSeven", &insns, &ssa, Some(&dex), 0, None, None, None);
        assert_eq!(ba.status, VerificationStatus::Verified);
        assert_eq!(ba.samples.len(), 4);
        assert!(ba.samples.iter().all(|s| s.matched));
        assert_eq!(ba.samples[0].before_dex, "7");
        assert_eq!(ba.samples[0].after_ssa, "7");
    }

    #[test]
    fn test_sandbox_heap_array_equivalence() {
        // const/4 v1, 3; new-array v0, v1, [I; const/4 v2, 1; const/4 v3, 42;
        // aput v3, v0, v2; aget v4, v0, v2; return v4
        let words = [
            0x3112u16, // const/4 v1, 3
            0x0123u16, 0x0000u16, // new-array v0, v1, type#0
            0x1212u16, // const/4 v2, 1
            0x0313u16, 0x002au16, // const/16 v3, 42
            0x004bu16,
            0x0200u16, // aput v3(high=3? wait: aa=03, bb=00, cc=02 -> 0x034b, 0x0200)
        ];
        let _ = words;
        let words = [
            0x3112u16, // const/4 v1, 3
            0x0123u16, 0x0000u16, // new-array v0, v1, type#0
            0x1212u16, // const/4 v2, 1
            0x0313u16, 0x002au16, // const/16 v3, 42
            0x034bu16, 0x0200u16, // aput v3, v0, v2
            0x0444u16, 0x0200u16, // aget v4, v0, v2
            0x040fu16, // return v4
        ];
        let insns = decode_instructions(&words, 100);
        let cfg = ControlFlowGraph::build(&insns, &[], &BudgetConfig::default()).expect("cfg");
        let mut min_dex = vec![0u8; 112];
        min_dex[0..8].copy_from_slice(b"dex\n039\0");
        min_dex[32..36].copy_from_slice(&112u32.to_le_bytes());
        min_dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let dex = DexFile::parse(&min_dex).expect("dex");
        let ssa = lift_to_ssa(&cfg, &dex);
        let res = reverify_method_equivalence("arrTest", &insns, &ssa);
        assert_eq!(res.status, VerificationStatus::Verified);
        assert!(res.divergences.is_empty());
    }

    #[test]
    fn test_cmp_long_and_if_cmp_nullness_regression() {
        assert_eq!(emu::eval_binop("cmp-long", 5, 10), -1);
        assert_eq!(emu::eval_binop("cmp-long", 10, 5), 1);
        assert_eq!(emu::eval_binop("cmp-long", 7, 7), 0);
        assert!(!emu::eval_if_cmp_values(
            dedex_dalvik_ir::CmpOp::Eq,
            Some(&EmuValue::Obj(0)),
            Some(&EmuValue::Int(0))
        ));
        assert!(emu::eval_if_cmp_values(
            dedex_dalvik_ir::CmpOp::Ne,
            Some(&EmuValue::Obj(0)),
            Some(&EmuValue::Null)
        ));
    }
}

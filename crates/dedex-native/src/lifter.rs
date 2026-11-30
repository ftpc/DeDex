//! Semantics-first Native Lifter: P-code -> NIR -> HIR -> C pseudocode.

use dedex_core::{
    run_isolated, Assumption, AssumptionKind, BudgetConfig, DecompiledArtifact, EvidenceOffset,
    Tier, VerificationStatus,
};
use serde::{Deserialize, Serialize};

use crate::elf::{AndroidAbi, ElfFile, ElfSymbol};

/// Low-level P-code / NIR operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NirOp {
    MovImm {
        dst: String,
        imm: i64,
    },
    MovReg {
        dst: String,
        src: String,
    },
    Add {
        dst: String,
        lhs: String,
        rhs: String,
    },
    Sub {
        dst: String,
        lhs: String,
        rhs: String,
    },
    Call {
        target: String,
    },
    Ret,
    Branch {
        cond: Option<String>,
        target: u64,
    },
    RawInsn {
        addr: u64,
        bytes: u32,
        text: String,
    },
}

/// Decompiled native function HIR + C pseudocode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeFunctionHir {
    pub name: String,
    pub abi: AndroidAbi,
    pub addr: u64,
    pub size: u64,
    pub c_pseudocode: String,
    pub nir_ops: Vec<NirOp>,
}

/// Lifts a symbol in an ELF `.so` into NIR -> HIR -> C pseudocode inside `run_isolated`.
pub fn decompile_native_symbol(
    elf: &ElfFile<'_>,
    sym: &ElfSymbol,
    c_signature_override: Option<&str>,
    budget: &BudgetConfig,
) -> DecompiledArtifact<NativeFunctionHir> {
    let sig = c_signature_override
        .map(str::to_string)
        .unwrap_or_else(|| format!("int64_t {}(void* arg0, void* arg1)", sym.name));

    let isolated = run_isolated(format!("decompile_native({})", sym.name), || {
        let file_off = elf.vaddr_to_offset(sym.addr).unwrap_or(0);
        let max_bytes = (sym.size as usize).clamp(4, 16_384);
        let code_slice = elf
            .as_bytes()
            .get(file_off..file_off.saturating_add(max_bytes).min(elf.as_bytes().len()))
            .unwrap_or(&[]);

        let mut nir_ops = Vec::new();
        let mut c_body = String::new();
        c_body.push_str(&format!("{sig} {{\n"));

        match elf.abi {
            AndroidAbi::Arm64V8a => {
                let insn_count = (code_slice.len() / 4).min(budget.max_instructions);
                for i in 0..insn_count {
                    let word = u32::from_le_bytes([
                        code_slice[i * 4],
                        code_slice[i * 4 + 1],
                        code_slice[i * 4 + 2],
                        code_slice[i * 4 + 3],
                    ]);
                    let pc = sym.addr + (i as u64) * 4;
                    let op = lift_aarch64_word(pc, word);
                    match &op {
                        NirOp::Ret => {
                            c_body.push_str("    return x0;\n");
                            nir_ops.push(op);
                            break;
                        }
                        NirOp::MovImm { dst, imm } => {
                            c_body.push_str(&format!("    int64_t {dst} = {imm:#x};\n"));
                        }
                        NirOp::MovReg { dst, src } => {
                            c_body.push_str(&format!("    {dst} = {src};\n"));
                        }
                        NirOp::Call { target } => {
                            c_body.push_str(&format!("    {target}();\n"));
                        }
                        NirOp::RawInsn { text, .. } => {
                            c_body.push_str(&format!("    /* {pc:#x}: {text} */\n"));
                        }
                        _ => {}
                    }
                    nir_ops.push(op);
                }
            }
            AndroidAbi::ArmeabiV7a => {
                let insn_count = (code_slice.len() / 4).min(budget.max_instructions);
                for i in 0..insn_count {
                    let word = u32::from_le_bytes([
                        code_slice[i * 4],
                        code_slice[i * 4 + 1],
                        code_slice[i * 4 + 2],
                        code_slice[i * 4 + 3],
                    ]);
                    let pc = sym.addr + (i as u64) * 4;
                    if word == 0xe12f_ff1e {
                        c_body.push_str("    return r0;\n");
                        nir_ops.push(NirOp::Ret);
                        break;
                    } else if (word & 0x0f00_0000) == 0x0b00_0000 {
                        let op = NirOp::Call {
                            target: format!("sub_{:x}", pc.wrapping_add(8)),
                        };
                        c_body.push_str(&format!("    sub_{:x}();\n", pc.wrapping_add(8)));
                        nir_ops.push(op);
                    } else {
                        c_body.push_str(&format!("    /* {pc:#x}: arm32 {word:#010x} */\n"));
                        nir_ops.push(NirOp::RawInsn {
                            addr: pc,
                            bytes: word,
                            text: format!("arm32 {word:#010x}"),
                        });
                    }
                }
            }
            AndroidAbi::X86_64 | AndroidAbi::X86 => {
                let mut i = 0usize;
                let limit = code_slice.len().min(budget.max_instructions);
                while i < limit {
                    let b = code_slice[i];
                    let pc = sym.addr + (i as u64);
                    match b {
                        0xc3 => {
                            c_body.push_str("    return rax;\n");
                            nir_ops.push(NirOp::Ret);
                            break;
                        }
                        0x90 => i += 1,
                        0xe8 if i + 5 <= code_slice.len() => {
                            let rel = i32::from_le_bytes([
                                code_slice[i + 1],
                                code_slice[i + 2],
                                code_slice[i + 3],
                                code_slice[i + 4],
                            ]);
                            let target = (pc as i64 + 5 + rel as i64) as u64;
                            c_body.push_str(&format!("    sub_{target:x}();\n"));
                            nir_ops.push(NirOp::Call {
                                target: format!("sub_{target:x}"),
                            });
                            i += 5;
                        }
                        _ => {
                            c_body.push_str(&format!("    /* {pc:#x}: x86 byte {b:#04x} */\n"));
                            nir_ops.push(NirOp::RawInsn {
                                addr: pc,
                                bytes: b as u32,
                                text: format!("x86 {b:#04x}"),
                            });
                            i += 1;
                        }
                    }
                }
            }
            _ => {
                c_body.push_str(&format!(
                    "    /* Disassembly lifting for {:?} at {:#x} ({} bytes) */\n",
                    elf.abi,
                    sym.addr,
                    code_slice.len()
                ));
                c_body.push_str("    return 0;\n");
            }
        }

        c_body.push_str("}\n");

        let mut art = DecompiledArtifact::new(
            NativeFunctionHir {
                name: sym.name.clone(),
                abi: elf.abi,
                addr: sym.addr,
                size: sym.size,
                c_pseudocode: c_body,
                nir_ops,
            },
            Tier::Tier1Structured,
        );
        art.verification_status = VerificationStatus::Partial;
        art.evidence_offsets.push(EvidenceOffset {
            offset: file_off as u64,
            length: code_slice.len() as u32,
            label: format!("elf_func:{}", sym.name),
        });
        Ok(art)
    });

    match isolated {
        Ok(art) => art,
        Err(err) => {
            let mut art = DecompiledArtifact::new(
                NativeFunctionHir {
                    name: sym.name.clone(),
                    abi: elf.abi,
                    addr: sym.addr,
                    size: sym.size,
                    c_pseudocode: format!("{sig} {{\n    /* Tier 5 Fallback: {err} */\n}}\n"),
                    nir_ops: Vec::new(),
                },
                Tier::Tier5SmaliRaw,
            );
            art.assumptions.push(Assumption {
                kind: AssumptionKind::BudgetFallback,
                message: err.to_string(),
                offset: Some(sym.addr),
            });
            art
        }
    }
}

fn lift_aarch64_word(pc: u64, word: u32) -> NirOp {
    // RET (0xd65f03c0)
    if word == 0xd65f_03c0 {
        return NirOp::Ret;
    }
    // MOVZ Xd, #imm16 (0xd2800000 mask 0xff800000)
    if (word & 0xff80_0000) == 0xd280_0000 {
        let rd = word & 0x1f;
        let imm16 = ((word >> 5) & 0xffff) as i64;
        return NirOp::MovImm {
            dst: format!("x{rd}"),
            imm: imm16,
        };
    }
    // MOVZ Wd, #imm16 (0x52800000 mask 0xff800000)
    if (word & 0xff80_0000) == 0x5280_0000 {
        let rd = word & 0x1f;
        let imm16 = ((word >> 5) & 0xffff) as i64;
        return NirOp::MovImm {
            dst: format!("w{rd}"),
            imm: imm16,
        };
    }
    // BL imm26 (0x94000000 mask 0xfc000000)
    if (word & 0xfc00_0000) == 0x9400_0000 {
        let imm26 = ((word & 0x03ff_ffff) as i32) << 6 >> 6;
        let target = (pc as i64 + (imm26 as i64) * 4) as u64;
        return NirOp::Call {
            target: format!("sub_{target:x}"),
        };
    }
    NirOp::RawInsn {
        addr: pc,
        bytes: word,
        text: format!("insn {word:#010x}"),
    }
}

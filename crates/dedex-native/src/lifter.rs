//! Semantics-first Native Lifter: P-code -> NIR -> HIR -> C pseudocode.

use std::collections::{BTreeSet, HashMap};

use dedex_core::{
    run_isolated, Assumption, AssumptionKind, BudgetConfig, DecompiledArtifact, EvidenceOffset,
    Tier, VerificationStatus,
};
use serde::{Deserialize, Serialize};

use crate::elf::{AndroidAbi, ElfFile, ElfSymbol};

/// Lifting mode for the Two-Mode Native Pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NativeLiftMode {
    /// Fast, lightweight NirOp lifter (minimal budget, zero-overhead).
    Fast,
    /// Deep ISA lifter (arithmetic, bitwise, loads/stores, comparisons, conditional branches).
    Deep,
    /// Try Deep first; automatically fall back to Fast if Deep fails or hits Tier 5.
    #[default]
    AutoCascade,
}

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
    Mul {
        dst: String,
        lhs: String,
        rhs: String,
    },
    Bitwise {
        op: String,
        dst: String,
        lhs: String,
        rhs: String,
    },
    Load {
        dst: String,
        base: String,
        offset: i64,
        width_bytes: u8,
    },
    Store {
        src: String,
        base: String,
        offset: i64,
        width_bytes: u8,
    },
    Cmp {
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
    #[serde(default)]
    pub lift_mode: NativeLiftMode,
    pub c_pseudocode: String,
    pub nir_ops: Vec<NirOp>,
}

/// Lifts a symbol in an ELF `.so` into NIR -> HIR -> C pseudocode using `AutoCascade`
/// (Deep ISA lifting first, automatic fallback to Fast lightweight lifting on failure).
pub fn decompile_native_symbol(
    elf: &ElfFile<'_>,
    sym: &ElfSymbol,
    c_signature_override: Option<&str>,
    budget: &BudgetConfig,
) -> DecompiledArtifact<NativeFunctionHir> {
    decompile_native_symbol_with_mode(
        elf,
        sym,
        c_signature_override,
        budget,
        NativeLiftMode::AutoCascade,
    )
}

/// Lifts a symbol in an ELF `.so` using an explicit `NativeLiftMode` (`Fast`, `Deep`, or `AutoCascade`).
pub fn decompile_native_symbol_with_mode(
    elf: &ElfFile<'_>,
    sym: &ElfSymbol,
    c_signature_override: Option<&str>,
    budget: &BudgetConfig,
    mode: NativeLiftMode,
) -> DecompiledArtifact<NativeFunctionHir> {
    match mode {
        NativeLiftMode::Fast => lift_symbol_internal(elf, sym, c_signature_override, budget, false),
        NativeLiftMode::Deep => lift_symbol_internal(elf, sym, c_signature_override, budget, true),
        NativeLiftMode::AutoCascade => {
            let deep = lift_symbol_internal(elf, sym, c_signature_override, budget, true);
            let total = deep.data.nir_ops.len().max(1);
            let raw_cnt = deep
                .data
                .nir_ops
                .iter()
                .filter(|op| matches!(op, NirOp::RawInsn { .. }))
                .count();
            if deep.tier_used != Tier::Tier5SmaliRaw && raw_cnt * 10 <= total * 9 {
                return deep;
            }
            let mut fast = lift_symbol_internal(elf, sym, c_signature_override, budget, false);
            let fast_raw = fast
                .data
                .nir_ops
                .iter()
                .filter(|op| matches!(op, NirOp::RawInsn { .. }))
                .count();
            if deep.tier_used != Tier::Tier5SmaliRaw && fast_raw >= raw_cnt {
                return deep;
            }
            fast.assumptions.push(Assumption {
                kind: AssumptionKind::BudgetFallback,
                message: "Deep native lift fell back to Fast mode".to_string(),
                offset: Some(sym.addr),
            });
            fast
        }
    }
}

fn lift_symbol_internal(
    elf: &ElfFile<'_>,
    sym: &ElfSymbol,
    c_signature_override: Option<&str>,
    budget: &BudgetConfig,
    deep_mode: bool,
) -> DecompiledArtifact<NativeFunctionHir> {
    let active_mode = if deep_mode {
        NativeLiftMode::Deep
    } else {
        NativeLiftMode::Fast
    };
    let sig = c_signature_override
        .map(str::to_string)
        .unwrap_or_else(|| format!("int64_t {}(void* arg0, void* arg1)", sym.name));

    let isolated = run_isolated(format!("decompile_native({})", sym.name), || {
        let file_off = elf
            .vaddr_to_offset(sym.addr)
            .unwrap_or_else(|| (sym.addr as usize).min(elf.as_bytes().len()));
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
                let mut decoded_arm64 = Vec::with_capacity(insn_count);
                let mut branch_targets = std::collections::HashSet::new();
                for i in 0..insn_count {
                    let word = u32::from_le_bytes([
                        code_slice[i * 4],
                        code_slice[i * 4 + 1],
                        code_slice[i * 4 + 2],
                        code_slice[i * 4 + 3],
                    ]);
                    let pc = sym.addr + (i as u64) * 4;
                    let mut op = if deep_mode {
                        lift_aarch64_word_deep(pc, word)
                    } else {
                        lift_aarch64_word(pc, word)
                    };
                    if let NirOp::Call { target } = &mut op {
                        if let Some(hex) = target.strip_prefix("sub_") {
                            if let Ok(addr) = u64::from_str_radix(hex, 16) {
                                if let Some(callee) = elf
                                    .dynamic_symbols
                                    .iter()
                                    .find(|s| s.addr == addr && !s.name.is_empty())
                                {
                                    *target = callee.name.clone();
                                }
                            }
                        }
                    }
                    if let NirOp::Branch { target, .. } = &op {
                        branch_targets.insert(*target);
                    }
                    decoded_arm64.push((pc, op));
                }
                let mut adrp_pages: HashMap<String, i64> = HashMap::new();
                for (pc, op) in decoded_arm64 {
                    if branch_targets.contains(&pc) && !matches!(op, NirOp::Ret) {
                        c_body.push_str(&format!("  loc_{pc:x}:\n"));
                    }
                    if let NirOp::MovImm { dst, imm } = &op {
                        if *imm != 0 && (*imm & 0xfff) == 0 {
                            adrp_pages.insert(dst.clone(), *imm);
                        }
                    } else if let NirOp::Add { dst: _, lhs, rhs } = &op {
                        if let (Some(&page), Ok(off)) = (adrp_pages.get(lhs), rhs.parse::<i64>()) {
                            let vaddr = page.wrapping_add(off) as u64;
                            if let Some(s) = read_rodata_cstr(elf, vaddr) {
                                c_body.push_str(&format!(
                                    "    /* .rodata @ {vaddr:#x}: \"{}\" */\n",
                                    s.escape_default()
                                ));
                            }
                        }
                    }
                    match &op {
                        NirOp::Ret => {
                            c_body.push_str(&format!("  loc_{pc:x}:\n    return x0;\n"));
                        }
                        NirOp::MovImm { dst, imm } => {
                            c_body.push_str(&format!("    int64_t {dst} = {imm:#x};\n"));
                        }
                        NirOp::MovReg { dst, src } => {
                            c_body.push_str(&format!("    {dst} = {src};\n"));
                        }
                        NirOp::Add { dst, lhs, rhs } => {
                            c_body.push_str(&format!("    {dst} = {lhs} + {rhs};\n"));
                        }
                        NirOp::Sub { dst, lhs, rhs } => {
                            c_body.push_str(&format!("    {dst} = {lhs} - {rhs};\n"));
                        }
                        NirOp::Mul { dst, lhs, rhs } => {
                            c_body.push_str(&format!("    {dst} = {lhs} * {rhs};\n"));
                        }
                        NirOp::Bitwise { op, dst, lhs, rhs } => {
                            c_body.push_str(&format!("    {dst} = {lhs} {op} {rhs};\n"));
                        }
                        NirOp::Load {
                            dst,
                            base,
                            offset,
                            width_bytes,
                        } => {
                            c_body.push_str(&format!(
                                "    {dst} = *(const int{}_t*)({base} + {offset:#x});\n",
                                (*width_bytes as u16) * 8
                            ));
                        }
                        NirOp::Store {
                            src,
                            base,
                            offset,
                            width_bytes,
                        } => {
                            c_body.push_str(&format!(
                                "    *(int{}_t*)({base} + {offset:#x}) = {src};\n",
                                (*width_bytes as u16) * 8
                            ));
                        }
                        NirOp::Cmp { lhs, rhs } => {
                            c_body.push_str(&format!("    /* cmp {lhs}, {rhs} */\n"));
                        }
                        NirOp::Branch { cond, target } => {
                            if let Some(c) = cond {
                                c_body.push_str(&format!("    if ({c}) goto loc_{target:x};\n"));
                            } else {
                                c_body.push_str(&format!("    goto loc_{target:x};\n"));
                            }
                        }
                        NirOp::Call { target } => {
                            c_body.push_str(&format!("    {target}();\n"));
                        }
                        NirOp::RawInsn { text, .. } => {
                            c_body.push_str(&format!("    /* {pc:#x}: {text} */\n"));
                        }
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
                        c_body.push_str(&format!("  loc_{pc:x}:\n    return r0;\n"));
                        nir_ops.push(NirOp::Ret);
                        break;
                    } else if (word & 0x0f00_0000) == 0x0b00_0000 {
                        let imm24 = ((word & 0x00ff_ffff) as i32) << 8 >> 6;
                        let tgt = (pc as i64 + 8 + imm24 as i64).max(0) as u64;
                        let op = NirOp::Call {
                            target: format!("sub_{tgt:x}"),
                        };
                        c_body.push_str(&format!("    sub_{tgt:x}();\n"));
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
                        _ if deep_mode && b == 0x55 => {
                            c_body.push_str("    /* push rbp */\n");
                            nir_ops.push(NirOp::RawInsn {
                                addr: pc,
                                bytes: b as u32,
                                text: "push rbp".to_string(),
                            });
                            i += 1;
                        }
                        _ if deep_mode && b == 0x5d => {
                            c_body.push_str("    /* pop rbp */\n");
                            nir_ops.push(NirOp::RawInsn {
                                addr: pc,
                                bytes: b as u32,
                                text: "pop rbp".to_string(),
                            });
                            i += 1;
                        }
                        0x48 if deep_mode
                            && i + 3 <= code_slice.len()
                            && code_slice[i + 1] == 0x89
                            && code_slice[i + 2] == 0xe5 =>
                        {
                            c_body.push_str("    rbp = rsp;\n");
                            nir_ops.push(NirOp::MovReg {
                                dst: "rbp".to_string(),
                                src: "rsp".to_string(),
                            });
                            i += 3;
                        }
                        0x48 if deep_mode
                            && i + 4 <= code_slice.len()
                            && code_slice[i + 1] == 0x83
                            && code_slice[i + 2] == 0xec =>
                        {
                            let imm = i64::from(code_slice[i + 3]);
                            c_body.push_str(&format!("    rsp -= {imm};\n"));
                            nir_ops.push(NirOp::Sub {
                                dst: "rsp".to_string(),
                                lhs: "rsp".to_string(),
                                rhs: imm.to_string(),
                            });
                            i += 4;
                        }
                        0x48 if deep_mode
                            && i + 4 <= code_slice.len()
                            && code_slice[i + 1] == 0x83
                            && code_slice[i + 2] == 0xc4 =>
                        {
                            let imm = i64::from(code_slice[i + 3]);
                            c_body.push_str(&format!("    rsp += {imm};\n"));
                            nir_ops.push(NirOp::Add {
                                dst: "rsp".to_string(),
                                lhs: "rsp".to_string(),
                                rhs: imm.to_string(),
                            });
                            i += 4;
                        }
                        0x74 | 0x75 if deep_mode && i + 2 <= code_slice.len() => {
                            let rel = code_slice[i + 1] as i8;
                            let target = (pc as i64 + 2 + rel as i64) as u64;
                            let cond = if b == 0x74 { "zf == 1" } else { "zf == 0" };
                            c_body.push_str(&format!("    if ({cond}) goto loc_{target:x};\n"));
                            nir_ops.push(NirOp::Branch {
                                cond: Some(cond.to_string()),
                                target,
                            });
                            i += 2;
                        }
                        0x48 if deep_mode
                            && i + 3 <= code_slice.len()
                            && code_slice[i + 1] == 0x31
                            && code_slice[i + 2] == 0xc0 =>
                        {
                            c_body.push_str("    rax = 0;\n");
                            nir_ops.push(NirOp::MovImm {
                                dst: "rax".to_string(),
                                imm: 0,
                            });
                            i += 3;
                        }
                        0xeb if deep_mode && i + 2 <= code_slice.len() => {
                            let rel = code_slice[i + 1] as i8;
                            let target = (pc as i64 + 2 + rel as i64) as u64;
                            c_body.push_str(&format!("    goto loc_{target:x};\n"));
                            nir_ops.push(NirOp::Branch { cond: None, target });
                            i += 2;
                        }
                        _ => {
                            let step = x86_fallback_len(&code_slice[i..]).min(code_slice.len() - i);
                            c_body.push_str(&format!(
                                "    /* {pc:#x}: x86 op {b:#04x} (len {step}) */\n"
                            ));
                            nir_ops.push(NirOp::RawInsn {
                                addr: pc,
                                bytes: b as u32,
                                text: format!("x86 {b:#04x}"),
                            });
                            i += step.max(1);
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
                lift_mode: active_mode,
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
                    lift_mode: active_mode,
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

fn x86_fallback_len(slice: &[u8]) -> usize {
    if slice.is_empty() {
        return 1;
    }
    let mut idx = 0usize;
    // Optional REX prefix (0x40..=0x4f)
    if (0x40..=0x4f).contains(&slice[idx]) {
        idx += 1;
        if idx >= slice.len() {
            return 1;
        }
    }
    let op = slice[idx];
    idx += 1;
    match op {
        0x50..=0x5f | 0x90 | 0xc3 | 0xcc => idx,
        0x70..=0x7f | 0xeb | 0xcd => idx + 1,
        0xe8 | 0xe9 => idx + 4,
        0x89 | 0x8b | 0x85 | 0x31 | 0x33 | 0x39 | 0x8d => {
            // ModRM (+ optional SIB + disp8/disp32)
            if idx >= slice.len() {
                return idx;
            }
            let modrm = slice[idx];
            idx += 1;
            let md = modrm >> 6;
            let rm = modrm & 7;
            if md != 3 && rm == 4 {
                idx += 1; // SIB
            }
            match md {
                0 if rm == 5 => idx + 4,
                1 => idx + 1,
                2 => idx + 4,
                _ => idx,
            }
        }
        0x83 => {
            if idx >= slice.len() {
                return idx;
            }
            let modrm = slice[idx];
            idx += 1;
            let md = modrm >> 6;
            let rm = modrm & 7;
            if md != 3 && rm == 4 {
                idx += 1;
            }
            let disp = match md {
                0 if rm == 5 => 4,
                1 => 1,
                2 => 4,
                _ => 0,
            };
            idx + disp + 1
        }
        0x0f if idx < slice.len() => {
            let op2 = slice[idx];
            idx += 1;
            if (0x80..=0x8f).contains(&op2) {
                idx + 4
            } else {
                idx + 1
            }
        }
        _ => 1,
    }
}

fn lift_aarch64_word(pc: u64, word: u32) -> NirOp {
    // RET (0xd65f03c0)
    if word == 0xd65f_03c0 {
        return NirOp::Ret;
    }
    // MOVZ Xd, #imm16, LSL #(hw*16) (0xd2800000 mask 0xff800000)
    if (word & 0xff80_0000) == 0xd280_0000 {
        let rd = word & 0x1f;
        let hw = ((word >> 21) & 0x3) * 16;
        let imm16 = (((word >> 5) & 0xffff) as i64) << hw;
        return NirOp::MovImm {
            dst: format!("x{rd}"),
            imm: imm16,
        };
    }
    // MOVZ Wd, #imm16, LSL #(hw*16) (0x52800000 mask 0xff800000)
    if (word & 0xff80_0000) == 0x5280_0000 {
        let rd = word & 0x1f;
        let hw = ((word >> 21) & 0x1) * 16;
        let imm16 = (((word >> 5) & 0xffff) as i64) << hw;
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

fn lift_aarch64_word_deep(pc: u64, word: u32) -> NirOp {
    let fast = lift_aarch64_word(pc, word);
    if !matches!(fast, NirOp::RawInsn { .. }) {
        return fast;
    }

    let rd = word & 0x1f;
    let rn = (word >> 5) & 0x1f;
    let rm = (word >> 16) & 0x1f;

    // ADRP Xd, #imm (0x90000000 mask 0x9f000000)
    if (word & 0x9f00_0000) == 0x9000_0000 {
        let immlo = ((word >> 29) & 0x3) as i64;
        let immhi = (((word >> 5) & 0x7_ffff) as i32) << 13 >> 13;
        let page_off = ((immhi as i64) << 2 | immlo) << 12;
        let page = ((pc & !0xfff) as i64).wrapping_add(page_off);
        return NirOp::MovImm {
            dst: format!("x{rd}"),
            imm: page,
        };
    }
    // B.cond (0x54000000 mask 0xff000010)
    if (word & 0xff00_0010) == 0x5400_0000 {
        let imm19 = (((word >> 5) & 0x7_ffff) as i32) << 13 >> 13;
        let target = (pc as i64 + (imm19 as i64) * 4) as u64;
        let cond_code = word & 0xf;
        let cond_str = match cond_code {
            0x0 => "eq",
            0x1 => "ne",
            0xa => "ge",
            0xb => "lt",
            0xc => "gt",
            0xd => "le",
            _ => "cond",
        };
        return NirOp::Branch {
            cond: Some(format!("flags_{cond_str}")),
            target,
        };
    }
    // BLR Xn (0xd63f0000 mask 0xfffffc1f)
    if (word & 0xffff_fc1f) == 0xd63f_0000 {
        return NirOp::Call {
            target: format!("blr_x{rn}"),
        };
    }
    // ADD Xd, Xn, #imm12{, LSL #12} (0x91000000 mask 0xff800000)
    if (word & 0xff80_0000) == 0x9100_0000 {
        let sh = if ((word >> 22) & 1) == 1 { 12 } else { 0 };
        let imm12 = (((word >> 10) & 0xfff) as i64) << sh;
        if imm12 == 0 {
            return NirOp::MovReg {
                dst: format!("x{rd}"),
                src: format!("x{rn}"),
            };
        }
        return NirOp::Add {
            dst: format!("x{rd}"),
            lhs: format!("x{rn}"),
            rhs: format!("{imm12}"),
        };
    }

    // SUB Xd, Xn, #imm12{, LSL #12} (0xd1000000 mask 0xff800000)
    if (word & 0xff80_0000) == 0xd100_0000 {
        let sh = if ((word >> 22) & 1) == 1 { 12 } else { 0 };
        let imm12 = (((word >> 10) & 0xfff) as i64) << sh;
        return NirOp::Sub {
            dst: format!("x{rd}"),
            lhs: format!("x{rn}"),
            rhs: format!("{imm12}"),
        };
    }

    // ADD Xd, Xn, Xm (0x8b000000 mask 0xff200000)
    if (word & 0xff20_0000) == 0x8b00_0000 {
        return NirOp::Add {
            dst: format!("x{rd}"),
            lhs: format!("x{rn}"),
            rhs: format!("x{rm}"),
        };
    }

    // SUB Xd, Xn, Xm (0xcb000000 mask 0xff200000)
    if (word & 0xff20_0000) == 0xcb00_0000 {
        return NirOp::Sub {
            dst: format!("x{rd}"),
            lhs: format!("x{rn}"),
            rhs: format!("x{rm}"),
        };
    }

    // MUL Xd, Xn, Xm (0x9b007c00 mask 0xffe0fc00)
    if (word & 0xffe0_fc00) == 0x9b00_7c00 {
        return NirOp::Mul {
            dst: format!("x{rd}"),
            lhs: format!("x{rn}"),
            rhs: format!("x{rm}"),
        };
    }

    // ORR Xd, Xn, Xm / MOV Xd, Xm when rn == 31 (0xaa000000 mask 0xff200000)
    if (word & 0xff20_0000) == 0xaa00_0000 {
        if rn == 31 {
            return NirOp::MovReg {
                dst: format!("x{rd}"),
                src: format!("x{rm}"),
            };
        }
        return NirOp::Bitwise {
            op: "|".to_string(),
            dst: format!("x{rd}"),
            lhs: format!("x{rn}"),
            rhs: format!("x{rm}"),
        };
    }

    // AND Xd, Xn, Xm (0x8a000000 mask 0xff200000)
    if (word & 0xff20_0000) == 0x8a00_0000 {
        return NirOp::Bitwise {
            op: "&".to_string(),
            dst: format!("x{rd}"),
            lhs: format!("x{rn}"),
            rhs: format!("x{rm}"),
        };
    }

    // EOR Xd, Xn, Xm (0xca000000 mask 0xff200000)
    if (word & 0xff20_0000) == 0xca00_0000 {
        return NirOp::Bitwise {
            op: "^".to_string(),
            dst: format!("x{rd}"),
            lhs: format!("x{rn}"),
            rhs: format!("x{rm}"),
        };
    }

    // CMP Xn, Xm (SUBS XZR, Xn, Xm: 0xeb00001f mask 0xff20001f)
    if (word & 0xff20_001f) == 0xeb00_001f {
        return NirOp::Cmp {
            lhs: format!("x{rn}"),
            rhs: format!("x{rm}"),
        };
    }

    // LDR Xt, [Xn, #imm12*8] (0xf9400000 mask 0xffc00000)
    if (word & 0xffc0_0000) == 0xf940_0000 {
        let imm12 = ((word >> 10) & 0xfff) as i64;
        return NirOp::Load {
            dst: format!("x{rd}"),
            base: format!("x{rn}"),
            offset: imm12 * 8,
            width_bytes: 8,
        };
    }

    // STR Xt, [Xn, #imm12*8] (0xf9000000 mask 0xffc00000)
    if (word & 0xffc0_0000) == 0xf900_0000 {
        let imm12 = ((word >> 10) & 0xfff) as i64;
        return NirOp::Store {
            src: format!("x{rd}"),
            base: format!("x{rn}"),
            offset: imm12 * 8,
            width_bytes: 8,
        };
    }

    // B imm26 (0x14000000 mask 0xfc000000)
    if (word & 0xfc00_0000) == 0x1400_0000 {
        let imm26 = ((word & 0x03ff_ffff) as i32) << 6 >> 6;
        let target = (pc as i64 + (imm26 as i64) * 4) as u64;
        return NirOp::Branch { cond: None, target };
    }

    // CBZ / CBNZ Xt, imm19 (0xb4000000 / 0xb5000000 mask 0xfe000000)
    if (word & 0xfe00_0000) == 0xb400_0000 {
        let imm19 = (((word >> 5) & 0x7ffff) as i32) << 13 >> 13;
        let target = (pc as i64 + (imm19 as i64) * 4) as u64;
        let op_cmp = if (word & 0x0100_0000) == 0 {
            "=="
        } else {
            "!="
        };
        return NirOp::Branch {
            cond: Some(format!("x{rd} {op_cmp} 0")),
            target,
        };
    }

    fast
}

/// Generated Android NDK / C99 CMake project files for a lifted `.so` library.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeCmakeProject {
    pub cmake_lists: String,
    pub jni_stubs_h: String,
    pub source_c: String,
    pub function_count: usize,
}

/// Sanitizes a native symbol or library stem into a valid C99 identifier.
pub fn sanitize_c_identifier(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("dedex_fn");
    } else if out.as_bytes()[0].is_ascii_digit() {
        out.insert_str(0, "fn_");
    }
    out
}

fn default_ret_reg(abi: AndroidAbi) -> &'static str {
    match abi {
        AndroidAbi::Arm64V8a => "x0",
        AndroidAbi::ArmeabiV7a => "r0",
        AndroidAbi::X86_64 | AndroidAbi::X86 => "rax",
        _ => "ret_val",
    }
}

fn collect_c_regs_and_calls(
    hir: &NativeFunctionHir,
) -> (
    std::collections::BTreeSet<String>,
    std::collections::BTreeSet<String>,
) {
    let mut regs = std::collections::BTreeSet::new();
    let mut calls = std::collections::BTreeSet::new();
    regs.insert(default_ret_reg(hir.abi).to_string());

    for op in &hir.nir_ops {
        match op {
            NirOp::MovImm { dst, .. } => {
                regs.insert(sanitize_c_identifier(dst));
            }
            NirOp::MovReg { dst, src } => {
                regs.insert(sanitize_c_identifier(dst));
                regs.insert(sanitize_c_identifier(src));
            }
            NirOp::Add { dst, lhs, rhs }
            | NirOp::Sub { dst, lhs, rhs }
            | NirOp::Mul { dst, lhs, rhs }
            | NirOp::Bitwise { dst, lhs, rhs, .. } => {
                regs.insert(sanitize_c_identifier(dst));
                if !lhs.chars().all(|c| c.is_ascii_digit()) {
                    regs.insert(sanitize_c_identifier(lhs));
                }
                if !rhs.chars().all(|c| c.is_ascii_digit()) {
                    regs.insert(sanitize_c_identifier(rhs));
                }
            }
            NirOp::Load { dst, base, .. } => {
                regs.insert(sanitize_c_identifier(dst));
                regs.insert(sanitize_c_identifier(base));
            }
            NirOp::Store { src, base, .. } => {
                regs.insert(sanitize_c_identifier(src));
                regs.insert(sanitize_c_identifier(base));
            }
            NirOp::Cmp { lhs, rhs } => {
                regs.insert(sanitize_c_identifier(lhs));
                regs.insert(sanitize_c_identifier(rhs));
            }
            NirOp::Call { target } => {
                calls.insert(sanitize_c_identifier(target));
            }
            NirOp::Ret | NirOp::Branch { .. } | NirOp::RawInsn { .. } => {}
        }
    }
    (regs, calls)
}

/// Emits a standalone, C99-compilable function unit from a lifted `NativeFunctionHir`.
pub fn emit_recompilable_c_unit(
    hir: &NativeFunctionHir,
    c_signature_override: Option<&str>,
) -> String {
    let fn_ident = sanitize_c_identifier(&hir.name);
    let sig = c_signature_override
        .map(str::to_string)
        .unwrap_or_else(|| format!("int64_t {fn_ident}(void* arg0, void* arg1)"));
    let sig_ret = sig.split('(').next().unwrap_or(sig.as_str()).trim();
    let is_void_return = sig_ret == "void" || sig_ret.ends_with(" void");
    let ret_reg = default_ret_reg(hir.abi);
    let (regs, _) = collect_c_regs_and_calls(hir);
    let stack_locals = collect_stack_locals(hir);

    let mut out = String::new();
    out.push_str(&format!(
        "/* Recompilable C99 unit for {} ({:?} @ {:#x}) */\n",
        hir.name, hir.abi, hir.addr
    ));
    out.push_str(&format!("{sig} {{\n"));
    out.push_str("    (void)0;\n");
    for reg in &regs {
        out.push_str(&format!("    int64_t {reg} = 0;\n"));
    }
    for local in &stack_locals {
        out.push_str(&format!("    int64_t {local} = 0;\n"));
    }

    let mut has_return = false;
    for op in &hir.nir_ops {
        match op {
            NirOp::MovImm { dst, imm } => {
                let d = sanitize_c_identifier(dst);
                out.push_str(&format!("    {d} = (int64_t){imm};\n"));
            }
            NirOp::MovReg { dst, src } => {
                let d = sanitize_c_identifier(dst);
                let s = sanitize_c_identifier(src);
                out.push_str(&format!("    {d} = {s};\n"));
            }
            NirOp::Add { dst, lhs, rhs } => {
                let d = sanitize_c_identifier(dst);
                let l = sanitize_c_identifier(lhs);
                let r = if rhs.chars().all(|c| c.is_ascii_digit()) {
                    rhs.clone()
                } else {
                    sanitize_c_identifier(rhs)
                };
                out.push_str(&format!("    {d} = {l} + {r};\n"));
            }
            NirOp::Sub { dst, lhs, rhs } => {
                let d = sanitize_c_identifier(dst);
                let l = sanitize_c_identifier(lhs);
                let r = if rhs.chars().all(|c| c.is_ascii_digit()) {
                    rhs.clone()
                } else {
                    sanitize_c_identifier(rhs)
                };
                out.push_str(&format!("    {d} = {l} - {r};\n"));
            }
            NirOp::Mul { dst, lhs, rhs } => {
                let d = sanitize_c_identifier(dst);
                let l = sanitize_c_identifier(lhs);
                let r = if rhs.chars().all(|c| c.is_ascii_digit()) {
                    rhs.clone()
                } else {
                    sanitize_c_identifier(rhs)
                };
                out.push_str(&format!("    {d} = {l} * {r};\n"));
            }
            NirOp::Bitwise { op, dst, lhs, rhs } => {
                let d = sanitize_c_identifier(dst);
                let l = sanitize_c_identifier(lhs);
                let r = if rhs.chars().all(|c| c.is_ascii_digit()) {
                    rhs.clone()
                } else {
                    sanitize_c_identifier(rhs)
                };
                out.push_str(&format!("    {d} = {l} {op} {r};\n"));
            }
            NirOp::Load {
                dst,
                base,
                offset,
                width_bytes,
            } => {
                let d = sanitize_c_identifier(dst);
                if let Some(local) = stack_local_name(base, *offset) {
                    out.push_str(&format!("    {d} = {local}; /* load{width_bytes} */\n"));
                } else {
                    let b = sanitize_c_identifier(base);
                    out.push_str(&format!(
                        "    /* load{width_bytes} */ {d} = (int64_t)({b} + {offset});\n"
                    ));
                }
            }
            NirOp::Store {
                src,
                base,
                offset,
                width_bytes,
            } => {
                let s = sanitize_c_identifier(src);
                if let Some(local) = stack_local_name(base, *offset) {
                    out.push_str(&format!("    {local} = {s}; /* store{width_bytes} */\n"));
                } else {
                    let b = sanitize_c_identifier(base);
                    out.push_str(&format!(
                        "    /* store{width_bytes}: *({b} + {offset}) = {s} */\n"
                    ));
                }
            }
            NirOp::Cmp { lhs, rhs } => {
                out.push_str(&format!("    /* cmp {lhs}, {rhs} */\n"));
            }
            NirOp::Call { target } => {
                let t = sanitize_c_identifier(target);
                out.push_str(&format!("    {ret_reg} = {t}();\n"));
            }
            NirOp::Branch { cond, target } => {
                if let Some(c) = cond {
                    out.push_str(&format!("    /* branch if ({c}) -> {target:#x} */\n"));
                } else {
                    out.push_str(&format!("    /* branch -> {target:#x} */\n"));
                }
            }
            NirOp::Ret => {
                if is_void_return {
                    out.push_str("    return;\n");
                } else {
                    out.push_str(&format!("    return {ret_reg};\n"));
                }
                has_return = true;
                break;
            }
            NirOp::RawInsn { addr, text, .. } => {
                out.push_str(&format!("    /* {addr:#x}: {text} */\n"));
            }
        }
    }

    if !has_return {
        if is_void_return {
            out.push_str("    return;\n");
        } else {
            out.push_str(&format!("    return {ret_reg};\n"));
        }
    }
    out.push_str("}\n");
    out
}

/// Emits an Android NDK / C99 `CMakeLists.txt`, `jni_stubs.h`, and `.c` source for lifted functions.
pub fn emit_cmake_jni_project(
    lib_name: &str,
    functions: &[(&NativeFunctionHir, Option<&str>)],
) -> NativeCmakeProject {
    let stem = lib_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(lib_name)
        .trim_start_matches("lib")
        .trim_end_matches(".so");
    let c_lib_name = sanitize_c_identifier(if stem.is_empty() {
        "dedex_native"
    } else {
        stem
    });

    let jni_stubs_h = r#"#ifndef DEDEX_JNI_STUBS_H
#define DEDEX_JNI_STUBS_H

#include <stddef.h>
#include <stdint.h>

#if defined(__has_include)
#  if __has_include(<jni.h>)
#    include <jni.h>
#    define DEDEX_HAS_SYSTEM_JNI 1
#  endif
#endif

#ifndef DEDEX_HAS_SYSTEM_JNI
typedef int32_t jint;
typedef int64_t jlong;
typedef uint8_t jboolean;
typedef int8_t jbyte;
typedef int16_t jshort;
typedef uint16_t jchar;
typedef float jfloat;
typedef double jdouble;
typedef void* jobject;
typedef void* jclass;
typedef void* jstring;
typedef void* jthrowable;
typedef void* jbooleanArray;
typedef void* jbyteArray;
typedef void* jshortArray;
typedef void* jcharArray;
typedef void* jintArray;
typedef void* jlongArray;
typedef void* jfloatArray;
typedef void* jdoubleArray;
typedef void* jobjectArray;
typedef struct {
    const void* functions;
} JNIEnv;
#  if defined(_WIN32)
#    define JNIEXPORT __declspec(dllexport)
#    define JNICALL __stdcall
#  else
#    define JNIEXPORT __attribute__((visibility("default")))
#    define JNICALL
#  endif
#endif

#endif /* DEDEX_JNI_STUBS_H */
"#
    .to_string();

    let mut all_calls = std::collections::BTreeSet::new();
    let mut defined_names = std::collections::BTreeSet::new();
    for (hir, _) in functions {
        defined_names.insert(sanitize_c_identifier(&hir.name));
        let (_, calls) = collect_c_regs_and_calls(hir);
        all_calls.extend(calls);
    }

    let mut source_c = String::new();
    source_c.push_str("/* Auto-generated by DeDex Native C/CMake Exporter */\n");
    source_c.push_str("#include \"jni_stubs.h\"\n\n");

    let mut stub_count = 0usize;
    for call_target in &all_calls {
        if !defined_names.contains(call_target) {
            source_c.push_str(&format!(
                "static int64_t {call_target}(void) {{ return 0; }}\n"
            ));
            stub_count += 1;
        }
    }
    if stub_count > 0 {
        source_c.push('\n');
    }

    for (hir, sig_override) in functions {
        source_c.push_str(&emit_recompilable_c_unit(hir, *sig_override));
        source_c.push('\n');
    }

    let cmake_lists = format!(
        "cmake_minimum_required(VERSION 3.22.1)\n\
         project(\"{c_lib_name}\" C)\n\n\
         set(CMAKE_C_STANDARD 99)\n\
         set(CMAKE_C_STANDARD_REQUIRED ON)\n\n\
         add_library({c_lib_name} SHARED {c_lib_name}.c)\n\
         target_include_directories({c_lib_name} PRIVATE ${{CMAKE_CURRENT_SOURCE_DIR}})\n\n\
         if(ANDROID)\n\
             find_library(log-lib log)\n\
             if(log-lib)\n\
                 target_link_libraries({c_lib_name} ${{log-lib}})\n\
             endif()\n\
         endif()\n"
    );

    NativeCmakeProject {
        cmake_lists,
        jni_stubs_h,
        source_c,
        function_count: functions.len(),
    }
}

fn read_rodata_cstr(elf: &ElfFile<'_>, vaddr: u64) -> Option<String> {
    let ro = elf.section_bytes(".rodata")?;
    let ro_hdr = elf.sections.iter().find(|s| s.name == ".rodata")?;
    if vaddr < ro_hdr.addr || vaddr >= ro_hdr.addr.saturating_add(ro_hdr.size) {
        return None;
    }
    let rel = (vaddr - ro_hdr.addr) as usize;
    let slice = ro.get(rel..)?;
    let end = slice.iter().take(128).position(|&b| b == 0)?;
    if end < 2 {
        return None;
    }
    let s = std::str::from_utf8(&slice[..end]).ok()?;
    if s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t') {
        Some(s.to_string())
    } else {
        None
    }
}

fn stack_local_name(base: &str, offset: i64) -> Option<String> {
    if matches!(base, "sp" | "x29" | "rbp" | "rsp" | "x31") {
        if offset >= 0 {
            Some(format!("local_{offset}"))
        } else {
            Some(format!("local_neg_{}", offset.unsigned_abs()))
        }
    } else {
        None
    }
}

fn collect_stack_locals(hir: &NativeFunctionHir) -> BTreeSet<String> {
    let mut locals = BTreeSet::new();
    for op in &hir.nir_ops {
        match op {
            NirOp::Load { base, offset, .. } | NirOp::Store { base, offset, .. } => {
                if let Some(name) = stack_local_name(base, *offset) {
                    locals.insert(name);
                }
            }
            _ => {}
        }
    }
    locals
}

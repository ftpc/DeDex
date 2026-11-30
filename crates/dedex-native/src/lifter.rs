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
            NirOp::Add { dst, lhs, rhs } | NirOp::Sub { dst, lhs, rhs } => {
                regs.insert(sanitize_c_identifier(dst));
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
    let ret_reg = default_ret_reg(hir.abi);
    let (regs, _) = collect_c_regs_and_calls(hir);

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
                let r = sanitize_c_identifier(rhs);
                out.push_str(&format!("    {d} = {l} + {r};\n"));
            }
            NirOp::Sub { dst, lhs, rhs } => {
                let d = sanitize_c_identifier(dst);
                let l = sanitize_c_identifier(lhs);
                let r = sanitize_c_identifier(rhs);
                out.push_str(&format!("    {d} = {l} - {r};\n"));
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
                out.push_str(&format!("    return {ret_reg};\n"));
                has_return = true;
                break;
            }
            NirOp::RawInsn { addr, text, .. } => {
                out.push_str(&format!("    /* {addr:#x}: {text} */\n"));
            }
        }
    }

    if !has_return {
        out.push_str(&format!("    return {ret_reg};\n"));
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
typedef void* jobject;
typedef void* jclass;
typedef void* jstring;
typedef void* jbyteArray;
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

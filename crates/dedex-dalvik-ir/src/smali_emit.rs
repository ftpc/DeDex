//! Annotated Smali emitter (Tier 5 guaranteed 100% fallback).

use dedex_dex::DexFile;

use crate::decoder::{DecodedInsn, InsnKind};

/// Emits annotated Smali assembly for a decoded method body.
pub fn emit_smali(
    method_sig: &str,
    registers_size: u16,
    insns: &[DecodedInsn],
    dex: Option<&DexFile<'_>>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(".method {method_sig}\n"));
    out.push_str(&format!("    .registers {registers_size}\n"));

    for insn in insns {
        let detail = match &insn.kind {
            InsnKind::ConstString { dst, string_idx } => {
                let s = dex
                    .and_then(|d| d.string(*string_idx).ok())
                    .unwrap_or_else(|| format!("str#{string_idx}"));
                format!("v{dst}, \"{}\"", s.escape_default())
            }
            InsnKind::ConstInt { dst, value, .. } => format!("v{dst}, {value:#x}"),
            InsnKind::Invoke {
                method_idx, args, ..
            } => {
                let regs = args
                    .iter()
                    .map(|r| format!("v{r}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let target = dex
                    .and_then(|d| d.method_ref(*method_idx).ok())
                    .map(|m| format!("{}->{}({})", m.class_desc, m.name, m.params.join("")))
                    .unwrap_or_else(|| format!("method#{method_idx}"));
                format!("{{{regs}}}, {target}")
            }
            InsnKind::ReturnVoid => String::new(),
            InsnKind::Return { reg, .. } => format!("v{reg}"),
            InsnKind::Goto { target } => {
                format!(":off_{:04x}", (insn.offset as i64 + *target as i64).max(0))
            }
            InsnKind::IfCmp { a, b, target, .. } => {
                let dst = (insn.offset as i64 + *target as i64).max(0);
                match b {
                    Some(rb) => format!("v{a}, v{rb}, :off_{dst:04x}"),
                    None => format!("v{a}, :off_{dst:04x}"),
                }
            }
            _ => format!("// {:?}", insn.kind),
        };

        if detail.is_empty() {
            out.push_str(&format!("    {:04x}: {}\n", insn.offset, insn.mnemonic));
        } else {
            out.push_str(&format!(
                "    {:04x}: {} {}\n",
                insn.offset, insn.mnemonic, detail
            ));
        }
    }

    out.push_str(".end method\n");
    out
}

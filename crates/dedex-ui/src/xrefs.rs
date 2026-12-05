//! Workspace-wide DEX cross-reference (Find Usages) scanner.

use dedex_dalvik_ir::{decode_instructions, InsnKind};
use dedex_dex::DexFile;

/// Single cross-reference hit in a loaded DEX file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexXrefHit {
    pub caller_class: String,
    pub caller_method: String,
    pub offset: u32,
    pub detail: String,
}

/// Scans all loaded DEX buffers for references to `query` (method name, field name, or class).
#[must_use]
pub fn find_dex_xrefs(dex_buffers: &[Vec<u8>], query: &str, max_hits: usize) -> Vec<DexXrefHit> {
    let needle = query.trim();
    if needle.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();

    for buf in dex_buffers {
        let Ok(dex) = DexFile::parse(buf) else {
            continue;
        };
        for c_idx in 0..dex.class_count() {
            let Ok(outline) = dex.class_outline(c_idx) else {
                continue;
            };
            for m in outline
                .direct_methods
                .iter()
                .chain(outline.virtual_methods.iter())
            {
                if m.code_off == 0 {
                    continue;
                }
                let Ok(mref) = dex.method_ref(m.method_idx) else {
                    continue;
                };
                let Ok(code) = dex.code_item(m.code_off) else {
                    continue;
                };
                let insns = decode_instructions(&code.insns, 4096);
                for insn in insns {
                    let matched = match &insn.kind {
                        InsnKind::Invoke { method_idx, .. } => {
                            dex.method_ref(*method_idx).ok().and_then(|target| {
                                if target.name.contains(needle)
                                    || target.class_desc.contains(needle)
                                {
                                    Some(format!("calls {}->{}", target.class_desc, target.name))
                                } else {
                                    None
                                }
                            })
                        }
                        InsnKind::InstanceGet { field_idx, .. }
                        | InsnKind::InstancePut { field_idx, .. }
                        | InsnKind::StaticGet { field_idx, .. }
                        | InsnKind::StaticPut { field_idx, .. } => {
                            dex.field_ref(*field_idx).ok().and_then(|f| {
                                if f.name.contains(needle) || f.class_desc.contains(needle) {
                                    Some(format!("field {}->{}", f.class_desc, f.name))
                                } else {
                                    None
                                }
                            })
                        }
                        InsnKind::ConstString { string_idx, .. } => {
                            dex.string(*string_idx).ok().and_then(|s| {
                                if s.contains(needle) {
                                    Some(format!(
                                        "string \"{}\"",
                                        s.chars().take(48).collect::<String>()
                                    ))
                                } else {
                                    None
                                }
                            })
                        }
                        _ => None,
                    };
                    if let Some(detail) = matched {
                        hits.push(DexXrefHit {
                            caller_class: outline.descriptor.clone(),
                            caller_method: mref.name.clone(),
                            offset: insn.offset,
                            detail,
                        });
                        if hits.len() >= max_hits {
                            return hits;
                        }
                    }
                }
            }
        }
    }
    hits
}

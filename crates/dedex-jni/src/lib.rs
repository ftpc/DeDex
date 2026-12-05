//! Cross-layer Java <-> JNIEnv <-> RegisterNatives <-> .so resolver & type propagator.
#![forbid(unsafe_code)]

use dedex_core::{AccessFlags, TypeDescriptor};
use dedex_dex::DexFile;
use dedex_native::ElfFile;
use serde::{Deserialize, Serialize};

/// Binding mechanism between a Java `native` method and an ELF `.so` symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JniBindingKind {
    /// Matched exact `Java_<pkg>_<class>_<method>` static export in `.dynsym`.
    StaticExport,
    /// Matched overloaded `Java_<pkg>_<class>_<method>__<sig>` export.
    StaticOverloadedExport,
    /// Dynamic registration candidate via `JNI_OnLoad` / `RegisterNatives`.
    DynamicRegisterNatives,
    /// Unresolved Java `native` declaration (no matching `.so` export found).
    Unresolved,
}

/// Cross-layer JNI binding record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JniXref {
    pub java_class: String,
    pub method_name: String,
    pub dalvik_signature: String,
    pub expected_c_symbol: String,
    pub matched_lib: Option<String>,
    pub matched_symbol: Option<String>,
    pub matched_addr: Option<u64>,
    pub binding_kind: JniBindingKind,
    pub c_signature: String,
}

/// Computes the standard JNI static symbol name (`Java_<pkg>_<cls>_<method>`).
pub fn mangle_jni_name(
    class_desc: &str,
    method_name: &str,
    overload_params: Option<&[String]>,
) -> String {
    let internal = class_desc.trim_start_matches('L').trim_end_matches(';');
    let cls_part = mangle_component(internal);
    let meth_part = mangle_component(method_name);
    let mut out = format!("Java_{cls_part}_{meth_part}");
    if let Some(params) = overload_params {
        out.push_str("__");
        for p in params {
            out.push_str(&mangle_component(p));
        }
    }
    out
}

fn mangle_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '/' => out.push('_'),
            '_' => out.push_str("_1"),
            ';' => out.push_str("_2"),
            '[' => out.push_str("_3"),
            c if c.is_ascii_alphanumeric() => out.push(c),
            c => out.push_str(&format!("_0{:04x}", c as u32)),
        }
    }
    out
}

/// Generates a typed C JNI function signature from Dalvik method metadata.
pub fn propagate_c_signature(
    c_symbol: &str,
    is_static: bool,
    params: &[String],
    return_type: &str,
) -> String {
    let ret_c = dalvik_to_jni_c_type(return_type);
    let mut c_params = Vec::with_capacity(params.len() + 2);
    c_params.push("JNIEnv* env".to_string());
    if is_static {
        c_params.push("jclass clazz".to_string());
    } else {
        c_params.push("jobject thiz".to_string());
    }
    for (i, p) in params.iter().enumerate() {
        c_params.push(format!("{} arg{i}", dalvik_to_jni_c_type(p)));
    }
    format!(
        "JNIEXPORT {ret_c} JNICALL {c_symbol}({})",
        c_params.join(", ")
    )
}

fn dalvik_to_jni_c_type(desc: &str) -> &'static str {
    match TypeDescriptor::parse(desc) {
        Some(TypeDescriptor::Void) => "void",
        Some(TypeDescriptor::Boolean) => "jboolean",
        Some(TypeDescriptor::Byte) => "jbyte",
        Some(TypeDescriptor::Short) => "jshort",
        Some(TypeDescriptor::Char) => "jchar",
        Some(TypeDescriptor::Int) => "jint",
        Some(TypeDescriptor::Long) => "jlong",
        Some(TypeDescriptor::Float) => "jfloat",
        Some(TypeDescriptor::Double) => "jdouble",
        Some(TypeDescriptor::Object(ref s)) if s == "java/lang/String" => "jstring",
        Some(TypeDescriptor::Object(ref s)) if s == "java/lang/Class" => "jclass",
        Some(TypeDescriptor::Object(ref s)) if s == "java/lang/Throwable" => "jthrowable",
        Some(TypeDescriptor::Array(inner)) => match *inner {
            TypeDescriptor::Boolean => "jbooleanArray",
            TypeDescriptor::Byte => "jbyteArray",
            TypeDescriptor::Short => "jshortArray",
            TypeDescriptor::Char => "jcharArray",
            TypeDescriptor::Int => "jintArray",
            TypeDescriptor::Long => "jlongArray",
            TypeDescriptor::Float => "jfloatArray",
            TypeDescriptor::Double => "jdoubleArray",
            _ => "jobjectArray",
        },
        _ => "jobject",
    }
}

/// Correlates all `native` methods across DEX files against parsed ELF `.so` libraries.
pub fn resolve_jni_xrefs(
    dex_files: &[&DexFile<'_>],
    libs: &[(&str, &ElfFile<'_>)],
) -> Vec<JniXref> {
    let mut xrefs = Vec::new();
    let has_jni_onload = libs
        .iter()
        .any(|(_, elf)| elf.jni_exports().iter().any(|s| s.name == "JNI_OnLoad"));

    for dex in dex_files {
        for c_idx in 0..dex.class_count() {
            let Ok(outline) = dex.class_outline(c_idx) else {
                continue;
            };
            let all_methods = outline
                .direct_methods
                .iter()
                .chain(outline.virtual_methods.iter());

            for m in all_methods {
                if !m.access_flags.has(AccessFlags::NATIVE) {
                    continue;
                }
                let Ok(mref) = dex.method_ref(m.method_idx) else {
                    continue;
                };
                let short_sym = mangle_jni_name(&outline.descriptor, &mref.name, None);
                let overloaded_sym =
                    mangle_jni_name(&outline.descriptor, &mref.name, Some(&mref.params));
                let dalvik_sig = format!("({}){}", mref.params.join(""), mref.return_type);
                let is_static = m.access_flags.has(AccessFlags::STATIC);

                let mut matched = None;
                let mut short_fallback = None;
                for (lib_name, elf) in libs {
                    for exp in elf.jni_exports() {
                        if exp.name == overloaded_sym {
                            matched = Some((
                                (*lib_name).to_string(),
                                exp.name.clone(),
                                exp.addr,
                                JniBindingKind::StaticOverloadedExport,
                            ));
                            break;
                        } else if exp.name == short_sym && short_fallback.is_none() {
                            short_fallback = Some((
                                (*lib_name).to_string(),
                                exp.name.clone(),
                                exp.addr,
                                JniBindingKind::StaticExport,
                            ));
                        }
                    }
                    if matched.is_some() {
                        break;
                    }
                }
                if matched.is_none() {
                    matched = short_fallback;
                }

                let dynamic_match = if matched.is_none() && has_jni_onload {
                    libs.iter().find_map(|(lib_name, elf)| {
                        let has_onload = elf.jni_exports().iter().any(|s| s.name == "JNI_OnLoad");
                        if !has_onload {
                            return None;
                        }
                        if let Some((sym_opt, fn_addr)) =
                            find_register_natives_binding(elf, &mref.name, &dalvik_sig)
                        {
                            return Some(((*lib_name).to_string(), sym_opt, Some(fn_addr)));
                        }
                        let name_nul = format!("{}\0", mref.name);
                        let sig_nul = format!("{dalvik_sig}\0");
                        let raw = elf.as_bytes();
                        let has_name = raw
                            .windows(name_nul.len())
                            .any(|w| w == name_nul.as_bytes());
                        let has_sig = raw.windows(sig_nul.len()).any(|w| w == sig_nul.as_bytes());
                        if has_name && has_sig {
                            Some(((*lib_name).to_string(), None, None))
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };

                let (matched_lib, matched_symbol, matched_addr, binding_kind) = match matched {
                    Some((lib, sym, addr, kind)) => (Some(lib), Some(sym), Some(addr), kind),
                    None => match dynamic_match {
                        Some((lib, sym, addr)) => {
                            (Some(lib), sym, addr, JniBindingKind::DynamicRegisterNatives)
                        }
                        None => (None, None, None, JniBindingKind::Unresolved),
                    },
                };

                let c_sym = matched_symbol.as_deref().unwrap_or(&short_sym);
                let c_signature =
                    propagate_c_signature(c_sym, is_static, &mref.params, &mref.return_type);

                xrefs.push(JniXref {
                    java_class: outline.descriptor.clone(),
                    method_name: mref.name,
                    dalvik_signature: dalvik_sig,
                    expected_c_symbol: short_sym,
                    matched_lib,
                    matched_symbol,
                    matched_addr,
                    binding_kind,
                    c_signature,
                });
            }
        }
    }

    xrefs
}

fn find_register_natives_binding(
    elf: &ElfFile<'_>,
    method_name: &str,
    dalvik_sig: &str,
) -> Option<(Option<String>, u64)> {
    let raw = elf.as_bytes();
    let ptr_size = if elf.is_64 { 8 } else { 4 };
    let stride = ptr_size * 3;
    let read_ptr = |slice: &[u8], off: usize| -> Option<u64> {
        if elf.is_64 {
            slice
                .get(off..off + 8)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_le_bytes)
        } else {
            slice
                .get(off..off + 4)
                .and_then(|b| b.try_into().ok())
                .map(|b| u32::from_le_bytes(b) as u64)
        }
    };
    let read_cstr = |vaddr: u64| -> Option<&str> {
        let off = elf.vaddr_to_offset(vaddr)?;
        let tail = raw.get(off..)?;
        let end = tail.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&tail[..end]).ok()
    };

    for sec_name in [".data.rel.ro", ".data", ".rodata"] {
        let Some(sec) = elf.section_bytes(sec_name) else {
            continue;
        };
        let mut off = 0usize;
        while off + stride <= sec.len() {
            if let (Some(name_ptr), Some(sig_ptr), Some(fn_ptr)) = (
                read_ptr(sec, off),
                read_ptr(sec, off + ptr_size),
                read_ptr(sec, off + ptr_size * 2),
            ) {
                if name_ptr != 0
                    && sig_ptr != 0
                    && fn_ptr != 0
                    && read_cstr(name_ptr) == Some(method_name)
                    && read_cstr(sig_ptr) == Some(dalvik_sig)
                {
                    let sym_name = elf
                        .dynamic_symbols
                        .iter()
                        .find(|s| s.is_defined && (s.addr & !1) == (fn_ptr & !1))
                        .map(|s| s.name.clone());
                    return Some((sym_name, fn_ptr));
                }
            }
            off += ptr_size;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_jni_mangling_and_signature() {
        assert_eq!(
            mangle_jni_name("Lcom/example/Auth_v2;", "sign", None),
            "Java_com_example_Auth_1v2_sign"
        );
        let sig = propagate_c_signature(
            "Java_com_example_Auth_sign",
            false,
            &["Ljava/lang/String;".to_string(), "[B".to_string()],
            "Z",
        );
        assert_eq!(
            sig,
            "JNIEXPORT jboolean JNICALL Java_com_example_Auth_sign(JNIEnv* env, jobject thiz, jstring arg0, jbyteArray arg1)"
        );
    }
}

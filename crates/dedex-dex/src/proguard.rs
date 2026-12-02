//! ProGuard / R8 `mapping.txt` parser and class/method/field retracer.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Parsed ProGuard/R8 `mapping.txt` deobfuscation map.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProguardMapping {
    /// Obfuscated Java class name -> original Java class name.
    pub classes: HashMap<String, String>,
    /// `(obfuscated_class, obfuscated_field)` -> original field name.
    pub fields: HashMap<(String, String), String>,
    /// `(obfuscated_class, obfuscated_method)` -> original method name (fallback).
    pub methods: HashMap<(String, String), String>,
    /// `(obfuscated_class, obfuscated_method, comma_joined_java_params)` -> original method name.
    #[serde(default)]
    pub methods_by_sig: HashMap<(String, String, String), String>,
}

impl ProguardMapping {
    /// Parses a ProGuard/R8 `mapping.txt` file.
    pub fn parse(content: &str) -> Self {
        let mut mapping = Self::default();
        let mut current_obf_class: Option<String> = None;

        for raw_line in content.lines() {
            let line = raw_line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !line.starts_with(' ') && !line.starts_with('\t') {
                // Class mapping: `com.example.Main -> a.b.c:`
                let clean = line.trim_end_matches(':');
                if let Some((orig, obf)) = clean.split_once(" -> ") {
                    let orig_cls = orig.trim().to_string();
                    let obf_cls = obf.trim().to_string();
                    mapping.classes.insert(obf_cls.clone(), orig_cls);
                    current_obf_class = Some(obf_cls);
                }
            } else if let Some(ref obf_cls) = current_obf_class {
                let trimmed = line.trim();
                if let Some((left, obf_member)) = trimmed.split_once(" -> ") {
                    let obf_name = obf_member.trim().to_string();
                    // Strip optional line-number prefix `12:34:`
                    let sig_part = left.rsplit_once(':').map(|(_, s)| s).unwrap_or(left).trim();
                    if let Some((_ret, name_and_args)) = sig_part.split_once(' ') {
                        if let Some((orig_method, rest)) = name_and_args.split_once('(') {
                            let orig = orig_method.trim().to_string();
                            let params = rest
                                .trim_end_matches(')')
                                .split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .collect::<Vec<_>>()
                                .join(",");
                            mapping
                                .methods_by_sig
                                .insert((obf_cls.clone(), obf_name.clone(), params), orig.clone());
                            mapping.methods.insert((obf_cls.clone(), obf_name), orig);
                        } else {
                            mapping.fields.insert(
                                (obf_cls.clone(), obf_name),
                                name_and_args.trim().to_string(),
                            );
                        }
                    }
                }
            }
        }

        mapping
    }

    /// Retraces an obfuscated Java class name, returning the original name if mapped.
    pub fn retrace_class<'a>(&'a self, obf_class: &'a str) -> &'a str {
        self.classes
            .get(obf_class)
            .map(String::as_str)
            .unwrap_or(obf_class)
    }

    /// Retraces an obfuscated method name.
    pub fn retrace_method<'a>(&'a self, obf_class: &str, obf_method: &'a str) -> &'a str {
        self.methods
            .get(&(obf_class.to_string(), obf_method.to_string()))
            .map(String::as_str)
            .unwrap_or(obf_method)
    }

    /// Retraces an obfuscated method name using its comma-joined Java parameter types.
    pub fn retrace_method_with_params<'a>(
        &'a self,
        obf_class: &str,
        obf_method: &'a str,
        java_params_csv: &str,
    ) -> &'a str {
        self.methods_by_sig
            .get(&(
                obf_class.to_string(),
                obf_method.to_string(),
                java_params_csv.to_string(),
            ))
            .map(String::as_str)
            .unwrap_or_else(|| self.retrace_method(obf_class, obf_method))
    }

    /// Retraces an obfuscated field name.
    pub fn retrace_field<'a>(&'a self, obf_class: &str, obf_field: &'a str) -> &'a str {
        self.fields
            .get(&(obf_class.to_string(), obf_field.to_string()))
            .map(String::as_str)
            .unwrap_or(obf_field)
    }
}

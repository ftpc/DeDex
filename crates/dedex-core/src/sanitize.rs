//! Export path sanitization to prevent path traversal and Windows reserved-name issues.

use std::path::{Component, Path, PathBuf};

use crate::error::{DedexError, Result};

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Sanitizes an untrusted relative archive/class path against `root` so it can never escape `root`.
pub fn sanitize_export_path(root: &Path, untrusted_rel: &str) -> Result<PathBuf> {
    let normalized = untrusted_rel.replace('\\', "/");
    let mut clean = PathBuf::from(root);

    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(DedexError::PathTraversal(untrusted_rel.to_string()));
        }
        let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
        if WINDOWS_RESERVED.contains(&stem.as_str()) {
            clean.push(format!("_{seg}"));
        } else {
            let safe_seg: String = seg
                .chars()
                .map(|c| match c {
                    '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\0' => '_',
                    _ => c,
                })
                .collect();
            clean.push(safe_seg);
        }
    }

    // Verify no parent-dir components survived.
    for comp in clean.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(DedexError::PathTraversal(untrusted_rel.to_string()));
        }
    }
    Ok(clean)
}

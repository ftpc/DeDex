//! Core traits, memory-mapped byte sources, query memoization, and embedded Android API stubs.

pub mod api_trie;
pub mod error;
pub mod evidence;
pub mod mmap;
pub mod query;
pub mod sanitize;
pub mod search;
pub mod types;

pub use api_trie::{AndroidApiStubs, ApiClassStub, ApiMethodStub};
pub use error::{DedexError, Result};
pub use evidence::{
    detect_file_kind, AndroidFileKind, Assumption, AssumptionKind, DecompiledArtifact,
    EvidenceOffset, Tier, VerificationStatus,
};
pub use mmap::ByteSource;
pub use query::{run_isolated, BudgetConfig, QueryCache};
pub use sanitize::sanitize_export_path;
pub use search::{IndexedItem, SymbolIndex};
pub use types::{AccessFlags, TypeDescriptor};

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_file_kind_detection() {
        assert_eq!(detect_file_kind(b"dex\n039\0", None), AndroidFileKind::Dex);
        assert_eq!(detect_file_kind(b"cdex001\0", None), AndroidFileKind::Cdex);
        assert_eq!(detect_file_kind(b"vdex021\0", None), AndroidFileKind::Vdex);
        assert_eq!(
            detect_file_kind(b"PK\x03\x04", Some("base.aab")),
            AndroidFileKind::Aab
        );
        assert_eq!(
            detect_file_kind(b"\x7fELF", Some("boot.oat")),
            AndroidFileKind::Oat
        );
    }

    #[test]
    fn test_api_stubs_inheritance() {
        let stubs = AndroidApiStubs;
        assert!(stubs.is_subtype_of("Landroid/app/Activity;", "Landroid/content/Context;"));
        assert!(stubs.is_subtype_of("Landroid/app/Activity;", "Ljava/lang/Object;"));
        assert!(stubs.lookup_class("Landroid/os/Binder;").is_some());
        assert!(stubs.lookup_class("Landroid/os/BaseBundle;").is_some());
        assert!(!stubs.is_subtype_of("Ljava/lang/String;", "Landroid/app/Activity;"));
    }

    #[test]
    fn test_sanitize_export_path() {
        let root = Path::new("out");
        assert!(sanitize_export_path(root, "../../etc/passwd").is_err());
        let ok = sanitize_export_path(root, "com/example/CON.java").expect("safe");
        assert!(ok.ends_with("_CON.java"));
    }

    #[test]
    fn test_symbol_index_exact_and_fuzzy_search() {
        let mut idx = SymbolIndex::new();
        idx.insert(IndexedItem {
            kind: "class",
            text: "Lcom/example/CryptoManager;".to_string(),
            source: "classes.dex".to_string(),
            offset: None,
        });
        idx.insert(IndexedItem {
            kind: "class",
            text: "Lcom/example/MainActivity;".to_string(),
            source: "classes.dex".to_string(),
            offset: None,
        });
        assert_eq!(idx.search("crypto", 10).len(), 1);
        assert_eq!(idx.fuzzy_search("cmgr", 10).len(), 1);
    }
}

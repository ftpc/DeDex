//! Plugin host (Wasm/native ABI contract) and RAA Python/FFI bridge.

#[cfg(feature = "python")]
pub mod python;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use dedex_container::{decode_axml, LenientZip};
use dedex_core::{BudgetConfig, ByteSource, Result};
use dedex_dalvik_ir::decompile_class;
use dedex_dex::DexFile;
use serde::{Deserialize, Serialize};

/// Capability flags for sandboxed plugins (Wasm plugins default to zero host capabilities).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginCapabilities {
    pub allow_read_input_bytes: bool,
    pub allow_emit_ir_rewrites: bool,
}

/// Metadata describing a DeDex decryptor/unpacker/renderer plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginMetadata {
    pub id: String,
    pub version: String,
    pub capabilities: PluginCapabilities,
}

/// Trait implemented by native or Wasm-bridged decryptor/unpacker plugins.
pub trait DecryptorPlugin: Send + Sync {
    fn metadata(&self) -> PluginMetadata;
    fn try_decrypt_dex(&self, input: &[u8]) -> Result<Option<Vec<u8>>>;
}

/// Registry of loaded DeDex plugins.
#[derive(Default)]
pub struct PluginRegistry {
    plugins: Vec<Box<dyn DecryptorPlugin>>,
}

impl PluginRegistry {
    /// Registers a plugin.
    pub fn register(&mut self, plugin: Box<dyn DecryptorPlugin>) {
        self.plugins.push(plugin);
    }

    /// Lists registered plugin metadata.
    pub fn list(&self) -> Vec<PluginMetadata> {
        self.plugins.iter().map(|p| p.metadata()).collect()
    }

    /// Runs registered decryptors in order until one transforms the payload.
    pub fn run_decryptors(&self, payload: &[u8]) -> Option<Vec<u8>> {
        for p in &self.plugins {
            if let Ok(Some(out)) = p.try_decrypt_dex(payload) {
                return Some(out);
            }
        }
        None
    }
}

static DEX_CACHE: OnceLock<Mutex<HashMap<PathBuf, Vec<Vec<u8>>>>> = OnceLock::new();

fn cached_dex_buffers(path: &Path) -> Result<Vec<Vec<u8>>> {
    let cache = DEX_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(bufs) = guard.get(path) {
            return Ok(bufs.clone());
        }
    }
    let source = ByteSource::from_file(path)?;
    let bytes = source.as_bytes();
    let budget = BudgetConfig::default();
    let zip = LenientZip::parse(bytes)?;
    let mut bufs = Vec::new();
    for entry in zip.dex_entries() {
        if let Ok(raw) = zip.read_entry(entry, &budget) {
            bufs.push(raw);
        }
    }
    if let Ok(mut guard) = cache.lock() {
        guard.insert(path.to_path_buf(), bufs.clone());
    }
    Ok(bufs)
}

/// High-level RAA integration bridge (`import dedex` / JSON FFI).
pub struct RaaBridge;

impl RaaBridge {
    /// Opens an APK and returns a JSON summary of manifest + classes for RAA.
    pub fn open_package_json(path: &Path) -> Result<String> {
        let source = ByteSource::from_file(path)?;
        let bytes = source.as_bytes();
        let budget = BudgetConfig::default();
        let zip = LenientZip::parse(bytes)?;
        let manifest = zip
            .find_entry("AndroidManifest.xml")
            .and_then(|e| zip.read_entry(e, &budget).ok())
            .and_then(|raw| decode_axml(&raw).ok());

        let dex_bufs = cached_dex_buffers(path)?;
        let mut class_count = 0usize;
        for raw in &dex_bufs {
            if let Ok(dex) = DexFile::parse(raw) {
                class_count += dex.class_count() as usize;
            }
        }

        Ok(serde_json::json!({
            "manifest": manifest,
            "class_count": class_count,
        })
        .to_string())
    }

    /// Searches class descriptors in a cached APK and returns JSON.
    pub fn search_classes_json(path: &Path, query: &str, limit: usize) -> Result<String> {
        let dex_bufs = cached_dex_buffers(path)?;
        let mut matches = Vec::new();
        for raw in &dex_bufs {
            if let Ok(dex) = DexFile::parse(raw) {
                for i in 0..dex.class_count() {
                    if let Ok(outline) = dex.class_outline(i) {
                        if outline.descriptor.contains(query) {
                            matches.push(outline.descriptor);
                            if matches.len() >= limit {
                                return Ok(serde_json::to_string(&matches).unwrap_or_default());
                            }
                        }
                    }
                }
            }
        }
        Ok(serde_json::to_string(&matches).unwrap_or_default())
    }

    /// Decompiles a matching class (using cached DEX buffers) and returns JSON for RAA.
    pub fn decompile_class_json(path: &Path, class_descriptor: &str) -> Result<String> {
        let budget = BudgetConfig::default();
        let dex_bufs = cached_dex_buffers(path)?;
        for raw in &dex_bufs {
            if let Ok(dex) = DexFile::parse(raw) {
                for i in 0..dex.class_count() {
                    if let Ok(outline) = dex.class_outline(i) {
                        if outline.descriptor == class_descriptor {
                            let cls = decompile_class(&dex, &outline, &budget);
                            return Ok(serde_json::to_string(&cls).unwrap_or_default());
                        }
                    }
                }
            }
        }
        Ok("null".to_string())
    }
}

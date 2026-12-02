//! Pure-Rust binary AndroidManifest.xml (AXML) decoder.

use dedex_core::{DedexError, Result};
use serde::{Deserialize, Serialize};

use crate::string_pool::{StringPool, RES_STRING_POOL_TYPE};
use crate::zip::{read_u16_le, read_u32_le};

const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;

/// Summary of key security & structural fields from `AndroidManifest.xml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSummary {
    /// Application package ID (e.g., `"com.example.app"`).
    pub package_name: String,
    /// `android:versionCode` or `versionCodeMajor`.
    pub version_code: Option<u32>,
    /// `android:versionName`.
    pub version_name: Option<String>,
    /// `android:minSdkVersion`.
    pub min_sdk: Option<u32>,
    /// `android:targetSdkVersion`.
    pub target_sdk: Option<u32>,
    /// `android:debuggable`.
    pub debuggable: bool,
    /// `android:allowBackup`.
    pub allow_backup: Option<bool>,
    /// Requested `<uses-permission>` names.
    pub permissions: Vec<String>,
    /// Declared `<activity>` names.
    pub activities: Vec<String>,
    /// Declared `<service>` names.
    pub services: Vec<String>,
    /// Declared `<receiver>` names.
    pub receivers: Vec<String>,
    /// Declared `<provider>` names.
    pub providers: Vec<String>,
    /// Components with `android:exported="true"`.
    pub exported_components: Vec<String>,
    /// Reconstructed human-readable XML text.
    pub xml_text: String,
}

/// Decodes a binary AXML `AndroidManifest.xml` into a `ManifestSummary` + XML text.
pub fn decode_axml(data: &[u8]) -> Result<ManifestSummary> {
    if data.len() < 8 {
        return Err(DedexError::InvalidFormat {
            format: "AXML",
            reason: "file smaller than 8-byte header".to_string(),
        });
    }
    let root_type = read_u16_le(data, 0)?;
    if root_type != RES_XML_TYPE {
        return Err(DedexError::InvalidFormat {
            format: "AXML",
            reason: format!("expected RES_XML_TYPE (0x0003), got {root_type:#06x}"),
        });
    }
    let header_size = read_u16_le(data, 2)? as usize;
    let total_size = (read_u32_le(data, 4)? as usize).min(data.len());

    let mut summary = ManifestSummary::default();
    let mut pool = StringPool::default();
    let mut res_map: Vec<u32> = Vec::new();
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    let mut indent: usize = 0;
    let mut cursor = header_size;

    while cursor + 8 <= total_size {
        let chunk_type = read_u16_le(data, cursor)?;
        let chunk_hdr_size = read_u16_le(data, cursor + 2)? as usize;
        let chunk_size = read_u32_le(data, cursor + 4)? as usize;
        if chunk_size < 8 || cursor + chunk_size > total_size {
            break;
        }

        match chunk_type {
            RES_STRING_POOL_TYPE => {
                let (parsed, _) = StringPool::parse(data, cursor)?;
                pool = parsed;
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                let mut off = cursor + chunk_hdr_size.max(8);
                while off + 4 <= cursor + chunk_size {
                    if let Ok(id) = read_u32_le(data, off) {
                        res_map.push(id);
                    }
                    off += 4;
                }
            }
            RES_XML_START_ELEMENT_TYPE => {
                if cursor + 36 <= total_size {
                    let elem_name_idx = read_u32_le(data, cursor + 20)?;
                    let attr_start = read_u16_le(data, cursor + 24)? as usize;
                    let attr_size = read_u16_le(data, cursor + 26)? as usize;
                    let attr_count = read_u16_le(data, cursor + 28)? as usize;
                    let elem_name = pool.get(elem_name_idx).unwrap_or("unknown");

                    for _ in 0..indent {
                        xml.push_str("  ");
                    }
                    xml.push('<');
                    xml.push_str(elem_name);

                    let mut comp_name: Option<String> = None;
                    let mut is_exported = false;
                    let attrs_base = cursor + chunk_hdr_size.max(16) + attr_start;

                    for i in 0..attr_count {
                        let a_off = attrs_base + i * attr_size.max(20);
                        if a_off + 20 > cursor + chunk_size {
                            break;
                        }
                        let name_idx = read_u32_le(data, a_off + 4)?;
                        let raw_val_idx = read_u32_le(data, a_off + 8)?;
                        let val_type = data[a_off + 15];
                        let val_data = read_u32_le(data, a_off + 16)?;

                        let attr_name = pool
                            .get(name_idx)
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| {
                                res_map
                                    .get(name_idx as usize)
                                    .and_then(|id| android_attr_name(*id))
                                    .unwrap_or("attr")
                            });
                        let attr_val = format_typed_value(&pool, raw_val_idx, val_type, val_data);

                        xml.push(' ');
                        xml.push_str(attr_name);
                        xml.push_str("=\"");
                        xml.push_str(&xml_escape(&attr_val));
                        xml.push('"');

                        match (elem_name, attr_name) {
                            ("manifest", "package") => summary.package_name = attr_val,
                            ("manifest", "versionCode") => summary.version_code = Some(val_data),
                            ("manifest", "versionName") => summary.version_name = Some(attr_val),
                            ("uses-sdk", "minSdkVersion") => summary.min_sdk = Some(val_data),
                            ("uses-sdk", "targetSdkVersion") => summary.target_sdk = Some(val_data),
                            ("application", "debuggable") => summary.debuggable = val_data != 0,
                            ("application", "allowBackup") => {
                                summary.allow_backup = Some(val_data != 0);
                            }
                            ("uses-permission", "name") => {
                                summary.permissions.push(attr_val);
                            }
                            (
                                "activity" | "activity-alias" | "service" | "receiver" | "provider",
                                "name",
                            ) => {
                                comp_name = Some(attr_val);
                            }
                            (
                                "activity" | "activity-alias" | "service" | "receiver" | "provider",
                                "exported",
                            ) => {
                                is_exported = val_data != 0;
                            }
                            _ => {}
                        }
                    }

                    if let Some(name) = comp_name {
                        match elem_name {
                            "activity" | "activity-alias" => summary.activities.push(name.clone()),
                            "service" => summary.services.push(name.clone()),
                            "receiver" => summary.receivers.push(name.clone()),
                            "provider" => summary.providers.push(name.clone()),
                            _ => {}
                        }
                        if is_exported {
                            summary.exported_components.push(name);
                        }
                    }

                    xml.push_str(">\n");
                    indent = indent.saturating_add(1);
                }
            }
            RES_XML_END_ELEMENT_TYPE => {
                indent = indent.saturating_sub(1);
                if cursor + 24 <= total_size {
                    let elem_name_idx = read_u32_le(data, cursor + 20)?;
                    let elem_name = pool.get(elem_name_idx).unwrap_or("unknown");
                    for _ in 0..indent {
                        xml.push_str("  ");
                    }
                    xml.push_str("</");
                    xml.push_str(elem_name);
                    xml.push_str(">\n");
                }
            }
            _ => {}
        }

        cursor += chunk_size;
    }

    summary.xml_text = xml;
    Ok(summary)
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn android_attr_name(id: u32) -> Option<&'static str> {
    match id {
        0x0101_0003 => Some("name"),
        0x0101_000f => Some("debuggable"),
        0x0101_0010 => Some("exported"),
        0x0101_020c => Some("minSdkVersion"),
        0x0101_021b => Some("versionCode"),
        0x0101_021c => Some("versionName"),
        0x0101_0270 => Some("targetSdkVersion"),
        0x0101_0280 => Some("allowBackup"),
        0x0101_04ec => Some("usesCleartextTraffic"),
        _ => None,
    }
}

fn format_typed_value(pool: &StringPool, raw_idx: u32, val_type: u8, val_data: u32) -> String {
    if raw_idx != u32::MAX {
        if let Some(s) = pool.get(raw_idx) {
            return s.to_string();
        }
    }
    match val_type {
        0x03 => pool
            .get(val_data)
            .map(str::to_string)
            .unwrap_or_else(|| format!("@str/{val_data}")),
        0x01 => format!("@{val_data:#010x}"),
        0x04 => f32::from_bits(val_data).to_string(),
        0x10 => (val_data as i32).to_string(),
        0x11 => format!("{val_data:#x}"),
        0x12 => {
            if val_data != 0 {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        0x1c..=0x1f => format!("#{val_data:08x}"),
        _ => format!("{val_data:#x}"),
    }
}

//! Pure-Rust Protobuf wire decoder for Android App Bundle (`.aab`) `AndroidManifest.xml`.

use dedex_core::{DedexError, Result};

use crate::axml::ManifestSummary;

/// Decodes a Protobuf-encoded `.aab` `AndroidManifest.xml` (`aapt2` `XmlNode` wire format).
pub fn decode_aab_manifest_proto(data: &[u8]) -> Result<ManifestSummary> {
    if data.is_empty() {
        return Err(DedexError::InvalidFormat {
            format: "AAB Protobuf Manifest",
            reason: "empty manifest".to_string(),
        });
    }
    let mut summary = ManifestSummary::default();
    parse_xml_node(data, &mut summary, 0)?;
    Ok(summary)
}

const MAX_XML_DEPTH: usize = 128;

fn parse_xml_node(bytes: &[u8], summary: &mut ManifestSummary, depth: usize) -> Result<()> {
    if depth >= MAX_XML_DEPTH {
        return Err(dedex_core::DedexError::InvalidFormat {
            format: "AAB Protobuf",
            reason: format!("XML nesting depth exceeds limit {MAX_XML_DEPTH}"),
        });
    }
    let mut cur = 0;
    while cur < bytes.len() {
        let tag = read_varint(bytes, &mut cur)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            // XmlNode.element = 1 (length-delimited)
            (1, 2) => {
                let len = read_varint(bytes, &mut cur)? as usize;
                let end = cur.saturating_add(len).min(bytes.len());
                parse_xml_element(&bytes[cur..end], summary, depth)?;
                cur = end;
            }
            (_, 0) => {
                let _ = read_varint(bytes, &mut cur)?;
            }
            (_, 2) => {
                let len = read_varint(bytes, &mut cur)? as usize;
                cur = cur.saturating_add(len).min(bytes.len());
            }
            (_, 5) => cur = cur.saturating_add(4).min(bytes.len()),
            (_, 1) => cur = cur.saturating_add(8).min(bytes.len()),
            _ => break,
        }
    }
    Ok(())
}

fn parse_xml_element(bytes: &[u8], summary: &mut ManifestSummary, depth: usize) -> Result<()> {
    let mut cur = 0;
    let mut elem_name = String::new();
    let mut attrs: Vec<(String, String)> = Vec::new();
    let mut children: Vec<&[u8]> = Vec::new();

    while cur < bytes.len() {
        let tag = read_varint(bytes, &mut cur)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            // XmlElement.name = 2
            (2, 2) => {
                let len = read_varint(bytes, &mut cur)? as usize;
                let end = cur.saturating_add(len).min(bytes.len());
                elem_name = String::from_utf8_lossy(&bytes[cur..end]).into_owned();
                cur = end;
            }
            // XmlElement.attribute = 3
            (3, 2) => {
                let len = read_varint(bytes, &mut cur)? as usize;
                let end = cur.saturating_add(len).min(bytes.len());
                if let Some((k, v)) = parse_xml_attribute(&bytes[cur..end]) {
                    attrs.push((k, v));
                }
                cur = end;
            }
            // XmlElement.child = 4
            (4, 2) => {
                let len = read_varint(bytes, &mut cur)? as usize;
                let end = cur.saturating_add(len).min(bytes.len());
                children.push(&bytes[cur..end]);
                cur = end;
            }
            (_, 0) => {
                let _ = read_varint(bytes, &mut cur)?;
            }
            (_, 2) => {
                let len = read_varint(bytes, &mut cur)? as usize;
                cur = cur.saturating_add(len).min(bytes.len());
            }
            (_, 5) => cur = cur.saturating_add(4).min(bytes.len()),
            (_, 1) => cur = cur.saturating_add(8).min(bytes.len()),
            _ => break,
        }
    }

    let mut comp_name: Option<String> = None;
    let mut is_exported = false;
    for (k, v) in &attrs {
        match (elem_name.as_str(), k.as_str()) {
            ("manifest", "package") => summary.package_name = v.clone(),
            ("manifest", "versionCode") => summary.version_code = v.parse().ok(),
            ("manifest", "versionName") => summary.version_name = Some(v.clone()),
            ("uses-sdk", "minSdkVersion") => summary.min_sdk = v.parse().ok(),
            ("uses-sdk", "targetSdkVersion") => summary.target_sdk = v.parse().ok(),
            ("uses-permission", "name") => summary.permissions.push(v.clone()),
            ("application", "debuggable") => summary.debuggable = v == "true" || v == "1",
            ("application", "allowBackup") => summary.allow_backup = Some(v == "true" || v == "1"),
            ("activity" | "activity-alias", "name") => {
                summary.activities.push(v.clone());
                comp_name = Some(v.clone());
            }
            ("service", "name") => {
                summary.services.push(v.clone());
                comp_name = Some(v.clone());
            }
            ("receiver", "name") => {
                summary.receivers.push(v.clone());
                comp_name = Some(v.clone());
            }
            ("provider", "name") => {
                summary.providers.push(v.clone());
                comp_name = Some(v.clone());
            }
            ("activity" | "activity-alias" | "service" | "receiver" | "provider", "exported") => {
                is_exported = v == "true" || v == "1";
            }
            _ => {}
        }
    }
    if is_exported {
        if let Some(name) = comp_name {
            summary.exported_components.push(name);
        }
    }

    if !elem_name.is_empty() && summary.xml_text.len() < 262_144 {
        let indent = "  ".repeat(depth);
        summary.xml_text.push_str(&format!("{indent}<{elem_name}"));
        for (k, v) in &attrs {
            summary.xml_text.push_str(&format!(" {k}=\"{v}\""));
        }
        if children.is_empty() {
            summary.xml_text.push_str(" />\n");
        } else {
            summary.xml_text.push_str(">\n");
        }
    }

    for child in &children {
        parse_xml_node(child, summary, depth + 1)?;
    }

    if !elem_name.is_empty() && !children.is_empty() && summary.xml_text.len() < 262_144 {
        let indent = "  ".repeat(depth);
        summary
            .xml_text
            .push_str(&format!("{indent}</{elem_name}>\n"));
    }
    Ok(())
}

fn parse_xml_attribute(bytes: &[u8]) -> Option<(String, String)> {
    let mut cur = 0;
    let mut name = String::new();
    let mut value = String::new();
    let mut compiled_val: Option<String> = None;
    while cur < bytes.len() {
        let tag = read_varint(bytes, &mut cur).ok()?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (2, 2) => {
                let len = read_varint(bytes, &mut cur).ok()? as usize;
                let end = cur.saturating_add(len).min(bytes.len());
                name = String::from_utf8_lossy(&bytes[cur..end]).into_owned();
                cur = end;
            }
            (3, 2) => {
                let len = read_varint(bytes, &mut cur).ok()? as usize;
                let end = cur.saturating_add(len).min(bytes.len());
                value = String::from_utf8_lossy(&bytes[cur..end]).into_owned();
                cur = end;
            }
            (5, 2) => {
                let len = read_varint(bytes, &mut cur).ok()? as usize;
                let end = cur.saturating_add(len).min(bytes.len());
                compiled_val = parse_compiled_item_prim(&bytes[cur..end]);
                cur = end;
            }
            (_, 0) => {
                let _ = read_varint(bytes, &mut cur).ok()?;
            }
            (_, 2) => {
                let len = read_varint(bytes, &mut cur).ok()? as usize;
                cur = cur.saturating_add(len).min(bytes.len());
            }
            (_, 5) => cur = cur.saturating_add(4).min(bytes.len()),
            (_, 1) => cur = cur.saturating_add(8).min(bytes.len()),
            _ => break,
        }
    }
    if name.is_empty() {
        None
    } else {
        let final_val = if value.is_empty() {
            compiled_val.unwrap_or_default()
        } else {
            value
        };
        Some((name, final_val))
    }
}

fn parse_compiled_item_prim(item_bytes: &[u8]) -> Option<String> {
    let mut cur = 0;
    while cur < item_bytes.len() {
        let tag = read_varint(item_bytes, &mut cur).ok()?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (7, 2) => {
                let len = read_varint(item_bytes, &mut cur).ok()? as usize;
                let end = cur.saturating_add(len).min(item_bytes.len());
                let prim = &item_bytes[cur..end];
                let mut pcur = 0;
                while pcur < prim.len() {
                    let ptag = read_varint(prim, &mut pcur).ok()?;
                    let pf = ptag >> 3;
                    let pw = ptag & 0x07;
                    match (pf, pw) {
                        (3 | 4 | 6, 0) => {
                            let v = read_varint(prim, &mut pcur).ok()? as i32;
                            return Some(v.to_string());
                        }
                        (5, 0) => {
                            let v = read_varint(prim, &mut pcur).ok()?;
                            return Some((v != 0).to_string());
                        }
                        (_, 0) => {
                            let _ = read_varint(prim, &mut pcur).ok()?;
                        }
                        (_, 2) => {
                            let plen = read_varint(prim, &mut pcur).ok()? as usize;
                            pcur = pcur.saturating_add(plen).min(prim.len());
                        }
                        (_, 5) => pcur = pcur.saturating_add(4).min(prim.len()),
                        (_, 1) => pcur = pcur.saturating_add(8).min(prim.len()),
                        _ => break,
                    }
                }
                cur = end;
            }
            (_, 0) => {
                let _ = read_varint(item_bytes, &mut cur).ok()?;
            }
            (_, 2) => {
                let len = read_varint(item_bytes, &mut cur).ok()? as usize;
                cur = cur.saturating_add(len).min(item_bytes.len());
            }
            (_, 5) => cur = cur.saturating_add(4).min(item_bytes.len()),
            (_, 1) => cur = cur.saturating_add(8).min(item_bytes.len()),
            _ => break,
        }
    }
    None
}

fn read_varint(bytes: &[u8], cur: &mut usize) -> Result<u64> {
    let mut res = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *bytes.get(*cur).ok_or(DedexError::BoundsExceeded {
            context: "AAB Protobuf varint",
            offset: *cur,
            needed: 1,
        })?;
        *cur += 1;
        res |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(res);
        }
        shift += 7;
    }
    Err(DedexError::InvalidFormat {
        format: "AAB Protobuf",
        reason: "varint exceeded 10 bytes".to_string(),
    })
}

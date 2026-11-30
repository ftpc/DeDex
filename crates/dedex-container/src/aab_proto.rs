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
    parse_xml_node(data, &mut summary)?;
    Ok(summary)
}

fn parse_xml_node(bytes: &[u8], summary: &mut ManifestSummary) -> Result<()> {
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
                parse_xml_element(&bytes[cur..end], summary)?;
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

fn parse_xml_element(bytes: &[u8], summary: &mut ManifestSummary) -> Result<()> {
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

    for (k, v) in &attrs {
        match (elem_name.as_str(), k.as_str()) {
            ("manifest", "package") => summary.package_name = v.clone(),
            ("manifest", "versionCode") => summary.version_code = v.parse().ok(),
            ("manifest", "versionName") => summary.version_name = Some(v.clone()),
            ("uses-sdk", "minSdkVersion") => summary.min_sdk = v.parse().ok(),
            ("uses-sdk", "targetSdkVersion") => summary.target_sdk = v.parse().ok(),
            ("uses-permission", "name") => summary.permissions.push(v.clone()),
            ("activity" | "activity-alias", "name") => summary.activities.push(v.clone()),
            ("service", "name") => summary.services.push(v.clone()),
            ("receiver", "name") => summary.receivers.push(v.clone()),
            ("provider", "name") => summary.providers.push(v.clone()),
            _ => {}
        }
    }

    for child in children {
        parse_xml_node(child, summary)?;
    }
    Ok(())
}

fn parse_xml_attribute(bytes: &[u8]) -> Option<(String, String)> {
    let mut cur = 0;
    let mut name = String::new();
    let mut value = String::new();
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
        Some((name, value))
    }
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

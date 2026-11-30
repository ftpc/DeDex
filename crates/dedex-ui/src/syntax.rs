//! VS Code Dark+ / Light+ syntax highlighter for Java/Kotlin & Smali in `egui`.

use eframe::egui;
use eframe::egui::text::{LayoutJob, TextFormat};

const KEYWORDS: &[&str] = &[
    "package",
    "import",
    "public",
    "private",
    "protected",
    "static",
    "final",
    "abstract",
    "synchronized",
    "native",
    "class",
    "interface",
    "extends",
    "implements",
    "void",
    "boolean",
    "byte",
    "short",
    "char",
    "int",
    "long",
    "float",
    "double",
    "var",
    "return",
    "if",
    "else",
    "while",
    "do",
    "for",
    "switch",
    "case",
    "default",
    "break",
    "continue",
    "try",
    "catch",
    "finally",
    "throw",
    "throws",
    "new",
    "instanceof",
    "true",
    "false",
    "null",
    "this",
    "super",
];

/// Builds a syntax-highlighted `LayoutJob` for Java/Kotlin/Smali code.
pub fn highlight_code(code: &str, dark_mode: bool) -> LayoutJob {
    let mut job = LayoutJob::default();
    let font = egui::FontId::monospace(13.0);

    let (c_plain, c_kw, c_str, c_comment, c_num, c_type, c_punct) = if dark_mode {
        (
            egui::Color32::from_rgb(212, 212, 212), // plain
            egui::Color32::from_rgb(86, 156, 214),  // keyword blue
            egui::Color32::from_rgb(206, 145, 120), // string orange
            egui::Color32::from_rgb(106, 153, 85),  // comment green
            egui::Color32::from_rgb(181, 206, 168), // number light green
            egui::Color32::from_rgb(78, 201, 176),  // type teal
            egui::Color32::from_rgb(220, 220, 170), // method/control yellow
        )
    } else {
        (
            egui::Color32::from_rgb(30, 30, 30),
            egui::Color32::from_rgb(0, 0, 255),
            egui::Color32::from_rgb(163, 21, 21),
            egui::Color32::from_rgb(0, 128, 0),
            egui::Color32::from_rgb(9, 134, 88),
            egui::Color32::from_rgb(38, 127, 153),
            egui::Color32::from_rgb(121, 94, 38),
        )
    };

    let append = |job: &mut LayoutJob, text: &str, color: egui::Color32| {
        job.append(
            text,
            0.0,
            TextFormat {
                font_id: font.clone(),
                color,
                ..Default::default()
            },
        );
    };

    for line in code.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('.') {
            append(
                &mut job,
                line,
                if trimmed.starts_with('.') {
                    c_kw
                } else {
                    c_comment
                },
            );
            continue;
        }

        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            // Line comment `//`
            if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                append(&mut job, &line[i..], c_comment);
                break;
            }
            // Block comment `/* ... */` on single line
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                let end = line[i + 2..]
                    .find("*/")
                    .map(|p| i + 2 + p + 2)
                    .unwrap_or(bytes.len());
                append(&mut job, &line[i..end], c_comment);
                i = end;
                continue;
            }
            // String literal `"..."`
            if b == b'"' {
                let mut end = i + 1;
                while end < bytes.len() {
                    if bytes[end] == b'\\' {
                        end += 2;
                        continue;
                    }
                    if bytes[end] == b'"' {
                        end += 1;
                        break;
                    }
                    end += 1;
                }
                end = end.min(bytes.len());
                append(&mut job, &line[i..end], c_str);
                i = end;
                continue;
            }
            // Number literal
            if b.is_ascii_digit() {
                let mut end = i + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'_'
                        || bytes[end] == b'.')
                {
                    end += 1;
                }
                append(&mut job, &line[i..end], c_num);
                i = end;
                continue;
            }
            // Identifier / keyword / type
            if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
                let mut end = i + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'_'
                        || bytes[end] == b'$')
                {
                    end += 1;
                }
                let word = &line[i..end];
                let color = if KEYWORDS.contains(&word) {
                    c_kw
                } else if word.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                    c_type
                } else if bytes.get(end) == Some(&b'(') {
                    c_punct
                } else {
                    c_plain
                };
                append(&mut job, word, color);
                i = end;
                continue;
            }
            // Single character (UTF-8 safe)
            let ch_len = line[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            append(&mut job, &line[i..i + ch_len], c_plain);
            i += ch_len;
        }
    }

    job
}

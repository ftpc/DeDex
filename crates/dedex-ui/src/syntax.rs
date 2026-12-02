//! VS Code Dark+ / Light+ syntax highlighter for Java/Kotlin, Smali, XML/HTML, JSON, CSV, C/C++, and Text in `egui`.

use eframe::egui;
use eframe::egui::text::{LayoutJob, TextFormat};

/// Supported syntax highlighting languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntaxLanguage {
    JavaKotlin,
    Smali,
    XmlHtml,
    Json,
    Csv,
    Cpp,
    PlainText,
}

impl SyntaxLanguage {
    /// Detects language from file path or extension.
    pub fn from_path(path: &str) -> Self {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".xml")
            || lower.ends_with(".html")
            || lower.ends_with(".htm")
            || lower.ends_with(".svg")
        {
            Self::XmlHtml
        } else if lower.ends_with(".json") {
            Self::Json
        } else if lower.ends_with(".csv") || lower.ends_with(".tsv") {
            Self::Csv
        } else if lower.ends_with(".smali") {
            Self::Smali
        } else if lower.ends_with(".c")
            || lower.ends_with(".h")
            || lower.ends_with(".cpp")
            || lower.ends_with(".hpp")
        {
            Self::Cpp
        } else if lower.ends_with(".java") || lower.ends_with(".kt") || lower.ends_with(".kts") {
            Self::JavaKotlin
        } else if lower.ends_with(".txt")
            || lower.ends_with(".text")
            || lower.ends_with(".log")
            || lower.ends_with(".md")
            || lower.ends_with(".properties")
            || lower.ends_with(".ini")
            || lower.ends_with(".cfg")
        {
            Self::PlainText
        } else {
            Self::JavaKotlin
        }
    }
}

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
    highlight_for_language(code, SyntaxLanguage::JavaKotlin, dark_mode)
}

/// Builds a syntax-highlighted `LayoutJob` auto-detecting language from `path`.
pub fn highlight_for_path(code: &str, path: &str, dark_mode: bool) -> LayoutJob {
    highlight_for_language(code, SyntaxLanguage::from_path(path), dark_mode)
}

/// Builds a syntax-highlighted `LayoutJob` for the requested `SyntaxLanguage`.
pub fn highlight_for_language(code: &str, lang: SyntaxLanguage, dark_mode: bool) -> LayoutJob {
    match lang {
        SyntaxLanguage::XmlHtml => highlight_xml_html(code, dark_mode),
        SyntaxLanguage::Json => highlight_json(code, dark_mode),
        SyntaxLanguage::Csv => highlight_csv(code, dark_mode),
        SyntaxLanguage::PlainText => highlight_plain_text(code, dark_mode),
        SyntaxLanguage::JavaKotlin | SyntaxLanguage::Smali | SyntaxLanguage::Cpp => {
            highlight_c_like(code, dark_mode)
        }
    }
}

fn highlight_c_like(code: &str, dark_mode: bool) -> LayoutJob {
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

fn make_append(job: &mut LayoutJob, text: &str, color: egui::Color32) {
    job.append(
        text,
        0.0,
        TextFormat {
            font_id: egui::FontId::monospace(13.0),
            color,
            ..Default::default()
        },
    );
}

fn highlight_xml_html(code: &str, dark_mode: bool) -> LayoutJob {
    let mut job = LayoutJob::default();
    let (c_plain, c_tag, c_attr, c_val, c_comment, c_bracket) = if dark_mode {
        (
            egui::Color32::from_rgb(212, 212, 212),
            egui::Color32::from_rgb(86, 156, 214),
            egui::Color32::from_rgb(156, 220, 254),
            egui::Color32::from_rgb(206, 145, 120),
            egui::Color32::from_rgb(106, 153, 85),
            egui::Color32::from_rgb(128, 128, 128),
        )
    } else {
        (
            egui::Color32::from_rgb(30, 30, 30),
            egui::Color32::from_rgb(128, 0, 0),
            egui::Color32::from_rgb(255, 0, 0),
            egui::Color32::from_rgb(0, 0, 255),
            egui::Color32::from_rgb(0, 128, 0),
            egui::Color32::from_rgb(100, 100, 100),
        )
    };

    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if code[i..].starts_with("<!--") {
            let end = code[i + 4..]
                .find("-->")
                .map(|p| i + 4 + p + 3)
                .unwrap_or(bytes.len());
            make_append(&mut job, &code[i..end], c_comment);
            i = end;
            continue;
        }
        if bytes[i] == b'<' {
            let mut end = i + 1;
            if bytes.get(end) == Some(&b'/')
                || bytes.get(end) == Some(&b'?')
                || bytes.get(end) == Some(&b'!')
            {
                end += 1;
            }
            make_append(&mut job, &code[i..end], c_bracket);
            i = end;
            // Tag name
            let t_start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && bytes[i] != b'>'
                && bytes[i] != b'/'
            {
                i += 1;
            }
            if i > t_start {
                make_append(&mut job, &code[t_start..i], c_tag);
            }
            // Attributes until '>'
            while i < bytes.len() {
                if bytes[i] == b'>' {
                    make_append(&mut job, ">", c_bracket);
                    i += 1;
                    break;
                }
                if code[i..].starts_with("/>") || code[i..].starts_with("?>") {
                    make_append(&mut job, &code[i..i + 2], c_bracket);
                    i += 2;
                    break;
                }
                if bytes[i] == b'"' || bytes[i] == b'\'' {
                    let q = bytes[i];
                    let v_start = i;
                    i += 1;
                    while i < bytes.len() && bytes[i] != q {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                    make_append(&mut job, &code[v_start..i], c_val);
                } else if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                    let a_start = i;
                    while i < bytes.len()
                        && (bytes[i].is_ascii_alphanumeric()
                            || matches!(bytes[i], b':' | b'_' | b'-' | b'.'))
                    {
                        i += 1;
                    }
                    make_append(&mut job, &code[a_start..i], c_attr);
                } else {
                    let ch_len = code[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                    make_append(&mut job, &code[i..i + ch_len], c_plain);
                    i += ch_len;
                }
            }
        } else {
            let next_lt = code[i..].find('<').map(|p| i + p).unwrap_or(bytes.len());
            make_append(&mut job, &code[i..next_lt], c_plain);
            i = next_lt;
        }
    }
    job
}

fn highlight_json(code: &str, dark_mode: bool) -> LayoutJob {
    let mut job = LayoutJob::default();
    let (c_plain, c_key, c_str, c_num, c_kw, c_punct) = if dark_mode {
        (
            egui::Color32::from_rgb(212, 212, 212),
            egui::Color32::from_rgb(156, 220, 254),
            egui::Color32::from_rgb(206, 145, 120),
            egui::Color32::from_rgb(181, 206, 168),
            egui::Color32::from_rgb(86, 156, 214),
            egui::Color32::from_rgb(255, 215, 0),
        )
    } else {
        (
            egui::Color32::from_rgb(30, 30, 30),
            egui::Color32::from_rgb(4, 81, 165),
            egui::Color32::from_rgb(163, 21, 21),
            egui::Color32::from_rgb(9, 134, 88),
            egui::Color32::from_rgb(0, 0, 255),
            egui::Color32::from_rgb(121, 94, 38),
        )
    };

    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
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
            let rest = code[end..].trim_start();
            let col = if rest.starts_with(':') { c_key } else { c_str };
            make_append(&mut job, &code[i..end], col);
            i = end;
        } else if b.is_ascii_digit()
            || (b == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit))
        {
            let mut end = i + 1;
            while end < bytes.len()
                && (bytes[end].is_ascii_digit()
                    || matches!(bytes[end], b'.' | b'e' | b'E' | b'+' | b'-'))
            {
                end += 1;
            }
            make_append(&mut job, &code[i..end], c_num);
            i = end;
        } else if b.is_ascii_alphabetic() {
            let mut end = i + 1;
            while end < bytes.len() && bytes[end].is_ascii_alphabetic() {
                end += 1;
            }
            let w = &code[i..end];
            let col = if matches!(w, "true" | "false" | "null") {
                c_kw
            } else {
                c_plain
            };
            make_append(&mut job, w, col);
            i = end;
        } else if matches!(b, b'{' | b'}' | b'[' | b']') {
            make_append(&mut job, &code[i..i + 1], c_punct);
            i += 1;
        } else {
            let ch_len = code[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            make_append(&mut job, &code[i..i + ch_len], c_plain);
            i += ch_len;
        }
    }
    job
}

fn highlight_csv(code: &str, dark_mode: bool) -> LayoutJob {
    let mut job = LayoutJob::default();
    let palette = if dark_mode {
        [
            egui::Color32::from_rgb(156, 220, 254),
            egui::Color32::from_rgb(206, 145, 120),
            egui::Color32::from_rgb(78, 201, 176),
            egui::Color32::from_rgb(220, 220, 170),
            egui::Color32::from_rgb(197, 134, 192),
            egui::Color32::from_rgb(181, 206, 168),
        ]
    } else {
        [
            egui::Color32::from_rgb(0, 0, 255),
            egui::Color32::from_rgb(163, 21, 21),
            egui::Color32::from_rgb(38, 127, 153),
            egui::Color32::from_rgb(121, 94, 38),
            egui::Color32::from_rgb(175, 0, 219),
            egui::Color32::from_rgb(9, 134, 88),
        ]
    };
    let sep_col = egui::Color32::from_gray(130);

    for line in code.split_inclusive('\n') {
        let mut col_idx = 0usize;
        let mut in_quotes = false;
        let mut start = 0usize;
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'"' {
                in_quotes = !in_quotes;
                i += 1;
            } else if !in_quotes && (b == b',' || b == b'\t') {
                if i > start {
                    make_append(&mut job, &line[start..i], palette[col_idx % palette.len()]);
                }
                make_append(&mut job, &line[i..i + 1], sep_col);
                col_idx += 1;
                i += 1;
                start = i;
            } else {
                i += 1;
            }
        }
        if start < line.len() {
            make_append(&mut job, &line[start..], palette[col_idx % palette.len()]);
        }
    }
    job
}

fn highlight_plain_text(code: &str, dark_mode: bool) -> LayoutJob {
    let mut job = LayoutJob::default();
    let (c_plain, c_comment, c_key, c_url, c_err) = if dark_mode {
        (
            egui::Color32::from_rgb(212, 212, 212),
            egui::Color32::from_rgb(106, 153, 85),
            egui::Color32::from_rgb(156, 220, 254),
            egui::Color32::from_rgb(78, 201, 176),
            egui::Color32::from_rgb(244, 71, 71),
        )
    } else {
        (
            egui::Color32::from_rgb(30, 30, 30),
            egui::Color32::from_rgb(0, 128, 0),
            egui::Color32::from_rgb(4, 81, 165),
            egui::Color32::from_rgb(38, 127, 153),
            egui::Color32::from_rgb(200, 30, 30),
        )
    };

    for line in code.split_inclusive('\n') {
        let t = line.trim_start();
        if t.starts_with('#') || t.starts_with("//") {
            make_append(&mut job, line, c_comment);
        } else if t.contains("ERROR") || t.contains("FATAL") || t.contains("Exception") {
            make_append(&mut job, line, c_err);
        } else if t.contains("http://") || t.contains("https://") {
            make_append(&mut job, line, c_url);
        } else if let Some((k, rest)) = line.split_once('=') {
            if !k.contains(' ') && k.len() <= 64 {
                make_append(&mut job, k, c_key);
                make_append(&mut job, "=", c_plain);
                make_append(&mut job, rest, c_plain);
            } else {
                make_append(&mut job, line, c_plain);
            }
        } else {
            make_append(&mut job, line, c_plain);
        }
    }
    job
}

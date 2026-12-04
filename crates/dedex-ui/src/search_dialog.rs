use regex::RegexBuilder;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchDialogTab {
    Find,
    Replace,
    FindInFiles,
    FindInProjects,
    Mark,
}

impl SearchDialogTab {
    pub fn title(self) -> &'static str {
        match self {
            Self::Find => "Find",
            Self::Replace => "Replace",
            Self::FindInFiles => "Find in Files",
            Self::FindInProjects => "Find in Projects",
            Self::Mark => "Mark",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchMode {
    Normal,
    Extended,
    Regex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransparencyMode {
    OnLosingFocus,
    Always,
}

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub tab_idx: Option<usize>,
    pub descriptor: Option<String>,
    pub file_path: Option<String>,
    pub title: String,
    pub line: usize,
    pub preview: String,
}

#[derive(Debug, Clone)]
pub struct SearchDialogState {
    pub active_tab: SearchDialogTab,
    pub find_query: String,
    pub replace_query: String,
    pub find_history: Vec<String>,
    pub replace_history: Vec<String>,
    pub filters: String,
    pub directory: String,
    pub backward_direction: bool,
    pub whole_word: bool,
    pub match_case: bool,
    pub wrap_around: bool,
    pub in_selection: bool,
    pub search_mode: SearchMode,
    pub dot_matches_newline: bool,
    pub follow_current_doc: bool,
    pub in_all_subfolders: bool,
    pub in_hidden_folders: bool,
    pub project_panel_1: bool,
    pub project_panel_2: bool,
    pub project_panel_3: bool,
    pub bookmark_line: bool,
    pub purge_for_each_search: bool,
    pub transparency_enabled: bool,
    pub transparency_mode: TransparencyMode,
    pub transparency_alpha: f32,
    pub collapsed: bool,
    pub current_match_cursor: Option<usize>,
    pub status_text: String,
    pub results: Vec<SearchHit>,
    pub marked_lines: HashMap<String, Vec<usize>>,
}

impl Default for SearchDialogState {
    fn default() -> Self {
        Self {
            active_tab: SearchDialogTab::Find,
            find_query: String::new(),
            replace_query: String::new(),
            find_history: Vec::new(),
            replace_history: Vec::new(),
            filters: "*.*".to_string(),
            directory: ".".to_string(),
            backward_direction: false,
            whole_word: false,
            match_case: false,
            wrap_around: true,
            in_selection: false,
            search_mode: SearchMode::Normal,
            dot_matches_newline: false,
            follow_current_doc: false,
            in_all_subfolders: true,
            in_hidden_folders: false,
            project_panel_1: true,
            project_panel_2: true,
            project_panel_3: false,
            bookmark_line: false,
            purge_for_each_search: false,
            transparency_enabled: false,
            transparency_mode: TransparencyMode::OnLosingFocus,
            transparency_alpha: 0.85,
            collapsed: false,
            current_match_cursor: None,
            status_text: String::new(),
            results: Vec::new(),
            marked_lines: HashMap::new(),
        }
    }
}

impl SearchDialogState {
    pub fn record_history(&mut self) {
        if !self.find_query.is_empty() && !self.find_history.contains(&self.find_query) {
            self.find_history.insert(0, self.find_query.clone());
            self.find_history.truncate(12);
        }
        if !self.replace_query.is_empty() && !self.replace_history.contains(&self.replace_query) {
            self.replace_history.insert(0, self.replace_query.clone());
            self.replace_history.truncate(12);
        }
    }
}

pub fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Unescapes Notepad++-style Extended search sequences (`\n`, `\r`, `\t`, `\0`, `\\`, `\xHH`).
pub fn unescape_extended(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('0') => out.push('\0'),
                Some('\\') => out.push('\\'),
                Some('x') => {
                    let h1 = chars.next();
                    let h2 = chars.next();
                    if let (Some(a), Some(b)) = (h1, h2) {
                        let hex = format!("{a}{b}");
                        if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                            out.push(byte as char);
                            continue;
                        }
                        out.push_str("\\x");
                        out.push(a);
                        out.push(b);
                    } else {
                        out.push_str("\\x");
                        if let Some(a) = h1 {
                            out.push(a);
                        }
                    }
                }
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub fn find_matches_with_options(
    haystack: &str,
    query: &str,
    mode: SearchMode,
    match_case: bool,
    whole_word: bool,
    dot_matches_newline: bool,
) -> Result<Vec<(usize, usize)>, String> {
    if query.is_empty() || haystack.is_empty() {
        return Ok(Vec::new());
    }

    match mode {
        SearchMode::Normal | SearchMode::Extended => {
            let needle_owned = if mode == SearchMode::Extended {
                unescape_extended(query)
            } else {
                query.to_string()
            };
            if needle_owned.is_empty() {
                return Ok(Vec::new());
            }
            let (h_cmp, n_cmp): (std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>) =
                if match_case {
                    (haystack.into(), needle_owned.as_str().into())
                } else {
                    (
                        haystack.to_ascii_lowercase().into(),
                        needle_owned.to_ascii_lowercase().into(),
                    )
                };
            let mut ranges = Vec::new();
            let mut offset = 0;
            while offset <= h_cmp.len() {
                let Some(pos) = h_cmp[offset..].find(n_cmp.as_ref()) else {
                    break;
                };
                let start = offset + pos;
                let end = start + n_cmp.len();
                let word_ok = if whole_word {
                    let before_ok = haystack[..start]
                        .chars()
                        .next_back()
                        .is_none_or(|c| !is_word_char(c));
                    let after_ok = haystack[end..]
                        .chars()
                        .next()
                        .is_none_or(|c| !is_word_char(c));
                    before_ok && after_ok
                } else {
                    true
                };
                if word_ok {
                    ranges.push((start, end));
                    offset = end.max(offset + 1);
                } else {
                    let step = haystack[start..].chars().next().map_or(1, |c| c.len_utf8());
                    offset = start + step;
                }
            }
            Ok(ranges)
        }
        SearchMode::Regex => {
            let pattern = if whole_word {
                format!(r"\b(?:{query})\b")
            } else {
                query.to_string()
            };
            let re = RegexBuilder::new(&pattern)
                .case_insensitive(!match_case)
                .dot_matches_new_line(dot_matches_newline)
                .build()
                .map_err(|e| format!("Invalid regex: {e}"))?;
            Ok(re
                .find_iter(haystack)
                .filter(|m| m.start() < m.end())
                .map(|m| (m.start(), m.end()))
                .collect())
        }
    }
}

pub fn replace_all_with_options(
    haystack: &mut String,
    query: &str,
    replacement: &str,
    mode: SearchMode,
    match_case: bool,
    whole_word: bool,
    dot_matches_newline: bool,
) -> Result<usize, String> {
    let ranges = find_matches_with_options(
        haystack,
        query,
        mode,
        match_case,
        whole_word,
        dot_matches_newline,
    )?;
    let count = ranges.len();
    if count == 0 {
        return Ok(0);
    }
    let rep_owned = if mode == SearchMode::Extended {
        unescape_extended(replacement)
    } else {
        replacement.to_string()
    };
    let mut out = String::with_capacity(haystack.len());
    let mut last = 0;
    for (start, end) in ranges {
        out.push_str(&haystack[last..start]);
        out.push_str(&rep_owned);
        last = end;
    }
    out.push_str(&haystack[last..]);
    *haystack = out;
    Ok(count)
}

#[allow(clippy::too_many_arguments)]
pub fn replace_one_with_options(
    haystack: &mut String,
    query: &str,
    replacement: &str,
    mode: SearchMode,
    match_case: bool,
    whole_word: bool,
    dot_matches_newline: bool,
    match_index: usize,
) -> Result<bool, String> {
    let ranges = find_matches_with_options(
        haystack,
        query,
        mode,
        match_case,
        whole_word,
        dot_matches_newline,
    )?;
    if ranges.is_empty() {
        return Ok(false);
    }
    let idx = match_index.min(ranges.len() - 1);
    let (start, end) = ranges[idx];
    let rep_owned = if mode == SearchMode::Extended {
        unescape_extended(replacement)
    } else {
        replacement.to_string()
    };
    haystack.replace_range(start..end, &rep_owned);
    Ok(true)
}

pub fn byte_offset_to_line_and_preview(text: &str, byte_offset: usize) -> (usize, String) {
    let clamped = byte_offset.min(text.len());
    let line_num = text[..clamped].bytes().filter(|&b| b == b'\n').count() + 1;
    let line_text = text
        .lines()
        .nth(line_num.saturating_sub(1))
        .unwrap_or("")
        .trim()
        .chars()
        .take(120)
        .collect();
    (line_num, line_text)
}

pub fn matches_glob_filters(file_name: &str, filters: &str) -> bool {
    let trimmed = filters.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "*.*" {
        return true;
    }
    let lower_name = file_name.to_ascii_lowercase();
    for raw_pat in trimmed.split([';', ',', ' ']) {
        let pat = raw_pat.trim().to_ascii_lowercase();
        if pat.is_empty() || pat == "*" || pat == "*.*" {
            return true;
        }
        if let Some(ext) = pat.strip_prefix("*.") {
            if lower_name.ends_with(&format!(".{ext}")) {
                return true;
            }
        } else if lower_name.contains(&pat) {
            return true;
        }
    }
    false
}

pub fn collect_matching_files(
    dir: &Path,
    filters: &str,
    recursive: bool,
    include_hidden: bool,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(curr) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&curr) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if !include_hidden && name.starts_with('.') {
                continue;
            }
            if path.is_dir() {
                if recursive {
                    stack.push(path);
                }
            } else if path.is_file() && matches_glob_filters(&name, filters) {
                out.push(path);
                if out.len() >= 2000 {
                    return out;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_and_regex_modes_work() {
        let hay = "line1\nline2\tval\nLINE3";
        let ext =
            find_matches_with_options(hay, r"\nline2\t", SearchMode::Extended, true, false, false);
        assert!(matches!(ext, Ok(ref v) if v.len() == 1));

        let rx = find_matches_with_options(hay, r"line\d", SearchMode::Regex, false, true, false);
        assert!(matches!(rx, Ok(ref v) if v.len() == 3));
    }

    #[test]
    fn glob_filter_matches_multiple_extensions() {
        assert!(matches_glob_filters("MainActivity.java", "*.java;*.xml"));
        assert!(matches_glob_filters("AndroidManifest.xml", "*.java;*.xml"));
        assert!(!matches_glob_filters("libapp.so", "*.java;*.xml"));
    }

    #[test]
    fn replace_one_and_all_regression() {
        let mut src = "foo bar foo baz foo".to_string();
        let replaced_one = replace_one_with_options(
            &mut src,
            "foo",
            "qux",
            SearchMode::Normal,
            true,
            true,
            false,
            1,
        );
        assert!(matches!(replaced_one, Ok(true)));
        assert_eq!(src, "foo bar qux baz foo");

        let replaced_all = replace_all_with_options(
            &mut src,
            "foo",
            "zap",
            SearchMode::Normal,
            true,
            true,
            false,
        );
        assert!(matches!(replaced_all, Ok(2)));
        assert_eq!(src, "zap bar qux baz zap");
    }

    #[test]
    fn extended_unescape_and_line_preview_regression() {
        assert_eq!(unescape_extended(r"a\nb\tc\r\0\\"), "a\nb\tc\r\0\\");
        let text = "first line\nsecond line\nthird line";
        let (ln, preview) = byte_offset_to_line_and_preview(text, 12);
        assert_eq!(ln, 2);
        assert_eq!(preview, "second line");
    }
}

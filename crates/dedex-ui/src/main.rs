//! Standalone 4-pane IDE-style egui desktop GUI for DeDex.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod dialogs;
mod frida;
mod project;
mod search_dialog;
mod syntax;
mod terminal;
mod xrefs;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use dedex_agent::cve_scan::scan_rodata_advisories;
use dedex_agent::playbook::{run_security_playbook, AuditFinding};
use dedex_agent::{analyze_billing_and_entitlements, BillingEntitlementReport};
use dedex_container::{
    decode_axml, open_package_entries, LenientZip, ManifestSummary, ResourceTable, SignatureReport,
};
use dedex_core::{
    detect_file_kind, sanitize_export_path, AndroidFileKind, BudgetConfig, ByteSource, IndexedItem,
    SymbolIndex, Tier, VerificationStatus,
};
use dedex_dalvik_ir::{
    decode_instructions, decompile_class, emit_recompilable_java_unit, lift_to_ssa_with_params,
    resolve_android_resources, ControlFlowGraph, DecompiledClass,
};
use dedex_dex::{extract_embedded_dex_slices, DexFile, ProguardMapping};
use dedex_hybrid::{inspect_hybrid_apk, HybridReport};
use dedex_jni::{resolve_jni_xrefs, JniBindingKind, JniXref};
use dedex_learn::FailureCorpus;
use dedex_native::{
    decompile_native_symbol, emit_cmake_jni_project, sanitize_c_identifier, ElfFile,
    NativeFunctionHir,
};
use dedex_verify::{
    reverify_method_equivalence, verify_and_heal_method, verify_before_and_after_java,
    BeforeAfterReport, DalvikMicroEmulator, DebugStep, EmuValue, MethodReverifyResult,
};
use dialogs::{
    installed_decompilers, show_dialog, ActiveDialog, KeystoreConfig, MarketplaceAction,
    MarketplaceTool, ToolDownloadState,
};
use eframe::egui;
use project::{
    build_app_gradle_file, build_maven_pom_file, decompile_whole_package_with_archive,
    export_dedex_project, export_gradle_project, import_dedex_project, verify_decompiled_classpath,
    DedexProject,
};
use search_dialog::{
    byte_offset_to_line_and_preview, collect_matching_files, find_matches_with_options,
    matches_glob_filters, replace_all_with_options, replace_one_with_options, SearchDialogState,
    SearchDialogTab, SearchHit, SearchMode, TransparencyMode,
};
use serde::{Deserialize, Serialize};
use syntax::{highlight_code, highlight_for_path, SyntaxLanguage};
use terminal::{
    pick_android_file_windows, pick_folder_windows, spawn_progress_task, spawn_shell_task,
    ConsolePanelState, ProgressMsg, TerminalKind,
};

const ICON_PNG: &[u8] = include_bytes!("../../../images/icon.png");

/// Visual badge for method verification & tier status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StatusBadge {
    VerifiedGreen,
    SelfHealedGold,
    FallbackAmber,
}

impl StatusBadge {
    /// Maps `(Tier, VerificationStatus)` to the UI badge color.
    pub const fn from_status(tier: Tier, status: VerificationStatus) -> Self {
        match (tier, status) {
            (Tier::Tier1Structured, VerificationStatus::Verified) => Self::VerifiedGreen,
            (Tier::Tier1Structured, VerificationStatus::Partial) => Self::SelfHealedGold,
            _ => Self::FallbackAmber,
        }
    }

    fn label_and_color(self) -> (&'static str, egui::Color32) {
        match self {
            Self::VerifiedGreen => ("Verified", egui::Color32::from_rgb(46, 160, 67)),
            Self::SelfHealedGold => ("Self-Healed", egui::Color32::from_rgb(210, 153, 34)),
            Self::FallbackAmber => ("Fallback", egui::Color32::from_rgb(219, 109, 40)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeftTab {
    Classes,
    ProjectExplorer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RightTab {
    SmaliAndCfg,
    JniXrefs,
    ManifestAndHybrid,
    SecurityAudit,
    Reverification,
    Debug,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JniFilter {
    All,
    Resolved,
    Dynamic,
    Unresolved,
}

/// Content of an open center editor tab.
#[derive(Debug, Clone)]
pub enum EditorTabContent {
    DalvikClass {
        decompiled: DecompiledClass,
        recompilable_java: String,
        selected_method_idx: usize,
        show_full_file: bool,
    },
    NativeOrFile {
        archive_path: String,
        code: String,
        is_native_so: bool,
    },
}

/// An open decompiled class or archive file tab in the center editor area.
#[derive(Debug, Clone)]
pub struct OpenClassTab {
    pub descriptor: String,
    pub short_name: String,
    pub is_dalvik: bool,
    pub content: EditorTabContent,
}

impl OpenClassTab {
    fn dalvik_parts(&self) -> Option<(&DecompiledClass, &str, usize)> {
        match &self.content {
            EditorTabContent::DalvikClass {
                decompiled,
                recompilable_java,
                selected_method_idx,
                ..
            } => Some((decompiled, recompilable_java.as_str(), *selected_method_idx)),
            EditorTabContent::NativeOrFile { .. } => None,
        }
    }
}

/// Hierarchical folder/file tree node for VS Code / Eclipse-style Project Explorer.
#[derive(Debug, Clone, Default)]
struct FileTreeNode {
    folders: BTreeMap<String, FileTreeNode>,
    files: Vec<(String, String)>,
}

impl FileTreeNode {
    fn from_paths(paths: &[String]) -> Self {
        let mut root = Self::default();
        for full_path in paths {
            let parts: Vec<&str> = full_path
                .split(['/', '\\'])
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() {
                continue;
            }
            let mut cur = &mut root;
            for dir in &parts[..parts.len() - 1] {
                cur = cur.folders.entry((*dir).to_string()).or_default();
            }
            if let Some(file_name) = parts.last() {
                cur.files
                    .push(((*file_name).to_string(), full_path.clone()));
            }
        }
        root.sort_files_recursive();
        root
    }

    fn sort_files_recursive(&mut self) {
        self.files.sort_by(|a, b| a.0.cmp(&b.0));
        for child in self.folders.values_mut() {
            child.sort_files_recursive();
        }
    }
}

struct LoadedPackagePayload {
    kind: AndroidFileKind,
    manifest: Option<ManifestSummary>,
    signatures: Option<SignatureReport>,
    hybrid: HybridReport,
    findings: Vec<AuditFinding>,
    billing_report: BillingEntitlementReport,
    jni_xrefs: Vec<JniXref>,
    classes: Vec<String>,
    class_locations: Arc<HashMap<String, (usize, u32)>>,
    dex_method_counts: HashMap<String, usize>,
    archive_files: Vec<String>,
    loaded_dex_buffers: Arc<Vec<Vec<u8>>>,
    loaded_so_buffers: Arc<Vec<(String, Vec<u8>)>>,
    loaded_archive_raw: Option<Vec<u8>>,
    resource_id_map: Arc<HashMap<u32, String>>,
    symbol_index: SymbolIndex,
    project_tree: FileTreeNode,
}

#[allow(clippy::too_many_arguments)]
fn render_code_viewer(
    ui: &mut egui::Ui,
    code: &str,
    path: &str,
    dark_mode: bool,
    line_numbers: bool,
    word_wrap: bool,
    find_query: &str,
    scroll_to_line: Option<usize>,
) {
    let mut scroll = if word_wrap {
        egui::ScrollArea::vertical()
    } else {
        egui::ScrollArea::both()
    };
    if let Some(target_line) = scroll_to_line {
        let row_h = ui.text_style_height(&egui::TextStyle::Monospace).max(16.0);
        scroll = scroll.vertical_scroll_offset(target_line.saturating_sub(1) as f32 * row_h);
    }
    scroll.show(ui, |ui| {
        if !find_query.is_empty() {
            let q = find_query.to_ascii_lowercase();
            let matching_lines: Vec<usize> = code
                .lines()
                .enumerate()
                .filter_map(|(idx, l)| {
                    if l.to_ascii_lowercase().contains(&q) {
                        Some(idx + 1)
                    } else {
                        None
                    }
                })
                .take(20)
                .collect();
            if !matching_lines.is_empty() {
                ui.small(format!(
                    "Matching lines: {}",
                    matching_lines
                        .iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        ui.horizontal_top(|ui| {
            if line_numbers {
                let line_count = code.lines().count().max(1);
                let mut gutter = String::with_capacity(line_count * 5);
                for n in 1..=line_count {
                    gutter.push_str(&format!("{n:>4}\n"));
                }
                let gutter_col = if dark_mode {
                    egui::Color32::from_rgb(110, 118, 129)
                } else {
                    egui::Color32::from_rgb(120, 128, 138)
                };
                ui.label(
                    egui::RichText::new(gutter)
                        .font(egui::FontId::monospace(13.0))
                        .color(gutter_col),
                );
                ui.separator();
            }
            let mut job = highlight_for_path(code, path, dark_mode);
            if !word_wrap {
                job.wrap.max_width = f32::INFINITY;
            }
            ui.label(job);
        });
    });
}

fn render_highlighted_editor(
    ui: &mut egui::Ui,
    code: &mut String,
    path: &str,
    dark_mode: bool,
    line_numbers: bool,
    word_wrap: bool,
    scroll_to_line: Option<usize>,
) {
    let path_owned = path.to_string();
    let mut layouter = |ui: &egui::Ui, text: &str, wrap_width: f32| {
        let mut job = highlight_for_path(text, &path_owned, dark_mode);
        job.wrap.max_width = if word_wrap { wrap_width } else { f32::INFINITY };
        ui.fonts(|f| f.layout_job(job))
    };
    let mut scroll = if word_wrap {
        egui::ScrollArea::vertical()
    } else {
        egui::ScrollArea::both()
    };
    if let Some(target_line) = scroll_to_line {
        let row_h = ui.text_style_height(&egui::TextStyle::Monospace).max(16.0);
        scroll = scroll.vertical_scroll_offset(target_line.saturating_sub(1) as f32 * row_h);
    }
    scroll.show(ui, |ui| {
        ui.horizontal_top(|ui| {
            if line_numbers {
                let line_count = code.lines().count().max(1);
                let mut gutter = String::with_capacity(line_count * 5);
                for n in 1..=line_count {
                    gutter.push_str(&format!("{n:>4}\n"));
                }
                let gutter_col = if dark_mode {
                    egui::Color32::from_rgb(110, 118, 129)
                } else {
                    egui::Color32::from_rgb(120, 128, 138)
                };
                ui.add_space(2.0);
                ui.label(
                    egui::RichText::new(gutter)
                        .font(egui::FontId::monospace(13.0))
                        .color(gutter_col),
                );
                ui.separator();
            }
            ui.add_sized(
                ui.available_size(),
                egui::TextEdit::multiline(code)
                    .font(egui::FontId::monospace(13.0))
                    .code_editor()
                    .frame(false)
                    .layouter(&mut layouter),
            );
        });
    });
}

fn render_csv_table(ui: &mut egui::Ui, csv_text: &str, dark_mode: bool) {
    let delim = if csv_text.lines().next().is_some_and(|l| l.contains('\t')) {
        '\t'
    } else {
        ','
    };
    let header_col = if dark_mode {
        egui::Color32::from_rgb(156, 220, 254)
    } else {
        egui::Color32::from_rgb(4, 81, 165)
    };
    egui::ScrollArea::both().show(ui, |ui| {
        egui::Grid::new("csv_table_grid")
            .striped(true)
            .spacing([14.0, 4.0])
            .show(ui, |ui| {
                for (r_idx, line) in csv_text.lines().take(500).enumerate() {
                    let cells = split_csv_row(line, delim);
                    for cell in cells {
                        if r_idx == 0 {
                            ui.label(egui::RichText::new(cell).strong().color(header_col));
                        } else {
                            ui.monospace(cell);
                        }
                    }
                    ui.end_row();
                }
            });
    });
}

fn split_csv_row(line: &str, delim: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in line.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == delim && !in_quotes {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    out.push(cur);
    out
}

fn format_java_class_preview(raw: &[u8], path: &str) -> String {
    if raw.len() < 10 || &raw[0..4] != b"\xca\xfe\xba\xbe" {
        return format!(
            "// Not a valid Java .class file: {path} ({} bytes)\n",
            raw.len()
        );
    }
    let minor = u16::from_be_bytes([raw[4], raw[5]]);
    let major = u16::from_be_bytes([raw[6], raw[7]]);
    let cp_count = u16::from_be_bytes([raw[8], raw[9]]);
    let java_ver = match major {
        45 => "Java 1.1",
        49 => "Java 5",
        50 => "Java 6",
        51 => "Java 7",
        52 => "Java 8",
        55 => "Java 11",
        61 => "Java 17",
        65 => "Java 21",
        _ => "Java bytecode",
    };

    let mut out = format!(
        "// Java Classfile: {path}\n// Version: {major}.{minor} ({java_ver}) | Constant Pool Entries: {cp_count}\n// Note: Switch Decompiler to JD-GUI / JADX or inspect constant pool strings below:\n\n"
    );
    let mut cur = 10usize;
    let mut idx = 1u16;
    while idx < cp_count && cur < raw.len() {
        let tag = raw[cur];
        cur += 1;
        match tag {
            1 => {
                if cur + 2 > raw.len() {
                    break;
                }
                let len = u16::from_be_bytes([raw[cur], raw[cur + 1]]) as usize;
                cur += 2;
                let end = cur.saturating_add(len).min(raw.len());
                let s = String::from_utf8_lossy(&raw[cur..end]);
                if !s.is_empty() {
                    out.push_str(&format!(
                        "const #{idx:<4} = Utf8       \"{}\"\n",
                        s.escape_default()
                    ));
                }
                cur = end;
            }
            3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => cur = cur.saturating_add(4),
            5 | 6 => {
                cur = cur.saturating_add(8);
                idx += 1;
            }
            7 | 8 | 16 | 19 | 20 => cur = cur.saturating_add(2),
            15 => cur = cur.saturating_add(3),
            _ => break,
        }
        idx += 1;
    }
    out
}

fn collect_dir_files(dir: &Path, out: &mut Vec<String>, depth: u8) {
    if depth > 6 || out.len() >= 5_000 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= 5_000 {
            break;
        }
        let p = entry.path();
        if p.is_dir() {
            collect_dir_files(&p, out, depth + 1);
        } else if p.is_file() {
            out.push(p.to_string_lossy().replace('\\', "/"));
        }
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

fn ps_single_quote(s: &str) -> String {
    s.replace('\'', "''")
}

fn render_visual_cfg(ui: &mut egui::Ui, dot: &str, dark_mode: bool) {
    let mut nodes: Vec<(usize, String)> = Vec::new();
    let mut edges: Vec<(usize, usize)> = Vec::new();
    for line in dot.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix('B') {
            if let Some((id_s, rhs)) = rest.split_once(" [label=\"") {
                if let Ok(id) = id_s.trim().parse::<usize>() {
                    let lbl = rhs.trim_end_matches("\"];").to_string();
                    nodes.push((id, lbl));
                }
            } else if let Some((src_s, dst_part)) = rest.split_once(" -> B") {
                if let (Ok(src), Ok(dst)) = (
                    src_s.trim().parse::<usize>(),
                    dst_part.trim_end_matches(';').trim().parse::<usize>(),
                ) {
                    edges.push((src, dst));
                }
            }
        }
    }
    if nodes.is_empty() {
        return;
    }
    let cols = 2usize;
    let rows = nodes.len().min(12).div_ceil(cols).max(1);
    let box_w = ((ui.available_width() - 24.0) / cols as f32).clamp(110.0, 200.0);
    let box_h = 34.0_f32;
    let gap_x = 14.0_f32;
    let gap_y = 22.0_f32;
    let total_h = (rows as f32) * (box_h + gap_y) + 12.0;

    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width().max(240.0), total_h),
        egui::Sense::hover(),
    );
    let painter = ui.painter_at(rect);
    let bg = if dark_mode {
        egui::Color32::from_rgb(20, 24, 31)
    } else {
        egui::Color32::from_rgb(245, 247, 250)
    };
    let node_fill = if dark_mode {
        egui::Color32::from_rgb(33, 41, 56)
    } else {
        egui::Color32::from_rgb(255, 255, 255)
    };
    let node_stroke = egui::Color32::from_rgb(56, 139, 253);
    let edge_col = egui::Color32::from_rgb(130, 175, 235);
    let txt_col = if dark_mode {
        egui::Color32::from_rgb(230, 237, 243)
    } else {
        egui::Color32::from_rgb(24, 28, 36)
    };

    painter.rect_filled(rect, 6.0, bg);

    let mut pos_map: HashMap<usize, egui::Rect> = HashMap::new();
    for (idx, (id, _)) in nodes.iter().take(12).enumerate() {
        let r = idx / cols;
        let c = idx % cols;
        let x = rect.min.x + 8.0 + (c as f32) * (box_w + gap_x);
        let y = rect.min.y + 8.0 + (r as f32) * (box_h + gap_y);
        pos_map.insert(
            *id,
            egui::Rect::from_min_size(egui::pos2(x, y), egui::vec2(box_w, box_h)),
        );
    }

    for (src, dst) in &edges {
        if let (Some(sr), Some(dr)) = (pos_map.get(src), pos_map.get(dst)) {
            let p1 = egui::pos2(sr.center().x, sr.max.y);
            let p2 = egui::pos2(dr.center().x, dr.min.y);
            painter.line_segment([p1, p2], egui::Stroke::new(1.5_f32, edge_col));
            painter.circle_filled(p2, 3.0, edge_col);
        }
    }

    for (id, lbl) in nodes.iter().take(12) {
        if let Some(nr) = pos_map.get(id) {
            painter.rect_filled(*nr, 5.0, node_fill);
            painter.rect_stroke(*nr, 5.0, egui::Stroke::new(1.0_f32, node_stroke));
            let short_lbl = truncate_chars(lbl, 26);
            painter.text(
                nr.center(),
                egui::Align2::CENTER_CENTER,
                short_lbl,
                egui::FontId::monospace(10.5),
                txt_col,
            );
        }
    }
    if nodes.len() > 12 {
        ui.small(format!("Showing first 12 of {} CFG blocks.", nodes.len()));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UiPrefs {
    #[serde(default = "default_true")]
    show_welcome_on_startup: bool,
    #[serde(default)]
    recent_files: Vec<String>,
}

const fn default_true() -> bool {
    true
}

impl Default for UiPrefs {
    fn default() -> Self {
        Self {
            show_welcome_on_startup: true,
            recent_files: Vec::new(),
        }
    }
}

impl UiPrefs {
    fn load() -> Self {
        std::fs::read_to_string(".dedex/ui_prefs.json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save(&self) {
        let _ = std::fs::create_dir_all(".dedex");
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(".dedex/ui_prefs.json", json);
        }
    }
}

/// Synchronized IDE workspace model.
pub struct DedexApp {
    path_input: String,
    search_query: String,
    status_msg: String,
    manifest: Option<ManifestSummary>,
    signatures: Option<SignatureReport>,
    hybrid: HybridReport,
    findings: Vec<AuditFinding>,
    billing_report: BillingEntitlementReport,
    jni_xrefs: Vec<JniXref>,
    jni_filter: JniFilter,
    classes: Vec<String>,
    class_locations: Arc<HashMap<String, (usize, u32)>>,
    dex_method_counts: HashMap<String, usize>,
    archive_files: Vec<String>,
    project_tree: FileTreeNode,
    tree_epoch: u64,
    tree_default_open: bool,
    symbol_index: SymbolIndex,
    selected_class: Option<String>,
    open_tabs: Vec<OpenClassTab>,
    active_center_tab: usize,
    last_reverify: Option<MethodReverifyResult>,
    last_before_after: Option<BeforeAfterReport>,
    emu_seed_input: String,
    last_emu_output: Option<(String, String, usize, Vec<String>, bool)>,
    debug_trace: Vec<DebugStep>,
    debug_cursor: usize,
    debug_breakpoints: std::collections::BTreeSet<u32>,
    debug_bp_input: String,
    adb_jdwp_pid: String,
    adb_jdwp_port: String,
    left_tab: LeftTab,
    right_tab: RightTab,
    bottom_inspector_active: bool,
    loaded_dex_buffers: Arc<Vec<Vec<u8>>>,
    loaded_so_buffers: Arc<Vec<(String, Vec<u8>)>>,
    loaded_archive_raw: Option<Vec<u8>>,
    resource_id_map: Arc<HashMap<u32, String>>,
    dex_xref_hits: Vec<xrefs::DexXrefHit>,
    dex_xref_query: String,
    rename_from: String,
    rename_to: String,
    show_left_panel: bool,
    left_minimized: bool,
    left_maximized: bool,
    show_right_panel: bool,
    right_minimized: bool,
    right_maximized: bool,
    center_maximized: bool,
    dark_mode: bool,
    active_dialog: ActiveDialog,
    focus_search_next: bool,
    show_editor_find: bool,
    search_dialog: SearchDialogState,
    show_goto_line: bool,
    goto_line_input: String,
    pending_scroll_to_line: Option<usize>,
    editor_line_numbers: bool,
    editor_word_wrap: bool,
    csv_table_mode: bool,
    editor_edit_mode: bool,
    max_insns: usize,
    max_blocks: usize,
    corpus_count: usize,
    icon_tex: Option<egui::TextureHandle>,
    proguard_map: Option<ProguardMapping>,
    adb_path: String,
    keystore: KeystoreConfig,
    active_decompiler: String,
    console: ConsolePanelState,
    bg_tx: mpsc::Sender<(String, String)>,
    bg_rx: mpsc::Receiver<(String, String)>,
    bg_pending: usize,
    active_bg_title: String,
    status_progress: Option<(f32, String)>,
    prog_tx: mpsc::Sender<ProgressMsg>,
    prog_rx: mpsc::Receiver<ProgressMsg>,
    pkg_tx: mpsc::Sender<Result<LoadedPackagePayload, String>>,
    pkg_rx: mpsc::Receiver<Result<LoadedPackagePayload, String>>,
    pkg_loading: bool,
    tab_tx: mpsc::Sender<OpenClassTab>,
    tab_rx: mpsc::Receiver<OpenClassTab>,
    tab_loading: bool,
    billing_tx: mpsc::Sender<BillingEntitlementReport>,
    billing_rx: mpsc::Receiver<BillingEntitlementReport>,
    cancel_flag: Arc<AtomicBool>,
    active_decompile_out_dir: Option<PathBuf>,
    welcome_tab_open: bool,
    show_welcome_page: bool,
    show_welcome_on_startup: bool,
    recent_files: Vec<String>,
    tool_downloads: HashMap<String, ToolDownloadState>,
}

impl Default for DedexApp {
    fn default() -> Self {
        let (bg_tx, bg_rx) = mpsc::channel();
        let (prog_tx, prog_rx) = mpsc::channel();
        let (pkg_tx, pkg_rx) = mpsc::channel();
        let (tab_tx, tab_rx) = mpsc::channel();
        let (billing_tx, billing_rx) = mpsc::channel();
        let corpus_count = FailureCorpus::load(Path::new(".dedex/failure_corpus.json"))
            .map(|c| c.entries.len())
            .unwrap_or(0);
        let prefs = UiPrefs::load();
        Self {
            path_input: String::new(),
            search_query: String::new(),
            status_msg: "Ready. Click Open (blank opens File Explorer) or drag & drop an .apk / .aab / .dex / .so."
                .to_string(),
            manifest: None,
            signatures: None,
            hybrid: HybridReport::default(),
            findings: Vec::new(),
            billing_report: BillingEntitlementReport::default(),
            jni_xrefs: Vec::new(),
            jni_filter: JniFilter::All,
            classes: Vec::new(),
            class_locations: Arc::new(HashMap::new()),
            dex_method_counts: HashMap::new(),
            archive_files: Vec::new(),
            project_tree: FileTreeNode::default(),
            tree_epoch: 0,
            tree_default_open: false,
            symbol_index: SymbolIndex::new(),
            selected_class: None,
            open_tabs: Vec::new(),
            active_center_tab: 0,
            last_reverify: None,
            last_before_after: None,
            emu_seed_input: "0".to_string(),
            last_emu_output: None,
            debug_trace: Vec::new(),
            debug_cursor: 0,
            debug_breakpoints: std::collections::BTreeSet::new(),
            debug_bp_input: String::new(),
            adb_jdwp_pid: String::new(),
            adb_jdwp_port: "8700".to_string(),
            left_tab: LeftTab::ProjectExplorer,
            right_tab: RightTab::SmaliAndCfg,
            bottom_inspector_active: false,
            loaded_dex_buffers: Arc::new(Vec::new()),
            loaded_so_buffers: Arc::new(Vec::new()),
            loaded_archive_raw: None,
            resource_id_map: Arc::new(HashMap::new()),
            dex_xref_hits: Vec::new(),
            dex_xref_query: String::new(),
            rename_from: String::new(),
            rename_to: String::new(),
            show_left_panel: true,
            left_minimized: false,
            left_maximized: false,
            show_right_panel: true,
            right_minimized: false,
            right_maximized: false,
            center_maximized: false,
            dark_mode: true,
            active_dialog: ActiveDialog::None,
            focus_search_next: false,
            show_editor_find: false,
            search_dialog: SearchDialogState::default(),
            show_goto_line: false,
            goto_line_input: String::new(),
            pending_scroll_to_line: None,
            editor_line_numbers: true,
            editor_word_wrap: false,
            csv_table_mode: true,
            editor_edit_mode: true,
            max_insns: 250_000,
            max_blocks: 32_768,
            corpus_count,
            icon_tex: None,
            proguard_map: None,
            adb_path: "adb".to_string(),
            keystore: KeystoreConfig::default(),
            active_decompiler: "DeDex".to_string(),
            console: ConsolePanelState::default(),
            bg_tx,
            bg_rx,
            bg_pending: 0,
            active_bg_title: String::new(),
            status_progress: None,
            prog_tx,
            prog_rx,
            pkg_tx,
            pkg_rx,
            pkg_loading: false,
            tab_tx,
            tab_rx,
            tab_loading: false,
            billing_tx,
            billing_rx,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            active_decompile_out_dir: None,
            welcome_tab_open: prefs.show_welcome_on_startup,
            show_welcome_page: prefs.show_welcome_on_startup,
            show_welcome_on_startup: prefs.show_welcome_on_startup,
            recent_files: prefs.recent_files,
            tool_downloads: HashMap::new(),
        }
    }
}

impl DedexApp {
    fn current_budget(&self) -> BudgetConfig {
        BudgetConfig {
            max_instructions: self.max_insns,
            max_basic_blocks: self.max_blocks,
            ..BudgetConfig::default()
        }
    }

    fn close_package(&mut self) {
        self.loaded_dex_buffers = Arc::new(Vec::new());
        self.loaded_so_buffers = Arc::new(Vec::new());
        self.class_locations = Arc::new(HashMap::new());
        self.dex_method_counts.clear();
        self.loaded_archive_raw = None;
        self.classes.clear();
        self.archive_files.clear();
        self.project_tree = FileTreeNode::default();
        self.symbol_index = SymbolIndex::new();
        self.selected_class = None;
        self.open_tabs.clear();
        self.active_center_tab = 0;
        self.manifest = None;
        self.signatures = None;
        self.hybrid = HybridReport::default();
        self.findings.clear();
        self.jni_xrefs.clear();
        self.last_reverify = None;
        self.status_msg = "Package closed.".to_string();
    }

    fn open_target(&mut self) {
        let p = self.path_input.trim().trim_matches('"').to_string();
        if p.is_empty() {
            return;
        }
        if p.ends_with(".dedex.json") {
            self.import_project_from_input();
            return;
        }
        let lower_p = p.to_ascii_lowercase();
        let is_standalone_viewer = lower_p.ends_with(".csv")
            || lower_p.ends_with(".tsv")
            || lower_p.ends_with(".html")
            || lower_p.ends_with(".htm")
            || lower_p.ends_with(".txt")
            || lower_p.ends_with(".text")
            || lower_p.ends_with(".java")
            || lower_p.ends_with(".class")
            || lower_p.ends_with(".json")
            || lower_p.ends_with(".xml")
            || lower_p.ends_with(".smali")
            || lower_p.ends_with(".md")
            || lower_p.ends_with(".log")
            || lower_p.ends_with(".properties");
        if is_standalone_viewer && Path::new(&p).is_file() {
            self.open_archive_file(&p);
            self.status_msg = format!("Opened file: {p}");
            return;
        }
        let budget = self.current_budget();
        self.close_package();
        self.recent_files.retain(|r| r != &p);
        self.recent_files.insert(0, p.clone());
        self.recent_files.truncate(8);
        UiPrefs {
            show_welcome_on_startup: self.show_welcome_on_startup,
            recent_files: self.recent_files.clone(),
        }
        .save();
        self.pkg_loading = true;
        self.status_msg = format!("Loading '{p}' in background...");
        let tx = self.pkg_tx.clone();
        std::thread::spawn(move || {
            let source = match ByteSource::from_file(Path::new(&p)) {
                Ok(s) => s,
                Err(e) => {
                    let _ = tx.send(Err(format!("Error opening '{p}': {e}")));
                    return;
                }
            };
            let bytes = source.as_bytes();
            let kind = detect_file_kind(bytes, Some(&p));

            let mut loaded_archive_raw = None;
            let mut archive_files = Vec::new();
            let mut signatures = None;
            let mut manifest = None;
            let mut hybrid = HybridReport::default();
            let mut loaded_dex_buffers = Vec::new();
            let mut lib_buffers: Vec<(String, Vec<u8>)> = Vec::new();
            let mut resource_id_map: HashMap<u32, String> = HashMap::new();

            match kind {
                AndroidFileKind::Apk
                | AndroidFileKind::Aab
                | AndroidFileKind::Xapk
                | AndroidFileKind::Apks
                | AndroidFileKind::Apex => {
                    loaded_archive_raw = Some(bytes.to_vec());
                    if let Ok(bundle) = open_package_entries(bytes, &budget) {
                        archive_files = bundle.archive_files;
                        signatures = bundle.signatures;
                        manifest = bundle.manifest;
                        loaded_dex_buffers = bundle.dex_buffers;
                        lib_buffers = bundle.so_buffers;
                    }
                    if let Ok(zip) = LenientZip::parse(bytes) {
                        if let Some(arsc_entry) =
                            zip.entries().iter().find(|e| e.name == "resources.arsc")
                        {
                            if let Ok(arsc_bytes) = zip.read_entry(arsc_entry, &budget) {
                                if let Ok(table) = ResourceTable::parse(&arsc_bytes) {
                                    for (&id, entry) in &table.entries {
                                        resource_id_map.insert(
                                            id,
                                            format!("R.{}.{}", entry.type_name, entry.key_name),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    if let Ok(zip) = LenientZip::parse(bytes) {
                        hybrid = inspect_hybrid_apk(&zip, &budget);
                    }
                }
                AndroidFileKind::Dex | AndroidFileKind::Cdex => {
                    archive_files.push(p.clone());
                    loaded_dex_buffers.push(bytes.to_vec());
                }
                AndroidFileKind::Vdex | AndroidFileKind::Odex | AndroidFileKind::Oat => {
                    archive_files.push(p.clone());
                    if let Ok(slices) = extract_embedded_dex_slices(bytes) {
                        for s in slices {
                            loaded_dex_buffers.push(bytes[s.offset..s.offset + s.size].to_vec());
                        }
                    }
                }
                AndroidFileKind::ElfSo => {
                    archive_files.push(p.clone());
                    lib_buffers.push((p.clone(), bytes.to_vec()));
                }
                _ => {}
            }

            let mut symbol_index = SymbolIndex::new();
            let mut classes = Vec::new();
            let mut class_locations: HashMap<String, (usize, u32)> = HashMap::new();
            let mut dex_method_counts: HashMap<String, usize> = HashMap::new();
            let dex_entry_names: Vec<String> = archive_files
                .iter()
                .filter(|f| f.ends_with(".dex"))
                .cloned()
                .collect();
            let mut observed_strings = Vec::new();

            for (d_idx, raw) in loaded_dex_buffers.iter().enumerate() {
                if let Ok(dex) = DexFile::parse(raw) {
                    if let Some(dex_name) = dex_entry_names.get(d_idx) {
                        dex_method_counts
                            .insert(dex_name.clone(), dex.header().method_ids_size as usize);
                    }
                    let mut indexed_strings = 0usize;
                    for s_idx in 0..dex.header().string_ids_size.min(20_000) {
                        if let Ok(s) = dex.string(s_idx) {
                            if s.contains("AES")
                                || s.contains("DexClassLoader")
                                || s.contains("InMemoryDexClassLoader")
                                || s.contains("http://")
                                || s.contains("TrustManager")
                                || s.contains("X509TrustManager")
                                || s.contains("ALLOW_ALL_HOSTNAME_VERIFIER")
                                || s.contains("addJavascriptInterface")
                            {
                                observed_strings.push(s.clone());
                            }
                            if indexed_strings < 5_000 && s.len() >= 4 && !s.starts_with('L') {
                                symbol_index.insert(IndexedItem {
                                    kind: "string",
                                    text: s,
                                    source: format!("dex[{d_idx}]"),
                                    offset: Some(s_idx as u64),
                                });
                                indexed_strings += 1;
                            }
                        }
                    }
                    for i in 0..dex.class_count() {
                        if let Ok(c) = dex.class_outline(i) {
                            class_locations
                                .entry(c.descriptor.clone())
                                .or_insert((d_idx, i));
                            symbol_index.insert(IndexedItem {
                                kind: "class",
                                text: c.descriptor.clone(),
                                source: format!("dex[{d_idx}]"),
                                offset: None,
                            });
                            classes.push(c.descriptor);
                        }
                    }
                }
            }

            let parsed_dex: Vec<DexFile<'_>> = loaded_dex_buffers
                .iter()
                .filter_map(|b| DexFile::parse(b).ok())
                .collect();
            let dex_refs: Vec<&DexFile<'_>> = parsed_dex.iter().collect();
            let parsed_libs: Vec<(String, ElfFile<'_>)> = lib_buffers
                .iter()
                .filter_map(|(n, b)| ElfFile::parse(b).ok().map(|e| (n.clone(), e)))
                .collect();
            let lib_refs: Vec<(&str, &ElfFile<'_>)> =
                parsed_libs.iter().map(|(n, e)| (n.as_str(), e)).collect();

            let jni_xrefs = resolve_jni_xrefs(&dex_refs, &lib_refs);
            let billing_report =
                analyze_billing_and_entitlements(manifest.as_ref(), &dex_refs, &budget);
            let mut findings = run_security_playbook(manifest.as_ref(), &observed_strings);
            findings.extend(billing_report.security_findings.clone());
            for (lib_name, elf) in &parsed_libs {
                if let Some(ro) = elf.section_bytes(".rodata") {
                    findings.extend(scan_rodata_advisories(lib_name, ro));
                }
            }
            drop(lib_refs);
            drop(parsed_libs);
            let project_tree = FileTreeNode::from_paths(&archive_files);

            let _ = tx.send(Ok(LoadedPackagePayload {
                kind,
                manifest,
                signatures,
                hybrid,
                findings,
                billing_report,
                jni_xrefs,
                classes,
                class_locations: Arc::new(class_locations),
                dex_method_counts,
                archive_files,
                loaded_dex_buffers: Arc::new(loaded_dex_buffers),
                loaded_so_buffers: Arc::new(lib_buffers),
                loaded_archive_raw,
                resource_id_map: Arc::new(resource_id_map),
                symbol_index,
                project_tree,
            }));
        });
    }

    fn active_tab(&self) -> Option<&OpenClassTab> {
        self.open_tabs.get(self.active_center_tab)
    }

    fn decompile_class_entry(
        &self,
        desc: &str,
        budget: &BudgetConfig,
        show_full_file: bool,
    ) -> Option<OpenClassTab> {
        decompile_class_entry_from_buffers(
            &self.loaded_dex_buffers,
            &self.class_locations,
            self.proguard_map.as_ref(),
            &self.resource_id_map,
            desc,
            budget,
            show_full_file,
        )
    }

    fn select_class(&mut self, desc: &str) {
        self.show_welcome_page = false;
        self.selected_class = Some(desc.to_string());
        self.last_reverify = None;
        if let Some(existing_idx) = self.open_tabs.iter().position(|t| t.descriptor == desc) {
            self.active_center_tab = existing_idx;
            return;
        }
        let budget = self.current_budget();
        let dex_buffers = Arc::clone(&self.loaded_dex_buffers);
        let class_locations = Arc::clone(&self.class_locations);
        let proguard_map = self.proguard_map.clone();
        let resource_id_map = Arc::clone(&self.resource_id_map);
        let desc_owned = desc.to_string();
        let tab_tx = self.tab_tx.clone();
        let prog_tx = self.prog_tx.clone();
        self.tab_loading = true;
        self.status_progress = Some((0.25, format!("Decompiling {desc}...")));
        std::thread::spawn(move || {
            if let Some(tab) = decompile_class_entry_from_buffers(
                &dex_buffers,
                &class_locations,
                proguard_map.as_ref(),
                &resource_id_map,
                &desc_owned,
                &budget,
                false,
            ) {
                let _ = tab_tx.send(tab);
            }
            let _ = prog_tx.send(ProgressMsg::Finished {
                tool_id: "__tab__".to_string(),
                title: "Decompile Class".to_string(),
                output: format!("Decompiled {desc_owned}"),
                success: true,
            });
        });
    }

    fn lift_native_buffer_to_source(&self, lib_name: &str, raw: &[u8]) -> String {
        let budget = self.current_budget();
        let Ok(elf) = ElfFile::parse(raw) else {
            return format!("// Failed to parse ELF binary: {lib_name}\n");
        };
        let mut fns: Vec<(NativeFunctionHir, Option<String>)> = Vec::new();
        for sym in elf
            .dynamic_symbols
            .iter()
            .filter(|s| s.is_defined && s.is_function)
            .take(200)
        {
            let sig = self
                .jni_xrefs
                .iter()
                .find(|x| x.matched_symbol.as_deref() == Some(sym.name.as_str()))
                .map(|x| x.c_signature.clone());
            let art = decompile_native_symbol(&elf, sym, sig.as_deref(), &budget);
            fns.push((art.data, sig));
        }
        if fns.is_empty() {
            return format!(
                "// No defined exported functions found in {lib_name} (ABI: {:?})\n",
                elf.abi
            );
        }
        let refs: Vec<(&NativeFunctionHir, Option<&str>)> =
            fns.iter().map(|(h, s)| (h, s.as_deref())).collect();
        let proj = emit_cmake_jni_project(lib_name, &refs);
        format!(
            "// Decompiled {lib_name} ({} functions, ABI: {:?})\n\n{}",
            proj.function_count, elf.abi, proj.source_c
        )
    }

    fn load_extra_native_libraries(&mut self) {
        if let Some(picked) = pick_android_file_windows() {
            let path = Path::new(&picked);
            let budget = self.current_budget();
            let mut merged: Vec<(String, Vec<u8>)> = (*self.loaded_so_buffers).clone();
            let mut added = 0usize;
            if let Ok(bytes) = std::fs::read(path) {
                if path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("apk") || e.eq_ignore_ascii_case("aab"))
                {
                    if let Ok(zip) = LenientZip::parse(&bytes) {
                        for entry in zip.native_lib_entries() {
                            if let Ok(raw) = zip.read_entry(entry, &budget) {
                                if !merged.iter().any(|(n, _)| n == &entry.name) {
                                    merged.push((entry.name.clone(), raw));
                                    added += 1;
                                }
                            }
                        }
                    }
                } else {
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("extra.so")
                        .to_string();
                    if !merged.iter().any(|(n, _)| n == &name) {
                        merged.push((name, bytes));
                        added += 1;
                    }
                }
            }
            if added > 0 {
                self.loaded_so_buffers = Arc::new(merged);
                let parsed_dex: Vec<DexFile<'_>> = self
                    .loaded_dex_buffers
                    .iter()
                    .filter_map(|b| DexFile::parse(b).ok())
                    .collect();
                let dex_refs: Vec<&DexFile<'_>> = parsed_dex.iter().collect();
                let parsed_libs: Vec<(String, ElfFile<'_>)> = self
                    .loaded_so_buffers
                    .iter()
                    .filter_map(|(n, b)| ElfFile::parse(b).ok().map(|e| (n.clone(), e)))
                    .collect();
                let lib_refs: Vec<(&str, &ElfFile<'_>)> =
                    parsed_libs.iter().map(|(n, e)| (n.as_str(), e)).collect();
                self.jni_xrefs = resolve_jni_xrefs(&dex_refs, &lib_refs);
                self.status_msg = format!(
                    "Loaded {added} extra .so libraries and re-resolved {} JNI xrefs.",
                    self.jni_xrefs.len()
                );
            } else {
                self.status_msg = "No new .so libraries found in selected file(s).".to_string();
            }
        }
    }

    fn open_archive_file(&mut self, file_path: &str) {
        self.show_welcome_page = false;
        if let Some(existing_idx) = self
            .open_tabs
            .iter()
            .position(|t| t.descriptor == file_path)
        {
            self.active_center_tab = existing_idx;
            return;
        }
        let short_name = file_path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(file_path)
            .to_string();

        if let Some(so_idx) = self
            .loaded_so_buffers
            .iter()
            .position(|(n, _)| n == file_path)
        {
            let so_buffers = Arc::clone(&self.loaded_so_buffers);
            let jni_xrefs = self.jni_xrefs.clone();
            let budget = self.current_budget();
            let path_owned = file_path.to_string();
            let short_owned = short_name.clone();
            let tab_tx = self.tab_tx.clone();
            let prog_tx = self.prog_tx.clone();
            self.tab_loading = true;
            self.status_progress = Some((0.25, format!("Decompiling {short_name}...")));
            std::thread::spawn(move || {
                let code = if let Some((name, raw)) = so_buffers.get(so_idx) {
                    lift_native_buffer_with_xrefs(name, raw, &jni_xrefs, &budget)
                } else {
                    String::new()
                };
                let _ = tab_tx.send(OpenClassTab {
                    descriptor: path_owned.clone(),
                    short_name: short_owned.clone(),
                    is_dalvik: false,
                    content: EditorTabContent::NativeOrFile {
                        archive_path: path_owned,
                        code,
                        is_native_so: true,
                    },
                });
                let _ = prog_tx.send(ProgressMsg::Finished {
                    tool_id: "__tab__".to_string(),
                    title: "Decompile Native .so".to_string(),
                    output: format!("Decompiled {short_owned}"),
                    success: true,
                });
            });
            return;
        }

        if file_path.ends_with(".dex") && !self.classes.is_empty() {
            self.left_tab = LeftTab::Classes;
            self.status_msg = format!(
                "Switched to Classes ({} classes indexed from DEX).",
                self.classes.len()
            );
            return;
        }

        let content = if (file_path.starts_with("dedex_out") || Path::new(file_path).is_file())
            && Path::new(file_path).is_file()
        {
            if file_path.to_ascii_lowercase().ends_with(".class") {
                std::fs::read(file_path)
                    .map(|raw| format_java_class_preview(&raw, file_path))
                    .unwrap_or_else(|e| format!("// Failed to read '{file_path}': {e}\n"))
            } else {
                std::fs::read_to_string(file_path)
                    .unwrap_or_else(|e| format!("// Failed to read '{file_path}': {e}\n"))
            }
        } else if file_path.ends_with("AndroidManifest.xml") {
            if let Some(mf) = &self.manifest {
                mf.xml_text.clone()
            } else {
                "<!-- Manifest not decoded -->\n".to_string()
            }
        } else if let Some(archive_raw) = &self.loaded_archive_raw {
            let budget = self.current_budget();
            if let Ok(zip) = LenientZip::parse(archive_raw) {
                if let Some(entry) = zip.find_entry(file_path) {
                    if let Ok(raw) = zip.read_entry(entry, &budget) {
                        if file_path.ends_with(".xml") {
                            decode_axml(&raw)
                                .map(|m| m.xml_text)
                                .unwrap_or_else(|_| String::from_utf8_lossy(&raw).into_owned())
                        } else if file_path.to_ascii_lowercase().ends_with(".class") {
                            format_java_class_preview(&raw, file_path)
                        } else if let Ok(text) = std::str::from_utf8(&raw) {
                            text.chars().take(120_000).collect()
                        } else {
                            let hex_preview: String = raw
                                .iter()
                                .take(512)
                                .map(|b| format!("{b:02x}"))
                                .collect::<Vec<_>>()
                                .join(" ");
                            format!(
                                "/* Binary archive entry: {file_path} ({} bytes) */\n/* Hex preview (first 512 bytes): */\n{hex_preview}\n",
                                raw.len()
                            )
                        }
                    } else {
                        format!("// Unable to read archive entry: {file_path}\n")
                    }
                } else {
                    format!("// Entry not found in archive: {file_path}\n")
                }
            } else {
                format!("// File: {file_path}\n")
            }
        } else {
            format!("// Loaded file: {file_path}\n")
        };

        self.open_tabs.push(OpenClassTab {
            descriptor: file_path.to_string(),
            short_name,
            is_dalvik: false,
            content: EditorTabContent::NativeOrFile {
                archive_path: file_path.to_string(),
                code: content,
                is_native_so: false,
            },
        });
        self.active_center_tab = self.open_tabs.len().saturating_sub(1);
    }

    fn decompile_whole_loaded_package(&mut self) {
        if self.loaded_dex_buffers.is_empty()
            && self.loaded_so_buffers.is_empty()
            && self.manifest.is_none()
        {
            self.status_msg = "Open an APK / AAB / DEX / .so first before decompiling.".to_string();
            return;
        }
        let stem = Path::new(self.path_input.trim())
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("package");
        let safe_stem = sanitize_c_identifier(stem);

        if self.active_decompiler != "DeDex" {
            let target = ps_single_quote(self.path_input.trim().trim_matches('"'));
            let tool = self.active_decompiler.clone();
            match tool.as_str() {
                "JADX" => {
                    let out_dir = ps_single_quote(&format!("dedex_out\\{safe_stem}_jadx"));
                    let ps = format!(
                        "$exe = Get-ChildItem 'dedex_tools\\jadx' -Recurse -Filter 'jadx.bat' | Select-Object -First 1 -ExpandProperty FullName; \
                         if (-not $exe) {{ throw 'jadx.bat not found in dedex_tools\\jadx' }}; \
                         & $exe -d '{out_dir}' '{target}'"
                    );
                    self.spawn_bg_command(
                        "Decompile with JADX",
                        "powershell",
                        vec!["-NoProfile".into(), "-Command".into(), ps],
                        180,
                    );
                    return;
                }
                "Apktool" => {
                    let out_dir = ps_single_quote(&format!("dedex_out\\{safe_stem}_apktool"));
                    let ps = format!(
                        "$jar = Get-ChildItem 'dedex_tools\\apktool' -Recurse -Filter '*.jar' | Select-Object -First 1 -ExpandProperty FullName; \
                         if (-not $jar) {{ throw 'apktool jar not found in dedex_tools\\apktool' }}; \
                         java -jar $jar d -f -o '{out_dir}' '{target}'"
                    );
                    self.spawn_bg_command(
                        "Decompile with Apktool",
                        "powershell",
                        vec!["-NoProfile".into(), "-Command".into(), ps],
                        180,
                    );
                    return;
                }
                "JD-GUI" => {
                    let ps = format!(
                        "$jar = Get-ChildItem 'dedex_tools\\jd-gui' -Recurse -Filter '*.jar' | Select-Object -First 1 -ExpandProperty FullName; \
                         if (-not $jar) {{ throw 'jd-gui jar not found in dedex_tools\\jd-gui' }}; \
                         Start-Process java -ArgumentList '-jar', $jar, '{target}'"
                    );
                    self.spawn_bg_command(
                        "Launch JD-GUI",
                        "powershell",
                        vec!["-NoProfile".into(), "-Command".into(), ps],
                        15,
                    );
                    return;
                }
                _ => {}
            }
        }

        let out_root = Path::new("dedex_out").join(safe_stem);
        let budget = self.current_budget();
        let manifest = self.manifest.clone();
        let hybrid = self.hybrid.clone();
        let dex_buffers = Arc::clone(&self.loaded_dex_buffers);
        let so_buffers = Arc::clone(&self.loaded_so_buffers);
        let archive_raw = self.loaded_archive_raw.clone();
        let jni_xrefs = self.jni_xrefs.clone();
        let tx = self.prog_tx.clone();
        self.cancel_flag.store(false, Ordering::Relaxed);
        let cancel = Arc::clone(&self.cancel_flag);
        self.active_decompile_out_dir = Some(out_root.clone());
        self.status_progress = Some((0.05, "Starting whole-package decompile...".to_string()));
        self.status_msg = format!("Decompiling whole package to {}...", out_root.display());
        std::thread::spawn(move || {
            let tx_prog = tx.clone();
            match decompile_whole_package_with_archive(
                &out_root,
                manifest.as_ref(),
                &hybrid,
                &dex_buffers,
                &so_buffers,
                &jni_xrefs,
                archive_raw.as_deref(),
                &budget,
                Some(cancel.as_ref()),
                move |progress, status| {
                    let _ = tx_prog.send(ProgressMsg::Update {
                        tool_id: "__status__".to_string(),
                        progress,
                        status,
                    });
                },
            ) {
                Ok(stats) => {
                    let msg = if stats.cancelled {
                        format!(
                            "Decompile stopped by user ({} Java classes, {} extracted files written to {}).",
                            stats.classes_written,
                            stats.extracted_files_written,
                            out_root.display()
                        )
                    } else {
                        format!(
                            "Decompiled project to {}: {} Java classes, {} Smali units, {} .so libs, {} files | Classpath: {} libs detected, {} imports verified, {} missing",
                            out_root.display(),
                            stats.classes_written,
                            stats.smali_written,
                            stats.native_libs_written,
                            stats.extracted_files_written,
                            stats.libraries_detected,
                            stats.imports_verified,
                            stats.missing_imports
                        )
                    };
                    let _ = tx.send(ProgressMsg::Finished {
                        tool_id: "__status__".to_string(),
                        title: "Decompile Whole Package".to_string(),
                        output: msg,
                        success: !stats.cancelled,
                    });
                }
                Err(e) => {
                    let _ = tx.send(ProgressMsg::Finished {
                        tool_id: "__status__".to_string(),
                        title: "Decompile Whole Package".to_string(),
                        output: format!("Whole package decompile failed: {e}"),
                        success: false,
                    });
                }
            }
        });
    }

    fn decompile_active_file(&mut self) {
        let Some(active) = self.open_tabs.get(self.active_center_tab).cloned() else {
            self.status_msg =
                "Open a class or file tab first to decompile a single file.".to_string();
            return;
        };
        let budget = self.current_budget();
        let single_dir = Path::new("dedex_out").join("single");
        let _ = std::fs::create_dir_all(&single_dir);

        match active.content {
            EditorTabContent::DalvikClass { .. } => {
                if let Some(refreshed) =
                    self.decompile_class_entry(&active.descriptor, &budget, true)
                {
                    let java_code = refreshed
                        .dalvik_parts()
                        .map(|(_, j, _)| j.to_string())
                        .unwrap_or_default();
                    let simple = refreshed
                        .dalvik_parts()
                        .map(|(d, _, _)| {
                            d.java_name
                                .rsplit('.')
                                .next()
                                .unwrap_or(&d.java_name)
                                .replace('$', "_")
                        })
                        .unwrap_or_else(|| "Class".to_string());
                    if let Ok(dest) = sanitize_export_path(&single_dir, &format!("{simple}.java")) {
                        if let Some(p) = dest.parent() {
                            let _ = std::fs::create_dir_all(p);
                        }
                        match std::fs::write(&dest, &java_code) {
                            Ok(()) => {
                                self.status_msg =
                                    format!("Decompiled single file to {}", dest.display());
                            }
                            Err(e) => {
                                self.status_msg = format!("Save error ({}): {e}", dest.display());
                            }
                        }
                    }
                    if let Some(slot) = self.open_tabs.get_mut(self.active_center_tab) {
                        *slot = refreshed;
                    }
                }
            }
            EditorTabContent::NativeOrFile {
                archive_path,
                code,
                is_native_so,
            } => {
                if is_native_so {
                    if let Some((_, raw)) = self
                        .loaded_so_buffers
                        .iter()
                        .find(|(n, _)| n == &archive_path)
                        .cloned()
                    {
                        let lifted = self.lift_native_buffer_to_source(&archive_path, &raw);
                        if let Ok(elf) = ElfFile::parse(&raw) {
                            let mut fns: Vec<(NativeFunctionHir, Option<String>)> = Vec::new();
                            for sym in elf
                                .dynamic_symbols
                                .iter()
                                .filter(|s| s.is_defined && s.is_function)
                                .take(200)
                            {
                                let sig = self
                                    .jni_xrefs
                                    .iter()
                                    .find(|x| {
                                        x.matched_symbol.as_deref() == Some(sym.name.as_str())
                                    })
                                    .map(|x| x.c_signature.clone());
                                let art =
                                    decompile_native_symbol(&elf, sym, sig.as_deref(), &budget);
                                fns.push((art.data, sig));
                            }
                            let refs: Vec<(&NativeFunctionHir, Option<&str>)> =
                                fns.iter().map(|(h, s)| (h, s.as_deref())).collect();
                            let proj = emit_cmake_jni_project(&archive_path, &refs);
                            let c_stem = sanitize_c_identifier(&active.short_name);
                            let out_c = single_dir.join(format!("{c_stem}.c"));
                            let _ =
                                std::fs::write(single_dir.join("jni_stubs.h"), &proj.jni_stubs_h);
                            let _ = std::fs::write(&out_c, &proj.source_c);
                            let _ = std::fs::write(
                                single_dir.join("CMakeLists.txt"),
                                &proj.cmake_lists,
                            );
                            self.status_msg = format!(
                                "Decompiled native .so ({} fns) & CMake project to {}",
                                proj.function_count,
                                out_c.display()
                            );
                        }
                        if let Some(slot) = self.open_tabs.get_mut(self.active_center_tab) {
                            if let EditorTabContent::NativeOrFile {
                                code: slot_code, ..
                            } = &mut slot.content
                            {
                                *slot_code = lifted;
                            }
                        }
                    }
                } else if let Ok(dest) = sanitize_export_path(&single_dir, &archive_path) {
                    if let Some(p) = dest.parent() {
                        let _ = std::fs::create_dir_all(p);
                    }
                    match std::fs::write(&dest, &code) {
                        Ok(()) => {
                            self.status_msg = format!("Exported single file to {}", dest.display());
                        }
                        Err(e) => {
                            self.status_msg = format!("Save error ({}): {e}", dest.display());
                        }
                    }
                }
            }
        }
    }

    fn reverify_selected_method(&mut self) {
        let Some(tab) = self.active_tab().cloned() else {
            return;
        };
        let Some((decompiled, recomp_java, m_idx)) = tab.dalvik_parts() else {
            self.status_msg = "Reverification applies to Dalvik class methods.".to_string();
            return;
        };
        let java_cls_name = decompiled.java_name.clone();
        let recomp_java_owned = recomp_java.to_string();
        let desc = tab.descriptor;
        let budget = self.current_budget();
        for raw in self.loaded_dex_buffers.iter() {
            if let Ok(dex) = DexFile::parse(raw) {
                for i in 0..dex.class_count() {
                    if let Ok(outline) = dex.class_outline(i) {
                        if outline.descriptor == desc {
                            let mut methods = outline.direct_methods.clone();
                            methods.extend(outline.virtual_methods.clone());
                            if let Some(m) = methods.get(m_idx) {
                                if let Ok(code_item) = dex.code_item(m.code_off) {
                                    let insns = decode_instructions(
                                        &code_item.insns,
                                        budget.max_instructions,
                                    );
                                    if let Ok(cfg) = ControlFlowGraph::build_with_code_item(
                                        &insns, &code_item, &budget,
                                    ) {
                                        let ssa = lift_to_ssa_with_params(
                                            &cfg,
                                            &dex,
                                            Some(&code_item),
                                            Some(m),
                                        );
                                        let name = dex
                                            .method_ref(m.method_idx)
                                            .map(|r| r.name)
                                            .unwrap_or_else(|_| "method".to_string());
                                        let res = reverify_method_equivalence(&name, &insns, &ssa);
                                        let first_param = code_item
                                            .registers_size
                                            .saturating_sub(code_item.ins_size);
                                        let is_static =
                                            m.access_flags.has(dedex_core::AccessFlags::STATIC);
                                        let ba = verify_before_and_after_java(
                                            &name,
                                            &insns,
                                            &ssa,
                                            Some(&dex),
                                            first_param,
                                            if is_static {
                                                Some(java_cls_name.as_str())
                                            } else {
                                                None
                                            },
                                            if is_static { Some(name.as_str()) } else { None },
                                            if is_static {
                                                Some(recomp_java_owned.as_str())
                                            } else {
                                                None
                                            },
                                        );
                                        self.status_msg = format!(
                                            "Reverified '{}': {}",
                                            ba.method_name, ba.verdict
                                        );
                                        self.last_reverify = Some(res);
                                        self.last_before_after = Some(ba);
                                        self.console.visible = true;
                                        self.console.minimized = false;
                                        self.bottom_inspector_active = true;
                                        self.right_tab = RightTab::Reverification;
                                    }
                                }
                            }
                            return;
                        }
                    }
                }
            }
        }
    }

    fn micro_emulate_selected_method(&mut self) {
        let Some(tab) = self.active_tab().cloned() else {
            return;
        };
        let Some((_, _, m_idx)) = tab.dalvik_parts() else {
            self.status_msg = "Micro-emulation applies to Dalvik class methods.".to_string();
            return;
        };
        let desc = tab.descriptor;
        let budget = self.current_budget();
        for raw in self.loaded_dex_buffers.iter() {
            if let Ok(dex) = DexFile::parse(raw) {
                for i in 0..dex.class_count() {
                    if let Ok(outline) = dex.class_outline(i) {
                        if outline.descriptor == desc {
                            let mut methods = outline.direct_methods.clone();
                            methods.extend(outline.virtual_methods.clone());
                            if let Some(m) = methods.get(m_idx) {
                                if let Ok(code_item) = dex.code_item(m.code_off) {
                                    let insns = decode_instructions(
                                        &code_item.insns,
                                        budget.max_instructions,
                                    );
                                    let emu = DalvikMicroEmulator::default();
                                    let seed =
                                        self.emu_seed_input.trim().parse::<i64>().unwrap_or(0);
                                    let mname = dex
                                        .method_ref(m.method_idx)
                                        .map(|r| r.name)
                                        .unwrap_or_else(|_| "method".to_string());
                                    match emu.execute_with_dex_trace(
                                        &insns,
                                        &[(0, EmuValue::Int(seed))],
                                        Some(&dex),
                                    ) {
                                        Ok((out, trace)) => {
                                            let ret_str = format!("{:?}", out.return_value);
                                            self.status_msg = format!(
                                                "Debugged '{mname}' (seed={seed}): return={ret_str}, steps={}, strings={}",
                                                out.steps_executed,
                                                out.unfolded_strings.len()
                                            );
                                            self.last_emu_output = Some((
                                                mname,
                                                ret_str,
                                                out.steps_executed,
                                                out.unfolded_strings,
                                                out.hit_unsupported,
                                            ));
                                            self.debug_cursor = trace
                                                .iter()
                                                .position(|s| {
                                                    self.debug_breakpoints.contains(&s.offset)
                                                })
                                                .unwrap_or(0);
                                            self.debug_trace = trace;
                                            self.console.visible = true;
                                            self.console.minimized = false;
                                            self.bottom_inspector_active = true;
                                            self.right_tab = RightTab::Debug;
                                        }
                                        Err(e) => {
                                            self.status_msg =
                                                format!("Micro-Emulator stopped: {e}");
                                        }
                                    }
                                }
                            }
                            return;
                        }
                    }
                }
            }
        }
    }

    fn signer_extra_args(&self) -> String {
        let ks = ps_single_quote(self.keystore.path.trim().trim_matches('"'));
        if ks.is_empty() {
            return String::new();
        }
        let mut extra = format!(" --ks '{ks}'");
        if !self.keystore.alias.trim().is_empty() {
            extra.push_str(&format!(
                " --ksAlias '{}'",
                ps_single_quote(self.keystore.alias.trim())
            ));
        }
        if !self.keystore.ks_pass.is_empty() {
            extra.push_str(&format!(
                " --ksPass '{}'",
                ps_single_quote(&self.keystore.ks_pass)
            ));
        }
        if !self.keystore.key_pass.is_empty() {
            extra.push_str(&format!(
                " --keyPass '{}'",
                ps_single_quote(&self.keystore.key_pass)
            ));
        }
        extra
    }

    fn run_uber_apk_signer(&mut self) {
        let apk = self.path_input.trim().trim_matches('"').to_string();
        if apk.is_empty() || !apk.to_ascii_lowercase().ends_with(".apk") {
            self.status_msg = "Open or enter a valid .apk path to sign.".to_string();
            return;
        }
        let extra = self.signer_extra_args();
        let ps_apk = ps_single_quote(&apk);
        let ps = format!(
            "$jar = Get-ChildItem 'dedex_tools\\uber-apk-signer' -Recurse -Filter '*.jar' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName; \
             if (-not $jar) {{ throw 'Uber APK Signer not installed. Download it from Plugins -> Marketplace.' }}; \
             New-Item -ItemType Directory -Force -Path 'dedex_out\\signed' | Out-Null; \
             & java -jar $jar -a '{ps_apk}' -o 'dedex_out\\signed'{extra}"
        );
        self.spawn_bg_command(
            "Sign APK (Uber APK Signer)",
            "powershell",
            vec!["-NoProfile".into(), "-Command".into(), ps],
            120,
        );
    }

    fn load_decoded_apktool_folder(&mut self) {
        let p = self.path_input.trim().trim_matches('"').to_string();
        let stem = Path::new(&p)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("app");
        let safe_stem = sanitize_c_identifier(stem);
        let dir = format!("dedex_out/{safe_stem}_apktool");
        if !Path::new(&dir).is_dir() {
            self.status_msg = format!(
                "Decoded folder '{dir}' not found. Select Apktool and click Decompile All first."
            );
            return;
        }
        let mut files = Vec::new();
        collect_dir_files(Path::new(&dir), &mut files, 0);
        self.archive_files = files;
        self.project_tree = FileTreeNode::from_paths(&self.archive_files);
        self.tree_epoch = self.tree_epoch.wrapping_add(1);
        self.left_tab = LeftTab::ProjectExplorer;
        self.show_left_panel = true;
        self.status_msg = format!(
            "Loaded {} editable files from '{dir}' into Project Explorer.",
            self.archive_files.len()
        );
    }

    fn rebuild_and_sign_apktool(&mut self) {
        let p = self.path_input.trim().trim_matches('"').to_string();
        let stem = Path::new(&p)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("app");
        let safe_stem = sanitize_c_identifier(stem);
        let apktool_dir = format!("dedex_out\\{safe_stem}_apktool");
        if !Path::new(&apktool_dir).exists() {
            self.status_msg = format!(
                "Decoded folder '{apktool_dir}' not found. Select Apktool and run Decompile All first."
            );
            return;
        }
        let extra = self.signer_extra_args();
        let ps_dir = apktool_dir.replace('\'', "''");
        let ps_stem = safe_stem.replace('\'', "''");
        let ps = format!(
            "if (-not (Get-Command java -ErrorAction SilentlyContinue)) {{ throw 'Java (JDK/JRE) not found on PATH. Install Java 11+ first.' }}; \
             $apktool = Get-ChildItem 'dedex_tools\\apktool' -Recurse -Filter '*.jar' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName; \
             if (-not $apktool) {{ throw 'Apktool not installed. Download it from Plugins -> Marketplace.' }}; \
             New-Item -ItemType Directory -Force -Path 'dedex_out\\rebuilt','dedex_out\\signed' | Out-Null; \
             $unsigned = 'dedex_out\\rebuilt\\{ps_stem}-unsigned.apk'; \
             & java -jar $apktool b '{ps_dir}' -o $unsigned; \
             if ($LASTEXITCODE -ne 0) {{ throw ('Apktool rebuild failed with exit code ' + $LASTEXITCODE) }}; \
             $signer = Get-ChildItem 'dedex_tools\\uber-apk-signer' -Recurse -Filter '*.jar' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName; \
             if ($signer) {{ & java -jar $signer -a $unsigned -o 'dedex_out\\signed'{extra} }} else {{ Write-Output ('Rebuilt unsigned APK (install Uber APK Signer to auto-sign): ' + $unsigned) }}"
        );
        self.spawn_bg_command(
            "Rebuild & Sign APK (Apktool + Uber Signer)",
            "powershell",
            vec!["-NoProfile".into(), "-Command".into(), ps],
            180,
        );
    }

    fn install_signed_apk(&mut self) {
        let adb = if self.adb_path.trim().is_empty() {
            "adb".to_string()
        } else {
            self.adb_path.trim().to_string()
        };
        let p = self.path_input.trim().trim_matches('"').to_string();
        let stem = Path::new(&p)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("");
        let safe_stem = if stem.is_empty() {
            String::new()
        } else {
            sanitize_c_identifier(stem).replace('\'', "''")
        };
        let ps_adb = adb.replace('\'', "''");
        let ps = format!(
            "$apk = if ('{safe_stem}' -ne '') {{ Get-ChildItem 'dedex_out\\signed' -Filter '{safe_stem}*.apk' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName }}; \
             if (-not $apk) {{ $apk = Get-ChildItem 'dedex_out\\signed' -Filter '*.apk' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName }}; \
             if (-not $apk) {{ throw 'No signed APK found in dedex_out\\signed\\.' }}; \
             Write-Output ('Installing ' + $apk); \
             & '{ps_adb}' install -r $apk"
        );
        self.spawn_bg_command(
            "Install Signed APK (ADB)",
            "powershell",
            vec!["-NoProfile".into(), "-Command".into(), ps],
            120,
        );
    }

    fn spawn_bg_command(
        &mut self,
        title: &str,
        program: &str,
        args: Vec<String>,
        timeout_secs: u64,
    ) {
        self.bg_pending += 1;
        self.active_bg_title = title.to_string();
        self.status_msg = format!("Running {title}...");
        spawn_shell_task(
            self.bg_tx.clone(),
            title.to_string(),
            program.to_string(),
            args,
            timeout_secs,
        );
    }

    fn run_adb_devices(&mut self) {
        self.spawn_bg_command(
            "ADB Devices",
            &self.adb_path.clone(),
            vec!["devices".into(), "-l".into()],
            10,
        );
    }

    fn run_adb_install(&mut self) {
        let target = self.path_input.trim().trim_matches('"').to_string();
        if target.is_empty() {
            self.status_msg = "Open an .apk first before installing via ADB.".to_string();
            return;
        }
        self.spawn_bg_command(
            &format!("ADB Install {target}"),
            &self.adb_path.clone(),
            vec!["install".into(), "-r".into(), target],
            60,
        );
    }

    fn run_adb_logcat(&mut self) {
        self.spawn_bg_command(
            "ADB Logcat (last 80 lines)",
            &self.adb_path.clone(),
            vec!["logcat".into(), "-d".into(), "-t".into(), "80".into()],
            10,
        );
    }

    fn run_adb_jdwp_list(&mut self) {
        self.spawn_bg_command(
            "ADB JDWP Debuggable PIDs",
            &self.adb_path.clone(),
            vec!["jdwp".into()],
            5,
        );
    }

    fn run_adb_jdwp_forward(&mut self) {
        let pid = self.adb_jdwp_pid.trim().to_string();
        if pid.is_empty() {
            self.status_msg = "Enter a JDWP PID first (run 'adb jdwp' to list).".to_string();
            return;
        }
        let port = self.adb_jdwp_port.trim();
        let port = if port.is_empty() { "8700" } else { port };
        self.spawn_bg_command(
            &format!("ADB Forward tcp:{port} -> jdwp:{pid}"),
            &self.adb_path.clone(),
            vec![
                "forward".into(),
                format!("tcp:{port}"),
                format!("jdwp:{pid}"),
            ],
            5,
        );
    }

    fn run_adb_launch_debug(&mut self) {
        let Some(mf) = &self.manifest else {
            self.status_msg = "Open an APK with AndroidManifest.xml first.".to_string();
            return;
        };
        let pkg = mf.package_name.clone();
        let act = mf
            .activities
            .first()
            .cloned()
            .unwrap_or_else(|| format!("{pkg}.MainActivity"));
        let component = if act.starts_with('.') {
            format!("{pkg}/{pkg}{act}")
        } else if act.contains('/') {
            act
        } else {
            format!("{pkg}/{act}")
        };
        self.spawn_bg_command(
            &format!("ADB Launch Debug (-D) {component}"),
            &self.adb_path.clone(),
            vec![
                "shell".into(),
                "am".into(),
                "start".into(),
                "-D".into(),
                "-n".into(),
                component,
            ],
            15,
        );
    }

    fn active_project_dir(&self) -> String {
        let p = self.path_input.trim().trim_matches('"');
        let stem = Path::new(p)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("app");
        let safe_stem = sanitize_c_identifier(stem);
        let decomp_dir = format!("dedex_out\\{safe_stem}");
        let proj_dir = format!("dedex_out\\{safe_stem}_project");
        if Path::new(&decomp_dir).join("app").is_dir() {
            decomp_dir
        } else if Path::new(&proj_dir).is_dir() {
            proj_dir
        } else {
            "dedex_export_gradle".to_string()
        }
    }

    fn run_gradle_build(&mut self) {
        let proj_dir = self.active_project_dir();
        if !Path::new(&proj_dir).exists() {
            self.status_msg =
                "No Gradle project found. Run 'Decompile All' or 'Export Gradle/Maven Project' first."
                    .to_string();
            return;
        }
        let extra = self.signer_extra_args();
        let ps_dir = proj_dir.replace('\'', "''");
        let ps = format!(
            "Set-Location '{ps_dir}'; \
             if (Test-Path '.\\gradlew.bat') {{ & .\\gradlew.bat assembleDebug }} else {{ & gradle assembleDebug }}; \
             if ($LASTEXITCODE -ne 0) {{ throw ('Gradle build failed with exit code ' + $LASTEXITCODE) }}; \
             $apk = Get-ChildItem 'app\\build\\outputs\\apk' -Recurse -Filter '*.apk' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName; \
             if ($apk) {{ \
                 $signer = Get-ChildItem '..\\dedex_tools\\uber-apk-signer', 'dedex_tools\\uber-apk-signer' -Recurse -Filter '*.jar' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName; \
                 if ($signer) {{ New-Item -ItemType Directory -Force -Path '..\\signed','dedex_out\\signed' | Out-Null; & java -jar $signer -a $apk -o '..\\signed'{extra} }} \
                 else {{ Write-Output ('Built APK: ' + $apk) }} \
             }}"
        );
        self.spawn_bg_command(
            &format!("Gradle Build & Sign ({proj_dir})"),
            "powershell",
            vec!["-NoProfile".into(), "-Command".into(), ps],
            180,
        );
    }

    fn run_maven_build(&mut self) {
        let proj_dir = self.active_project_dir();
        if !Path::new(&proj_dir).join("pom.xml").exists() {
            self.status_msg =
                "No pom.xml found. Run 'Decompile All' or 'Export Gradle/Maven Project' first."
                    .to_string();
            return;
        }
        let ps_dir = proj_dir.replace('\'', "''");
        let ps = format!(
            "Set-Location '{ps_dir}'; \
             if (-not (Get-Command mvn -ErrorAction SilentlyContinue)) {{ throw 'Maven (mvn) not found on PATH.' }}; \
             & mvn package -DskipTests"
        );
        self.spawn_bg_command(
            &format!("Maven Build ({proj_dir})"),
            "powershell",
            vec!["-NoProfile".into(), "-Command".into(), ps],
            180,
        );
    }

    fn one_click_import_and_rebuild(&mut self) {
        // 1. Flush all open edited tabs to disk
        let proj_dir = self.active_project_dir();
        let java_root = Path::new(&proj_dir).join("app/src/main/java");
        for tab in &self.open_tabs {
            match &tab.content {
                EditorTabContent::DalvikClass {
                    decompiled,
                    recompilable_java,
                    ..
                } if java_root.is_dir() => {
                    let rel = decompiled.java_name.replace('.', "/").replace('$', "_");
                    let dest = java_root.join(format!("{rel}.java"));
                    if let Some(parent) = dest.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::write(&dest, recompilable_java);
                }
                EditorTabContent::NativeOrFile {
                    archive_path,
                    code,
                    is_native_so: false,
                } if archive_path.starts_with("dedex_out") && Path::new(archive_path).is_file() => {
                    let _ = std::fs::write(archive_path, code);
                }
                _ => {}
            }
        }

        // 2. Ensure project exists (export Gradle + Maven if needed)
        if !Path::new(&proj_dir).exists() && !self.loaded_dex_buffers.is_empty() {
            let _ = export_gradle_project(
                Path::new("dedex_export_gradle"),
                self.manifest.as_ref(),
                &self.loaded_dex_buffers,
                &self.loaded_so_buffers,
                &self.jni_xrefs,
                &self.current_budget(),
            );
        }
        let proj_dir = self.active_project_dir();
        let proj_path = Path::new(&proj_dir);
        let java_dir = proj_path.join("app/src/main/java");
        let libs_dir = proj_path.join("app/libs");
        if java_dir.is_dir() {
            // 3. Re-verify all library imports & classpath, regenerate build.gradle, pom.xml & classpath_report.json
            let cp = verify_decompiled_classpath(&java_dir, &libs_dir, &self.loaded_dex_buffers);
            let pkg_id = self
                .manifest
                .as_ref()
                .map(|m| m.package_name.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("com.dedex.exported");
            let min_sdk = self.manifest.as_ref().and_then(|m| m.min_sdk).unwrap_or(24);
            let target_sdk = self
                .manifest
                .as_ref()
                .and_then(|m| m.target_sdk)
                .unwrap_or(35);
            let has_cmake = proj_path.join("app/src/main/cpp/CMakeLists.txt").exists();
            if let Err(e) = std::fs::write(
                proj_path.join("app/build.gradle"),
                build_app_gradle_file(pkg_id, min_sdk, target_sdk, usize::from(has_cmake), &cp),
            )
            .and_then(|_| {
                std::fs::write(proj_path.join("pom.xml"), build_maven_pom_file(pkg_id, &cp))
            }) {
                self.status_msg = format!("Failed to write build files: {e}");
                return;
            }
            let cp_json = serde_json::to_string_pretty(&cp).unwrap_or_else(|_| "{}".to_string());
            let _ = std::fs::write(proj_path.join("classpath_report.json"), cp_json);
            self.status_msg = format!(
                "Verified {} libs ({} missing imports); starting rebuild...",
                cp.resolved_via_gradle.len(),
                cp.missing_imports.len()
            );
        }

        // 4. Rebuild & sign (Apktool if decoded, otherwise Gradle, otherwise Maven)
        let p = self.path_input.trim().trim_matches('"');
        let stem = Path::new(p)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("app");
        let safe_stem = sanitize_c_identifier(stem);
        let apktool_dir = format!("dedex_out\\{safe_stem}_apktool");
        if Path::new(&apktool_dir).is_dir() {
            self.rebuild_and_sign_apktool();
        } else if proj_path.join("app/build.gradle").exists()
            && (proj_path.join("gradlew.bat").exists()
                || std::process::Command::new("gradle")
                    .arg("--version")
                    .output()
                    .is_ok())
        {
            self.run_gradle_build();
        } else if proj_path.join("pom.xml").exists() {
            self.run_maven_build();
        } else {
            self.status_msg =
                "Open an APK/DEX and run 'Decompile All' first before rebuilding.".to_string();
        }
    }

    fn handle_marketplace_action(&mut self, action: MarketplaceAction) {
        match action {
            MarketplaceAction::OpenUrl(url) => {
                #[cfg(windows)]
                self.spawn_bg_command(
                    &format!("Open {url}"),
                    "cmd",
                    vec!["/C".into(), "start".into(), String::new(), url],
                    10,
                );
                #[cfg(not(windows))]
                self.spawn_bg_command("Open URL", "xdg-open", vec![url], 10);
            }
            MarketplaceAction::Download(tool) => {
                self.download_marketplace_tool(tool);
            }
            MarketplaceAction::Delete(tool) => {
                self.delete_marketplace_tool(tool);
            }
        }
    }

    fn delete_marketplace_tool(&mut self, tool: MarketplaceTool) {
        let tool_dir = Path::new("dedex_tools").join(tool.id);
        match std::fs::remove_dir_all(&tool_dir) {
            Ok(()) => {
                self.tool_downloads.remove(tool.id);
                if self.active_decompiler == tool.name {
                    self.active_decompiler = "DeDex".to_string();
                }
                if tool.id == "adb" && self.adb_path.contains("dedex_tools") {
                    self.adb_path = "adb".to_string();
                }
                self.status_msg = format!("Deleted {} ({})", tool.name, tool_dir.display());
            }
            Err(e) => {
                self.status_msg = format!("Failed to delete {}: {e}", tool.name);
            }
        }
    }

    fn download_marketplace_tool(&mut self, tool: MarketplaceTool) {
        let dest_dir = format!("dedex_tools\\{}", tool.id);
        let timeout_secs = 180;
        self.tool_downloads.insert(
            tool.id.to_string(),
            ToolDownloadState {
                progress: 0.02,
                status: format!("Starting {} download...", tool.name),
                active: true,
                failed: false,
            },
        );
        self.status_msg = format!("Downloading {}...", tool.name);

        let dl_fn = "\
function Download-WithProgress($url, $outPath, $maxPct) { \
  $req = [System.Net.HttpWebRequest]::Create($url); \
  $req.UserAgent = 'DeDex-IDE'; \
  $resp = $req.GetResponse(); \
  $total = $resp.ContentLength; \
  $inStream = $resp.GetResponseStream(); \
  $outStream = [System.IO.File]::Create($outPath); \
  $buf = New-Object byte[] 65536; \
  $readTotal = 0; $lastPct = -1; \
  while (($n = $inStream.Read($buf, 0, $buf.Length)) -gt 0) { \
    $outStream.Write($buf, 0, $n); \
    $readTotal += $n; \
    if ($total -gt 0) { \
      $p = [int](5 + ($readTotal / $total) * ($maxPct - 5)); \
      if ($p -ne $lastPct) { $lastPct = $p; Write-Output ('DEDEX_PROGRESS:' + $p + '|Downloading... ' + [int](($readTotal * 100) / $total) + '%') } \
    } else { \
      $mb = [math]::Round($readTotal / 1MB, 1); \
      $p = [math]::Min($maxPct, 10 + [int]($mb * 2)); \
      if ($p -ne $lastPct) { $lastPct = $p; Write-Output ('DEDEX_PROGRESS:' + $p + '|Downloading... ' + $mb + ' MB') } \
    } \
  }; \
  $outStream.Close(); $inStream.Close(); $resp.Close(); \
};";

        let script = if let Some(zip_url) = tool.direct_zip_url {
            let dl_max = 80;
            format!(
                "$ErrorActionPreference='Stop'; \
                 [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
                 {dl_fn} \
                 New-Item -ItemType Directory -Force -Path '{dest_dir}' | Out-Null; \
                 $outZip = Join-Path '{dest_dir}' '{id}.zip'; \
                 if (-not (Test-Path $outZip)) {{ Download-WithProgress '{zip_url}' $outZip {dl_max} }}; \
                 Write-Output 'DEDEX_PROGRESS:82|Extracting archive...'; \
                 tar -xf $outZip -C '{dest_dir}'; \
                 Remove-Item $outZip -Force -ErrorAction SilentlyContinue; \
                 Write-Output 'DEDEX_PROGRESS:100|Completed'; \
                 Write-Output 'Installed {name} into {dest_dir}'",
                id = tool.id,
                name = tool.name,
            )
        } else if let Some(repo) = tool.github_repo {
            let ext = tool.asset_ext;
            let dl_max = if ext == ".zip" { 80 } else { 95 };
            let expand = if ext == ".zip" {
                format!(
                    "Write-Output 'DEDEX_PROGRESS:85|Extracting archive...'; \
                     tar -xf $outFile -C '{dest_dir}'; \
                     Remove-Item $outFile -Force -ErrorAction SilentlyContinue;"
                )
            } else {
                String::new()
            };
            format!(
                "$ErrorActionPreference='Stop'; \
                 [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
                 {dl_fn} \
                 New-Item -ItemType Directory -Force -Path '{dest_dir}' | Out-Null; \
                 Write-Output 'DEDEX_PROGRESS:5|Querying latest GitHub release...'; \
                 $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/{repo}/releases/latest' -Headers @{{ 'User-Agent' = 'DeDex-IDE' }}; \
                 $asset = $rel.assets | Where-Object {{ $_.name -like '*{ext}' }} | Select-Object -First 1; \
                 if (-not $asset) {{ throw 'No matching {ext} release asset found for {repo}' }}; \
                 $outFile = Join-Path '{dest_dir}' $asset.name; \
                 Download-WithProgress $asset.browser_download_url $outFile {dl_max}; \
                 {expand} \
                 Write-Output 'DEDEX_PROGRESS:100|Completed'; \
                 Write-Output ('Installed ' + $asset.name + ' into {dest_dir}')",
            )
        } else {
            return;
        };

        spawn_progress_task(
            self.prog_tx.clone(),
            tool.id.to_string(),
            format!("Download {}", tool.name),
            script,
            timeout_secs,
        );
    }

    fn export_current_java(&mut self) {
        let Some(tab) = self.active_tab().cloned() else {
            self.status_msg = "Nothing to export — select a class or file first.".to_string();
            return;
        };
        let out_dir = Path::new("dedex_out");
        let _ = std::fs::create_dir_all(out_dir);
        match &tab.content {
            EditorTabContent::DalvikClass {
                decompiled,
                recompilable_java,
                ..
            } => {
                let simple = decompiled
                    .java_name
                    .rsplit('.')
                    .next()
                    .unwrap_or(&decompiled.java_name)
                    .replace('$', "_");
                let out_file = out_dir.join(format!("{simple}.java"));
                let mut saved_paths = Vec::new();
                if std::fs::write(&out_file, recompilable_java).is_ok() {
                    saved_paths.push(out_file.display().to_string());
                }
                let proj_dir = self.active_project_dir();
                let java_root = Path::new(&proj_dir).join("app/src/main/java");
                if java_root.is_dir() {
                    let rel = decompiled.java_name.replace('.', "/").replace('$', "_");
                    let proj_file = java_root.join(format!("{rel}.java"));
                    if let Some(parent) = proj_file.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    if std::fs::write(&proj_file, recompilable_java).is_ok() {
                        saved_paths.push(proj_file.display().to_string());
                    }
                }
                if saved_paths.is_empty() {
                    self.status_msg = format!("Export error writing {}", out_file.display());
                } else {
                    self.status_msg = format!("Saved edited Java to {}", saved_paths.join(" & "));
                }
            }
            EditorTabContent::NativeOrFile {
                archive_path,
                code,
                is_native_so,
            } => {
                if !*is_native_so
                    && archive_path.starts_with("dedex_out")
                    && Path::new(archive_path).is_file()
                {
                    match std::fs::write(archive_path, code) {
                        Ok(()) => self.status_msg = format!("Saved edits to {archive_path}"),
                        Err(e) => self.status_msg = format!("Save error ({archive_path}): {e}"),
                    }
                    return;
                }
                let clean_name: String = tab
                    .short_name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                let out_file = if *is_native_so {
                    let stem = sanitize_c_identifier(&tab.short_name);
                    out_dir.join(format!("{stem}.c"))
                } else if clean_name.contains('.') && !clean_name.starts_with('.') {
                    out_dir.join(&clean_name)
                } else {
                    let stem = sanitize_c_identifier(&tab.short_name);
                    out_dir.join(format!("{stem}.txt"))
                };
                match std::fs::write(&out_file, code) {
                    Ok(()) => self.status_msg = format!("Exported {}", out_file.display()),
                    Err(e) => self.status_msg = format!("Export error: {e}"),
                }
            }
        }
    }

    fn export_project_json(&mut self) {
        let project = DedexProject {
            version: env!("CARGO_PKG_VERSION").to_string(),
            source_package: self.path_input.clone(),
            manifest: self.manifest.clone(),
            signatures: self.signatures.clone(),
            hybrid: self.hybrid.clone(),
            classes: self.classes.clone(),
            jni_xrefs: self.jni_xrefs.clone(),
            security_findings: self.findings.clone(),
        };
        let out_path = Path::new("dedex_out").join("project.dedex.json");
        match export_dedex_project(&out_path, &project) {
            Ok(()) => self.status_msg = format!("Exported DeDex project to {}", out_path.display()),
            Err(e) => self.status_msg = format!("Export project error: {e}"),
        }
    }

    fn import_project_from_input(&mut self) {
        let target = if self.path_input.trim().is_empty() {
            "dedex_out/project.dedex.json".to_string()
        } else {
            self.path_input.trim().trim_matches('"').to_string()
        };
        match import_dedex_project(Path::new(&target)) {
            Ok(proj) => {
                let has_source =
                    !proj.source_package.is_empty() && Path::new(&proj.source_package).exists();
                self.path_input = proj.source_package;
                if has_source {
                    self.open_target();
                    self.status_msg =
                        format!("Imported DeDex project; loading '{}'...", self.path_input);
                } else {
                    self.manifest = proj.manifest;
                    self.signatures = proj.signatures;
                    self.hybrid = proj.hybrid;
                    self.classes = proj.classes;
                    self.jni_xrefs = proj.jni_xrefs;
                    self.findings = proj.security_findings;
                    self.symbol_index = SymbolIndex::new();
                    for cls in &self.classes {
                        self.symbol_index.insert(IndexedItem {
                            kind: "class",
                            text: cls.clone(),
                            source: "imported_project".to_string(),
                            offset: None,
                        });
                    }
                    self.status_msg = format!(
                        "Imported DeDex project ({} classes; source APK not found on disk)",
                        self.classes.len()
                    );
                }
            }
            Err(e) => self.status_msg = format!("Import project error ({target}): {e}"),
        }
    }

    fn import_proguard_from_input(&mut self) {
        let target = if self.path_input.trim().is_empty() {
            "mapping.txt".to_string()
        } else {
            self.path_input.trim().trim_matches('"').to_string()
        };
        match std::fs::read_to_string(Path::new(&target)) {
            Ok(raw) => {
                let map = ProguardMapping::parse(&raw);
                let count = map.classes.len();
                self.proguard_map = Some(map);
                self.status_msg = format!("Loaded ProGuard/R8 mapping ({count} class mappings)");
            }
            Err(e) => self.status_msg = format!("Import mapping.txt error ({target}): {e}"),
        }
    }

    fn export_android_studio_gradle(&mut self) {
        if self.loaded_dex_buffers.is_empty() && self.loaded_so_buffers.is_empty() {
            self.status_msg =
                "Open an APK/DEX/.so first before exporting Gradle project.".to_string();
            return;
        }
        let budget = self.current_budget();
        let out_dir = Path::new("dedex_export_gradle");
        match export_gradle_project(
            out_dir,
            self.manifest.as_ref(),
            &self.loaded_dex_buffers,
            &self.loaded_so_buffers,
            &self.jni_xrefs,
            &budget,
        ) {
            Ok(cnt) => {
                self.status_msg = format!(
                    "Exported Android Studio / Gradle project ({cnt} classes) to {}",
                    out_dir.display()
                );
            }
            Err(e) => self.status_msg = format!("Gradle export error: {e}"),
        }
    }

    fn run_billing_audit_now(&mut self) {
        if self.loaded_dex_buffers.is_empty() && self.manifest.is_none() {
            self.status_msg = "Open an APK or DEX first to run Billing & License Audit.".into();
            return;
        }
        let budget = self.current_budget();
        let dex_buffers = Arc::clone(&self.loaded_dex_buffers);
        let manifest = self.manifest.clone();
        let billing_tx = self.billing_tx.clone();
        self.status_progress = Some((0.35, "Running Billing & Entitlement Audit...".to_string()));
        std::thread::spawn(move || {
            let parsed_dex: Vec<DexFile<'_>> = dex_buffers
                .iter()
                .filter_map(|b| DexFile::parse(b).ok())
                .collect();
            let dex_refs: Vec<&DexFile<'_>> = parsed_dex.iter().collect();
            let report = analyze_billing_and_entitlements(manifest.as_ref(), &dex_refs, &budget);
            let _ = billing_tx.send(report);
        });
    }

    fn export_security_report(&mut self) {
        let out_dir = Path::new("dedex_out");
        let _ = std::fs::create_dir_all(out_dir);
        let out_file = out_dir.join("security_audit.json");
        let json =
            serde_json::to_string_pretty(&self.findings).unwrap_or_else(|_| "[]".to_string());
        match std::fs::write(&out_file, json) {
            Ok(()) => {
                self.status_msg = format!("Exported security report to {}", out_file.display())
            }
            Err(e) => self.status_msg = format!("Security export error: {e}"),
        }
    }

    fn render_console_contents(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let mut close_idx = None;
            for (idx, tab) in self.console.tabs.iter().enumerate() {
                let selected = !self.bottom_inspector_active && self.console.active_tab == idx;
                if ui.selectable_label(selected, &tab.title).clicked() {
                    self.console.active_tab = idx;
                    self.bottom_inspector_active = false;
                }
                if ui.small_button("×").clicked() {
                    close_idx = Some(idx);
                }
            }
            if let Some(i) = close_idx {
                self.console.close_tab(i);
            }
            ui.separator();
            ui.menu_button("+ ▾", |ui| {
                if ui.button("🦀 DeDex CLI").clicked() {
                    self.console.add_tab(TerminalKind::DedexCli);
                    self.bottom_inspector_active = false;
                    ui.close_menu();
                }
                if ui.button("⬛ Command Prompt (CMD)").clicked() {
                    self.console.add_tab(TerminalKind::Cmd);
                    self.bottom_inspector_active = false;
                    ui.close_menu();
                }
                if ui.button("🔷 PowerShell").clicked() {
                    self.console.add_tab(TerminalKind::PowerShell);
                    self.bottom_inspector_active = false;
                    ui.close_menu();
                }
                if ui.button("📱 ADB").clicked() {
                    self.console.add_tab(TerminalKind::AdbShell);
                    self.bottom_inspector_active = false;
                    ui.close_menu();
                }
            });
            ui.separator();
            for (rt, label) in [
                (RightTab::SmaliAndCfg, "Smali / CFG"),
                (RightTab::JniXrefs, "JNI Xrefs"),
                (RightTab::ManifestAndHybrid, "Manifest"),
                (RightTab::SecurityAudit, "Security"),
                (RightTab::Reverification, "Reverify"),
                (RightTab::Debug, "🐞 Debug"),
            ] {
                let active = self.bottom_inspector_active && self.right_tab == rt;
                if ui.selectable_label(active, label).clicked() {
                    self.right_tab = rt;
                    self.bottom_inspector_active = true;
                }
            }

            // Window controls: [ 🗕 ] [ 🗖 ] [ ✖ ]
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("✖").on_hover_text("Close").clicked() {
                    self.console.visible = false;
                    self.console.maximized = false;
                }
                let max_icon = if self.console.maximized {
                    "🗗"
                } else {
                    "🗖"
                };
                if ui
                    .small_button(max_icon)
                    .on_hover_text("Maximize / Restore")
                    .clicked()
                {
                    self.console.maximized = !self.console.maximized;
                    if self.console.maximized {
                        self.left_maximized = false;
                        self.right_maximized = false;
                        self.center_maximized = false;
                    }
                }
                if ui.small_button("🗕").on_hover_text("Minimize").clicked() {
                    self.console.minimized = true;
                    self.console.maximized = false;
                }
            });
        });

        ui.separator();
        if self.bottom_inspector_active {
            self.render_inspector_body(ui);
            return;
        }
        let mut run_cmd = false;
        if let Some(tab) = self.console.tabs.get_mut(self.console.active_tab) {
            let avail = ui.available_height() - 26.0;
            egui::ScrollArea::vertical()
                .max_height(avail.max(60.0))
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    ui.monospace(&tab.output);
                });
            ui.horizontal(|ui| {
                ui.monospace(tab.prompt_text());
                let inp = ui.add(
                    egui::TextEdit::singleline(&mut tab.input)
                        .frame(false)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(ui.available_width())
                        .hint_text("Type command and press Enter..."),
                );
                if inp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    run_cmd = true;
                    inp.request_focus();
                }
            });
        }
        if run_cmd {
            self.console.run_active_command(&self.adb_path);
        }
    }

    fn render_left_explorer_contents(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.strong("Explorer");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("✖").on_hover_text("Close").clicked() {
                    self.show_left_panel = false;
                    self.left_maximized = false;
                }
                let max_lbl = if self.left_maximized { "🗗" } else { "🗖" };
                if ui
                    .small_button(max_lbl)
                    .on_hover_text("Maximize / Restore")
                    .clicked()
                {
                    self.left_maximized = !self.left_maximized;
                    if self.left_maximized {
                        self.right_maximized = false;
                        self.console.maximized = false;
                        self.center_maximized = false;
                    }
                }
                if ui.small_button("🗕").on_hover_text("Minimize").clicked() {
                    self.left_minimized = true;
                    self.left_maximized = false;
                }
                if !self.loaded_dex_buffers.is_empty() || !self.loaded_so_buffers.is_empty() {
                    ui.menu_button("⚙", |ui| {
                        if ui
                            .button("⚙ Decompile All")
                            .on_hover_text("Decompile entire loaded APK/DEX/.so into dedex_out/")
                            .clicked()
                        {
                            ui.close_menu();
                            self.decompile_whole_loaded_package();
                        }
                    });
                }
            });
        });
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.left_tab, LeftTab::ProjectExplorer, "📁 Project");
            ui.selectable_value(
                &mut self.left_tab,
                LeftTab::Classes,
                format!("🌳 Classes ({})", self.classes.len()),
            );
        });
        ui.separator();

        let mut open_picker = false;
        let mut clicked_archive: Option<String> = None;
        match self.left_tab {
            LeftTab::ProjectExplorer => {
                if !self.archive_files.is_empty() {
                    ui.horizontal(|ui| {
                        ui.strong(format!("Files ({})", self.archive_files.len()));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .small_button("⊟ Collapse")
                                .on_hover_text("Collapse all folders")
                                .clicked()
                            {
                                self.tree_default_open = false;
                                self.tree_epoch = self.tree_epoch.wrapping_add(1);
                            }
                            if ui
                                .small_button("⊞ Expand")
                                .on_hover_text("Expand all folders")
                                .clicked()
                            {
                                self.tree_default_open = true;
                                self.tree_epoch = self.tree_epoch.wrapping_add(1);
                            }
                        });
                    });
                    ui.separator();
                }
                let active_desc = self.active_tab().map(|t| t.descriptor.clone());
                let pkg_label = Path::new(self.path_input.trim())
                    .file_name()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("package");
                egui::ScrollArea::both().show(ui, |ui| {
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                    if self.archive_files.is_empty() {
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                        ui.label("No package loaded.");
                        ui.add_space(6.0);
                        if ui.button("📂 Open APK / AAB / DEX...").clicked() {
                            open_picker = true;
                        }
                        ui.add_space(4.0);
                        ui.small(
                            "Or drag & drop an .apk, .aab, .dex, or .so file onto this window.",
                        );
                    } else {
                        egui::Frame::none()
                            .fill(egui::Color32::from_rgb(32, 74, 36))
                            .inner_margin(egui::Margin::symmetric(6.0, 3.0))
                            .rounding(3.0)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.colored_label(egui::Color32::from_rgb(130, 225, 130), "📁");
                                    ui.colored_label(
                                        egui::Color32::WHITE,
                                        egui::RichText::new(format!("Project ({pkg_label})"))
                                            .strong(),
                                    );
                                });
                            });
                        ui.add_space(2.0);
                        render_file_tree_node(
                            ui,
                            &self.project_tree,
                            "root",
                            self.tree_epoch,
                            self.tree_default_open,
                            active_desc.as_deref(),
                            &self.dex_method_counts,
                            &mut clicked_archive,
                        );
                    }
                });
            }
            LeftTab::Classes => {
                let mut clicked = None;
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if self.classes.is_empty() {
                        ui.label("No classes loaded.");
                        ui.add_space(6.0);
                        if ui.button("📂 Open APK / AAB / DEX...").clicked() {
                            open_picker = true;
                        }
                    } else if self.search_query.trim().is_empty() {
                        egui::Frame::none()
                            .fill(egui::Color32::from_rgb(32, 74, 36))
                            .inner_margin(egui::Margin::symmetric(6.0, 3.0))
                            .rounding(3.0)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.colored_label(egui::Color32::from_rgb(130, 225, 130), "🌳");
                                    ui.colored_label(
                                        egui::Color32::WHITE,
                                        egui::RichText::new(format!(
                                            "Classes ({})",
                                            self.classes.len()
                                        ))
                                        .strong(),
                                    );
                                });
                            });
                        ui.add_space(2.0);
                        let mut pkg_map: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
                        for cls in self.classes.iter().take(1000) {
                            let java_fqn = cls
                                .trim_start_matches('L')
                                .trim_end_matches(';')
                                .replace('/', ".");
                            let (pkg, simple) = java_fqn
                                .rsplit_once('.')
                                .map(|(p, s)| (p.to_string(), s.to_string()))
                                .unwrap_or_else(|| ("(default)".to_string(), java_fqn));
                            pkg_map.entry(pkg).or_default().push((simple, cls.clone()));
                        }
                        for (pkg, items) in pkg_map {
                            egui::CollapsingHeader::new(
                                egui::RichText::new(format!("📁 {pkg} ({})", items.len()))
                                    .color(egui::Color32::from_rgb(235, 195, 95)),
                            )
                            .id_salt(("cls_pkg", &pkg))
                            .default_open(false)
                            .show(ui, |ui| {
                                for (simple, desc) in items {
                                    let selected =
                                        self.selected_class.as_deref() == Some(desc.as_str());
                                    if ui
                                        .selectable_label(selected, format!("☕ {simple}"))
                                        .on_hover_text(&desc)
                                        .clicked()
                                    {
                                        clicked = Some(desc);
                                    }
                                }
                            });
                        }
                    } else {
                        for hit in self.symbol_index.fuzzy_search(&self.search_query, 200) {
                            if hit.kind == "class" {
                                let selected =
                                    self.selected_class.as_deref() == Some(hit.text.as_str());
                                if ui.selectable_label(selected, &hit.text).clicked() {
                                    clicked = Some(hit.text.clone());
                                }
                            } else {
                                let preview = if hit.text.chars().count() > 72 {
                                    format!("[str] \"{}...\"", truncate_chars(&hit.text, 72))
                                } else {
                                    format!("[str] \"{}\"", hit.text)
                                };
                                if ui
                                    .small_button(&preview)
                                    .on_hover_text("Click to copy string")
                                    .clicked()
                                {
                                    ui.ctx().copy_text(hit.text.clone());
                                    self.status_msg = format!("Copied string from {}", hit.source);
                                }
                            }
                        }
                    }
                });
                if let Some(c) = clicked {
                    self.select_class(&c);
                }
            }
        }
        if let Some(arc) = clicked_archive {
            self.open_archive_file(&arc);
        }
        if open_picker {
            if let Some(picked) = pick_android_file_windows() {
                self.path_input = picked;
                self.open_target();
            }
        }
    }

    fn render_outline_contents(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.strong("Outline");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("✖").on_hover_text("Close").clicked() {
                    self.show_right_panel = false;
                    self.right_maximized = false;
                }
                let max_lbl = if self.right_maximized { "🗗" } else { "🗖" };
                if ui
                    .small_button(max_lbl)
                    .on_hover_text("Maximize / Restore")
                    .clicked()
                {
                    self.right_maximized = !self.right_maximized;
                    if self.right_maximized {
                        self.left_maximized = false;
                        self.console.maximized = false;
                        self.center_maximized = false;
                    }
                }
                if ui.small_button("🗕").on_hover_text("Minimize").clicked() {
                    self.right_minimized = true;
                    self.right_maximized = false;
                }
            });
        });
        ui.separator();

        if self.show_welcome_page {
            ui.small("Open a Dalvik class or file to view its Eclipse-style Outline.");
            return;
        }

        let mut gen_frida: Option<(String, String, Vec<String>, String)> = None;
        let mut find_usages: Option<String> = None;
        let mut apply_rename = false;

        if let Some(tab) = self.open_tabs.get_mut(self.active_center_tab) {
            match &mut tab.content {
                EditorTabContent::DalvikClass {
                    decompiled,
                    selected_method_idx,
                    show_full_file,
                    ..
                } => {
                    ui.horizontal(|ui| {
                        ui.selectable_value(show_full_file, false, "Method View");
                        ui.selectable_value(show_full_file, true, "Full Class (.java)");
                    });
                    ui.horizontal_wrapped(|ui| {
                        if let Some(m) = decompiled.methods.get(*selected_method_idx) {
                            if ui
                                .small_button("🪝 Frida Hook")
                                .on_hover_text("Generate an overload-safe Frida Java.perform hook")
                                .clicked()
                            {
                                gen_frida = Some((
                                    decompiled.java_name.clone(),
                                    m.data.name.clone(),
                                    Vec::new(),
                                    "Object".to_string(),
                                ));
                            }
                            if ui
                                .small_button("🔍 Find Usages")
                                .on_hover_text("Search all DEX classes for callers & references")
                                .clicked()
                            {
                                find_usages = Some(m.data.name.clone());
                            }
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.rename_from)
                                .hint_text("oldSym")
                                .desired_width(68.0),
                        );
                        ui.label("->");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.rename_to)
                                .hint_text("newSym")
                                .desired_width(68.0),
                        );
                        if ui.small_button("Rename").clicked()
                            && !self.rename_from.trim().is_empty()
                            && !self.rename_to.trim().is_empty()
                        {
                            apply_rename = true;
                        }
                    });
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .id_salt("outline_methods_scroll")
                        .show(ui, |ui| {
                            for (idx, m) in decompiled.methods.iter().enumerate() {
                                let badge =
                                    StatusBadge::from_status(m.tier_used, m.verification_status);
                                let (b_txt, b_col) = badge.label_and_color();
                                let label = format!("{} [{}]", m.data.name, b_txt);
                                let is_sel = !*show_full_file && *selected_method_idx == idx;
                                if ui
                                    .selectable_label(
                                        is_sel,
                                        egui::RichText::new(label).color(b_col),
                                    )
                                    .clicked()
                                {
                                    *selected_method_idx = idx;
                                    *show_full_file = false;
                                }
                            }
                        });
                }
                EditorTabContent::NativeOrFile {
                    archive_path, code, ..
                } => {
                    let lang = SyntaxLanguage::from_path(archive_path);
                    ui.strong(&tab.short_name);
                    ui.small(format!("Path: {archive_path}"));
                    ui.small(format!("Language: {lang:?}"));
                    ui.small(format!("Lines: {}", code.lines().count().max(1)));
                }
            }
        } else {
            ui.small("Open a class or file to inspect its Outline.");
        }

        if let Some((cls_name, method_name, params, ret_ty)) = gen_frida {
            let script = frida::generate_frida_java_hook(&cls_name, &method_name, &params, &ret_ty);
            let title = format!("frida_{method_name}.js");
            self.open_tabs.push(OpenClassTab {
                descriptor: format!("__frida__:{cls_name}:{method_name}"),
                short_name: title.clone(),
                is_dalvik: false,
                content: EditorTabContent::NativeOrFile {
                    archive_path: title,
                    code: script,
                    is_native_so: false,
                },
            });
            self.active_center_tab = self.open_tabs.len() - 1;
            self.status_msg = format!("Generated Frida hook for {cls_name}.{method_name}");
        }
        if let Some(q) = find_usages {
            self.dex_xref_query = q.clone();
            self.dex_xref_hits = xrefs::find_dex_xrefs(&self.loaded_dex_buffers, &q, 150);
            self.right_tab = RightTab::JniXrefs;
            self.bottom_inspector_active = true;
            self.status_msg = format!(
                "Found {} DEX cross-references for '{q}'",
                self.dex_xref_hits.len()
            );
        }
        if apply_rename {
            let from = self.rename_from.trim().to_string();
            let to = self.rename_to.trim().to_string();
            let mut updated = 0usize;
            for tab in &mut self.open_tabs {
                match &mut tab.content {
                    EditorTabContent::DalvikClass {
                        recompilable_java,
                        decompiled,
                        ..
                    } => {
                        if recompilable_java.contains(&from) {
                            *recompilable_java = recompilable_java.replace(&from, &to);
                            updated += 1;
                        }
                        for m in &mut decompiled.methods {
                            if m.data.code.contains(&from) {
                                m.data.code = m.data.code.replace(&from, &to);
                            }
                        }
                    }
                    EditorTabContent::NativeOrFile { code, .. } => {
                        if code.contains(&from) {
                            *code = code.replace(&from, &to);
                            updated += 1;
                        }
                    }
                }
            }
            self.status_msg = format!("Renamed '{from}' -> '{to}' across {updated} open tab(s).");
        }
    }

    fn render_inspector_body(&mut self, ui: &mut egui::Ui) {
        let mut run_emu = false;
        egui::ScrollArea::vertical().show(ui, |ui| match self.right_tab {
            RightTab::SmaliAndCfg => {
                ui.horizontal(|ui| {
                    ui.label("Seed v0:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.emu_seed_input)
                            .desired_width(64.0),
                    );
                    if ui.button("⚡ Emulate (F6)").clicked() {
                        run_emu = true;
                    }
                });
                if let Some((mname, ret_str, steps, strings, hit_unsup)) = &self.last_emu_output {
                    ui.small(format!(
                        "Last run '{mname}': return={ret_str} | steps={steps}{}",
                        if *hit_unsup { " (partial)" } else { "" }
                    ));
                    if !strings.is_empty() {
                        ui.strong("Unfolded Strings:");
                        for s in strings {
                            ui.monospace(format!("  \"{s}\""));
                        }
                    }
                    ui.separator();
                }
                if let Some(tab) = self.active_tab() {
                    if let Some((decompiled, _, selected_method_idx)) = tab.dalvik_parts() {
                        if let Some(m) = decompiled.methods.get(selected_method_idx) {
                            let job = highlight_code(&m.data.smali, self.dark_mode);
                            ui.label(job);
                            if let Some(dot) = &m.data.dot_cfg {
                                ui.separator();
                                ui.strong("Visual Control-Flow Graph:");
                                render_visual_cfg(ui, dot, self.dark_mode);
                                ui.collapsing("CFG (.dot source)", |ui| {
                                    ui.monospace(dot);
                                });
                            }
                        }
                    } else if let EditorTabContent::NativeOrFile { archive_path, .. } =
                        &tab.content
                    {
                        ui.label(format!("Opened file: {archive_path}"));
                        ui.small("Use '⚙ Decompile' in the editor to export C99/CMake or save.");
                    }
                }
            }
            RightTab::JniXrefs => {
                let mut resolved_cnt = 0usize;
                let mut dynamic_cnt = 0usize;
                let mut unresolved_cnt = 0usize;
                for x in &self.jni_xrefs {
                    match x.binding_kind {
                        JniBindingKind::StaticExport
                        | JniBindingKind::StaticOverloadedExport => resolved_cnt += 1,
                        JniBindingKind::DynamicRegisterNatives => dynamic_cnt += 1,
                        JniBindingKind::Unresolved => unresolved_cnt += 1,
                    }
                }
                ui.horizontal_wrapped(|ui| {
                    ui.strong(format!(
                        "JNI Bindings ({}) —",
                        self.jni_xrefs.len()
                    ));
                    ui.colored_label(
                        egui::Color32::from_rgb(80, 200, 120),
                        format!("Static: {resolved_cnt}"),
                    );
                    ui.colored_label(
                        egui::Color32::from_rgb(235, 185, 65),
                        format!("Dynamic: {dynamic_cnt}"),
                    );
                    ui.colored_label(
                        egui::Color32::GRAY,
                        format!("Unresolved: {unresolved_cnt}"),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    ui.selectable_value(&mut self.jni_filter, JniFilter::All, "All");
                    ui.selectable_value(
                        &mut self.jni_filter,
                        JniFilter::Resolved,
                        format!("Static ({resolved_cnt})"),
                    );
                    ui.selectable_value(
                        &mut self.jni_filter,
                        JniFilter::Dynamic,
                        format!("Dynamic ({dynamic_cnt})"),
                    );
                    ui.selectable_value(
                        &mut self.jni_filter,
                        JniFilter::Unresolved,
                        format!("Unresolved ({unresolved_cnt})"),
                    );
                    if ui
                        .small_button("📂 Load Split APK / .so...")
                        .on_hover_text("Load an ABI split APK (e.g. split_config.arm64_v8a.apk) or .so to resolve missing JNI symbols")
                        .clicked()
                    {
                        self.load_extra_native_libraries();
                    }
                });
                if self.loaded_so_buffers.is_empty() && !self.jni_xrefs.is_empty() {
                    ui.colored_label(
                        egui::Color32::from_rgb(235, 185, 65),
                        "⚠ No .so libraries found in this APK (common for split base.apk). Load the ABI split APK or .so above to resolve.",
                    );
                }
                ui.separator();

                let mut jump_target: Option<String> = None;
                let mut native_frida_target: Option<(String, String)> = None;
                let mut shown = 0usize;
                for x in &self.jni_xrefs {
                    let matches = match self.jni_filter {
                        JniFilter::All => true,
                        JniFilter::Resolved => matches!(
                            x.binding_kind,
                            JniBindingKind::StaticExport | JniBindingKind::StaticOverloadedExport
                        ),
                        JniFilter::Dynamic => {
                            matches!(x.binding_kind, JniBindingKind::DynamicRegisterNatives)
                        }
                        JniFilter::Unresolved => {
                            matches!(x.binding_kind, JniBindingKind::Unresolved)
                        }
                    };
                    if !matches {
                        continue;
                    }
                    shown += 1;

                    let pretty_class = x
                        .java_class
                        .trim_start_matches('L')
                        .trim_end_matches(';')
                        .replace('/', ".");
                    let (badge, badge_color) = match x.binding_kind {
                        JniBindingKind::StaticExport => {
                            ("[Static]", egui::Color32::from_rgb(80, 200, 120))
                        }
                        JniBindingKind::StaticOverloadedExport => {
                            ("[Overloaded]", egui::Color32::from_rgb(80, 200, 120))
                        }
                        JniBindingKind::DynamicRegisterNatives => {
                            ("[Dynamic]", egui::Color32::from_rgb(235, 185, 65))
                        }
                        JniBindingKind::Unresolved => ("[Unresolved]", egui::Color32::GRAY),
                    };

                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(badge_color, badge);
                        if ui
                            .link(format!("{pretty_class}::{}", x.method_name))
                            .clicked()
                        {
                            jump_target = Some(x.java_class.clone());
                        }
                    });
                    if let Some(lib) = &x.matched_lib {
                        let addr_str = x
                            .matched_addr
                            .map(|a| format!(" @ 0x{a:x}"))
                            .unwrap_or_default();
                        let sym_str = x
                            .matched_symbol
                            .as_deref()
                            .map(|s| format!(" ({s})"))
                            .unwrap_or_default();
                        ui.horizontal_wrapped(|ui| {
                            ui.small(format!("Native: {lib}{addr_str}{sym_str}"));
                            if let Some(sym) = x.matched_symbol.as_deref() {
                                if ui.small_button("🪝 Frida").clicked() {
                                    native_frida_target =
                                        Some((lib.clone(), sym.to_string()));
                                }
                            }
                        });
                    }
                    ui.monospace(&x.c_signature);
                    ui.separator();
                }
                if shown == 0 {
                    ui.label("No JNI bindings match the selected filter.");
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.strong(format!("DEX Find Usages ({})", self.dex_xref_hits.len()));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.dex_xref_query)
                            .hint_text("method / field / string...")
                            .desired_width(160.0),
                    );
                    if ui.small_button("Search").clicked() {
                        self.dex_xref_hits = xrefs::find_dex_xrefs(
                            &self.loaded_dex_buffers,
                            &self.dex_xref_query,
                            150,
                        );
                    }
                });
                for hit in self.dex_xref_hits.iter().take(100) {
                    ui.horizontal_wrapped(|ui| {
                        let pretty = hit
                            .caller_class
                            .trim_start_matches('L')
                            .trim_end_matches(';')
                            .replace('/', ".");
                        if ui
                            .link(format!("{pretty}::{} @ {:#x}", hit.caller_method, hit.offset))
                            .clicked()
                        {
                            jump_target = Some(hit.caller_class.clone());
                        }
                        ui.small(&hit.detail);
                    });
                }
                if let Some((lib, sym)) = native_frida_target {
                    let script = frida::generate_frida_native_hook(&lib, &sym);
                    let title = format!("frida_{sym}.js");
                    self.open_tabs.push(OpenClassTab {
                        descriptor: format!("__frida_native__:{lib}:{sym}"),
                        short_name: title.clone(),
                        is_dalvik: false,
                        content: EditorTabContent::NativeOrFile {
                            archive_path: title,
                            code: script,
                            is_native_so: false,
                        },
                    });
                    self.active_center_tab = self.open_tabs.len() - 1;
                    self.status_msg = format!("Generated native Frida hook for {lib}!{sym}");
                }
                if let Some(cls_desc) = jump_target {
                    self.select_class(&cls_desc);
                }
            }
            RightTab::ManifestAndHybrid => {
                ui.strong("Hybrid Frameworks:");
                if let Some(fl) = &self.hybrid.flutter {
                    ui.label(format!(
                        "• Flutter (Dart snapshot {} | {} strings)",
                        fl.snapshot_hash.as_deref().unwrap_or("unknown"),
                        fl.dart_strings_sample.len()
                    ));
                }
                if let Some(hm) = &self.hybrid.hermes {
                    ui.label(format!(
                        "• React Native / Hermes (version {})",
                        hm.version
                    ));
                }
                if let Some(il) = &self.hybrid.il2cpp {
                    ui.label(format!(
                        "• Unity IL2CPP (metadata v{} | {} strings)",
                        il.version,
                        il.string_literal_count
                    ));
                }
                if !self.hybrid.xamarin_assemblies.is_empty() {
                    ui.label(format!(
                        "• Xamarin/.NET ({} assemblies)",
                        self.hybrid.xamarin_assemblies.len()
                    ));
                }
                if !self.hybrid.webview_assets.is_empty() {
                    ui.label(format!(
                        "• WebView/Cordova ({} assets)",
                        self.hybrid.webview_assets.len()
                    ));
                }
                if self.hybrid.flutter.is_none()
                    && self.hybrid.hermes.is_none()
                    && self.hybrid.il2cpp.is_none()
                    && self.hybrid.xamarin_assemblies.is_empty()
                    && self.hybrid.webview_assets.is_empty()
                {
                    ui.label("Native / Standard Dalvik (no hybrid framework detected)");
                }
                ui.separator();
                if let Some(sig) = &self.signatures {
                    ui.strong("APK Signatures:");
                    let schemes = [
                        ("v1", sig.has_v1),
                        ("v2", sig.has_v2),
                        ("v3", sig.has_v3),
                        ("v3.1", sig.has_v3_1),
                        ("v4", sig.has_v4),
                        ("SourceStamp", sig.has_source_stamp),
                    ];
                    let active_schemes: Vec<&str> = schemes
                        .iter()
                        .filter_map(|(name, active)| if *active { Some(*name) } else { None })
                        .collect();
                    ui.horizontal_wrapped(|ui| {
                        if active_schemes.is_empty() {
                            ui.colored_label(
                                egui::Color32::from_rgb(235, 185, 65),
                                "No signature schemes detected",
                            );
                        } else {
                            for name in &active_schemes {
                                ui.colored_label(
                                    egui::Color32::from_rgb(80, 200, 120),
                                    format!("✓ {name}"),
                                );
                            }
                        }
                        ui.weak(format!("({} cert(s))", sig.certificates.len()));
                    });
                    for (idx, cert) in sig.certificates.iter().enumerate() {
                        ui.horizontal(|ui| {
                            ui.strong(format!("Cert #{}:", idx + 1));
                            if ui.small_button("Copy SHA-256").clicked() {
                                ui.ctx().copy_text(cert.sha256.clone());
                                self.status_msg = "Copied certificate SHA-256.".to_string();
                            }
                        });
                        ui.monospace(format!("SHA-256: {}", cert.sha256));
                        ui.monospace(format!("SHA-1:   {}", cert.sha1));
                        ui.monospace(format!("MD5:     {}", cert.md5));
                    }
                    ui.separator();
                }
                if let Some(mf) = &self.manifest {
                    ui.strong(format!("Package: {}", mf.package_name));
                    ui.label(format!("Permissions: {}", mf.permissions.len()));
                    ui.label(format!("Activities: {}", mf.activities.len()));
                    ui.separator();
                    ui.monospace(&mf.xml_text);
                } else {
                    ui.label("No manifest decoded.");
                }
            }
            RightTab::SecurityAudit => {
                ui.strong("💳 Billing, License & Entitlement Audit");
                ui.small(format!(
                    "Permissions: BILLING={} | CHECK_LICENSE={} | SDKs: {}",
                    self.billing_report.has_billing_permission,
                    self.billing_report.has_check_license_permission,
                    if self.billing_report.billing_sdks_detected.is_empty() {
                        "None".to_string()
                    } else {
                        self.billing_report.billing_sdks_detected.join(", ")
                    }
                ));
                let mut jump_cls: Option<String> = None;
                if !self.billing_report.entitlement_symbols.is_empty() {
                    ui.collapsing(
                        format!(
                            "Entitlement / Billing Symbols ({})",
                            self.billing_report.entitlement_symbols.len()
                        ),
                        |ui| {
                            for sym in &self.billing_report.entitlement_symbols {
                                if ui
                                    .link(format!(
                                        "[{:?}] {}::{}",
                                        sym.category, sym.class_desc, sym.method_name
                                    ))
                                    .clicked()
                                {
                                    jump_cls = Some(sym.class_desc.clone());
                                }
                                for t in &sym.controlled_tests {
                                    ui.small(format!(
                                        "   seed={} -> {} (steps={}, partial={})",
                                        t.seed, t.return_value, t.steps_executed, t.hit_unsupported
                                    ));
                                }
                            }
                        },
                    );
                }
                if let Some(cls_desc) = jump_cls {
                    self.select_class(&cls_desc);
                }
                ui.separator();
                for f in &self.findings {
                    ui.strong(format!("[{:?}] {} ({})", f.severity, f.title, f.rule_id));
                    ui.label(&f.evidence);
                    ui.separator();
                }
            }
            RightTab::Reverification => {
                if let Some(ba) = &self.last_before_after {
                    ui.strong(format!("Method: {}", ba.method_name));
                    let v_color = if ba.status == VerificationStatus::Verified {
                        egui::Color32::from_rgb(80, 200, 120)
                    } else {
                        egui::Color32::from_rgb(235, 185, 65)
                    };
                    ui.colored_label(v_color, &ba.verdict);
                    ui.small(format!(
                        "JDK javac/java available: {}",
                        if ba.compiler_available { "Yes" } else { "No (DEX vs SSA only)" }
                    ));
                    ui.separator();
                    egui::Grid::new("reverify_ba_grid")
                        .striped(true)
                        .show(ui, |ui| {
                            ui.strong("Seed");
                            ui.strong("Before (DEX)");
                            ui.strong("After (SSA)");
                            ui.strong("After (JVM)");
                            ui.strong("Match");
                            ui.end_row();
                            for row in &ba.samples {
                                ui.monospace(row.seed.to_string());
                                ui.monospace(&row.before_dex);
                                ui.monospace(&row.after_ssa);
                                ui.monospace(row.after_jvm.as_deref().unwrap_or("—"));
                                if row.matched {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(80, 200, 120),
                                        "✓",
                                    );
                                } else {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(220, 80, 80),
                                        "✗",
                                    );
                                }
                                ui.end_row();
                            }
                        });
                    if let Some(diag) = &ba.diagnostics {
                        ui.separator();
                        ui.small("Compiler / Harness Diagnostics:");
                        ui.monospace(diag);
                    }
                } else if let Some(rev) = &self.last_reverify {
                    ui.strong(format!("Method: {}", rev.method_name));
                    ui.label(format!(
                        "Status: {:?} | Seeds Run: {}",
                        rev.status, rev.tests_run
                    ));
                    ui.label(format!("Divergences: {}", rev.divergences.len()));
                } else {
                    ui.label("Select a method and press F5 (or click Reverify) to run Before (DEX) vs After (SSA / JVM) equivalence.");
                }
            }
            RightTab::Debug => {
                ui.strong("Dalvik Bytecode Step Debugger");
                ui.horizontal_wrapped(|ui| {
                    ui.label("Seed v0:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.emu_seed_input)
                            .desired_width(56.0),
                    );
                    if ui.button("▶ Start (F6)").clicked() {
                        run_emu = true;
                    }
                    let has_trace = !self.debug_trace.is_empty();
                    if ui
                        .add_enabled(has_trace && self.debug_cursor > 0, egui::Button::new("⏮"))
                        .on_hover_text("Step Back")
                        .clicked()
                    {
                        self.debug_cursor = self.debug_cursor.saturating_sub(1);
                    }
                    if ui
                        .add_enabled(
                            has_trace && self.debug_cursor + 1 < self.debug_trace.len(),
                            egui::Button::new("⏭ Step (F10)"),
                        )
                        .clicked()
                    {
                        self.debug_cursor += 1;
                    }
                    if ui
                        .add_enabled(has_trace, egui::Button::new("⏩ Continue"))
                        .on_hover_text("Run to next breakpoint or end")
                        .clicked()
                    {
                        let next_bp = self
                            .debug_trace
                            .iter()
                            .enumerate()
                            .skip(self.debug_cursor + 1)
                            .find(|(_, s)| self.debug_breakpoints.contains(&s.offset))
                            .map(|(idx, _)| idx);
                        self.debug_cursor =
                            next_bp.unwrap_or_else(|| self.debug_trace.len().saturating_sub(1));
                    }
                    if ui
                        .add_enabled(has_trace, egui::Button::new("⏹ Stop"))
                        .clicked()
                    {
                        self.debug_trace.clear();
                        self.debug_cursor = 0;
                    }
                });

                if let Some((mname, ret_str, steps, _, hit_unsup)) = &self.last_emu_output {
                    ui.small(format!(
                        "Method: {mname} | Return: {ret_str} | Total steps: {steps}{}",
                        if *hit_unsup { " (partial)" } else { "" }
                    ));
                }

                ui.horizontal(|ui| {
                    ui.label("BP Offset (hex):");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.debug_bp_input)
                            .desired_width(64.0)
                            .hint_text("0x0004"),
                    );
                    if ui.small_button("+ Add BP").clicked() {
                        let cleaned = self
                            .debug_bp_input
                            .trim()
                            .trim_start_matches("0x")
                            .trim_start_matches("0X");
                        if let Ok(off) = u32::from_str_radix(cleaned, 16) {
                            self.debug_breakpoints.insert(off);
                            self.debug_bp_input.clear();
                        }
                    }
                    if !self.debug_breakpoints.is_empty() && ui.small_button("Clear BPs").clicked() {
                        self.debug_breakpoints.clear();
                    }
                });

                if let Some(curr_step) = self.debug_trace.get(self.debug_cursor) {
                    ui.separator();
                    ui.strong(format!(
                        "Registers @ Step {}/{} (0x{:04x})",
                        self.debug_cursor + 1,
                        self.debug_trace.len(),
                        curr_step.offset
                    ));
                    egui::Grid::new("debug_regs_grid")
                        .striped(true)
                        .show(ui, |ui| {
                            for (reg, val) in &curr_step.registers {
                                ui.monospace(format!("v{reg}"));
                                ui.monospace(format!("{val:?}"));
                                ui.end_row();
                            }
                        });
                    ui.separator();
                    ui.strong("Execution Trace (click 🔴/⚪ to toggle breakpoint)");
                    let mut toggle_bp: Option<u32> = None;
                    let mut jump_step: Option<usize> = None;
                    egui::ScrollArea::vertical()
                        .id_salt("debug_trace_scroll")
                        .max_height(180.0)
                        .show(ui, |ui| {
                            for (idx, step) in self.debug_trace.iter().enumerate() {
                                let is_curr = idx == self.debug_cursor;
                                let has_bp = self.debug_breakpoints.contains(&step.offset);
                                ui.horizontal(|ui| {
                                    let bp_lbl = if has_bp { "🔴" } else { "⚪" };
                                    if ui.small_button(bp_lbl).clicked() {
                                        toggle_bp = Some(step.offset);
                                    }
                                    let arrow = if is_curr { "▶" } else { " " };
                                    let lbl = format!(
                                        "{arrow} 0x{:04x}: {}",
                                        step.offset, step.insn_text
                                    );
                                    if ui.selectable_label(is_curr, lbl).clicked() {
                                        jump_step = Some(idx);
                                    }
                                });
                            }
                        });
                    if let Some(off) = toggle_bp {
                        if !self.debug_breakpoints.remove(&off) {
                            self.debug_breakpoints.insert(off);
                        }
                    }
                    if let Some(idx) = jump_step {
                        self.debug_cursor = idx;
                    }
                } else {
                    ui.small("Select a Dalvik method and click '▶ Start (F6)' to step through instructions and inspect registers.");
                }

                ui.separator();
                ui.strong("Live Android ADB / JDWP Debug");
                ui.horizontal(|ui| {
                    ui.label("PID:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.adb_jdwp_pid)
                            .desired_width(64.0)
                            .hint_text("1234"),
                    );
                    ui.label("Port:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.adb_jdwp_port)
                            .desired_width(52.0),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    if ui.button("🔍 List JDWP PIDs").clicked() {
                        self.run_adb_jdwp_list();
                    }
                    if ui.button("🔗 Forward JDWP").clicked() {
                        self.run_adb_jdwp_forward();
                    }
                    if ui.button("🐞 Launch App (-D)").clicked() {
                        self.run_adb_launch_debug();
                    }
                    if ui.button("📜 Fetch Logcat").clicked() {
                        self.run_adb_logcat();
                    }
                });
            }
        });
        if run_emu {
            self.micro_emulate_selected_method();
        }
    }
}

impl eframe::App for DedexApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok((title, out)) = self.bg_rx.try_recv() {
            self.bg_pending = self.bg_pending.saturating_sub(1);
            self.console.log_to_console(&title, &out);
            self.status_msg = format!("Finished: {title}");
        }
        while let Ok(res) = self.pkg_rx.try_recv() {
            self.pkg_loading = false;
            match res {
                Ok(payload) => {
                    self.manifest = payload.manifest;
                    self.signatures = payload.signatures;
                    self.hybrid = payload.hybrid;
                    self.findings = payload.findings;
                    self.billing_report = payload.billing_report;
                    self.jni_xrefs = payload.jni_xrefs;
                    self.classes = payload.classes;
                    self.class_locations = payload.class_locations;
                    self.dex_method_counts = payload.dex_method_counts;
                    self.archive_files = payload.archive_files;
                    self.loaded_dex_buffers = payload.loaded_dex_buffers;
                    self.loaded_so_buffers = payload.loaded_so_buffers;
                    self.loaded_archive_raw = payload.loaded_archive_raw;
                    self.resource_id_map = payload.resource_id_map;
                    self.symbol_index = payload.symbol_index;
                    self.project_tree = payload.project_tree;
                    self.tree_epoch = self.tree_epoch.wrapping_add(1);
                    self.tree_default_open = false;
                    self.status_msg = format!(
                        "Loaded {:?}: {} classes, {} files, {} JNI xrefs, {} security findings",
                        payload.kind,
                        self.classes.len(),
                        self.archive_files.len(),
                        self.jni_xrefs.len(),
                        self.findings.len()
                    );
                    self.show_left_panel = true;
                    self.left_minimized = false;
                    if !self.classes.is_empty() {
                        self.left_tab = LeftTab::Classes;
                        let entry = self
                            .classes
                            .iter()
                            .find(|c| c.contains("MainActivity"))
                            .or_else(|| {
                                self.classes.iter().find(|c| {
                                    !c.ends_with("/R;")
                                        && !c.contains("/R$")
                                        && !c.contains("BuildConfig")
                                })
                            })
                            .or_else(|| self.classes.first())
                            .cloned();
                        if let Some(desc) = entry {
                            self.select_class(&desc);
                        }
                    } else if let Some((so_name, _)) = self.loaded_so_buffers.first().cloned() {
                        self.left_tab = LeftTab::ProjectExplorer;
                        self.open_archive_file(&so_name);
                    }
                }
                Err(e) => {
                    self.status_msg = e;
                }
            }
        }
        if self.pkg_loading || self.tab_loading {
            ctx.request_repaint();
        }
        while let Ok(tab) = self.tab_rx.try_recv() {
            self.tab_loading = false;
            if let Some(existing_idx) = self
                .open_tabs
                .iter()
                .position(|t| t.descriptor == tab.descriptor)
            {
                self.active_center_tab = existing_idx;
            } else {
                self.open_tabs.push(tab);
                self.active_center_tab = self.open_tabs.len().saturating_sub(1);
            }
        }
        while let Ok(report) = self.billing_rx.try_recv() {
            self.billing_report = report;
            self.status_progress = None;
            self.console.visible = true;
            self.console.minimized = false;
            self.bottom_inspector_active = true;
            self.right_tab = RightTab::SecurityAudit;
            self.status_msg = format!(
                "Billing Audit: {} SDK(s), {} entitlement symbols, {} finding(s)",
                self.billing_report.billing_sdks_detected.len(),
                self.billing_report.entitlement_symbols.len(),
                self.billing_report.security_findings.len()
            );
        }
        if self.console.poll_output() || self.console.pending > 0 {
            ctx.request_repaint();
        }
        while let Ok(msg) = self.prog_rx.try_recv() {
            match msg {
                ProgressMsg::Update {
                    tool_id,
                    progress,
                    status,
                } => {
                    if tool_id == "__status__" {
                        self.status_progress = Some((progress, status));
                    } else {
                        self.tool_downloads.insert(
                            tool_id,
                            ToolDownloadState {
                                progress,
                                status,
                                active: true,
                                failed: false,
                            },
                        );
                    }
                }
                ProgressMsg::Finished {
                    tool_id,
                    title,
                    output,
                    success,
                } => {
                    if tool_id == "__tab__" {
                        self.tab_loading = false;
                        self.status_progress = None;
                        self.status_msg = output;
                    } else if tool_id == "__status__" {
                        self.console.log_to_console(&title, &output);
                        self.status_progress = None;
                        self.status_msg = output;
                        if success {
                            if let Some(dir) = self.active_decompile_out_dir.take() {
                                if dir.is_dir() {
                                    let mut files = Vec::new();
                                    collect_dir_files(&dir, &mut files, 0);
                                    if !files.is_empty() {
                                        self.archive_files = files;
                                        self.project_tree =
                                            FileTreeNode::from_paths(&self.archive_files);
                                        self.tree_epoch = self.tree_epoch.wrapping_add(1);
                                        self.left_tab = LeftTab::ProjectExplorer;
                                    }
                                }
                            }
                        } else {
                            self.active_decompile_out_dir = None;
                        }
                    } else {
                        self.console.log_to_console(&title, &output);
                        if success {
                            self.tool_downloads.insert(
                                tool_id,
                                ToolDownloadState {
                                    progress: 1.0,
                                    status: "Completed — Ready to use".to_string(),
                                    active: false,
                                    failed: false,
                                },
                            );
                            self.status_msg = format!("Completed: {title}");
                        } else {
                            self.tool_downloads.insert(
                                tool_id,
                                ToolDownloadState {
                                    progress: 0.0,
                                    status: "Failed (see Console output)".to_string(),
                                    active: false,
                                    failed: true,
                                },
                            );
                            self.status_msg = format!("Failed: {title}");
                        }
                    }
                }
            }
        }
        if self.bg_pending > 0
            || self.status_progress.is_some()
            || self.tool_downloads.values().any(|s| s.active)
        {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
        if self.icon_tex.is_none() {
            if let Ok(img) = image::load_from_memory(ICON_PNG) {
                let rgba = img.to_rgba8();
                let size = [rgba.width() as usize, rgba.height() as usize];
                let color_img = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                self.icon_tex =
                    Some(ctx.load_texture("dedex_icon", color_img, egui::TextureOptions::LINEAR));
            }
        }
        if self.dark_mode {
            ctx.set_visuals(egui::Visuals::dark());
        } else {
            ctx.set_visuals(egui::Visuals::light());
        }

        // Drag & Drop support
        let dropped: Vec<String> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.as_ref().map(|p| p.display().to_string()))
                .collect()
        });
        if let Some(first) = dropped.first() {
            self.path_input = first.clone();
            self.open_target();
        }

        // Global Shortcuts
        let mut trigger_browse = false;
        ctx.input(|i| {
            if i.modifiers.ctrl && i.key_pressed(egui::Key::O) {
                trigger_browse = true;
            }
            if i.modifiers.ctrl && i.key_pressed(egui::Key::P) {
                self.focus_search_next = true;
            }
            if i.modifiers.ctrl && i.key_pressed(egui::Key::F) {
                self.show_editor_find = !self.show_editor_find;
                if self.show_editor_find {
                    self.search_dialog.active_tab = SearchDialogTab::Find;
                    self.search_dialog.collapsed = false;
                }
            }
            if i.modifiers.ctrl && i.key_pressed(egui::Key::H) {
                self.show_editor_find = true;
                self.search_dialog.active_tab = SearchDialogTab::Replace;
                self.search_dialog.collapsed = false;
            }
            if i.modifiers.ctrl && i.key_pressed(egui::Key::G) {
                self.show_goto_line = !self.show_goto_line;
            }
            if i.modifiers.ctrl && i.key_pressed(egui::Key::B) {
                self.show_left_panel = !self.show_left_panel;
            }
            if i.modifiers.ctrl && i.key_pressed(egui::Key::I) {
                self.show_right_panel = !self.show_right_panel;
            }
            if i.modifiers.ctrl && i.key_pressed(egui::Key::Backtick) {
                self.console.visible = !self.console.visible;
                self.console.minimized = false;
            }
            if i.modifiers.ctrl && i.key_pressed(egui::Key::T) {
                self.dark_mode = !self.dark_mode;
            }
            if i.modifiers.ctrl && i.key_pressed(egui::Key::S) {
                self.export_current_java();
            }
            if i.key_pressed(egui::Key::F1) {
                self.active_dialog = ActiveDialog::Shortcuts;
            }
            if i.key_pressed(egui::Key::F5) {
                self.reverify_selected_method();
            }
            if i.key_pressed(egui::Key::F6) {
                self.micro_emulate_selected_method();
            }
            if i.key_pressed(egui::Key::F10)
                && !self.debug_trace.is_empty()
                && self.debug_cursor + 1 < self.debug_trace.len()
            {
                self.debug_cursor += 1;
            }
        });
        if trigger_browse {
            if let Some(picked) = pick_android_file_windows() {
                self.path_input = picked;
                self.open_target();
            }
        }

        // Top IDE Menu Bar + Quick Toolbar
        egui::TopBottomPanel::top("top_menu_and_bar").show(ctx, |ui| {
            egui::menu::bar(ui, |ui| {
                ui.menu_button("📁 File", |ui| {
                    if ui.button("📂 Open File Explorer... (Ctrl+O)").clicked() {
                        if let Some(picked) = pick_android_file_windows() {
                            self.path_input = picked;
                            self.open_target();
                        }
                        ui.close_menu();
                    }
                    if ui.button("⚙ Decompile All (Whole Package)").clicked() {
                        self.decompile_whole_loaded_package();
                        ui.close_menu();
                    }
                    ui.separator();
                    ui.menu_button("📥 Import", |ui| {
                        if ui.button("📦 DeDex Project (.dedex.json)").clicked() {
                            self.import_project_from_input();
                            ui.close_menu();
                        }
                        if ui.button("🗺 ProGuard / R8 mapping.txt").clicked() {
                            self.import_proguard_from_input();
                            ui.close_menu();
                        }
                    });
                    ui.menu_button("📤 Export", |ui| {
                        if ui.button("📦 DeDex Project (.dedex.json)").clicked() {
                            self.export_project_json();
                            ui.close_menu();
                        }
                        if ui.button("🤖 Android Studio / Gradle Project").clicked() {
                            self.export_android_studio_gradle();
                            ui.close_menu();
                        }
                        if ui.button("☕ Current Class (.java) (Ctrl+S)").clicked() {
                            self.export_current_java();
                            ui.close_menu();
                        }
                        if ui.button("🛡 Security Audit Report (.json)").clicked() {
                            self.export_security_report();
                            ui.close_menu();
                        }
                    });
                    ui.separator();
                    if ui.button("❌ Close Package").clicked() {
                        self.close_package();
                        ui.close_menu();
                    }
                    if ui.button("🚪 Exit").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });

                ui.menu_button("✏ Edit", |ui| {
                    if ui.button("📋 Copy Recompilable Java / Source").clicked() {
                        if let Some(tab) = self.active_tab() {
                            let text = match &tab.content {
                                EditorTabContent::DalvikClass {
                                    recompilable_java, ..
                                } => recompilable_java.clone(),
                                EditorTabContent::NativeOrFile { code, .. } => code.clone(),
                            };
                            ctx.copy_text(text);
                            self.status_msg = "Copied source unit to clipboard.".to_string();
                        }
                        ui.close_menu();
                    }
                    if ui.button("📋 Copy Smali").clicked() {
                        if let Some(tab) = self.active_tab() {
                            if let Some((decompiled, _, m_idx)) = tab.dalvik_parts() {
                                if let Some(m) = decompiled.methods.get(m_idx) {
                                    ctx.copy_text(m.data.smali.clone());
                                    self.status_msg = "Copied Smali to clipboard.".to_string();
                                }
                            }
                        }
                        ui.close_menu();
                    }
                    if ui.button("🧹 Clear Search").clicked() {
                        self.search_query.clear();
                        ui.close_menu();
                    }
                });

                ui.menu_button("🔍 Search", |ui| {
                    if ui.button("🔎 Fuzzy Class Search (Ctrl+P)").clicked() {
                        self.focus_search_next = true;
                        ui.close_menu();
                    }
                    if ui.button("🔗 Show JNI Xrefs").clicked() {
                        self.console.visible = true;
                        self.console.minimized = false;
                        self.bottom_inspector_active = true;
                        self.right_tab = RightTab::JniXrefs;
                        ui.close_menu();
                    }
                });

                ui.menu_button("👁 View", |ui| {
                    if ui
                        .checkbox(
                            &mut self.show_left_panel,
                            "📁 Project Explorer Panel (Ctrl+B)",
                        )
                        .clicked()
                    {
                        self.left_minimized = false;
                        ui.close_menu();
                    }
                    if ui
                        .checkbox(&mut self.show_right_panel, "🔬 Inspector Panel (Ctrl+I)")
                        .clicked()
                    {
                        self.right_minimized = false;
                        ui.close_menu();
                    }
                    if ui
                        .checkbox(
                            &mut self.console.visible,
                            "💻 Terminal / Console Panel (Ctrl+`)",
                        )
                        .clicked()
                    {
                        self.console.minimized = false;
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("🔄 Restore All Panels").clicked() {
                        self.show_left_panel = true;
                        self.left_minimized = false;
                        self.left_maximized = false;
                        self.show_right_panel = true;
                        self.right_minimized = false;
                        self.right_maximized = false;
                        self.center_maximized = false;
                        self.console.visible = true;
                        self.console.minimized = false;
                        self.console.maximized = false;
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui
                        .checkbox(&mut self.dark_mode, "🌙 Dark Theme (Ctrl+T)")
                        .clicked()
                    {
                        ui.close_menu();
                    }
                });

                ui.menu_button("⚙ Settings", |ui| {
                    if ui.button("🎛 Decompiler & Budget Settings...").clicked() {
                        self.active_dialog = ActiveDialog::Settings;
                        ui.close_menu();
                    }
                    if ui.button("📱 Android ADB & SDK Path...").clicked() {
                        self.active_dialog = ActiveDialog::AdbSettings;
                        ui.close_menu();
                    }
                });

                ui.menu_button("📱 ADB", |ui| {
                    if ui.button("📱 List ADB Devices (adb devices -l)").clicked() {
                        self.run_adb_devices();
                        ui.close_menu();
                    }
                    if ui.button("📲 Install Current APK via ADB").clicked() {
                        self.run_adb_install();
                        ui.close_menu();
                    }
                    if ui.button("📜 Fetch ADB Logcat").clicked() {
                        self.run_adb_logcat();
                        ui.close_menu();
                    }
                    if ui.button("🔍 List JDWP PIDs (adb jdwp)").clicked() {
                        self.run_adb_jdwp_list();
                        ui.close_menu();
                    }
                    if ui
                        .button("🐞 Launch Main Activity in Debug Mode (-D)")
                        .clicked()
                    {
                        self.run_adb_launch_debug();
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("🔨 One-Click Import & Rebuild").clicked() {
                        self.one_click_import_and_rebuild();
                        ui.close_menu();
                    }
                    if ui.button("🔨 Compile & Sign Gradle Project").clicked() {
                        self.run_gradle_build();
                        ui.close_menu();
                    }
                    if ui.button("📦 Compile Maven Project (pom.xml)").clicked() {
                        self.run_maven_build();
                        ui.close_menu();
                    }
                    if ui.button("🔏 Sign APK (Uber APK Signer)").clicked() {
                        self.run_uber_apk_signer();
                        ui.close_menu();
                    }
                    if ui.button("📂 Load Decoded Apktool Folder").clicked() {
                        self.load_decoded_apktool_folder();
                        ui.close_menu();
                    }
                    if ui.button("📦 Rebuild & Sign APK (Apktool)").clicked() {
                        self.rebuild_and_sign_apktool();
                        ui.close_menu();
                    }
                    if ui.button("📲 Install Latest Signed APK (ADB)").clicked() {
                        self.install_signed_apk();
                        ui.close_menu();
                    }
                    if ui.button("⚙ Configure ADB Path...").clicked() {
                        self.active_dialog = ActiveDialog::AdbSettings;
                        ui.close_menu();
                    }
                });

                ui.menu_button("💻 Terminal", |ui| {
                    if ui.button("🦀 New DeDex CLI Tab").clicked() {
                        self.console.add_tab(TerminalKind::DedexCli);
                        ui.close_menu();
                    }
                    if ui.button("⬛ New CMD Tab").clicked() {
                        self.console.add_tab(TerminalKind::Cmd);
                        ui.close_menu();
                    }
                    if ui.button("🔷 New PowerShell Tab").clicked() {
                        self.console.add_tab(TerminalKind::PowerShell);
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("🔽 Toggle Console").clicked() {
                        self.console.visible = !self.console.visible;
                        ui.close_menu();
                    }
                });

                ui.menu_button("🛠 Tools", |ui| {
                    if ui
                        .button("💳 Billing, License & Entitlement Audit")
                        .clicked()
                    {
                        self.run_billing_audit_now();
                        ui.close_menu();
                    }
                    if ui.button("🛡 Run Security Audit Playbook").clicked() {
                        self.console.visible = true;
                        self.console.minimized = false;
                        self.bottom_inspector_active = true;
                        self.right_tab = RightTab::SecurityAudit;
                        ui.close_menu();
                    }
                    if ui
                        .button("📄 Inspect Manifest & Hybrid Frameworks")
                        .clicked()
                    {
                        self.console.visible = true;
                        self.console.minimized = false;
                        self.bottom_inspector_active = true;
                        self.right_tab = RightTab::ManifestAndHybrid;
                        ui.close_menu();
                    }
                    if ui
                        .button(format!("🧠 Failure Corpus ({} entries)", self.corpus_count))
                        .clicked()
                    {
                        self.status_msg =
                            format!("Failure Corpus has {} entries.", self.corpus_count);
                        ui.close_menu();
                    }
                });

                ui.menu_button("▶ Run", |ui| {
                    if ui
                        .button("⚙ Decompile Whole Package (APK / DEX / .so)")
                        .clicked()
                    {
                        self.decompile_whole_loaded_package();
                        ui.close_menu();
                    }
                    if ui.button("📄 Decompile Active Single File").clicked() {
                        self.decompile_active_file();
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("🧪 Reverify Selected Method (F5)").clicked() {
                        self.reverify_selected_method();
                        ui.close_menu();
                    }
                    if ui.button("⚡ Micro-Emulate Method (F6)").clicked() {
                        self.micro_emulate_selected_method();
                        ui.close_menu();
                    }
                });

                ui.menu_button("🔌 Plugins", |ui| {
                    if ui
                        .button("🛒 Marketplace (Decompilers & Tools)...")
                        .clicked()
                    {
                        self.active_dialog = ActiveDialog::Marketplace;
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("🤖 MCP Server & RAA Bridge Config...").clicked() {
                        self.active_dialog = ActiveDialog::McpAndPlugins;
                        ui.close_menu();
                    }
                });

                ui.menu_button("❓ Help", |ui| {
                    if ui.button("🏠 Welcome Page").clicked() {
                        self.welcome_tab_open = true;
                        self.show_welcome_page = true;
                        ui.close_menu();
                    }
                    if ui.button("⌨ Keyboard Shortcuts (F1)").clicked() {
                        self.active_dialog = ActiveDialog::Shortcuts;
                        ui.close_menu();
                    }
                    if ui.button("📱 Supported Android Formats & OS").clicked() {
                        self.active_dialog = ActiveDialog::SupportedFormats;
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("ℹ About DeDex").clicked() {
                        self.active_dialog = ActiveDialog::About;
                        ui.close_menu();
                    }
                });
            });

            ui.separator();
            ui.horizontal(|ui| {
                if let Some(tex) = &self.icon_tex {
                    ui.image((tex.id(), egui::vec2(20.0, 20.0)));
                }
                ui.strong("DeDex");
                let file_label = if self.path_input.trim().is_empty() {
                    "No file selected".to_string()
                } else {
                    Path::new(self.path_input.trim())
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&self.path_input)
                        .to_string()
                };
                ui.label("File:");
                ui.strong(file_label).on_hover_text(&self.path_input);

                ui.separator();
                ui.label("Decompiler:");
                let installed_list = installed_decompilers();
                let selected_label = if self.active_decompiler == "DeDex" {
                    "DeDex (Default)".to_string()
                } else {
                    self.active_decompiler.clone()
                };
                egui::ComboBox::from_id_salt("top_decompiler_select")
                    .selected_text(&selected_label)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_value(
                                &mut self.active_decompiler,
                                "DeDex".to_string(),
                                "🦀 DeDex (Default)",
                            )
                            .clicked()
                        {
                            self.status_msg = "Active decompiler set to DeDex (Default).".into();
                        }
                        for tool in &installed_list {
                            if ui
                                .selectable_value(
                                    &mut self.active_decompiler,
                                    tool.name.to_string(),
                                    format!("🔌 {}", tool.name),
                                )
                                .clicked()
                            {
                                self.status_msg =
                                    format!("Active decompiler set to {}.", tool.name);
                            }
                        }
                    });

                ui.separator();
                ui.label("Fuzzy Search:");
                let search_resp = ui.add(
                    egui::TextEdit::singleline(&mut self.search_query)
                        .desired_width(200.0)
                        .hint_text("Ctrl+P to search classes..."),
                );
                if self.focus_search_next {
                    search_resp.request_focus();
                    self.focus_search_next = false;
                }
                ui.separator();
                if ui
                    .button("💳 Billing Audit")
                    .on_hover_text(
                        "One-click Subscription, Billing, License & Entitlement Analyzer",
                    )
                    .clicked()
                {
                    self.run_billing_audit_now();
                }
                if ui.button("🧪 Reverify (F5)").clicked() {
                    self.reverify_selected_method();
                }
                if ui
                    .button("🔨 Import & Rebuild")
                    .on_hover_text(
                        "One-click: save edits, verify all library imports/classpath (Gradle & Maven), rebuild & sign APK",
                    )
                    .clicked()
                {
                    self.one_click_import_and_rebuild();
                }
            });
        });

        // Bottom Status Bar (with one-click reopen buttons for any closed panel)
        egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(&self.status_msg);
                if !self.show_left_panel && ui.small_button("📁 +Project").clicked() {
                    self.show_left_panel = true;
                    self.left_minimized = false;
                }
                if !self.show_right_panel && ui.small_button("🔬 +Inspector").clicked() {
                    self.show_right_panel = true;
                    self.right_minimized = false;
                }
                if !self.console.visible && ui.small_button("💻 +Terminal").clicked() {
                    self.console.visible = true;
                    self.console.minimized = false;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let active_prog: Option<(f32, String, bool)> =
                        if let Some((p, lbl)) = &self.status_progress {
                            Some((*p, lbl.clone(), false))
                        } else if self.pkg_loading {
                            Some((0.35, "Loading package...".to_string(), true))
                        } else if self.bg_pending > 0 {
                            let lbl = if self.active_bg_title.is_empty() {
                                "Running background task...".to_string()
                            } else {
                                format!("{}...", self.active_bg_title)
                            };
                            Some((0.5, lbl, true))
                        } else if let Some((id, dl)) =
                            self.tool_downloads.iter().find(|(_, s)| s.active)
                        {
                            Some((dl.progress, format!("{id}: {}", dl.status), false))
                        } else {
                            None
                        };

                    if let Some((pct, label, indeterminate)) = active_prog {
                        let stop_btn =
                            egui::Button::new(egui::RichText::new("⏹").color(egui::Color32::WHITE))
                                .fill(egui::Color32::from_rgb(200, 48, 48))
                                .small();
                        if ui
                            .add(stop_btn)
                            .on_hover_text("Stop current operation")
                            .clicked()
                        {
                            self.cancel_flag.store(true, Ordering::Relaxed);
                            self.status_progress = None;
                            self.pkg_loading = false;
                            self.tab_loading = false;
                            self.bg_pending = 0;
                            for dl in self.tool_downloads.values_mut() {
                                if dl.active {
                                    dl.active = false;
                                    dl.status = "Stopped by user".to_string();
                                }
                            }
                            self.status_msg = "Operation stopped by user.".to_string();
                        }
                        let bar_text = if indeterminate {
                            "Working...".to_string()
                        } else {
                            format!("{}%", (pct.clamp(0.0, 1.0) * 100.0).round() as u32)
                        };
                        ui.add(
                            egui::ProgressBar::new(pct.clamp(0.0, 1.0))
                                .desired_width(150.0)
                                .text(bar_text)
                                .animate(true),
                        );
                        ui.small(label);
                    } else {
                        if !self.show_welcome_page {
                            if let Some(tab) = self.open_tabs.get(self.active_center_tab) {
                                let (text_ref, lang_label): (&str, &str) = match &tab.content {
                                    EditorTabContent::DalvikClass {
                                        decompiled,
                                        selected_method_idx,
                                        show_full_file,
                                        recompilable_java,
                                    } => {
                                        if *show_full_file {
                                            (recompilable_java.as_str(), "Java")
                                        } else if let Some(m) =
                                            decompiled.methods.get(*selected_method_idx)
                                        {
                                            (m.data.code.as_str(), "Java")
                                        } else {
                                            ("", "Java")
                                        }
                                    }
                                    EditorTabContent::NativeOrFile {
                                        archive_path, code, ..
                                    } => {
                                        let lang = match SyntaxLanguage::from_path(archive_path) {
                                            SyntaxLanguage::JavaKotlin => "Java/Kotlin",
                                            SyntaxLanguage::Cpp => "C/C++",
                                            SyntaxLanguage::XmlHtml => "XML",
                                            SyntaxLanguage::Json => "JSON",
                                            SyntaxLanguage::Csv => "CSV",
                                            SyntaxLanguage::Smali => "Smali",
                                            SyntaxLanguage::PlainText => "Text",
                                        };
                                        (code.as_str(), lang)
                                    }
                                };
                                let line_cnt = text_ref.lines().count().max(1);
                                let char_cnt = text_ref.chars().count();
                                ui.small(format!(
                                    "Ln {line_cnt} | {char_cnt} chars | UTF-8 | {lang_label}  |"
                                ));
                            }
                        }
                        ui.label("F1: Shortcuts | F5: Reverify | Ctrl+`: Terminal | Ctrl+T: Theme");
                    }
                });
            });
        });

        // Multi-Tab Bottom Console (DeDex CLI, CMD, PowerShell, ADB) with Minimize / Maximize / Close
        if self.console.visible && !self.center_maximized && !self.console.maximized {
            if self.console.minimized {
                egui::TopBottomPanel::bottom("console_minimized_bar").show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        let active_title = self
                            .console
                            .tabs
                            .get(self.console.active_tab)
                            .map(|t| t.title.as_str())
                            .unwrap_or("Terminal");
                        ui.label(format!("💻 {active_title} (minimized)"));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("✖").on_hover_text("Close").clicked() {
                                self.console.visible = false;
                            }
                            if ui.small_button("🗖").on_hover_text("Maximize").clicked() {
                                self.console.minimized = false;
                                self.console.maximized = true;
                            }
                            if ui.small_button("🔼").on_hover_text("Restore").clicked() {
                                self.console.minimized = false;
                            }
                        });
                    });
                });
            } else {
                let max_drag_h = (ctx.screen_rect().height() * 0.85).max(260.0);
                self.console.height = self.console.height.clamp(90.0, max_drag_h);
                egui::TopBottomPanel::bottom("console_panel")
                    .resizable(false)
                    .exact_height(self.console.height)
                    .show(ctx, |ui| {
                        let panel_bottom = ui.max_rect().bottom();
                        // Explicit top drag-splitter handle tracked directly by pointer Y
                        let (drag_rect, drag_resp) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width(), 8.0),
                            egui::Sense::click_and_drag(),
                        );
                        if drag_resp.hovered() || drag_resp.dragged() {
                            ctx.set_cursor_icon(egui::CursorIcon::ResizeVertical);
                        }
                        if drag_resp.dragged() {
                            if let Some(pos) = ctx.pointer_interact_pos() {
                                self.console.height =
                                    (panel_bottom - pos.y).clamp(90.0, max_drag_h);
                            }
                        }
                        ui.painter().line_segment(
                            [drag_rect.left_center(), drag_rect.right_center()],
                            egui::Stroke::new(
                                if drag_resp.hovered() || drag_resp.dragged() {
                                    2.5_f32
                                } else {
                                    1.0_f32
                                },
                                if drag_resp.hovered() || drag_resp.dragged() {
                                    egui::Color32::from_rgb(0, 122, 204)
                                } else {
                                    egui::Color32::from_gray(85)
                                },
                            ),
                        );
                        self.render_console_contents(ui);
                    });
            }
        }

        // Left Panel: Project Explorer + Classes (with Minimize / Maximize / Close)
        let screen_w = ctx.screen_rect().width().max(640.0);
        if self.show_left_panel
            && !self.center_maximized
            && !self.left_maximized
            && !self.right_maximized
            && !(self.console.visible && self.console.maximized)
        {
            if self.left_minimized {
                egui::SidePanel::left("left_explorer_minimized")
                    .resizable(false)
                    .exact_width(34.0)
                    .show(ctx, |ui| {
                        if ui
                            .small_button("▶")
                            .on_hover_text("Restore Project Explorer")
                            .clicked()
                        {
                            self.left_minimized = false;
                        }
                        if ui.small_button("🗖").on_hover_text("Maximize").clicked() {
                            self.left_minimized = false;
                            self.left_maximized = true;
                        }
                        if ui.small_button("✖").on_hover_text("Close").clicked() {
                            self.show_left_panel = false;
                        }
                    });
            } else {
                let min_left = 230.0_f32.min(screen_w * 0.30);
                let max_left = (screen_w * 0.50).max(min_left + 20.0);
                let def_left = 290.0_f32.clamp(min_left, max_left);
                egui::SidePanel::left("left_explorer")
                    .resizable(true)
                    .min_width(min_left)
                    .max_width(max_left)
                    .default_width(def_left)
                    .show(ctx, |ui| {
                        self.render_left_explorer_contents(ui);
                    });
            }
        }

        // Right Inspector Panel (with Minimize / Maximize / Close)
        if self.show_right_panel
            && !self.center_maximized
            && !self.right_maximized
            && !self.left_maximized
            && !(self.console.visible && self.console.maximized)
        {
            if self.right_minimized {
                egui::SidePanel::right("inspector_minimized")
                    .resizable(false)
                    .exact_width(34.0)
                    .show(ctx, |ui| {
                        if ui
                            .small_button("◀")
                            .on_hover_text("Restore Inspector")
                            .clicked()
                        {
                            self.right_minimized = false;
                        }
                        if ui.small_button("🗖").on_hover_text("Maximize").clicked() {
                            self.right_minimized = false;
                            self.right_maximized = true;
                        }
                        if ui.small_button("✖").on_hover_text("Close").clicked() {
                            self.show_right_panel = false;
                        }
                    });
            } else {
                let min_right = 260.0_f32.min(screen_w * 0.35);
                let max_right = (screen_w * 0.55).max(min_right + 20.0);
                let def_right = 380.0_f32.clamp(min_right, max_right);
                egui::SidePanel::right("inspector")
                    .resizable(true)
                    .min_width(min_right)
                    .max_width(max_right)
                    .default_width(def_right)
                    .show(ctx, |ui| {
                        self.render_outline_contents(ui);
                    });
            }
        }

        // Center Panel: either Maximized Console/Explorer/Inspector or Multi-Tab Decompiled Code Editor
        egui::CentralPanel::default().show(ctx, |ui| {
            if self.left_maximized && !self.center_maximized {
                self.render_left_explorer_contents(ui);
                return;
            }
            if self.right_maximized && !self.center_maximized {
                self.render_outline_contents(ui);
                return;
            }
            if self.console.visible && self.console.maximized && !self.center_maximized {
                self.render_console_contents(ui);
                return;
            }
            ui.horizontal_wrapped(|ui| {
                if self.welcome_tab_open {
                    if ui
                        .selectable_label(self.show_welcome_page, "🏠 Welcome")
                        .clicked()
                    {
                        self.show_welcome_page = true;
                    }
                    if ui.small_button("×").clicked() {
                        self.welcome_tab_open = false;
                        self.show_welcome_page = false;
                    }
                }
                // Multi-file editor tabs
                let mut close_tab_idx: Option<usize> = None;
                let mut close_others_idx: Option<usize> = None;
                let mut close_all_tabs = false;
                for (t_idx, tab) in self.open_tabs.iter().enumerate() {
                    let is_active = !self.show_welcome_page && self.active_center_tab == t_idx;
                    let icon = match &tab.content {
                        EditorTabContent::DalvikClass { .. } => "☕",
                        EditorTabContent::NativeOrFile { is_native_so, .. } => {
                            if *is_native_so {
                                "⚙"
                            } else {
                                "📄"
                            }
                        }
                    };
                    let tab_resp = ui.selectable_label(is_active, format!("{icon} {}", tab.short_name));
                    if tab_resp.clicked() {
                        self.show_welcome_page = false;
                        self.active_center_tab = t_idx;
                        self.selected_class = Some(tab.descriptor.clone());
                    }
                    tab_resp.context_menu(|ui| {
                        if ui.button("Close").clicked() {
                            close_tab_idx = Some(t_idx);
                            ui.close_menu();
                        }
                        if ui.button("Close Others").clicked() {
                            close_others_idx = Some(t_idx);
                            ui.close_menu();
                        }
                        if ui.button("Close All").clicked() {
                            close_all_tabs = true;
                            ui.close_menu();
                        }
                    });
                    if ui.small_button("×").clicked() {
                        close_tab_idx = Some(t_idx);
                    }
                }
                if close_all_tabs {
                    self.open_tabs.clear();
                    self.active_center_tab = 0;
                } else if let Some(keep_idx) = close_others_idx {
                    if let Some(kept) = self.open_tabs.get(keep_idx).cloned() {
                        self.open_tabs = vec![kept];
                        self.active_center_tab = 0;
                        self.selected_class = self.open_tabs.first().map(|t| t.descriptor.clone());
                    }
                } else if let Some(rm_idx) = close_tab_idx {
                    self.open_tabs.remove(rm_idx);
                    if self.active_center_tab >= self.open_tabs.len() {
                        self.active_center_tab = self.open_tabs.len().saturating_sub(1);
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let max_lbl = if self.center_maximized {
                        "🗗"
                    } else {
                        "🗖"
                    };
                    if ui
                        .small_button(max_lbl)
                        .on_hover_text("Maximize / Restore Editor")
                        .clicked()
                    {
                        self.center_maximized = !self.center_maximized;
                        if self.center_maximized {
                            self.left_maximized = false;
                            self.right_maximized = false;
                            self.console.maximized = false;
                        }
                    }
                    if ui
                        .selectable_label(self.show_editor_find, "🔎")
                        .on_hover_text("Find / Replace (Ctrl+F / Ctrl+H)")
                        .clicked()
                    {
                        self.show_editor_find = !self.show_editor_find;
                        if self.show_editor_find {
                            self.search_dialog.active_tab = SearchDialogTab::Find;
                            self.search_dialog.collapsed = false;
                        }
                    }
                    if ui
                        .selectable_label(self.show_goto_line, "↗")
                        .on_hover_text("Go to Line (Ctrl+G)")
                        .clicked()
                    {
                        self.show_goto_line = !self.show_goto_line;
                    }
                    if ui
                        .selectable_label(self.editor_word_wrap, "↩")
                        .on_hover_text("Toggle Word Wrap")
                        .clicked()
                    {
                        self.editor_word_wrap = !self.editor_word_wrap;
                    }
                    if ui
                        .selectable_label(self.editor_line_numbers, "#")
                        .on_hover_text("Toggle Line Numbers")
                        .clicked()
                    {
                        self.editor_line_numbers = !self.editor_line_numbers;
                    }
                    if let Some(tab) = self.open_tabs.get(self.active_center_tab) {
                        if let EditorTabContent::NativeOrFile {
                            archive_path,
                            is_native_so,
                            ..
                        } = &tab.content
                        {
                            if !*is_native_so
                                && matches!(
                                    SyntaxLanguage::from_path(archive_path),
                                    SyntaxLanguage::Csv
                                )
                                && ui
                                    .selectable_label(self.csv_table_mode, "📊")
                                    .on_hover_text("Toggle CSV Table / Raw Editor")
                                    .clicked()
                            {
                                self.csv_table_mode = !self.csv_table_mode;
                            }
                        }
                    }
                });
            });
            ui.separator();

            let dark_mode = self.dark_mode;
            let mut trigger_single_decompile = false;
            let mut trigger_save_single = false;
            let find_query = self.search_dialog.find_query.clone();
            let line_numbers = self.editor_line_numbers;
            let word_wrap = self.editor_word_wrap;
            let csv_table_mode = self.csv_table_mode;
            let edit_mode = self.editor_edit_mode;
            let scroll_to_line = self.pending_scroll_to_line.take();
            if self.show_goto_line {
                ui.horizontal(|ui| {
                    ui.label("Go to Line:");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.goto_line_input)
                            .desired_width(100.0)
                            .hint_text("Line #"),
                    );
                    let enter_pressed =
                        resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.button("Go").clicked() || enter_pressed {
                        if let Ok(line_num) = self.goto_line_input.trim().parse::<usize>() {
                            let target = line_num.max(1);
                            self.pending_scroll_to_line = Some(target);
                            self.status_msg = format!("Jumped to line {target}");
                            self.show_goto_line = false;
                        }
                    }
                    if ui.small_button("✖").clicked() {
                        self.show_goto_line = false;
                    }
                });
            }
            ui.separator();

            if self.show_welcome_page && self.welcome_tab_open {
                let mut open_from_welcome: Option<String> = None;
                let mut pick_from_welcome = false;
                let mut run_one_click_welcome = false;
                let mut open_mkt_welcome = false;
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.add_space(24.0);
                    ui.horizontal(|ui| {
                        ui.add_space(32.0);
                        ui.vertical(|ui| {
                            ui.heading(
                                egui::RichText::new("DeDex")
                                    .size(32.0)
                                    .strong(),
                            );
                            ui.label(
                                egui::RichText::new(
                                    "Pure-Rust, Zero-Config, Self-Healing Android Decompiler",
                                )
                                .color(egui::Color32::GRAY)
                                .size(15.0),
                            );
                            ui.add_space(20.0);

                            ui.columns(2, |cols| {
                                cols[0].strong("Start");
                                cols[0].add_space(6.0);
                                if cols[0]
                                    .link("📂 Open APK / AAB / XAPK / DEX / .so...")
                                    .clicked()
                                {
                                    pick_from_welcome = true;
                                }
                                if cols[0].link("⚡ One-Click Analyzer").clicked() {
                                    run_one_click_welcome = true;
                                }
                                if cols[0].link("🔌 Plugin Marketplace...").clicked() {
                                    open_mkt_welcome = true;
                                }

                                cols[0].add_space(16.0);
                                cols[0].strong("Recent");
                                cols[0].add_space(6.0);
                                if self.recent_files.is_empty() {
                                    cols[0].weak("No recent files yet.");
                                } else {
                                    for r in &self.recent_files {
                                        let short = Path::new(r)
                                            .file_name()
                                            .and_then(|s| s.to_str())
                                            .unwrap_or(r);
                                        if cols[0]
                                            .link(format!("📦 {short}"))
                                            .on_hover_text(r)
                                            .clicked()
                                        {
                                            open_from_welcome = Some(r.clone());
                                        }
                                    }
                                }

                                cols[1].strong("Walkthroughs");
                                cols[1].add_space(6.0);
                                for (title, desc, accent) in [
                                    (
                                        "☕ Human-Readable 5-Tier Decompiler",
                                        "Decompiles Dalvik/Kotlin with debug names, imports & expression inlining.",
                                        egui::Color32::from_rgb(80, 200, 120),
                                    ),
                                    (
                                        "🧪 Before / After Equivalence Verifier",
                                        "Press F5 to verify original DEX == SSA == compiled JVM .class output.",
                                        egui::Color32::from_rgb(95, 175, 245),
                                    ),
                                    (
                                        "💳 Billing & Entitlement Security Audit",
                                        "Inspects Play Billing, LicenseChecker & entitlement checks in sandbox.",
                                        egui::Color32::from_rgb(235, 185, 65),
                                    ),
                                    (
                                        "⚙ Native ELF & JNI Bridge",
                                        "Resolves Java_* & RegisterNatives to ARM64/ARMv7/x86_64 C99 code.",
                                        egui::Color32::from_rgb(180, 130, 245),
                                    ),
                                ] {
                                    egui::Frame::group(cols[1].style())
                                        .inner_margin(egui::Margin::same(8.0))
                                        .show(&mut cols[1], |ui| {
                                            ui.colored_label(accent, egui::RichText::new(title).strong());
                                            ui.small(desc);
                                        });
                                    cols[1].add_space(6.0);
                                }
                            });

                            ui.add_space(20.0);
                            ui.separator();
                            ui.add_space(6.0);
                            if ui
                                .checkbox(
                                    &mut self.show_welcome_on_startup,
                                    "Show welcome page on startup",
                                )
                                .changed()
                            {
                                UiPrefs {
                                    show_welcome_on_startup: self.show_welcome_on_startup,
                                    recent_files: self.recent_files.clone(),
                                }
                                .save();
                            }
                        });
                    });
                });
                if pick_from_welcome {
                    if let Some(picked) = pick_android_file_windows() {
                        self.path_input = picked;
                        self.show_welcome_page = false;
                        self.open_target();
                    }
                } else if let Some(path) = open_from_welcome {
                    self.path_input = path;
                    self.show_welcome_page = false;
                    self.open_target();
                } else if run_one_click_welcome {
                    self.show_welcome_page = false;
                    self.run_billing_audit_now();
                } else if open_mkt_welcome {
                    self.active_dialog = ActiveDialog::Marketplace;
                }
            } else if let Some(tab) = self.open_tabs.get_mut(self.active_center_tab) {
                match &mut tab.content {
                    EditorTabContent::DalvikClass {
                        decompiled,
                        recompilable_java,
                        selected_method_idx,
                        show_full_file,
                    } => {
                        ui.horizontal_wrapped(|ui| {
                            ui.heading(&decompiled.java_name);
                            ui.separator();
                            if ui
                                .button("⚙ Decompile")
                                .on_hover_text("Re-decompile this class with current budget & write to dedex_out/single/")
                                .clicked()
                            {
                                trigger_single_decompile = true;
                            }
                            if ui
                                .button("💾 Save .java")
                                .on_hover_text("Save this single decompiled .java file (Ctrl+S)")
                                .clicked()
                            {
                                trigger_save_single = true;
                            }
                        });
                        ui.separator();
                        if *show_full_file {
                            render_highlighted_editor(
                                ui,
                                recompilable_java,
                                "Class.java",
                                dark_mode,
                                line_numbers,
                                word_wrap,
                                scroll_to_line,
                            );
                        } else if let Some(m) = decompiled.methods.get(*selected_method_idx) {
                            render_code_viewer(
                                ui,
                                &m.data.code,
                                "method.java",
                                dark_mode,
                                line_numbers,
                                word_wrap,
                                &find_query,
                                scroll_to_line,
                            );
                        }
                    }
                    EditorTabContent::NativeOrFile {
                        archive_path,
                        code,
                        is_native_so,
                    } => {
                        let lang = SyntaxLanguage::from_path(archive_path);
                        ui.horizontal_wrapped(|ui| {
                            ui.heading(archive_path.as_str());
                            ui.small(format!("[{lang:?}]"));
                            ui.separator();
                            let btn_lbl = if *is_native_so {
                                "⚙ Decompile & Export CMake"
                            } else {
                                "📤 Export"
                            };
                            if ui.button(btn_lbl).clicked() {
                                trigger_single_decompile = true;
                            }
                            if ui.button("💾 Save File").clicked() {
                                trigger_save_single = true;
                            }
                        });
                        ui.separator();
                        if !*is_native_so && lang == SyntaxLanguage::Csv && csv_table_mode {
                            render_csv_table(ui, code, dark_mode);
                        } else if !*is_native_so && edit_mode {
                            render_highlighted_editor(
                                ui,
                                code,
                                archive_path,
                                dark_mode,
                                line_numbers,
                                word_wrap,
                                scroll_to_line,
                            );
                        } else {
                            render_code_viewer(
                                ui,
                                code,
                                archive_path,
                                dark_mode,
                                line_numbers,
                                word_wrap,
                                &find_query,
                                scroll_to_line,
                            );
                        }
                    }
                }
            } else {
                ui.centered_and_justified(|ui| {
                    ui.label("Click '📂 Open' (or drag & drop an APK/AAB/DEX/SO), click '⚙ Decompile All' for the whole package, or select any class/file to decompile individually.");
                });
            }
            if trigger_single_decompile {
                self.decompile_active_file();
            } else if trigger_save_single {
                self.export_current_java();
            }
        });

        let mkt_action = show_dialog(
            ctx,
            &mut self.active_dialog,
            &mut self.max_insns,
            &mut self.max_blocks,
            &mut self.dark_mode,
            &mut self.adb_path,
            &mut self.keystore,
            &mut self.active_decompiler,
            &self.tool_downloads,
            &mut self.status_msg,
            self.icon_tex.as_ref(),
        );
        if let Some(act) = mkt_action {
            self.handle_marketplace_action(act);
        }
        if self.show_editor_find {
            self.render_find_dialog(ctx);
        }
    }
}

impl DedexApp {
    fn active_tab_text(&self) -> Option<(String, &str)> {
        let tab = self.open_tabs.get(self.active_center_tab)?;
        let text = match &tab.content {
            EditorTabContent::DalvikClass {
                decompiled,
                selected_method_idx,
                show_full_file,
                recompilable_java,
            } => {
                if *show_full_file {
                    recompilable_java.as_str()
                } else {
                    decompiled
                        .methods
                        .get(*selected_method_idx)
                        .map(|m| m.data.code.as_str())
                        .unwrap_or("")
                }
            }
            EditorTabContent::NativeOrFile { code, .. } => code.as_str(),
        };
        Some((tab.descriptor.clone(), text))
    }

    fn find_next_in_active(&mut self) {
        self.search_dialog.record_history();
        let Some((_desc, text)) = self.active_tab_text().map(|(d, t)| (d, t.to_string())) else {
            self.search_dialog.status_text = "No active document.".to_string();
            return;
        };
        let ranges = match find_matches_with_options(
            &text,
            &self.search_dialog.find_query,
            self.search_dialog.search_mode,
            self.search_dialog.match_case,
            self.search_dialog.whole_word,
            self.search_dialog.dot_matches_newline,
        ) {
            Ok(r) => r,
            Err(e) => {
                self.search_dialog.status_text = e;
                return;
            }
        };
        if ranges.is_empty() {
            self.search_dialog.current_match_cursor = None;
            self.search_dialog.status_text = "0 matches found.".to_string();
            return;
        }
        let len = ranges.len();
        let next_idx = match self.search_dialog.current_match_cursor {
            Some(raw_curr) => {
                let curr = raw_curr.min(len - 1);
                if self.search_dialog.backward_direction {
                    if curr == 0 {
                        if self.search_dialog.wrap_around {
                            len - 1
                        } else {
                            self.search_dialog.status_text = "Reached top of document.".to_string();
                            return;
                        }
                    } else {
                        curr - 1
                    }
                } else if curr + 1 >= len {
                    if self.search_dialog.wrap_around {
                        0
                    } else {
                        self.search_dialog.status_text = "Reached end of document.".to_string();
                        return;
                    }
                } else {
                    curr + 1
                }
            }
            None => {
                if self.search_dialog.backward_direction {
                    len - 1
                } else {
                    0
                }
            }
        };
        self.search_dialog.current_match_cursor = Some(next_idx);
        let (line, _) = byte_offset_to_line_and_preview(&text, ranges[next_idx].0);
        self.pending_scroll_to_line = Some(line);
        self.search_dialog.status_text = format!("Match {} of {} (line {line})", next_idx + 1, len);
        self.status_msg = self.search_dialog.status_text.clone();
    }

    fn count_in_active(&mut self) {
        self.search_dialog.record_history();
        let Some((_desc, text)) = self.active_tab_text() else {
            self.search_dialog.status_text = "No active document.".to_string();
            return;
        };
        match find_matches_with_options(
            text,
            &self.search_dialog.find_query,
            self.search_dialog.search_mode,
            self.search_dialog.match_case,
            self.search_dialog.whole_word,
            self.search_dialog.dot_matches_newline,
        ) {
            Ok(ranges) => {
                self.search_dialog.status_text =
                    format!("Count: {} match(es) in current document.", ranges.len());
            }
            Err(e) => self.search_dialog.status_text = e,
        }
    }

    fn find_all_in_current_doc(&mut self) {
        self.search_dialog.record_history();
        self.search_dialog.results.clear();
        let Some(tab) = self.open_tabs.get(self.active_center_tab) else {
            self.search_dialog.status_text = "No active document.".to_string();
            return;
        };
        let title = tab.short_name.clone();
        let tab_idx = self.active_center_tab;
        let Some((_desc, text)) = self.active_tab_text().map(|(d, t)| (d, t.to_string())) else {
            return;
        };
        match find_matches_with_options(
            &text,
            &self.search_dialog.find_query,
            self.search_dialog.search_mode,
            self.search_dialog.match_case,
            self.search_dialog.whole_word,
            self.search_dialog.dot_matches_newline,
        ) {
            Ok(ranges) => {
                for (start, _) in &ranges {
                    let (line, preview) = byte_offset_to_line_and_preview(&text, *start);
                    self.search_dialog.results.push(SearchHit {
                        tab_idx: Some(tab_idx),
                        descriptor: None,
                        file_path: None,
                        title: title.clone(),
                        line,
                        preview,
                    });
                }
                self.search_dialog.status_text =
                    format!("Found {} hit(s) in {title}.", ranges.len());
            }
            Err(e) => self.search_dialog.status_text = e,
        }
    }

    fn find_all_in_all_open_docs(&mut self) {
        self.search_dialog.record_history();
        self.search_dialog.results.clear();
        let mut total = 0usize;
        for (idx, tab) in self.open_tabs.iter().enumerate() {
            let text = match &tab.content {
                EditorTabContent::DalvikClass {
                    decompiled,
                    selected_method_idx,
                    show_full_file,
                    recompilable_java,
                } => {
                    if *show_full_file {
                        recompilable_java.as_str()
                    } else {
                        decompiled
                            .methods
                            .get(*selected_method_idx)
                            .map(|m| m.data.code.as_str())
                            .unwrap_or("")
                    }
                }
                EditorTabContent::NativeOrFile { code, .. } => code.as_str(),
            };
            match find_matches_with_options(
                text,
                &self.search_dialog.find_query,
                self.search_dialog.search_mode,
                self.search_dialog.match_case,
                self.search_dialog.whole_word,
                self.search_dialog.dot_matches_newline,
            ) {
                Ok(ranges) => {
                    for (start, _) in &ranges {
                        let (line, preview) = byte_offset_to_line_and_preview(text, *start);
                        self.search_dialog.results.push(SearchHit {
                            tab_idx: Some(idx),
                            descriptor: None,
                            file_path: None,
                            title: tab.short_name.clone(),
                            line,
                            preview,
                        });
                    }
                    total += ranges.len();
                }
                Err(e) => {
                    self.search_dialog.status_text = e;
                    return;
                }
            }
        }
        self.search_dialog.status_text = format!(
            "Found {total} hit(s) across {} opened document(s).",
            self.open_tabs.len()
        );
    }

    fn replace_one_in_active(&mut self) {
        self.search_dialog.record_history();
        let idx = self.search_dialog.current_match_cursor.unwrap_or(0);
        let mode = self.search_dialog.search_mode;
        let match_case = self.search_dialog.match_case;
        let whole_word = self.search_dialog.whole_word;
        let dot_nl = self.search_dialog.dot_matches_newline;
        let q = self.search_dialog.find_query.clone();
        let rep = self.search_dialog.replace_query.clone();
        let Some(tab) = self.open_tabs.get_mut(self.active_center_tab) else {
            self.search_dialog.status_text = "No active document.".to_string();
            return;
        };
        let res = match &mut tab.content {
            EditorTabContent::NativeOrFile {
                code,
                is_native_so: false,
                ..
            } => {
                replace_one_with_options(code, &q, &rep, mode, match_case, whole_word, dot_nl, idx)
            }
            EditorTabContent::DalvikClass {
                recompilable_java,
                show_full_file: true,
                ..
            } => replace_one_with_options(
                recompilable_java,
                &q,
                &rep,
                mode,
                match_case,
                whole_word,
                dot_nl,
                idx,
            ),
            _ => {
                self.search_dialog.status_text =
                    "Active view is read-only (switch to Full Class or editable file).".to_string();
                return;
            }
        };
        match res {
            Ok(true) => {
                self.search_dialog.status_text = "Replaced 1 occurrence.".to_string();
                self.status_msg = self.search_dialog.status_text.clone();
            }
            Ok(false) => {
                self.search_dialog.status_text = "No matching occurrence found.".to_string()
            }
            Err(e) => self.search_dialog.status_text = e,
        }
    }

    fn replace_all_in_active(&mut self) {
        self.search_dialog.record_history();
        let mode = self.search_dialog.search_mode;
        let match_case = self.search_dialog.match_case;
        let whole_word = self.search_dialog.whole_word;
        let dot_nl = self.search_dialog.dot_matches_newline;
        let q = self.search_dialog.find_query.clone();
        let rep = self.search_dialog.replace_query.clone();
        let Some(tab) = self.open_tabs.get_mut(self.active_center_tab) else {
            self.search_dialog.status_text = "No active document.".to_string();
            return;
        };
        let res = match &mut tab.content {
            EditorTabContent::NativeOrFile {
                code,
                is_native_so: false,
                ..
            } => replace_all_with_options(code, &q, &rep, mode, match_case, whole_word, dot_nl),
            EditorTabContent::DalvikClass {
                recompilable_java,
                show_full_file: true,
                ..
            } => replace_all_with_options(
                recompilable_java,
                &q,
                &rep,
                mode,
                match_case,
                whole_word,
                dot_nl,
            ),
            _ => {
                self.search_dialog.status_text =
                    "Active view is read-only (switch to Full Class or editable file).".to_string();
                return;
            }
        };
        match res {
            Ok(cnt) => {
                self.search_dialog.status_text = format!("Replaced {cnt} occurrence(s).");
                self.status_msg = self.search_dialog.status_text.clone();
            }
            Err(e) => self.search_dialog.status_text = e,
        }
    }

    fn replace_all_in_all_open_docs(&mut self) {
        self.search_dialog.record_history();
        let mode = self.search_dialog.search_mode;
        let match_case = self.search_dialog.match_case;
        let whole_word = self.search_dialog.whole_word;
        let dot_nl = self.search_dialog.dot_matches_newline;
        let q = self.search_dialog.find_query.clone();
        let rep = self.search_dialog.replace_query.clone();
        let mut total = 0usize;
        for tab in &mut self.open_tabs {
            let res = match &mut tab.content {
                EditorTabContent::NativeOrFile {
                    code,
                    is_native_so: false,
                    ..
                } => replace_all_with_options(code, &q, &rep, mode, match_case, whole_word, dot_nl),
                EditorTabContent::DalvikClass {
                    recompilable_java,
                    show_full_file: true,
                    ..
                } => replace_all_with_options(
                    recompilable_java,
                    &q,
                    &rep,
                    mode,
                    match_case,
                    whole_word,
                    dot_nl,
                ),
                _ => Ok(0),
            };
            match res {
                Ok(cnt) => total += cnt,
                Err(e) => {
                    self.search_dialog.status_text = e;
                    return;
                }
            }
        }
        self.search_dialog.status_text = format!(
            "Replaced {total} occurrence(s) across {} opened document(s).",
            self.open_tabs.len()
        );
        self.status_msg = self.search_dialog.status_text.clone();
    }

    fn find_in_files_on_disk(&mut self, do_replace: bool) {
        self.search_dialog.record_history();
        self.search_dialog.results.clear();
        let dir = PathBuf::from(self.search_dialog.directory.trim());
        if !dir.is_dir() {
            self.search_dialog.status_text = format!("Directory not found: {}", dir.display());
            return;
        }
        let files = collect_matching_files(
            &dir,
            &self.search_dialog.filters,
            self.search_dialog.in_all_subfolders,
            self.search_dialog.in_hidden_folders,
        );
        let mut total_hits = 0usize;
        let mut touched_files = 0usize;
        for path in files {
            let Ok(mut content) = std::fs::read_to_string(&path) else {
                continue;
            };
            if do_replace {
                match replace_all_with_options(
                    &mut content,
                    &self.search_dialog.find_query,
                    &self.search_dialog.replace_query,
                    self.search_dialog.search_mode,
                    self.search_dialog.match_case,
                    self.search_dialog.whole_word,
                    self.search_dialog.dot_matches_newline,
                ) {
                    Ok(cnt) if cnt > 0 => {
                        if std::fs::write(&path, &content).is_ok() {
                            total_hits += cnt;
                            touched_files += 1;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        self.search_dialog.status_text = e;
                        return;
                    }
                }
            } else {
                match find_matches_with_options(
                    &content,
                    &self.search_dialog.find_query,
                    self.search_dialog.search_mode,
                    self.search_dialog.match_case,
                    self.search_dialog.whole_word,
                    self.search_dialog.dot_matches_newline,
                ) {
                    Ok(ranges) => {
                        if !ranges.is_empty() {
                            touched_files += 1;
                        }
                        let file_str = path.to_string_lossy().to_string();
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| file_str.clone());
                        for (start, _) in &ranges {
                            let (line, preview) = byte_offset_to_line_and_preview(&content, *start);
                            self.search_dialog.results.push(SearchHit {
                                tab_idx: None,
                                descriptor: None,
                                file_path: Some(file_str.clone()),
                                title: name.clone(),
                                line,
                                preview,
                            });
                        }
                        total_hits += ranges.len();
                    }
                    Err(e) => {
                        self.search_dialog.status_text = e;
                        return;
                    }
                }
            }
        }
        self.search_dialog.status_text = if do_replace {
            format!("Replaced {total_hits} occurrence(s) in {touched_files} file(s).")
        } else {
            format!("Found {total_hits} hit(s) in {touched_files} file(s).")
        };
    }

    fn find_in_projects(&mut self) {
        self.search_dialog.record_history();
        self.search_dialog.results.clear();
        let mut total = 0usize;
        if self.search_dialog.project_panel_2 {
            for (idx, tab) in self.open_tabs.iter().enumerate() {
                if !matches_glob_filters(&tab.short_name, &self.search_dialog.filters) {
                    continue;
                }
                let text = match &tab.content {
                    EditorTabContent::DalvikClass {
                        recompilable_java,
                        show_full_file: true,
                        ..
                    } => recompilable_java.as_str(),
                    EditorTabContent::DalvikClass {
                        decompiled,
                        selected_method_idx,
                        ..
                    } => decompiled
                        .methods
                        .get(*selected_method_idx)
                        .map(|m| m.data.code.as_str())
                        .unwrap_or(""),
                    EditorTabContent::NativeOrFile { code, .. } => code.as_str(),
                };
                if let Ok(ranges) = find_matches_with_options(
                    text,
                    &self.search_dialog.find_query,
                    self.search_dialog.search_mode,
                    self.search_dialog.match_case,
                    self.search_dialog.whole_word,
                    self.search_dialog.dot_matches_newline,
                ) {
                    for (start, _) in &ranges {
                        let (line, preview) = byte_offset_to_line_and_preview(text, *start);
                        self.search_dialog.results.push(SearchHit {
                            tab_idx: Some(idx),
                            descriptor: None,
                            file_path: None,
                            title: tab.short_name.clone(),
                            line,
                            preview,
                        });
                    }
                    total += ranges.len();
                }
            }
        }
        if self.search_dialog.project_panel_1 {
            for cls_desc in &self.classes {
                let java_file_hint = format!(
                    "{}.java",
                    cls_desc
                        .trim_start_matches('L')
                        .trim_end_matches(';')
                        .replace('$', "_")
                );
                if !matches_glob_filters(&java_file_hint, &self.search_dialog.filters) {
                    continue;
                }
                if let Ok(ranges) = find_matches_with_options(
                    cls_desc,
                    &self.search_dialog.find_query,
                    self.search_dialog.search_mode,
                    self.search_dialog.match_case,
                    self.search_dialog.whole_word,
                    self.search_dialog.dot_matches_newline,
                ) {
                    if !ranges.is_empty() {
                        self.search_dialog.results.push(SearchHit {
                            tab_idx: None,
                            descriptor: Some(cls_desc.clone()),
                            file_path: None,
                            title: cls_desc.clone(),
                            line: 1,
                            preview: format!("Class: {cls_desc}"),
                        });
                        total += ranges.len();
                    }
                }
            }
        }
        self.search_dialog.status_text = format!("Find in Projects: {total} match(es).");
    }

    fn mark_all_in_active(&mut self) {
        self.search_dialog.record_history();
        if self.search_dialog.purge_for_each_search {
            self.search_dialog.marked_lines.clear();
        }
        let Some((desc, text)) = self.active_tab_text() else {
            self.search_dialog.status_text = "No active document.".to_string();
            return;
        };
        let desc_owned = desc;
        match find_matches_with_options(
            text,
            &self.search_dialog.find_query,
            self.search_dialog.search_mode,
            self.search_dialog.match_case,
            self.search_dialog.whole_word,
            self.search_dialog.dot_matches_newline,
        ) {
            Ok(ranges) => {
                let mut lines: Vec<usize> = ranges
                    .iter()
                    .map(|(s, _)| byte_offset_to_line_and_preview(text, *s).0)
                    .collect();
                lines.sort_unstable();
                lines.dedup();
                let count = lines.len();
                self.search_dialog.marked_lines.insert(desc_owned, lines);
                self.search_dialog.status_text =
                    format!("Marked {count} line(s) ({} total match(es)).", ranges.len());
            }
            Err(e) => self.search_dialog.status_text = e,
        }
    }

    fn copy_marked_text(&mut self, ctx: &egui::Context) {
        let Some((desc, text)) = self.active_tab_text() else {
            self.search_dialog.status_text = "No active document.".to_string();
            return;
        };
        let copied = if let Some(lines) = self.search_dialog.marked_lines.get(&desc) {
            let all_lines: Vec<&str> = text.lines().collect();
            lines
                .iter()
                .filter_map(|&ln| all_lines.get(ln.saturating_sub(1)).copied())
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            String::new()
        };
        if copied.is_empty() {
            self.search_dialog.status_text = "No marked lines to copy.".to_string();
        } else {
            let line_count = copied.lines().count();
            ctx.copy_text(copied);
            self.search_dialog.status_text =
                format!("Copied {line_count} marked line(s) to clipboard.");
        }
    }

    fn render_find_dialog(&mut self, ctx: &egui::Context) {
        let mut open = self.show_editor_find;
        let title = self.search_dialog.active_tab.title();
        let win_id = egui::Id::new("dedex_find_dialog_v3");
        let is_top_window =
            ctx.top_layer_id() == Some(egui::LayerId::new(egui::Order::Middle, win_id));
        let mut frame = egui::Frame::window(&ctx.style());
        if self.search_dialog.transparency_enabled
            && (self.search_dialog.transparency_mode == TransparencyMode::Always
                || (self.search_dialog.transparency_mode == TransparencyMode::OnLosingFocus
                    && !is_top_window))
        {
            let a = (self.search_dialog.transparency_alpha.clamp(0.25, 1.0) * 255.0) as u8;
            let c = frame.fill;
            frame.fill = egui::Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a);
        }

        if self.search_dialog.follow_current_doc {
            if let Some(tab) = self.open_tabs.get(self.active_center_tab) {
                if let EditorTabContent::NativeOrFile { archive_path, .. } = &tab.content {
                    if let Some(parent) = Path::new(archive_path).parent() {
                        if parent.is_dir() {
                            self.search_dialog.directory = parent.to_string_lossy().to_string();
                        }
                    }
                }
            } else if !self.path_input.trim().is_empty() {
                if let Some(parent) = Path::new(self.path_input.trim()).parent() {
                    if parent.is_dir() {
                        self.search_dialog.directory = parent.to_string_lossy().to_string();
                    }
                }
            }
        }

        let mut hit_to_jump: Option<SearchHit> = None;

        egui::Window::new(title)
            .id(win_id)
            .open(&mut open)
            .frame(frame)
            .min_width(605.0)
            .max_width(605.0)
            .resizable(false)
            .show(ctx, |ui| {
                // Tab bar: Find | Replace | Find in Files | Find in Projects | Mark
                ui.horizontal(|ui| {
                    for (tab, label) in [
                        (SearchDialogTab::Find, "Find"),
                        (SearchDialogTab::Replace, "Replace"),
                        (SearchDialogTab::FindInFiles, "Find in Files"),
                        (SearchDialogTab::FindInProjects, "Find in Projects"),
                        (SearchDialogTab::Mark, "Mark"),
                    ] {
                        if ui
                            .selectable_label(self.search_dialog.active_tab == tab, label)
                            .clicked()
                        {
                            self.search_dialog.active_tab = tab;
                            self.search_dialog.current_match_cursor = None;
                        }
                    }
                });
                ui.separator();

                let tab = self.search_dialog.active_tab;
                let btn_w = if self.search_dialog.collapsed {
                    185.0_f32
                } else {
                    215.0_f32
                };
                let toggle_w = 24.0_f32;
                let right_col_w = if self.search_dialog.collapsed {
                    btn_w + toggle_w + 6.0
                } else {
                    btn_w
                };
                let left_w = 360.0_f32;
                let input_w = 235.0_f32;

                ui.horizontal_top(|ui| {
                    // Left column: Inputs + Options (takes all remaining width)
                    ui.vertical(|ui| {
                        ui.set_width(left_w);
                        ui.horizontal(|ui| {
                            ui.label("Find what:     ");
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.search_dialog.find_query)
                                    .desired_width(input_w),
                            );
                            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                self.find_next_in_active();
                            }
                            if !self.search_dialog.find_history.is_empty() {
                                egui::ComboBox::from_id_salt("find_hist_combo")
                                    .width(20.0)
                                    .selected_text("")
                                    .show_ui(ui, |ui| {
                                        for h in &self.search_dialog.find_history {
                                            if ui.selectable_label(false, h).clicked() {
                                                self.search_dialog.find_query = h.clone();
                                            }
                                        }
                                    });
                            }
                        });

                        if matches!(
                            tab,
                            SearchDialogTab::Replace
                                | SearchDialogTab::FindInFiles
                                | SearchDialogTab::FindInProjects
                        ) {
                            ui.horizontal(|ui| {
                                ui.label("Replace with:");
                                ui.add(
                                    egui::TextEdit::singleline(
                                        &mut self.search_dialog.replace_query,
                                    )
                                    .desired_width((input_w - 28.0).max(130.0)),
                                );
                                if ui
                                    .small_button("⇅")
                                    .on_hover_text("Swap Find and Replace")
                                    .clicked()
                                {
                                    std::mem::swap(
                                        &mut self.search_dialog.find_query,
                                        &mut self.search_dialog.replace_query,
                                    );
                                }
                            });
                        }

                        if !self.search_dialog.collapsed {
                            if matches!(
                                tab,
                                SearchDialogTab::FindInFiles | SearchDialogTab::FindInProjects
                            ) {
                                ui.horizontal(|ui| {
                                    ui.label("Filters:          ");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.search_dialog.filters)
                                            .desired_width(input_w)
                                            .hint_text("*.java;*.xml;*.*"),
                                    );
                                });
                            }

                            if tab == SearchDialogTab::FindInFiles {
                                ui.horizontal(|ui| {
                                    ui.label("Directory:     ");
                                    ui.add(
                                        egui::TextEdit::singleline(
                                            &mut self.search_dialog.directory,
                                        )
                                        .desired_width((input_w - 30.0).max(130.0)),
                                    );
                                    if ui.button("...").on_hover_text("Browse Directory").clicked()
                                    {
                                        if let Some(folder) = pick_folder_windows() {
                                            self.search_dialog.directory = folder;
                                        }
                                    }
                                });
                            }

                            ui.add_space(6.0);
                            if tab == SearchDialogTab::Mark {
                                ui.checkbox(&mut self.search_dialog.bookmark_line, "Bookmark line");
                                ui.checkbox(
                                    &mut self.search_dialog.purge_for_each_search,
                                    "Purge for each search",
                                );
                            }
                            if matches!(
                                tab,
                                SearchDialogTab::Find
                                    | SearchDialogTab::Replace
                                    | SearchDialogTab::Mark
                            ) {
                                ui.checkbox(
                                    &mut self.search_dialog.backward_direction,
                                    "Backward direction",
                                );
                            }
                            ui.checkbox(
                                &mut self.search_dialog.whole_word,
                                "Match whole word only",
                            );
                            ui.checkbox(&mut self.search_dialog.match_case, "Match case");
                            if matches!(
                                tab,
                                SearchDialogTab::Find
                                    | SearchDialogTab::Replace
                                    | SearchDialogTab::Mark
                            ) {
                                ui.checkbox(&mut self.search_dialog.wrap_around, "Wrap around");
                            }
                        }
                    });

                    // Right column: Compact 2-button bar when collapsed, full action buttons when expanded
                    ui.vertical(|ui| {
                        ui.set_width(right_col_w);
                        if self.search_dialog.collapsed {
                            match tab {
                                SearchDialogTab::Find => {
                                    if ui
                                        .add_sized([btn_w, 24.0], egui::Button::new("Find Next"))
                                        .clicked()
                                    {
                                        self.find_next_in_active();
                                    }
                                    ui.horizontal(|ui| {
                                        if ui
                                            .add_sized([btn_w, 24.0], egui::Button::new("Count"))
                                            .clicked()
                                        {
                                            self.count_in_active();
                                        }
                                        if ui
                                            .add_sized([toggle_w, 24.0], egui::Button::new("v"))
                                            .on_hover_text("Expand Search Dialog")
                                            .clicked()
                                        {
                                            self.search_dialog.collapsed = false;
                                        }
                                    });
                                }
                                SearchDialogTab::Replace => {
                                    if ui
                                        .add_sized([btn_w, 24.0], egui::Button::new("Find Next"))
                                        .clicked()
                                    {
                                        self.find_next_in_active();
                                    }
                                    ui.horizontal(|ui| {
                                        if ui
                                            .add_sized([btn_w, 24.0], egui::Button::new("Replace"))
                                            .clicked()
                                        {
                                            self.replace_one_in_active();
                                        }
                                        if ui
                                            .add_sized([toggle_w, 24.0], egui::Button::new("v"))
                                            .on_hover_text("Expand Search Dialog")
                                            .clicked()
                                        {
                                            self.search_dialog.collapsed = false;
                                        }
                                    });
                                }
                                SearchDialogTab::FindInFiles => {
                                    if ui
                                        .add_sized([btn_w, 24.0], egui::Button::new("Find All"))
                                        .clicked()
                                    {
                                        self.find_in_files_on_disk(false);
                                    }
                                    ui.horizontal(|ui| {
                                        if ui
                                            .add_sized(
                                                [btn_w, 24.0],
                                                egui::Button::new("Replace in Files"),
                                            )
                                            .clicked()
                                        {
                                            self.find_in_files_on_disk(true);
                                        }
                                        if ui
                                            .add_sized([toggle_w, 24.0], egui::Button::new("v"))
                                            .on_hover_text("Expand Search Dialog")
                                            .clicked()
                                        {
                                            self.search_dialog.collapsed = false;
                                        }
                                    });
                                }
                                SearchDialogTab::FindInProjects => {
                                    if ui
                                        .add_sized([btn_w, 24.0], egui::Button::new("Find All"))
                                        .clicked()
                                    {
                                        self.find_in_projects();
                                    }
                                    ui.horizontal(|ui| {
                                        if ui
                                            .add_sized(
                                                [btn_w, 24.0],
                                                egui::Button::new("Replace in Projects"),
                                            )
                                            .clicked()
                                        {
                                            self.replace_all_in_all_open_docs();
                                        }
                                        if ui
                                            .add_sized([toggle_w, 24.0], egui::Button::new("v"))
                                            .on_hover_text("Expand Search Dialog")
                                            .clicked()
                                        {
                                            self.search_dialog.collapsed = false;
                                        }
                                    });
                                }
                                SearchDialogTab::Mark => {
                                    if ui
                                        .add_sized([btn_w, 24.0], egui::Button::new("Mark All"))
                                        .clicked()
                                    {
                                        self.mark_all_in_active();
                                    }
                                    ui.horizontal(|ui| {
                                        if ui
                                            .add_sized(
                                                [btn_w, 24.0],
                                                egui::Button::new("Clear all marks"),
                                            )
                                            .clicked()
                                        {
                                            self.search_dialog.marked_lines.clear();
                                            self.search_dialog.status_text =
                                                "Cleared all marks.".to_string();
                                        }
                                        if ui
                                            .add_sized([toggle_w, 24.0], egui::Button::new("v"))
                                            .on_hover_text("Expand Search Dialog")
                                            .clicked()
                                        {
                                            self.search_dialog.collapsed = false;
                                        }
                                    });
                                }
                            }
                        } else {
                            match tab {
                                SearchDialogTab::Find => {
                                    if ui
                                        .add_sized([btn_w, 24.0], egui::Button::new("Find Next"))
                                        .clicked()
                                    {
                                        self.find_next_in_active();
                                    }
                                    if ui
                                        .add_sized([btn_w, 24.0], egui::Button::new("Count"))
                                        .clicked()
                                    {
                                        self.count_in_active();
                                    }
                                    ui.checkbox(
                                        &mut self.search_dialog.in_selection,
                                        "In selection",
                                    );
                                    if ui
                                        .add_sized(
                                            [btn_w, 24.0],
                                            egui::Button::new("Find All in Current Document"),
                                        )
                                        .clicked()
                                    {
                                        self.find_all_in_current_doc();
                                    }
                                    if ui
                                        .add_sized(
                                            [btn_w, 24.0],
                                            egui::Button::new("Find All in All Opened Documents"),
                                        )
                                        .clicked()
                                    {
                                        self.find_all_in_all_open_docs();
                                    }
                                }
                                SearchDialogTab::Replace => {
                                    if ui
                                        .add_sized([btn_w, 24.0], egui::Button::new("Find Next"))
                                        .clicked()
                                    {
                                        self.find_next_in_active();
                                    }
                                    if ui
                                        .add_sized([btn_w, 24.0], egui::Button::new("Replace"))
                                        .clicked()
                                    {
                                        self.replace_one_in_active();
                                    }
                                    ui.checkbox(
                                        &mut self.search_dialog.in_selection,
                                        "In selection",
                                    );
                                    if ui
                                        .add_sized([btn_w, 24.0], egui::Button::new("Replace All"))
                                        .clicked()
                                    {
                                        self.replace_all_in_active();
                                    }
                                    if ui
                                        .add_sized(
                                            [btn_w, 24.0],
                                            egui::Button::new(
                                                "Replace All in All Opened Documents",
                                            ),
                                        )
                                        .clicked()
                                    {
                                        self.replace_all_in_all_open_docs();
                                    }
                                }
                                SearchDialogTab::FindInFiles => {
                                    if ui
                                        .add_sized([btn_w, 24.0], egui::Button::new("Find All"))
                                        .clicked()
                                    {
                                        self.find_in_files_on_disk(false);
                                    }
                                    if ui
                                        .add_sized(
                                            [btn_w, 24.0],
                                            egui::Button::new("Replace in Files"),
                                        )
                                        .clicked()
                                    {
                                        self.find_in_files_on_disk(true);
                                    }
                                    ui.checkbox(
                                        &mut self.search_dialog.follow_current_doc,
                                        "Follow current doc.",
                                    );
                                    ui.checkbox(
                                        &mut self.search_dialog.in_all_subfolders,
                                        "In all sub-folders",
                                    );
                                    ui.checkbox(
                                        &mut self.search_dialog.in_hidden_folders,
                                        "In hidden folders",
                                    );
                                }
                                SearchDialogTab::FindInProjects => {
                                    if ui
                                        .add_sized([btn_w, 24.0], egui::Button::new("Find All"))
                                        .clicked()
                                    {
                                        self.find_in_projects();
                                    }
                                    if ui
                                        .add_sized(
                                            [btn_w, 24.0],
                                            egui::Button::new("Replace in Projects"),
                                        )
                                        .clicked()
                                    {
                                        self.replace_all_in_all_open_docs();
                                    }
                                    ui.checkbox(
                                        &mut self.search_dialog.project_panel_1,
                                        "Project Panel 1 (Package)",
                                    );
                                    ui.checkbox(
                                        &mut self.search_dialog.project_panel_2,
                                        "Project Panel 2 (Open Tabs)",
                                    );
                                    ui.checkbox(
                                        &mut self.search_dialog.project_panel_3,
                                        "Project Panel 3 (Reports)",
                                    );
                                }
                                SearchDialogTab::Mark => {
                                    if ui
                                        .add_sized([btn_w, 24.0], egui::Button::new("Mark All"))
                                        .clicked()
                                    {
                                        self.mark_all_in_active();
                                    }
                                    if ui
                                        .add_sized(
                                            [btn_w, 24.0],
                                            egui::Button::new("Clear all marks"),
                                        )
                                        .clicked()
                                    {
                                        self.search_dialog.marked_lines.clear();
                                        self.search_dialog.status_text =
                                            "Cleared all marks.".to_string();
                                    }
                                    if ui
                                        .add_sized(
                                            [btn_w, 24.0],
                                            egui::Button::new("Copy Marked Text"),
                                        )
                                        .clicked()
                                    {
                                        self.copy_marked_text(ctx);
                                    }
                                }
                            }
                            if ui
                                .add_sized([btn_w, 24.0], egui::Button::new("Close"))
                                .clicked()
                            {
                                self.show_editor_find = false;
                            }
                        }
                    });
                });

                if !self.search_dialog.collapsed {
                    ui.separator();
                    ui.horizontal_top(|ui| {
                        ui.group(|ui| {
                            ui.vertical(|ui| {
                                ui.set_width(275.0);
                                ui.strong("Search Mode");
                                ui.radio_value(
                                    &mut self.search_dialog.search_mode,
                                    SearchMode::Normal,
                                    "Normal",
                                );
                                ui.radio_value(
                                    &mut self.search_dialog.search_mode,
                                    SearchMode::Extended,
                                    r"Extended (\n, \r, \t, \0, \x...)",
                                );
                                ui.horizontal(|ui| {
                                    ui.radio_value(
                                        &mut self.search_dialog.search_mode,
                                        SearchMode::Regex,
                                        "Regular expression",
                                    );
                                    ui.add_enabled(
                                        self.search_dialog.search_mode == SearchMode::Regex,
                                        egui::Checkbox::new(
                                            &mut self.search_dialog.dot_matches_newline,
                                            ". matches newline",
                                        ),
                                    );
                                });
                            });
                        });

                        ui.group(|ui| {
                            ui.vertical(|ui| {
                                ui.set_width(245.0);
                                ui.checkbox(
                                    &mut self.search_dialog.transparency_enabled,
                                    "Transparency",
                                );
                                ui.add_enabled_ui(self.search_dialog.transparency_enabled, |ui| {
                                    ui.radio_value(
                                        &mut self.search_dialog.transparency_mode,
                                        TransparencyMode::OnLosingFocus,
                                        "On losing focus",
                                    );
                                    ui.radio_value(
                                        &mut self.search_dialog.transparency_mode,
                                        TransparencyMode::Always,
                                        "Always",
                                    );
                                    ui.add(egui::Slider::new(
                                        &mut self.search_dialog.transparency_alpha,
                                        0.25..=1.0,
                                    ));
                                });
                            });
                        });

                        ui.vertical(|ui| {
                            ui.add_space(66.0);
                            if ui
                                .add_sized([toggle_w, 24.0], egui::Button::new("^"))
                                .on_hover_text("Collapse to compact search bar")
                                .clicked()
                            {
                                self.search_dialog.collapsed = true;
                            }
                        });
                    });
                }

                if !self.search_dialog.status_text.is_empty() {
                    ui.small(&self.search_dialog.status_text);
                }

                if !self.search_dialog.results.is_empty() {
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .max_height(140.0)
                        .show(ui, |ui| {
                            for hit in &self.search_dialog.results {
                                let lbl = format!("{}:{}  {}", hit.title, hit.line, hit.preview);
                                if ui.selectable_label(false, lbl).clicked() {
                                    hit_to_jump = Some(hit.clone());
                                }
                            }
                        });
                }
            });

        if !open {
            self.show_editor_find = false;
        }
        if let Some(hit) = hit_to_jump {
            if let Some(tab_idx) = hit.tab_idx {
                if tab_idx < self.open_tabs.len() {
                    self.show_welcome_page = false;
                    self.active_center_tab = tab_idx;
                    self.pending_scroll_to_line = Some(hit.line);
                }
            } else if let Some(desc) = hit.descriptor {
                self.select_class(&desc);
                self.pending_scroll_to_line = Some(hit.line);
            } else if let Some(file_path) = hit.file_path {
                if let Ok(content) = std::fs::read_to_string(&file_path) {
                    let short = Path::new(&file_path)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| file_path.clone());
                    self.open_tabs.push(OpenClassTab {
                        descriptor: file_path.clone(),
                        short_name: short,
                        is_dalvik: false,
                        content: EditorTabContent::NativeOrFile {
                            archive_path: file_path,
                            code: content,
                            is_native_so: false,
                        },
                    });
                    self.show_welcome_page = false;
                    self.active_center_tab = self.open_tabs.len() - 1;
                    self.pending_scroll_to_line = Some(hit.line);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_file_tree_node(
    ui: &mut egui::Ui,
    node: &FileTreeNode,
    prefix: &str,
    epoch: u64,
    default_open: bool,
    active_path: Option<&str>,
    dex_method_counts: &HashMap<String, usize>,
    clicked_out: &mut Option<String>,
) {
    for (folder_name, child) in &node.folders {
        let folder_id = format!("{prefix}/{folder_name}");
        let item_total = child.folders.len() + child.files.len();
        let display_name = if prefix == "root" && folder_name == "res" {
            format!("📁 res (resources) ({item_total})")
        } else {
            format!("📁 {folder_name} ({item_total})")
        };
        egui::CollapsingHeader::new(
            egui::RichText::new(display_name).color(egui::Color32::from_rgb(235, 195, 95)),
        )
        .id_salt((epoch, &folder_id))
        .default_open(default_open)
        .show(ui, |ui| {
            render_file_tree_node(
                ui,
                child,
                &folder_id,
                epoch,
                default_open,
                active_path,
                dex_method_counts,
                clicked_out,
            );
        });
    }
    for (file_name, full_path) in &node.files {
        let icon = if file_name.ends_with(".so") {
            "⚙"
        } else if file_name.ends_with(".dex") {
            "📄"
        } else if file_name.ends_with(".xml") {
            "📋"
        } else {
            "📄"
        };
        let label = if let Some(cnt) = dex_method_counts.get(full_path) {
            format!("{icon} {file_name} ({cnt} methods)")
        } else {
            format!("{icon} {file_name}")
        };
        let selected = active_path == Some(full_path.as_str());
        if ui
            .selectable_label(selected, label)
            .on_hover_text(full_path)
            .clicked()
        {
            *clicked_out = Some(full_path.clone());
        }
    }
}

fn load_app_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(ICON_PNG).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

fn main() -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1440.0, 900.0])
        .with_min_inner_size([640.0, 480.0])
        .with_drag_and_drop(true)
        .with_minimize_button(true)
        .with_maximize_button(true)
        .with_close_button(true)
        .with_title("DeDex — Pure-Rust Android Decompiler");
    if let Some(icon) = load_app_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "DeDex",
        options,
        Box::new(|_cc| Ok(Box::new(DedexApp::default()))),
    )
}

fn decompile_class_entry_from_buffers(
    dex_buffers: &[Vec<u8>],
    class_locations: &HashMap<String, (usize, u32)>,
    proguard_map: Option<&ProguardMapping>,
    resource_id_map: &HashMap<u32, String>,
    desc: &str,
    budget: &BudgetConfig,
    show_full_file: bool,
) -> Option<OpenClassTab> {
    let build_tab = |dex: &DexFile<'_>, outline: &dedex_dex::ClassOutline| -> OpenClassTab {
        let mut cls = decompile_class(dex, outline, budget);
        cls.methods = cls
            .methods
            .into_iter()
            .map(|mut m| {
                m = verify_and_heal_method(m, None);
                if !resource_id_map.is_empty() {
                    m.data.code = resolve_android_resources(&m.data.code, resource_id_map);
                }
                m
            })
            .collect();
        let mut recomp = emit_recompilable_java_unit(dex, outline, &cls);
        if !resource_id_map.is_empty() {
            recomp = resolve_android_resources(&recomp, resource_id_map);
        }
        if let Some(map) = proguard_map {
            let retraced = map.retrace_class(&cls.java_name);
            if retraced != cls.java_name {
                let short_orig = retraced.rsplit('.').next().unwrap_or(retraced);
                let short_obf = cls.java_name.rsplit('.').next().unwrap_or(&cls.java_name);
                recomp = format!(
                    "// ProGuard retraced: {} -> {}\n{}",
                    cls.java_name,
                    retraced,
                    recomp.replace(short_obf, short_orig)
                );
            }
        }
        let display_java = proguard_map
            .map(|m| m.retrace_class(&cls.java_name).to_string())
            .unwrap_or_else(|| cls.java_name.clone());
        let short_name = display_java
            .rsplit('.')
            .next()
            .unwrap_or(&display_java)
            .to_string();
        OpenClassTab {
            descriptor: desc.to_string(),
            short_name,
            is_dalvik: true,
            content: EditorTabContent::DalvikClass {
                decompiled: cls,
                recompilable_java: recomp,
                selected_method_idx: 0,
                show_full_file,
            },
        }
    };

    if let Some(&(dex_idx, class_idx)) = class_locations.get(desc) {
        if let Some(raw) = dex_buffers.get(dex_idx) {
            if let Ok(dex) = DexFile::parse(raw) {
                if let Ok(outline) = dex.class_outline(class_idx) {
                    if outline.descriptor == desc {
                        return Some(build_tab(&dex, &outline));
                    }
                }
            }
        }
    }

    for raw in dex_buffers {
        if let Ok(dex) = DexFile::parse(raw) {
            for i in 0..dex.class_count() {
                if let Ok(outline) = dex.class_outline(i) {
                    if outline.descriptor == desc {
                        return Some(build_tab(&dex, &outline));
                    }
                }
            }
        }
    }
    None
}

fn lift_native_buffer_with_xrefs(
    lib_name: &str,
    raw: &[u8],
    jni_xrefs: &[JniXref],
    budget: &BudgetConfig,
) -> String {
    let Ok(elf) = ElfFile::parse(raw) else {
        return format!("// Failed to parse ELF binary: {lib_name}\n");
    };
    let mut fns: Vec<(NativeFunctionHir, Option<String>)> = Vec::new();
    for sym in elf
        .dynamic_symbols
        .iter()
        .filter(|s| s.is_defined && s.is_function)
        .take(200)
    {
        let sig = jni_xrefs
            .iter()
            .find(|x| x.matched_symbol.as_deref() == Some(sym.name.as_str()))
            .map(|x| x.c_signature.clone());
        let art = decompile_native_symbol(&elf, sym, sig.as_deref(), budget);
        fns.push((art.data, sig));
    }
    if fns.is_empty() {
        return format!(
            "// No defined exported functions found in {lib_name} (ABI: {:?})\n",
            elf.abi
        );
    }
    let refs: Vec<(&NativeFunctionHir, Option<&str>)> =
        fns.iter().map(|(h, s)| (h, s.as_deref())).collect();
    let proj = emit_cmake_jni_project(lib_name, &refs);
    format!(
        "// Decompiled {lib_name} ({} functions, ABI: {:?})\n\n{}",
        proj.function_count, elf.abi, proj.source_c
    )
}

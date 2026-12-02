//! Modal dialogs with Minimize / Maximize / Close controls for `dedex-ui`.

use std::collections::HashMap;
use std::path::Path;

use dedex_mcp::tool_definitions;
use eframe::egui;

/// Live download/install progress state for a Marketplace tool.
#[derive(Debug, Clone)]
pub struct ToolDownloadState {
    pub progress: f32,
    pub status: String,
    pub active: bool,
    pub failed: bool,
}

/// Tool entry displayed in the DeDex Marketplace.
#[derive(Debug, Clone, Copy)]
pub struct MarketplaceTool {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub url: &'static str,
    pub github_repo: Option<&'static str>,
    pub asset_ext: &'static str,
    pub direct_zip_url: Option<&'static str>,
    pub is_decompiler: bool,
}

/// Built-in catalog of external decompilers and Android RE utilities.
pub const MARKETPLACE_TOOLS: &[MarketplaceTool] = &[
    MarketplaceTool {
        id: "jd-gui",
        name: "JD-GUI",
        category: "Java Decompiler",
        description:
            "Standalone graphical utility that displays Java source codes of .class and .jar files.",
        url: "https://github.com/java-decompiler/jd-gui/releases",
        github_repo: Some("java-decompiler/jd-gui"),
        asset_ext: ".jar",
        direct_zip_url: None,
        is_decompiler: true,
    },
    MarketplaceTool {
        id: "fission",
        name: "Fission",
        category: "Native SLEIGH Decompiler",
        description:
            "Rust-native SLEIGH/P-code binary analysis and native source reconstruction workspace.",
        url: "https://github.com/cingxcong/Fission",
        github_repo: None,
        asset_ext: ".zip",
        direct_zip_url: Some("https://github.com/cingxcong/Fission/archive/refs/heads/main.zip"),
        is_decompiler: true,
    },
    MarketplaceTool {
        id: "apktool",
        name: "Apktool",
        category: "APK Resource & Smali",
        description:
            "Tool for decoding Android APK resources, rebuilding Smali bytecode, and repackaging.",
        url: "https://github.com/iBotPeaches/Apktool/releases",
        github_repo: Some("iBotPeaches/Apktool"),
        asset_ext: ".jar",
        direct_zip_url: None,
        is_decompiler: true,
    },
    MarketplaceTool {
        id: "jadx",
        name: "JADX",
        category: "DEX -> Java Decompiler",
        description: "Dex-to-Java decompiler with GUI and CLI for Android APK/DEX analysis.",
        url: "https://github.com/skylot/jadx/releases",
        github_repo: Some("skylot/jadx"),
        asset_ext: ".zip",
        direct_zip_url: None,
        is_decompiler: true,
    },
    MarketplaceTool {
        id: "adb",
        name: "Android Platform Tools (ADB)",
        category: "Android Debug Bridge",
        description: "Official Google ADB CLI for device management, APK installation, and logcat.",
        url: "https://developer.android.com/tools/releases/platform-tools",
        github_repo: None,
        asset_ext: ".zip",
        direct_zip_url: Some(
            "https://dl.google.com/android/repository/platform-tools-latest-windows.zip",
        ),
        is_decompiler: false,
    },
    MarketplaceTool {
        id: "uber-apk-signer",
        name: "Uber APK Signer",
        category: "APK Signer & Zipalign",
        description:
            "Signs and zipaligns multiple Android APKs with v1/v2/v3 signatures in one step.",
        url: "https://github.com/patrickfav/uber-apk-signer/releases",
        github_repo: Some("patrickfav/uber-apk-signer"),
        asset_ext: ".jar",
        direct_zip_url: None,
        is_decompiler: false,
    },
];

fn has_runnable_artifact(dir: &Path, depth: u8) -> bool {
    if depth > 4 {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if has_runnable_artifact(&p, depth + 1) {
                return true;
            }
        } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            let ext_low = ext.to_ascii_lowercase();
            if matches!(ext_low.as_str(), "exe" | "bat" | "jar") {
                return true;
            }
        }
    }
    false
}

fn has_release_exe(dir: &Path, depth: u8) -> bool {
    if depth > 5 {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if has_release_exe(&p, depth + 1) {
                return true;
            }
        } else if p.extension().and_then(|e| e.to_str()) == Some("exe")
            && p.to_string_lossy().to_ascii_lowercase().contains("release")
        {
            return true;
        }
    }
    false
}

/// Returns true if a Marketplace tool has been extracted/built in `dedex_tools/<id>/`.
pub fn is_tool_installed(id: &str) -> bool {
    let tool_dir = Path::new("dedex_tools").join(id);
    if !tool_dir.exists() {
        return false;
    }
    if id == "fission" {
        return has_release_exe(&tool_dir, 0);
    }
    has_runnable_artifact(&tool_dir, 0)
}

/// Lists all downloaded external decompilers available in `dedex_tools/`.
pub fn installed_decompilers() -> Vec<&'static MarketplaceTool> {
    MARKETPLACE_TOOLS
        .iter()
        .filter(|t| t.is_decompiler && is_tool_installed(t.id))
        .collect()
}

/// Action requested from the Marketplace dialog.
#[derive(Debug, Clone)]
pub enum MarketplaceAction {
    Download(MarketplaceTool),
    Delete(MarketplaceTool),
    OpenUrl(String),
}

/// Active modal dialog in `dedex-ui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveDialog {
    None,
    Shortcuts,
    SupportedFormats,
    McpAndPlugins,
    Marketplace,
    Settings,
    AdbSettings,
    About,
}

/// Renders the active modal dialog window with native titlebar close & collapsible minimize.
#[allow(clippy::too_many_arguments)]
pub fn show_dialog(
    ctx: &egui::Context,
    active: &mut ActiveDialog,
    max_insns: &mut usize,
    max_blocks: &mut usize,
    dark_mode: &mut bool,
    adb_path: &mut String,
    active_decompiler: &mut String,
    tool_downloads: &HashMap<String, ToolDownloadState>,
    status_msg: &mut String,
    icon_tex: Option<&egui::TextureHandle>,
) -> Option<MarketplaceAction> {
    if *active == ActiveDialog::None {
        return None;
    }

    let mut action: Option<MarketplaceAction> = None;
    let mut open = true;
    let title = match active {
        ActiveDialog::None => "",
        ActiveDialog::Shortcuts => "⌨ Keyboard Shortcuts",
        ActiveDialog::SupportedFormats => "📱 Supported Android Formats & OS Coverage",
        ActiveDialog::McpAndPlugins => "🔌 MCP Server, Plugins & RAA Integration",
        ActiveDialog::Marketplace => "🛒 DeDex Tool & Decompiler Marketplace",
        ActiveDialog::Settings => "⚙ Decompiler & Budget Settings",
        ActiveDialog::AdbSettings => "📱 Android ADB & SDK Settings",
        ActiveDialog::About => "ℹ About DeDex",
    };

    let width = if *active == ActiveDialog::Marketplace {
        740.0
    } else {
        560.0
    };

    egui::Window::new(title)
        .open(&mut open)
        .collapsible(true)
        .resizable(true)
        .default_width(width)
        .show(ctx, |ui| {
            match active {
                ActiveDialog::Shortcuts => {
                    egui::Grid::new("shortcuts_grid").striped(true).show(ui, |ui| {
                        let rows = [
                            ("Ctrl + O", "Open File Explorer / Open package"),
                            ("Drag & Drop", "Drop any .apk / .aab / .dex / .so onto window"),
                            ("Ctrl + P", "Focus Fuzzy Class Search"),
                            ("Ctrl + B", "Toggle Left Project Explorer panel"),
                            ("Ctrl + I", "Toggle Right Inspector panel"),
                            ("Ctrl + `", "Toggle Bottom Terminal / Console"),
                            ("Ctrl + T", "Toggle Dark / Light theme"),
                            ("Ctrl + S", "Export decompiled class to .java"),
                            ("F5", "Reverify selected method (Bytecode vs SSA IR)"),
                            ("F6", "Micro-emulate selected method"),
                            ("F1", "Show this Keyboard Shortcuts dialog"),
                        ];
                        for (k, desc) in rows {
                            ui.strong(k);
                            ui.label(desc);
                            ui.end_row();
                        }
                    });
                }
                ActiveDialog::SupportedFormats => {
                    ui.strong("Android OS Coverage: Android 1.x (API 1) through Android 15/16+ (API 35+)");
                    ui.separator();
                    ui.label("• Containers: .apk, .aab (Protobuf manifest), .xapk, .apks/.apkm, .apex");
                    ui.label("• Signatures: APK Signature Schemes v1, v2, v3, v3.1, Source Stamp, v4 (.idsig)");
                    ui.label("• Resources: Binary AndroidManifest.xml (AXML) & resources.arsc (standard, sparse, OFFSET16)");
                    ui.label("• Bytecode: DEX 035–041, Compact DEX (cdex001), .vdex, .odex, .oat, @kotlin.Metadata, ProGuard/R8 mapping.txt");
                    ui.label("• Native .so: ELF32/ELF64 (arm64-v8a, armeabi-v7a, x86_64, x86, riscv64) + JNI xrefs");
                    ui.label("• Hybrid: Flutter (libapp.so), React Native (Hermes .hbc), Unity (global-metadata.dat), Xamarin/.NET (.dll)");
                }
                ActiveDialog::McpAndPlugins => {
                    ui.strong("MCP Server (stdio JSON-RPC 2.0)");
                    ui.label("Run `dedex mcp` or add to your AI client's MCP config:");
                    let cfg = r#"{
  "mcpServers": {
    "dedex": {
      "command": "dedex.exe",
      "args": ["mcp"]
    }
  }
}"#;
                    ui.monospace(cfg);
                    if ui.button("📋 Copy MCP Config").clicked() {
                        ctx.copy_text(cfg.to_string());
                        *status_msg = "Copied MCP config JSON to clipboard.".to_string();
                    }
                    ui.separator();
                    ui.strong("Available MCP Tools:");
                    if let Some(tools) = tool_definitions().get("tools").and_then(|t| t.as_array()) {
                        for t in tools {
                            let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            let desc = t.get("description").and_then(|v| v.as_str()).unwrap_or("");
                            ui.label(format!("• {name}: {desc}"));
                        }
                    }
                    ui.separator();
                    ui.strong("RAA Python Integration (`dedex-plugin`):");
                    ui.monospace("import dedex\npkg = dedex.open_package_json(\"app.apk\")");
                }
                ActiveDialog::Marketplace => {
                    ui.set_min_width(680.0);
                    let is_dark = *dark_mode;
                    let card_bg = if is_dark {
                        egui::Color32::from_rgb(33, 38, 48)
                    } else {
                        egui::Color32::from_rgb(245, 247, 251)
                    };
                    let card_border = if is_dark {
                        egui::Color32::from_rgb(56, 64, 80)
                    } else {
                        egui::Color32::from_rgb(208, 215, 226)
                    };
                    let title_col = if is_dark {
                        egui::Color32::from_rgb(240, 246, 252)
                    } else {
                        egui::Color32::from_rgb(24, 30, 40)
                    };
                    let desc_col = if is_dark {
                        egui::Color32::from_rgb(176, 186, 200)
                    } else {
                        egui::Color32::from_rgb(75, 85, 99)
                    };
                    let url_col = if is_dark {
                        egui::Color32::from_rgb(97, 175, 239)
                    } else {
                        egui::Color32::from_rgb(9, 105, 218)
                    };

                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("External Decompilers & Android RE Tools")
                                .strong()
                                .size(15.0)
                                .color(title_col),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                egui::RichText::new("Saved to dedex_tools/<tool>/")
                                    .small()
                                    .color(desc_col),
                            );
                        });
                    });
                    ui.add_space(6.0);

                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .max_height(460.0)
                        .show(ui, |ui| {
                            let full_w = ui.available_width();
                            for tool in MARKETPLACE_TOOLS {
                                let tool_dir = Path::new("dedex_tools").join(tool.id);
                                let dl_state = tool_downloads.get(tool.id);
                                let is_downloading = dl_state.is_some_and(|s| s.active);
                                let installed = !is_downloading && is_tool_installed(tool.id);
                                let badge_col = match tool.id {
                                    "jd-gui" | "jadx" => egui::Color32::from_rgb(56, 139, 253),
                                    "fission" => egui::Color32::from_rgb(163, 113, 247),
                                    "apktool" => egui::Color32::from_rgb(45, 180, 190),
                                    "adb" => egui::Color32::from_rgb(63, 185, 80),
                                    _ => egui::Color32::from_rgb(210, 153, 34),
                                };

                                egui::Frame::none()
                                    .fill(card_bg)
                                    .stroke(egui::Stroke::new(1.0_f32, card_border))
                                    .rounding(8.0)
                                    .inner_margin(egui::Margin::symmetric(14.0, 10.0))
                                    .show(ui, |ui| {
                                        ui.set_width((full_w - 30.0).max(300.0));
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                egui::RichText::new(tool.name)
                                                    .strong()
                                                    .size(14.5)
                                                    .color(title_col),
                                            );
                                            egui::Frame::none()
                                                .fill(badge_col.linear_multiply(0.22))
                                                .stroke(egui::Stroke::new(1.0_f32, badge_col))
                                                .rounding(4.0)
                                                .inner_margin(egui::Margin::symmetric(6.0, 1.5))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        egui::RichText::new(tool.category)
                                                            .small()
                                                            .color(badge_col),
                                                    );
                                                });
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if is_downloading {
                                                        ui.colored_label(
                                                            egui::Color32::from_rgb(56, 139, 253),
                                                            "⏳ Installing...",
                                                        );
                                                    } else if installed {
                                                        ui.colored_label(
                                                            egui::Color32::from_rgb(63, 185, 80),
                                                            "● Installed",
                                                        );
                                                    } else {
                                                        ui.colored_label(
                                                            desc_col,
                                                            "○ Not downloaded",
                                                        );
                                                    }
                                                },
                                            );
                                        });
                                        ui.add_space(3.0);
                                        ui.label(
                                            egui::RichText::new(tool.description)
                                                .color(desc_col),
                                        );
                                        ui.label(
                                            egui::RichText::new(tool.url)
                                                .small()
                                                .color(url_col),
                                        );
                                        if let Some(st) = dl_state {
                                            ui.add_space(4.0);
                                            let bar = egui::ProgressBar::new(st.progress)
                                                .show_percentage()
                                                .animate(st.active)
                                                .desired_width(ui.available_width());
                                            ui.add(bar);
                                            let st_col = if st.failed {
                                                egui::Color32::from_rgb(248, 81, 73)
                                            } else if !st.active && st.progress >= 1.0 {
                                                egui::Color32::from_rgb(63, 185, 80)
                                            } else {
                                                desc_col
                                            };
                                            ui.label(
                                                egui::RichText::new(&st.status)
                                                    .small()
                                                    .color(st_col),
                                            );
                                        }
                                        ui.add_space(6.0);
                                        ui.horizontal(|ui| {
                                            let dl_lbl = if is_downloading {
                                                "⏳ Downloading..."
                                            } else if installed {
                                                "🔄 Re-Download"
                                            } else {
                                                "⬇ Download & Install"
                                            };
                                            let dl_btn = egui::Button::new(
                                                egui::RichText::new(dl_lbl)
                                                    .color(egui::Color32::WHITE)
                                                    .strong(),
                                            )
                                            .fill(if is_downloading {
                                                egui::Color32::from_rgb(68, 76, 86)
                                            } else {
                                                egui::Color32::from_rgb(31, 111, 235)
                                            })
                                            .rounding(5.0);
                                            if ui
                                                .add_enabled(!is_downloading, dl_btn)
                                                .on_hover_text(format!(
                                                    "Download into {}",
                                                    tool_dir.display()
                                                ))
                                                .clicked()
                                            {
                                                action = Some(MarketplaceAction::Download(*tool));
                                            }
                                            let open_btn = egui::Button::new("🌐 Open Page")
                                                .rounding(5.0);
                                            if ui.add(open_btn).clicked() {
                                                action = Some(MarketplaceAction::OpenUrl(
                                                    tool.url.to_string(),
                                                ));
                                            }
                                            if installed {
                                                let del_btn = egui::Button::new(
                                                    egui::RichText::new("🗑 Delete")
                                                        .color(egui::Color32::WHITE)
                                                        .strong(),
                                                )
                                                .fill(egui::Color32::from_rgb(207, 34, 46))
                                                .rounding(5.0);
                                                if ui
                                                    .add(del_btn)
                                                    .on_hover_text(format!(
                                                        "Delete {}",
                                                        tool_dir.display()
                                                    ))
                                                    .clicked()
                                                {
                                                    action = Some(MarketplaceAction::Delete(*tool));
                                                }
                                            }
                                            if tool.is_decompiler && installed {
                                                let is_active = active_decompiler == tool.name;
                                                let lbl = if is_active {
                                                    "✔ Active Decompiler"
                                                } else {
                                                    "⭐ Set as Decompiler"
                                                };
                                                let btn_col = if is_active {
                                                    egui::Color32::from_rgb(35, 134, 54)
                                                } else {
                                                    egui::Color32::from_rgb(130, 80, 223)
                                                };
                                                let set_btn = egui::Button::new(
                                                    egui::RichText::new(lbl)
                                                        .color(egui::Color32::WHITE)
                                                        .strong(),
                                                )
                                                .fill(btn_col)
                                                .rounding(5.0);
                                                if ui.add(set_btn).clicked() {
                                                    *active_decompiler = tool.name.to_string();
                                                    *status_msg = format!(
                                                        "Active decompiler set to {}",
                                                        tool.name
                                                    );
                                                }
                                            }
                                            if tool.id == "adb" {
                                                let local_adb = tool_dir
                                                    .join("platform-tools")
                                                    .join("adb.exe");
                                                if local_adb.exists() {
                                                    let use_btn = egui::Button::new(
                                                        egui::RichText::new("✅ Use This ADB")
                                                            .color(egui::Color32::WHITE)
                                                            .strong(),
                                                    )
                                                    .fill(egui::Color32::from_rgb(35, 134, 54))
                                                    .rounding(5.0);
                                                    if ui.add(use_btn).clicked() {
                                                        *adb_path =
                                                            local_adb.display().to_string();
                                                        *status_msg = format!(
                                                            "ADB path set to {}",
                                                            adb_path
                                                        );
                                                    }
                                                }
                                            }
                                        });
                                    });
                                ui.add_space(6.0);
                            }
                        });
                }
                ActiveDialog::Settings => {
                    ui.checkbox(dark_mode, "🌙 Dark Theme (Ctrl+T)");
                    ui.separator();
                    ui.label("Per-Method Instruction Budget:");
                    ui.add(egui::Slider::new(max_insns, 10_000..=1_000_000));
                    ui.label("Per-Method Max CFG Basic Blocks:");
                    ui.add(egui::Slider::new(max_blocks, 1_024..=100_000));
                }
                ActiveDialog::AdbSettings => {
                    ui.strong("Android Debug Bridge (ADB) & Compilation");
                    ui.label("ADB executable path (default: `adb` on PATH):");
                    ui.text_edit_singleline(adb_path);
                    ui.label("Use the ADB menu to check connected devices, install APKs, capture logcat, or build exported Gradle projects.");
                }
                ActiveDialog::About => {
                    ui.horizontal(|ui| {
                        if let Some(tex) = icon_tex {
                            ui.image((tex.id(), egui::vec2(48.0, 48.0)));
                        }
                        ui.vertical(|ui| {
                            ui.heading("DeDex — Pure-Rust Android Decompiler");
                            ui.label(format!("Version: {}", env!("CARGO_PKG_VERSION")));
                        });
                    });
                    ui.separator();
                    ui.label("Zero-JVM, Zero-Config, 5-Tier Never-Fail Cascade, Self-Healing & Self-Evolving.");
                    ui.label("Core Engines: dedex-core, dedex-container, dedex-dex, dedex-dalvik-ir, dedex-native, dedex-jni, dedex-hybrid, dedex-verify, dedex-learn, dedex-mcp, dedex-agent");
                }
                ActiveDialog::None => {}
            }
        });

    if !open {
        *active = ActiveDialog::None;
    }
    action
}

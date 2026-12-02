//! Modal dialogs with Minimize / Maximize / Close controls for `dedex-ui`.

use std::path::Path;

use dedex_mcp::tool_definitions;
use eframe::egui;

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
    },
];

/// Action requested from the Marketplace dialog.
#[derive(Debug, Clone)]
pub enum MarketplaceAction {
    Download(MarketplaceTool),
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

/// Renders the active modal dialog window with Minimize (collapsible), Maximize, and Close controls.
#[allow(clippy::too_many_arguments)]
pub fn show_dialog(
    ctx: &egui::Context,
    active: &mut ActiveDialog,
    max_insns: &mut usize,
    max_blocks: &mut usize,
    dark_mode: &mut bool,
    adb_path: &mut String,
    dialog_maximized: &mut bool,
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

    let width = if *dialog_maximized {
        1100.0
    } else if *active == ActiveDialog::Marketplace {
        700.0
    } else {
        560.0
    };

    egui::Window::new(title)
        .open(&mut open)
        .collapsible(true) // Minimize / collapse toggle
        .resizable(true)
        .default_width(width)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("✖ Close").clicked() {
                        *active = ActiveDialog::None;
                    }
                    let max_lbl = if *dialog_maximized { "🗗 Restore" } else { "🗖 Maximize" };
                    if ui.small_button(max_lbl).clicked() {
                        *dialog_maximized = !*dialog_maximized;
                    }
                });
            });
            ui.separator();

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
                    ui.strong("Download External Decompilers & Android RE Tools");
                    ui.small("Downloads are saved into `dedex_tools/<tool>/` in the background without blocking the UI.");
                    ui.separator();
                    egui::ScrollArea::vertical().max_height(430.0).show(ui, |ui| {
                        for tool in MARKETPLACE_TOOLS {
                            let tool_dir = Path::new("dedex_tools").join(tool.id);
                            let installed = tool_dir.exists()
                                && std::fs::read_dir(&tool_dir)
                                    .map(|mut d| d.next().is_some())
                                    .unwrap_or(false);

                            egui::Frame::group(ui.style()).show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.strong(tool.name);
                                    ui.label(format!("[{}]", tool.category));
                                    if installed {
                                        ui.colored_label(
                                            egui::Color32::from_rgb(46, 160, 67),
                                            "● Installed",
                                        );
                                    } else {
                                        ui.colored_label(
                                            egui::Color32::from_gray(140),
                                            "○ Not downloaded",
                                        );
                                    }
                                });
                                ui.label(tool.description);
                                ui.small(tool.url);
                                ui.horizontal_wrapped(|ui| {
                                    if ui
                                        .button("⬇ Download & Install")
                                        .on_hover_text(format!("Download into {}", tool_dir.display()))
                                        .clicked()
                                    {
                                        action = Some(MarketplaceAction::Download(*tool));
                                    }
                                    if ui.button("🌐 Open Page").clicked() {
                                        action = Some(MarketplaceAction::OpenUrl(tool.url.to_string()));
                                    }
                                    if tool.id == "adb" {
                                        let local_adb = tool_dir.join("platform-tools").join("adb.exe");
                                        if local_adb.exists()
                                            && ui.button("✅ Use This ADB").clicked()
                                        {
                                            *adb_path = local_adb.display().to_string();
                                            *status_msg = format!("ADB path set to {}", adb_path);
                                        }
                                    }
                                });
                            });
                            ui.add_space(4.0);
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

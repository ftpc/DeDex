//! Modal dialogs with Minimize / Maximize / Close controls for `dedex-ui`.

use dedex_mcp::tool_definitions;
use eframe::egui;

/// Active modal dialog in `dedex-ui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveDialog {
    None,
    Shortcuts,
    SupportedFormats,
    McpAndPlugins,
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
) {
    if *active == ActiveDialog::None {
        return;
    }

    let mut open = true;
    let title = match active {
        ActiveDialog::None => "",
        ActiveDialog::Shortcuts => "⌨ Keyboard Shortcuts",
        ActiveDialog::SupportedFormats => "📱 Supported Android Formats & OS Coverage",
        ActiveDialog::McpAndPlugins => "🔌 MCP Server, Plugins & RAA Integration",
        ActiveDialog::Settings => "⚙ Decompiler & Budget Settings",
        ActiveDialog::AdbSettings => "📱 Android ADB & SDK Settings",
        ActiveDialog::About => "ℹ About DeDex",
    };

    let width = if *dialog_maximized { 1100.0 } else { 560.0 };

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
}

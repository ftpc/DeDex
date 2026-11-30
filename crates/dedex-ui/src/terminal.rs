//! Multi-tab integrated Terminal (DeDex CLI, CMD, PowerShell) & Android ADB runner.

use std::process::Command;

/// Kind of terminal tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalKind {
    DedexCli,
    Cmd,
    PowerShell,
    AdbShell,
}

impl TerminalKind {
    /// Display label with icon.
    pub const fn label(self) -> &'static str {
        match self {
            Self::DedexCli => "DeDex CLI",
            Self::Cmd => "Command Prompt (CMD)",
            Self::PowerShell => "PowerShell",
            Self::AdbShell => "ADB",
        }
    }

    /// Prompt prefix rendered inline like a real terminal.
    pub const fn prompt(self) -> &'static str {
        match self {
            Self::DedexCli => "dedex>",
            Self::Cmd => "cmd>",
            Self::PowerShell => "PS>",
            Self::AdbShell => "adb>",
        }
    }
}

/// A single terminal tab instance.
#[derive(Debug, Clone)]
pub struct TerminalTab {
    pub title: String,
    pub kind: TerminalKind,
    pub input: String,
    pub output: String,
}

/// Multi-tab bottom console state with Minimize / Maximize / Close controls.
#[derive(Debug)]
pub struct ConsolePanelState {
    pub visible: bool,
    pub minimized: bool,
    pub maximized: bool,
    pub height: f32,
    pub tabs: Vec<TerminalTab>,
    pub active_tab: usize,
    next_id: usize,
}

impl Default for ConsolePanelState {
    fn default() -> Self {
        let mut s = Self {
            visible: true,
            minimized: false,
            maximized: false,
            height: 210.0,
            tabs: Vec::new(),
            active_tab: 0,
            next_id: 1,
        };
        s.add_tab(TerminalKind::DedexCli);
        s
    }
}

impl ConsolePanelState {
    /// Opens a new terminal tab of the given kind and focuses it.
    pub fn add_tab(&mut self, kind: TerminalKind) {
        let id = self.next_id;
        self.next_id += 1;
        let title = format!("{} #{}", kind.label(), id);
        let banner = match kind {
            TerminalKind::DedexCli => {
                "DeDex CLI (example: info app.apk --json | decomp app.apk | reverify app.apk)\n"
            }
            TerminalKind::Cmd => "Microsoft Windows Command Prompt\n",
            TerminalKind::PowerShell => "Windows PowerShell\n",
            TerminalKind::AdbShell => {
                "Android Debug Bridge (example: devices -l | logcat -d -t 50)\n"
            }
        };
        self.tabs.push(TerminalTab {
            title,
            kind,
            input: String::new(),
            output: banner.to_string(),
        });
        self.active_tab = self.tabs.len().saturating_sub(1);
        self.visible = true;
        self.minimized = false;
    }

    /// Closes a tab by index.
    pub fn close_tab(&mut self, idx: usize) {
        if idx < self.tabs.len() {
            self.tabs.remove(idx);
            if self.active_tab >= self.tabs.len() {
                self.active_tab = self.tabs.len().saturating_sub(1);
            }
            if self.tabs.is_empty() {
                self.visible = false;
            }
        }
    }

    /// Executes the command in the currently active tab.
    pub fn run_active_command(&mut self, adb_path: &str) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        let cmd_text = tab.input.trim().to_string();
        if cmd_text.is_empty() {
            return;
        }
        tab.output.push_str(&format!("\n> {cmd_text}\n"));
        tab.input.clear();

        let result = match tab.kind {
            TerminalKind::DedexCli => run_dedex_cli_command(&cmd_text),
            TerminalKind::Cmd => run_shell("cmd", &["/C", &cmd_text]),
            TerminalKind::PowerShell => {
                let effective = if cmd_text.starts_with("adb ") && adb_path != "adb" {
                    cmd_text.replacen("adb", adb_path, 1)
                } else {
                    cmd_text
                };
                run_shell("powershell", &["-NoProfile", "-Command", &effective])
            }
            TerminalKind::AdbShell => {
                let args: Vec<&str> = cmd_text.split_whitespace().collect();
                run_shell(adb_path, &args)
            }
        };
        tab.output.push_str(&result);
        if !tab.output.ends_with('\n') {
            tab.output.push('\n');
        }
    }

    /// Appends a pre-formatted output block (e.g., from an ADB or Gradle menu action).
    pub fn log_to_console(&mut self, header: &str, body: &str) {
        if self.tabs.is_empty() {
            self.add_tab(TerminalKind::PowerShell);
        }
        self.visible = true;
        self.minimized = false;
        if let Some(tab) = self.tabs.get_mut(self.active_tab) {
            tab.output
                .push_str(&format!("\n=== {header} ===\n{body}\n"));
        }
    }
}

fn run_dedex_cli_command(cmd_line: &str) -> String {
    let args: Vec<&str> = cmd_line.split_whitespace().collect();
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("dedex.exe")))
        .filter(|p| p.exists())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "dedex.exe".to_string());

    match Command::new(&exe).args(&args).output() {
        Ok(out) => format_output(&out),
        Err(e) => format!("Failed to invoke {exe}: {e}"),
    }
}

/// Runs a shell or ADB/Gradle executable and returns combined stdout/stderr.
pub fn run_shell(program: &str, args: &[&str]) -> String {
    match Command::new(program).args(args).output() {
        Ok(out) => format_output(&out),
        Err(e) => format!("Failed to run '{program}': {e}"),
    }
}

fn format_output(out: &std::process::Output) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let mut combined = String::new();
    if !stdout.is_empty() {
        combined.push_str(&stdout);
    }
    if !stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    if combined.is_empty() {
        combined = format!("[exited with {}]", out.status);
    }
    combined
}

/// Opens the native Windows Explorer file picker for Android packages/binaries.
pub fn pick_android_file_windows() -> Option<String> {
    let script = r#"
Add-Type -AssemblyName System.Windows.Forms
$dlg = New-Object System.Windows.Forms.OpenFileDialog
$dlg.Title = "Open Android Package or Binary"
$dlg.Filter = "Android Files (*.apk;*.aab;*.xapk;*.apks;*.apex;*.dex;*.cdex;*.vdex;*.oat;*.so;*.dedex.json;*.txt)|*.apk;*.aab;*.xapk;*.apks;*.apex;*.dex;*.cdex;*.vdex;*.oat;*.so;*.json;*.txt|All Files (*.*)|*.*"
if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    Write-Output $dlg.FileName
}
"#;
    let out = Command::new("powershell")
        .args(["-NoProfile", "-STA", "-Command", script])
        .output()
        .ok()?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

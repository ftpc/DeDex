//! Multi-tab integrated Terminal (DeDex CLI, CMD, PowerShell) & Android ADB runner.

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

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
    #[allow(dead_code)]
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
    pub id: usize,
    pub title: String,
    pub kind: TerminalKind,
    pub cwd: PathBuf,
    pub input: String,
    pub output: String,
}

impl TerminalTab {
    /// VS Code-style prompt showing the active directory path.
    pub fn prompt_text(&self) -> String {
        let dir = self.cwd.display();
        match self.kind {
            TerminalKind::PowerShell => format!("PS {dir}>"),
            TerminalKind::Cmd => format!("{dir}>"),
            TerminalKind::DedexCli => format!("{dir} (dedex)>"),
            TerminalKind::AdbShell => format!("{dir} (adb)>"),
        }
    }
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
    pub pending: usize,
    next_id: usize,
    term_tx: mpsc::Sender<(usize, String)>,
    term_rx: mpsc::Receiver<(usize, String)>,
}

impl Default for ConsolePanelState {
    fn default() -> Self {
        let (term_tx, term_rx) = mpsc::channel();
        let mut s = Self {
            visible: true,
            minimized: false,
            maximized: false,
            height: 210.0,
            tabs: Vec::new(),
            active_tab: 0,
            pending: 0,
            next_id: 1,
            term_tx,
            term_rx,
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
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        self.tabs.push(TerminalTab {
            id,
            title,
            kind,
            cwd,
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
        let kind = tab.kind;
        let prompt = tab.prompt_text();
        tab.output.push_str(&format!("\n{prompt} {cmd_text}\n"));
        tab.input.clear();

        if cmd_text.eq_ignore_ascii_case("cls") || cmd_text.eq_ignore_ascii_case("clear") {
            tab.output.clear();
            return;
        }
        if let Some(rest) = cmd_text
            .strip_prefix("cd ")
            .or_else(|| cmd_text.strip_prefix("Set-Location "))
        {
            let target = rest.trim().trim_matches('"');
            if !target.is_empty() {
                let candidate = if Path::new(target).is_absolute() {
                    PathBuf::from(target)
                } else {
                    tab.cwd.join(target)
                };
                if let Ok(canon) = std::fs::canonicalize(&candidate) {
                    if canon.is_dir() {
                        // Strip \\?\ verbatim prefix on Windows for clean display
                        let clean = canon
                            .to_string_lossy()
                            .strip_prefix(r"\\?\")
                            .map(PathBuf::from)
                            .unwrap_or(canon);
                        tab.cwd = clean;
                        return;
                    }
                }
                tab.output.push_str(&format!(
                    "The system cannot find the path specified: {target}\n"
                ));
                return;
            }
        }

        let tab_id = tab.id;
        let tx = self.term_tx.clone();
        let adb = adb_path.to_string();
        let cwd = tab.cwd.clone();
        self.pending += 1;
        std::thread::spawn(move || {
            let result = match kind {
                TerminalKind::DedexCli => run_dedex_cli_command(&cmd_text, &cwd),
                TerminalKind::Cmd => run_shell_in_dir("cmd", &["/C", &cmd_text], &cwd),
                TerminalKind::PowerShell => {
                    let effective = if cmd_text.starts_with("adb ") && adb != "adb" {
                        let quoted_adb = format!("& '{}'", adb.replace('\'', "''"));
                        cmd_text.replacen("adb", &quoted_adb, 1)
                    } else {
                        cmd_text
                    };
                    run_shell_in_dir("powershell", &["-NoProfile", "-Command", &effective], &cwd)
                }
                TerminalKind::AdbShell => {
                    let args = split_shell_args(&cmd_text);
                    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                    run_shell_in_dir(&adb, &arg_refs, &cwd)
                }
            };
            let _ = tx.send((tab_id, result));
        });
    }

    /// Drains completed background terminal commands into their tabs.
    pub fn poll_output(&mut self) -> bool {
        let mut received = false;
        while let Ok((tab_id, result)) = self.term_rx.try_recv() {
            self.pending = self.pending.saturating_sub(1);
            received = true;
            if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                tab.output.push_str(&result);
                if !tab.output.ends_with('\n') {
                    tab.output.push('\n');
                }
            }
        }
        received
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

fn split_shell_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => current.push(ch),
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

fn run_dedex_cli_command(cmd_line: &str, cwd: &Path) -> String {
    let args = split_shell_args(cmd_line);
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("dedex.exe")))
        .filter(|p| p.exists())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "dedex.exe".to_string());

    match Command::new(&exe).args(&args).current_dir(cwd).output() {
        Ok(out) => format_output(&out),
        Err(e) => format!("Failed to invoke {exe}: {e}"),
    }
}

/// Runs a shell or ADB/Gradle executable in `cwd` with a hard timeout so it never hangs the UI.
pub fn run_shell_with_timeout_in_dir(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    timeout: Duration,
) -> String {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return format!("Failed to run '{program}': {e}"),
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut p) = stdout_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut p) = stderr_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => break None,
        }
    };

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let stderr = String::from_utf8_lossy(&stderr_bytes);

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
    if timed_out {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&format!(
            "[Timed out after {}s — check that ADB/device is connected and authorized]",
            timeout.as_secs()
        ));
    } else if combined.is_empty() {
        if let Some(st) = status {
            combined = format!("[exited with {st}]");
        } else {
            combined = "[process terminated]".to_string();
        }
    }
    combined
}

/// Runs a shell or ADB/Gradle executable with a hard timeout so it never hangs the UI.
pub fn run_shell_with_timeout(program: &str, args: &[&str], timeout: Duration) -> String {
    run_shell_with_timeout_in_dir(program, args, None, timeout)
}

/// Runs a shell or ADB/Gradle executable in a specific directory with a default 15s timeout.
pub fn run_shell_in_dir(program: &str, args: &[&str], cwd: &Path) -> String {
    run_shell_with_timeout_in_dir(program, args, Some(cwd), Duration::from_secs(15))
}

/// Runs a shell or ADB/Gradle executable with a default 15s timeout.
#[allow(dead_code)]
pub fn run_shell(program: &str, args: &[&str]) -> String {
    run_shell_with_timeout(program, args, Duration::from_secs(15))
}

/// Spawns a shell/ADB/Gradle command in a background thread and sends `(title, output)` on completion.
pub fn spawn_shell_task(
    tx: mpsc::Sender<(String, String)>,
    title: String,
    program: String,
    args: Vec<String>,
    timeout_secs: u64,
) {
    std::thread::spawn(move || {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = run_shell_with_timeout(&program, &arg_refs, Duration::from_secs(timeout_secs));
        let _ = tx.send((title, out));
    });
}

/// Live progress message emitted by background Marketplace downloads.
#[derive(Debug, Clone)]
pub enum ProgressMsg {
    Update {
        tool_id: String,
        progress: f32,
        status: String,
    },
    Finished {
        tool_id: String,
        title: String,
        output: String,
        success: bool,
    },
}

/// Spawns a PowerShell download/build command and streams `DEDEX_PROGRESS:<pct>|<msg>` lines live.
pub fn spawn_progress_task(
    tx: mpsc::Sender<ProgressMsg>,
    tool_id: String,
    title: String,
    script: String,
    timeout_secs: u64,
) {
    std::thread::spawn(move || {
        let mut cmd = Command::new("powershell");
        cmd.args(["-NoProfile", "-Command", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = tx.send(ProgressMsg::Finished {
                    tool_id,
                    title,
                    output: format!("Failed to launch powershell: {e}"),
                    success: false,
                });
                return;
            }
        };

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let tx_out = tx.clone();
        let tid_out = tool_id.clone();
        let out_handle = std::thread::spawn(move || -> String {
            let mut log = String::new();
            if let Some(p) = stdout_pipe {
                let reader = BufReader::new(p);
                for line in reader.lines().map_while(Result::ok) {
                    if let Some(rest) = line.strip_prefix("DEDEX_PROGRESS:") {
                        let mut parts = rest.splitn(2, '|');
                        let pct: f32 = parts
                            .next()
                            .and_then(|s| s.trim().parse().ok())
                            .unwrap_or(0.0);
                        let status = parts.next().unwrap_or("Working...").trim().to_string();
                        let _ = tx_out.send(ProgressMsg::Update {
                            tool_id: tid_out.clone(),
                            progress: (pct / 100.0).clamp(0.0, 1.0),
                            status,
                        });
                    } else {
                        log.push_str(&line);
                        log.push('\n');
                    }
                }
            }
            log
        });
        let err_handle = std::thread::spawn(move || -> Vec<u8> {
            let mut buf = Vec::new();
            if let Some(mut p) = stderr_pipe {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        });

        let timeout = Duration::from_secs(timeout_secs);
        let start = Instant::now();
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        timed_out = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break None,
            }
        };

        let mut combined = out_handle.join().unwrap_or_default();
        let stderr_bytes = err_handle.join().unwrap_or_default();
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        if !stderr.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&stderr);
        }
        let success = !timed_out && status.is_some_and(|s| s.success());
        if timed_out {
            combined.push_str(&format!("\n[Timed out after {}s]", timeout.as_secs()));
        }
        let _ = tx.send(ProgressMsg::Finished {
            tool_id,
            title,
            output: combined,
            success,
        });
    });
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
$dlg.Title = "Open Android Package, Binary, or Code/Text File"
$dlg.Filter = "Android & Code Files (*.apk;*.aab;*.xapk;*.apks;*.apex;*.dex;*.cdex;*.vdex;*.oat;*.so;*.java;*.class;*.smali;*.xml;*.json;*.csv;*.html;*.txt;*.text)|*.apk;*.aab;*.xapk;*.apks;*.apex;*.dex;*.cdex;*.vdex;*.oat;*.so;*.java;*.class;*.smali;*.xml;*.json;*.csv;*.html;*.htm;*.txt;*.text;*.md;*.log;*.properties|All Files (*.*)|*.*"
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

/// Opens the native Windows folder picker for Find in Files.
pub fn pick_folder_windows() -> Option<String> {
    let script = r#"
Add-Type -AssemblyName System.Windows.Forms
$dlg = New-Object System.Windows.Forms.FolderBrowserDialog
$dlg.Description = "Select Directory to Search"
if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    Write-Output $dlg.SelectedPath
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

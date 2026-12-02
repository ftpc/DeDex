<h1><img src="images/icon.gif" alt="DeDex Icon" height="32" align="absmiddle" /> DeDex — Pure-Rust, Zero-Config, Self-Healing Android Decompiler</h1>

<p align="center">
  <img src="https://img.shields.io/badge/RELEASE-V0.1.0-brightgreen?style=for-the-badge" alt="Release v0.1.0" />
  <img src="https://img.shields.io/badge/CRATES-14%20IMPLEMENTED-blue?style=for-the-badge" alt="14 Crates" />
  <img src="https://img.shields.io/badge/CLI%20COMMANDS-13%20COMMANDS-orange?style=for-the-badge" alt="13 CLI Commands" />
  <img src="https://img.shields.io/badge/MCP%20TOOLS-9%20TOOLS-purple?style=for-the-badge" alt="9 MCP Tools" />
  <br />
  <img src="https://img.shields.io/badge/TESTS-29%20PASSING%20100%25-brightgreen?style=for-the-badge" alt="29 Tests Passing" />
  <img src="https://img.shields.io/badge/CLIPPY-0%20WARNINGS-brightgreen?style=for-the-badge" alt="0 Warnings" />
  <img src="https://img.shields.io/badge/LICENSE-APACHE--2.0%20%2F%20MIT-blueviolet?style=for-the-badge" alt="License Apache-2.0 / MIT" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-1.100%2B%20Pure%20Rust-000000?style=flat-square&logo=rust" alt="Rust" />
  <img src="https://img.shields.io/badge/Desktop%20IDE-eframe%20%2F%20egui%200.29-2E8B57?style=flat-square" alt="egui" />
  <img src="https://img.shields.io/badge/MCP-JSON--RPC%202.0%20(stdio)-4B0082?style=flat-square" alt="MCP" />
  <img src="https://img.shields.io/badge/Python-PyO3%20RAA%20Bridge-3776AB?style=flat-square&logo=python&logoColor=white" alt="PyO3" />
  <img src="https://img.shields.io/badge/Safety-%23!%5Bforbid(unsafe__code)%5D-B22222?style=flat-square" alt="Safe Rust" />
  <br />
  <img src="https://img.shields.io/badge/Android-API%201--35%2B%20Ready-3DDC84?style=flat-square&logo=android&logoColor=white" alt="Android" />
  <img src="https://img.shields.io/badge/Bytecode-DEX%20035--041%20%7C%20CDEX%20%7C%20VDEX%20%7C%20OAT-1E90FF?style=flat-square" alt="DEX" />
  <img src="https://img.shields.io/badge/Native-ELF%20ARM64%20%7C%20ARMv7%20%7C%20x86__64%20%7C%20RISC--V-333333?style=flat-square" alt="ELF" />
  <img src="https://img.shields.io/badge/Hybrid-Flutter%20%7C%20Hermes%20%7C%20IL2CPP%20%7C%20.NET-FF6F00?style=flat-square" alt="Hybrid" />
</p>

<p align="center">
  <a href="#overview">Overview</a> •
  <a href="#core-capabilities">Core Capabilities</a> •
  <a href="#cli--mcp-tools">CLI &amp; MCP Tools</a> •
  <a href="#desktop-ide">Desktop IDE</a> •
  <a href="#quickstart">Quickstart</a> •
  <a href="#documentation">Documentation</a>
</p>

<p align="center">
  <img src="images/DeDex_Android_Reverse_Engineering_01.png" alt="DeDex Android Reverse Engineering" width="760" />
</p>

## Overview

**DeDex** is a standalone, pure-Rust Android reverse-engineering, decompilation, and behavioral reverification platform. It runs **without a JVM, Android SDK, or external decompiler tools**, and ships as a fast **CLI (`dedex`)**, **4-Pane Desktop IDE (`dedex-ui`)**, **Stdio MCP Server (`dedex mcp`)**, **Autonomous Triage Agent (`dedex agent`)**, and **Python/Plugin Bridge (`dedex-plugin`)**.

---

## Core Capabilities

- **All-in-One Android Format & OS Coverage (API 1 – API 35+):**
  - **Containers:** `.apk`, `.aab` (Protobuf `AndroidManifest.xml`), `.xapk`, `.apks` / `.apkm`, `.apex`.
  - **Signatures & Resources:** APK Signature Schemes v1, v2, v3, v3.1, Source Stamp, v4 (`.idsig`) with full `SHA-256` / `SHA-1` / `MD5` certificate fingerprints, binary `AXML`, and `resources.arsc` (standard, sparse, and `OFFSET16` compact tables).
  - **Dalvik / ART / Kotlin:** Zero-copy `memmap2` DEX (`035`–`041`), Compact DEX (`cdex001`), `.vdex`, `.odex`, `.oat`, `@kotlin.Metadata` protobuf wire decoding, Kotlin `suspend` / `data class` / synthetic lambda detection, and ProGuard/R8 `mapping.txt` retracing.
  - **Native `.so` & Cross-Layer JNI:** Pure-Rust ELF32/ELF64 parser (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`, `riscv64`), **Two-Mode Native Pipeline** (`AutoCascade` Deep ISA → Fast fallback, `Deep`, `Fast`) for NIR → HIR → C pseudocode lifting, automated `Java_*` / `RegisterNatives` / `JNIEnv` cross-layer signature propagation, Split APK / `.so` side-loading, and **C99 / Android NDK `CMakeLists.txt` + `jni_stubs.h` export**.
  - **Hybrid Runtimes:** Auto-detection and extraction for **Flutter** (`libapp.so` Dart AOT snapshots), **React Native** (Hermes `.hbc`), **Unity** (`global-metadata.dat`), **Xamarin / .NET** (`ECMA-335` `.dll`), and **WebView** assets.
- **5-Tier Never-Fail Cascade & DREAM-Style Structuring:**
  - Per-method panic (`catch_unwind`) and instruction/CFG budget isolation guarantees **100% method completion** across Tier 1 (Structured Java/Kotlin: `if/else`, `while`, `do-while`, `switch`, `try/catch`) through Tier 5 (Annotated Smali + `.dot` CFG).
- **Recompilable Output & Differential Reverification (`dedex reverify`):**
  - Emits standalone recompilable `.java` compilation units and verifies behavioral equivalence by differentially executing **original Dalvik bytecode** (`DalvikMicroEmulator`) against **lifted SSA IR** (`SsaInterpreter`), with optional `javac` round-trip compilation checks.
- **Self-Evolving Failure Corpus (`dedex-learn`):**
  - Fingerprints Tier 2–5 fallbacks without user PII, synthesizes deterministic IR rewrite rules, and gates rule promotion on **zero corpus regressions**.
- **Security, Billing & Entitlement Audit & Fast Search:**
  - Built-in OWASP MASVS / MITRE Mobile / native `.rodata` CVE & secret scanner (`dedex agent`).
  - **Subscription, Billing, License & Entitlement Auditor** (`dedex billing-audit` / `dedex_analyze_billing`) with controlled sandboxed micro-emulation (`seed=0` / `seed=1`).
  - Embedded inverted trigram + fuzzy `SymbolIndex` (`dedex search`) for sub-millisecond class/method lookup.
- **Desktop IDE (`dedex-ui`):**
  - Asynchronous O(1) class & `.so` decompilation with live **bottom-right status progress bar**, multi-tab **VS Code Dark+ / Light+ editor** (line numbers, `Ctrl+F` find, word wrap, edit mode) supporting Java/Kotlin, Smali, C, `.csv` (interactive table + raw view), `.html`, `.xml`, `.json`, `.class`, and `.txt`/log files, **One-Click Analyzer**, **Project Explorer**, **Class & DEX String Search**, **Visual CFG Graph + Smali**, **Filterable JNI Xrefs + Split APK `.so` Loader**, **Interactive Micro-Emulator (`F6`)**, **Inspector** (`Smali/CFG`, `JNI Xrefs`, `Manifest & Signatures`, `Security & Billing`, `Reverify`), **Plugin Marketplace** (`JD-GUI`, `Apktool`, `JADX`, `ADB`, `Uber APK Signer`) with top-bar decompiler selector, **Android ADB & Gradle Build** menu, **Native Windows File Explorer** picker, **Drag & Drop**, **DeDex/Gradle Project Import & Export**, and a **Multi-Tab Terminal** (`DeDex CLI`, `CMD`, `PowerShell`, `ADB`).

---

## CLI & MCP Tools

| Surface | Commands / Tools |
| :--- | :--- |
| **CLI (`dedex.exe`)** | `info`, `decomp`, `search`, `native`, `jni-xrefs`, `hybrid`, `arsc`, `billing-audit`, `verify`, `reverify`, `learn`, `agent`, `mcp` |
| **MCP (`dedex mcp`)** | `dedex_inspect_package`, `dedex_search_classes`, `dedex_decompile_class`, `dedex_decompile_method`, `dedex_jni_xrefs`, `dedex_decompile_native`, `dedex_emulate_decrypt`, `dedex_verify_method`, `dedex_analyze_billing` |

## Desktop IDE

Launch `dedex-ui.exe` for the 4-pane synchronized IDE featuring non-blocking package loading, multi-tab decompiled code with VS Code Dark+/Light+ syntax highlighting, Project Explorer, Class & DEX String fuzzy search, Visual CFG rendering, Interactive Micro-Emulator (`F6`), Clickable JNI Xrefs, Plugin Marketplace (`JD-GUI`, `Apktool`, `JADX`, `ADB`, `Uber APK Signer`), Android ADB & Gradle Build menu, native Windows File Explorer picker, Drag & Drop, DeDex/Gradle Project Import & Export, and a multi-tab Terminal (`DeDex CLI`, `CMD`, `PowerShell`, `ADB`).

## Quickstart

### Download Prebuilt Binaries (Recommended)
Download ready-to-run release binaries (`dedex-ui-x86_64-pc-windows-msvc.exe`, `dedex-x86_64-pc-windows-msvc.exe`, Linux, and macOS builds) directly from **[GitHub Releases](https://github.com/uditrajput/DeDex/releases/latest)**.

### Build from Source (`target\release\dedex-ui.exe` & `dedex.exe`)
```powershell
# Generate release Desktop IDE (.\target\release\dedex-ui.exe) and CLI (.\target\release\dedex.exe)
cargo build --release -p dedex-cli -p dedex-ui

# Or build only the Desktop IDE executable:
cargo build --release -p dedex-ui

# Run quality gates (Clippy + Workspace Tests)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### CLI Usage (`dedex.exe`)
```powershell
# Inspect APK / AAB / DEX / VDEX / OAT metadata, manifest & signatures
.\target\release\dedex.exe info app.apk --json

# Decompile classes with the 5-Tier Cascade (or export .java files with --out)
.\target\release\dedex.exe decomp app.apk --class MainActivity
.\target\release\dedex.exe decomp app.apk --out .\dedex_src

# Inspect hybrid runtimes (Flutter/Hermes/IL2CPP/Xamarin) & resources.arsc
.\target\release\dedex.exe hybrid app.apk --json
.\target\release\dedex.exe arsc app.apk --json

# Search classes & methods (exact trigram or --fuzzy)
.\target\release\dedex.exe search app.apk "Cipher" --fuzzy

# Native .so lifting (Two-Mode: auto/deep/fast), C99/CMake export & cross-layer JNI xrefs
.\target\release\dedex.exe native app.apk --lib libnative.so --mode auto
.\target\release\dedex.exe native app.apk --export-cmake .\dedex_native_cmake
.\target\release\dedex.exe jni-xrefs app.apk --json

# Differential behavioral reverification (+ optional javac round-trip)
.\target\release\dedex.exe reverify app.apk --compiler-roundtrip --json

# Autonomous security, billing/entitlement audit & decompilation triage
.\target\release\dedex.exe agent app.apk --json
.\target\release\dedex.exe billing-audit app.apk --json

# Start stdio JSON-RPC 2.0 MCP Server
.\target\release\dedex.exe mcp
```

### Desktop IDE (`dedex-ui.exe`)
```powershell
.\target\release\dedex-ui.exe
```

---

## Documentation
- [Architecture](docs/ARCHITECTURE.md)
- [Product Requirements (PRD)](docs/PRD.md)
- [Phased Roadmap](docs/PHASES.md)
- [CLI, MCP, Agent, UI & Plugin Spec](docs/CLI_MCP_AGENT_PLUGIN_SPEC.md)
- [Self-Healing & Evolution](docs/SELF_HEALING_AND_EVOLUTION.md)
- [Security & Audit Model](docs/AUDIT_SECURITY.md)
- [Testing & Verification](docs/TESTING.md)
- [Release Notes](RELEASES.md)

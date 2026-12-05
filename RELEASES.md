# Release Notes — DeDex

<p align="center">
  <img src="images/DeDex%20Neon%20Android%20Decompiler%20Banner.png" alt="DeDex Neon Android Decompiler Banner" width="740" />
</p>

## v0.1.2 (Notepad++ Search Dialog, Step Debugger, Eclipse Outline, Gradle + Maven & One-Click Rebuild)

- **Floating Search, Replace & Mark Dialog (`dedex-ui`):**
  - Added a Notepad++-style floating dialog (`Ctrl+F` / `Ctrl+H`) with 5 tabs (**Find**, **Replace**, **Find in Files**, **Find in Projects**, **Mark**), **Normal / Extended (`\n`, `\r`, `\t`, `\0`, `\x...`) / Regular Expression** (`. matches newline`) modes, **Transparency** (`On losing focus` / `Always`), collapsible `^` / `v` compact mode, and clickable results.
  - Added **Go to Line (`Ctrl+G`)**, editor tab right-click menu (**Close**, **Close Others**, **Close All**), and VS Code-style status bar (`Ln | chars | UTF-8 | language`).
- **Eclipse-Style Right Outline & Unified Bottom Panel (`dedex-ui`):**
  - Moved **Method View | Full Class (.java)** and the method list into an Eclipse-style **Outline** panel on the right, and moved **Smali / CFG**, **JNI Xrefs**, **Manifest**, **Security**, **Reverify**, and **🐞 Debug** into the bottom panel alongside the terminal tabs (`DeDex CLI`, `CMD`, `PowerShell`, `ADB` with VS Code-style working-directory prompts).
- **Dalvik Step Debugger & Live ADB/JDWP (`dedex-verify`, `dedex-ui`):**
  - Added `DebugStep` and `DalvikMicroEmulator::execute_with_dex_trace` in `dedex-verify` plus the **🐞 Debug** tab with **Start (`F6`)**, **Step (`F10`)**, **Step Back**, **Continue**, **Stop**, hex/click breakpoints, live `v0..vN` register inspector, and **ADB JDWP** (`adb jdwp`, `adb forward`, `am start -D`).
- **Library Import Verification, Gradle + Maven & One-Click Rebuild (`dedex-ui`):**
  - Added `verify_decompiled_classpath` (`classpath_report.json`), automatic `dependencies` in `app/build.gradle`, **Maven `pom.xml`** generation + `mvn package` build support, saving edited `.java` classes directly into the project tree, and **🔨 Import & Rebuild**.
- **MCP Quality & Licensing Compliance (`dedex-mcp`, `LICENSE`):**
  - Added explicit `annotations` (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`) to all 9 MCP tools in `tools/list`, added root `LICENSE` (`Apache-2.0 OR MIT`), and added per-tool MCP & UI regression tests (`40/40` unit tests passing, `0` clippy warnings).
- **Workspace Hardening & Bug-Fix Pass (All 14 Crates):**
  - **P0 Safety & Quoting:** Clamped truncated UTF-8 string pool slices (`dedex-container`), added checked arithmetic in APK Signature Block & ELF program/section header parsing, added `MAX_XML_DEPTH = 128` recursion guard for AAB Protobuf XML, guarded `load_mcp_bundle` section slicing, used saturating register indexing for `3rc` invocations, and added UTF-8 char truncation + PowerShell single-quote escaping / quote-aware shell splitting (`dedex-ui`).
  - **P1 Decompiler, Verifier, Native & Rebuild Accuracy:** Fixed `active_project_dir()` priority and inner-class `$` normalization for one-click rebuilds (`dedex-ui`), ABI-namespaced `export_native_cpp_tree` outputs, sorted `CORE_CLASS_STUBS` (`BaseBundle` before `Binder`), fixed `encoded_catch_handler` alignment past 256 pairs (`dedex-dex`), fixed `BSJB` stream header offsets (`dedex-hybrid`), deduplicated ELF symbols and fixed AArch64 `MOVZ`/`ADD`/`SUB`/`BLR` & ARMv7 `BX LR` lifting (`dedex-native`), handled `InvokeCustom` + `MoveResult`, `Phi` widening, parenthesized inlined expressions, and Tier 2 `B{id}:` labels (`dedex-dalvik-ir`), and implemented `cmp-long`/`cmpl-*`/`cmpg-*`, reference/nullness `if-*` comparisons, `Switch` default block routing, isolated `javac` temp dirs, and string/comment-aware brace balancing (`dedex-verify`).
  - **P2 CLI, MCP, Agent, JNI, Plugin, Learn & UI:** Fixed `FailureCorpus` save/load error handling (`dedex-learn`), forwarded TLS hostname verifier & WebView JS bridge triage rules and per-line zlib `1.2.13` scoping (`dedex-agent`), added `-32700`/`-32600` JSON-RPC error responses (`dedex-mcp`), masked Thumb bit `0` in `RegisterNatives` lookup (`dedex-jni`), exposed `search_classes_json` with `py.allow_threads` (`dedex-plugin`), keyed background terminal output by stable `tab.id`, fixed CLI positional arg ordering & `--export-cmake` error propagation (`dedex-cli`), and fixed `Find in Projects` glob filtering on DEX descriptors (`dedex-ui`).
- **Decompiler Readability, Native Depth & Interactive RE Suite (`43/43` unit tests, `0` clippy warnings):**
  - **DEX Metadata & Type Fidelity (`dedex-dex`, `dedex-dalvik-ir`):** Added full `annotations_directory_item` parsing (`class_annotations`, field/method/parameter annotations), `dalvik.annotation.Signature` generic extraction, `@kotlin.Metadata` extraction, `debug_info_item` local variable & line-number state machine, and `MethodHandle`/`CallSite` parsing (`dedex-dex/src/annotations.rs`), emitting annotations and Kotlin/generic metadata in `recompilable.rs`.
  - **Structured Control Flow & Sugar (`dedex-dalvik-ir`, `dedex-ui`):** Added typed `CatchHandler` + `} finally {` recovery, `synchronized (lock) { ... }` lifting, nested `&&` conditional folding, `StringBuilder` `.append()` chain folding to `+`, `CallSite` lambda/`makeConcatWithConstants` resolution, and automatic `0x7f......` -> `R.<type>.<name>` resource resolution from `resources.arsc`.
  - **Native `.so` Depth (`dedex-native`):** Added AArch64 `ADRP`+`ADD` `.rodata` string annotation, `elf.dynamic_symbols` callee resolution, expanded `x86_64` decoding, and stack-frame `local_<off>` recovery in `emit_recompilable_c_unit`.
  - **Interactive RE Features (`dedex-ui`, `dedex-cli`):** Added One-Click **🪝 Frida Hook** generator (`frida.rs` for Java/Kotlin overloads & native `.so` exports), workspace-wide **🔍 Find Usages** (`xrefs.rs`), inline **Rename** across open tabs, and `dedex diff <a.apk> <b.apk> [--json]`.

## v0.1.1 (Human-Readable Decompilation, Before/After Verification & IDE Polish)

- **Human-Readable Decompiler & Decoder Fixes (`dedex-dalvik-ir`, `dedex-native`):**
  - Fixed `double` arithmetic `% 11` mis-decoding (`0xab..=0xaf`, `0xcb..=0xcf`), `rsub-int` operand order (`lit - lhs`), and quickened Dalvik/CDEX opcodes (`0x73`, `0xe3..=0xf2`).
  - Added `debug_info_header` parameter names, type-aware variable naming, sorted `import` emission in `recompilable.rs`, single-use expression inlining, `NewInstance` + `<init>` collapsing, Kotlin `Intrinsics.check*` stripping, `null`/`boolean` constant typing, recursive `if/else` structuring, and `switch` `break;` pruning.
  - Fixed C99 `void` returns and missing `j*` / `j*Array` typedefs in `dedex-native`, added ARM64 branch target `loc_{pc:x}:` labels, masked ARMv7 Thumb bit `0`, and fixed `AutoCascade` fallback.
- **Before-and-After Equivalence Verification (`dedex-verify`, `dedex-cli`, `dedex-ui`):**
  - Added `verify_before_and_after_java` comparing **Before (DEX `DalvikMicroEmulator` + `SandboxHeap`)** vs. **After (`SsaInterpreter` + compiled `.class` executed on `java` JVM)**, with a per-seed **Before (DEX) | After (SSA) | After (JVM) | Match** table in `dedex-ui` (`RightTab::Reverification`).
  - Added `SandboxHeap` / `SsaHeap` support for arrays, objects, fields, `CheckCast`, `InstanceOf`, `Phi`, and real `DexFile` string resolution.
- **Container, JNI, Hybrid, MCP & IDE Reliability (`dedex-container`, `dedex-jni`, `dedex-hybrid`, `dedex-mcp`, `dedex-ui`):**
  - Added `open_package_entries` with recursive nested-`.apk` extraction for `.xapk`/`.apks`/`.apkm`, `.aab` manifest `debuggable`/`allowBackup`/`xml_text` reconstruction, unified `load_mcp_bundle` across all 9 MCP tools, and `JNINativeMethod` table scanning for `RegisterNatives`.
  - Added async O(1) class/SO decompilation, bottom-right live progress bar, VS Code-style viewers (`.csv` table/raw, `.html`, `.xml`, `.json`, `.class`, `.txt`), JNI Xrefs filtering + Split APK `.so` loader, APK signature `SHA-256`/`SHA-1`/`MD5` fingerprints, and async Terminal & Billing Audit (`31/31` unit tests passing, `0` clippy warnings).

- **Dalvik, CDEX & IR Accuracy (`dedex-dex`, `dedex-dalvik-ir`, `dedex-core`):**
  - Wired Compact DEX (`cdex`) `code_item` preheader decoding, `debug_info_item` header parsing, 6-byte CESU-8 surrogate decoding, `@kotlin.Metadata` `BitEncoding` unpacking, and overload-safe `ProguardMapping::retrace_method_with_params`.
  - Added missing multi-word Dalvik opcodes (`0x06`, `0x09`, `0x19`, `0x24..=0x26`, `0x2d..=0x31`, `0xfe..=0xff`), distinct unary ops (`0x7b..=0x8f`), `ControlFlowGraph::build_with_code_item` (catch handlers + switch targets), SSA `Phi` nodes & `this`/`p0..pN` parameter binding, grouped `TryCatch` regions, `InvokeKind` Java dispatch, and `SymbolIndex` zero-allocation sorted posting intersection.
- **Honest Reverification (`dedex-verify`):** Stopped marking methods with unsupported opcodes as `Verified`; `reverify_method_equivalence` now reports `Partial` whenever emulation hits unsupported instructions.
- **Container, Native ELF, JNI & Hybrid (`dedex-container`, `dedex-native`, `dedex-jni`, `dedex-hybrid`):**
  - Added AAB `compiled_item` primitive decoding, AXML `RES_XML_RESOURCE_MAP_TYPE` + XML escaping + float/color formatting, ELF `PT_LOAD` `vaddr_to_offset`, `NirOp::Add` immediate fix, ARM32 `BL` target decoding, concrete `JNI_OnLoad` symbol scoping, BSJB `.NET` stream parsing, and IL2CPP v29+ header offset dispatch.
- **CLI, MCP, Agent, Plugin & Desktop IDE (`dedex-cli`, `dedex-mcp`, `dedex-agent`, `dedex-plugin`, `dedex-ui`):**
  - Added `dedex hybrid`, `dedex arsc`, `dedex decomp --out <dir>`, raw `.dex` support in `cmd_verify`, and JNI C signatures in `cmd_native`.
  - Added MCP `inputSchema` definitions, `dedex_emulate_decrypt` execution, DEX string/CVE playbook rules (`dedex-agent`), and `RaaBridge` DEX caching (`dedex-plugin`).
  - Added `dedex billing-audit` CLI command, `dedex_analyze_billing` MCP tool, and `dedex-agent::billing_audit` + `dedex-ui` Security tab view to analyze APK subscription, billing, license verification, and entitlement mechanisms and observe their behavior under controlled sandboxed micro-emulation (`seed=0`/`seed=1`).
  - Added non-blocking background APK loading, Visual CFG graph painter, DEX string fuzzy search, clickable JNI Xrefs, Interactive Micro-Emulator (`F6`), ProGuard retracing, Plugin Marketplace (`JD-GUI`, `Apktool`, `JADX`, `ADB`, `Uber APK Signer`), and integrated Apktool decode → in-IDE edit/save (`Ctrl+S`) → rebuild → Uber APK Signer (debug or custom keystore) → ADB install pipeline in `dedex-ui`.
  - Upgraded `dedex-dalvik-ir` with backward use-site type constraints, `Phi` subtype unification, multi-block `IfElse` chain collection, populated `TryCatch` catch-handler bodies, structured `Switch` region emission, `implements` emission in `recompilable.rs`, `class_annotation_types` in `dedex-dex`, and `ADRP`/`B.cond`/`BLR`/x86 length decoding in `dedex-native`.

## v0.1.0 (Initial Pure-Rust Release)

**Release Date:** 2026-11-30  
**Status:** Production-ready 14-crate Cargo workspace (`0` clippy warnings under `-D warnings`, `21/21` unit tests passing, release binaries `dedex.exe` and `dedex-ui.exe` built and verified).

### Direct Downloads
Prebuilt release binaries (`dedex-ui-x86_64-pc-windows-msvc.exe`, `dedex-x86_64-pc-windows-msvc.exe`, Linux `x86_64-unknown-linux-gnu`, and macOS `aarch64-apple-darwin`) with `SHA256SUMS.txt` and build provenance attestations are published on **[GitHub Releases](https://github.com/uditrajput/DeDex/releases/latest)**.

### Build Release Binaries Locally
```powershell
cargo build --release -p dedex-cli -p dedex-ui
# Outputs: .\target\release\dedex.exe and .\target\release\dedex-ui.exe
```

### Highlights

#### 1. Core Engine & Android Format Coverage (`dedex-core`, `dedex-container`, `dedex-dex`)
- Memory-mapped (`memmap2`) zero-copy file loading (`ByteSource`) with strict bounds-checked readers (`#![forbid(unsafe_code)]` across all parser/IR/CLI/MCP crates).
- Lenient ZIP reader tolerating malware-spoofed encryption flags and enforcing zip-bomb uncompressed-size quotas.
- APK Signature Schemes v1, v2, v3, v3.1, Source Stamp, and v4 `.idsig` inspection with SHA-256/SHA-1/MD5 certificate fingerprinting.
- Pure-Rust decoders for binary `AndroidManifest.xml` (`AXML`), `.aab` Protobuf `AndroidManifest.xml`, and `resources.arsc` (`ARSC`, including sparse and `OFFSET16` compact tables).
- Zero-copy DEX (`035`–`041`), Compact DEX (`cdex001`), `.vdex`, `.odex`, and `.oat` slice extraction, `encoded_catch_handler` decoding, `@kotlin.Metadata` protobuf wire decoding, and ProGuard/R8 `mapping.txt` retracing.
- Embedded zero-config Android API stub table (`AndroidApiStubs`) and inverted trigram + fuzzy `SymbolIndex`.

#### 2. Dalvik IR, 5-Tier Cascade & Reverification (`dedex-dalvik-ir`, `dedex-verify`, `dedex-learn`)
- Complete Dalvik bytecode decoder (including `invoke-polymorphic`, `invoke-custom`, switch payloads, and unknown-opcode resilience).
- Iterative CFG builder with `.dot` Graphviz export, SSA Dalvik IR lifter, and forward constraint type solver.
- Pattern-independent structured AST recovery (`if/else`, `while`, `do-while`, `switch`, `try/catch`) plus Kotlin `suspend` / `data class` / synthetic lambda detection.
- Recompilable `.java` compilation-unit emitter (`emit_recompilable_java_unit`) and differential behavioral reverification (`reverify_method_equivalence`: original Dalvik bytecode vs. lifted SSA IR + optional `javac` round-trip).
- Zero-capability `DalvikMicroEmulator` (no syscalls, FS, or network) and `dedex-learn` Failure Corpus with zero-regression rule promotion gate.

#### 3. Native `.so`, JNI & Hybrid Runtimes (`dedex-native`, `dedex-jni`, `dedex-hybrid`)
- Pure-Rust ELF32/ELF64 parser (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`, `riscv64`), **Two-Mode Native Pipeline** (`AutoCascade` Deep ISA → Fast fallback, `Deep`, `Fast`), and compilable C99 / Android NDK `CMakeLists.txt` + `jni_stubs.h` export (`dedex native --mode auto|deep|fast --export-cmake` and Gradle `src/main/cpp/`).
- Automated `Java_*` / overloaded JNI symbol mangling, `JNI_OnLoad` / `RegisterNatives` detection, and Java ↔ C signature propagation.
- Zero-config extractors for **Flutter** (`libapp.so`), **React Native** (Hermes `.hbc`), **Unity** (`global-metadata.dat`), **Xamarin / .NET** (`ECMA-335` `.dll`), and **WebView** assets.

#### 4. Delivery Surfaces (`dedex-cli`, `dedex-ui`, `dedex-mcp`, `dedex-agent`, `dedex-plugin`)
- **`dedex` CLI:** `info`, `decomp`, `search`, `native`, `jni-xrefs`, `verify`, `reverify`, `learn`, `agent`, `mcp` (with `--json` support).
- **`dedex-ui` Desktop IDE:** Multi-tab decompiled code viewer with VS Code Dark+/Light+ syntax highlighting, Project Explorer, Windows File Explorer picker, Drag & Drop, DeDex/Gradle Project Import & Export, Android ADB & Gradle Build menu, and a resizable/maximizable multi-tab Terminal (`DeDex CLI`, `CMD`, `PowerShell`, `ADB`).
- **`dedex mcp`:** Stdio JSON-RPC 2.0 server exposing 8 evidence-backed Android RE tools.
- **`dedex agent`:** Autonomous triage with OWASP MASVS, MITRE Mobile, and native `.rodata` CVE/secret scanning.
- **`dedex-plugin`:** Capability-gated `DecryptorPlugin` registry and optional `PyO3` (`python` feature) native Python module for RAA integration.

### Quality & Verification Gates
- `cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings, 0 errors**
- `cargo test --workspace`: **21 passed, 0 failed**
- `cargo build --release -p dedex-cli -p dedex-ui`: **Succeeded (`dedex.exe` & `dedex-ui.exe`)**

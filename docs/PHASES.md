# Phased Development Plan: DeDex

## Phase 0: Workspace, CI & Benchmarking Harness ✅
* **Deliverables:**
  * Initialized Cargo workspace (`DeDex/Cargo.toml`) and 14 crate skeletons.
  * Configured GitHub Actions CI: `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test`, `cargo-audit`, `cargo-deny`.
  * Set up `criterion` benchmark harness (`dedex_bench.rs`) and 5 `cargo-fuzz` targets (`fuzz/`).

## Phase 1: Container, Manifest, Resources & DEX Frontend ✅
* **Crates:** `dedex-container`, `dedex-dex`, `dedex-core`
* **Deliverables:**
  * Lenient memory-mapped ZIP/APK/AAB/XAPK/APEX reader (tolerates spoofed encryption flags & zip bombs).
  * APK Signature Scheme v1/v2/v3/v3.1/v4 detection and SHA-256/SHA-1/MD5 certificate extraction.
  * Pure-Rust `AXML` (`AndroidManifest.xml`), `.aab` Protobuf manifest, and `ARSC` (`resources.arsc`, sparse & `OFFSET16`) decoders.
  * Pure-Rust DEX (`035`–`041`), `cdex001`, `.vdex`, `.odex`, `.oat` parser, `encoded_catch_handler` decoder, `@kotlin.Metadata` protobuf decoder, and ProGuard/R8 `mapping.txt` retracer.
  * Embedded Android API stub table and trigram/fuzzy `SymbolIndex` in `dedex-core`.

## Phase 2: Dalvik SSA IR & 5-Tier Never-Fail Cascade ✅
* **Crates:** `dedex-dalvik-ir`
* **Deliverables:**
  * Dalvik bytecode decoder → CFG → SSA Dalvik IR (`SsaMethod`) lifter.
  * Forward constraint type solver using embedded Android API stubs.
  * Pattern-independent structured AST recovery (`if/else`, `while`, `do-while`, `switch`, `try/catch`), Kotlin `suspend`/lambda detection, and recompilable `.java` unit emitter.
  * **5-Tier Per-Method Fallback Cascade** with `catch_unwind` + instruction/block budgets + annotated Smali & `.dot` CFG emitter.

## Phase 3: Native `.so` Lifting & Cross-Layer JNI Bridge ✅
* **Crates:** `dedex-native`, `dedex-jni`
* **Deliverables:**
  * Pure-Rust ELF32/ELF64 parser (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`, `riscv64`).
  * Semantics-first `NirOp` → HIR → C pseudocode lifter.
  * Automated JNI resolver: `Java_*` & overloaded exports, `JNI_OnLoad` / `RegisterNatives` detection, and Java ↔ C signature propagation.

## Phase 4: Hybrid Runtime Modules ✅
* **Crates:** `dedex-hybrid`
* **Deliverables:**
  * Flutter `libapp.so` Dart AOT snapshot parser (snapshot hash, addresses, `.rodata` strings).
  * React Native Hermes `.hbc` header parser.
  * Unity `libil2cpp.so` + `global-metadata.dat` recovery.
  * Xamarin/.NET ECMA-335 `.dll` CLR metadata & WebView asset extraction.

## Phase 5: Self-Healing, Reverification & Self-Evolving Engine ✅
* **Crates:** `dedex-verify`, `dedex-learn`
* **Deliverables:**
  * Zero-capability sandboxed Dalvik micro-emulator (`DalvikMicroEmulator`).
  * 3-Stage Self-Healing loop + Differential Behavioral Reverification (`SsaInterpreter` vs. `DalvikMicroEmulator` + optional `javac` round-trip).
  * `dedex-learn` Failure Corpus, structural fingerprinting, deterministic IR rule synthesis, and zero-regression promotion gate.

## Phase 6: CLI, MCP, Agent, Standalone IDE UI & RAA Plugin ✅
* **Crates:** `dedex-cli`, `dedex-mcp`, `dedex-agent`, `dedex-ui`, `dedex-plugin`
* **Deliverables:**
  * `dedex` CLI (`info`, `decomp`, `search`, `native`, `jni-xrefs`, `verify`, `reverify`, `learn`, `agent`, `mcp`).
  * `dedex mcp` stdio JSON-RPC 2.0 server exposing 8 evidence-backed tools.
  * `dedex agent` autonomous triage with OWASP MASVS, MITRE Mobile, and native `.rodata` CVE/secret scanning.
  * `dedex-ui` standalone `egui` IDE (multi-tab Java/Kotlin editor with VS Code Dark+/Light+ syntax highlighting, Project Explorer, Windows File Explorer picker, Drag & Drop, DeDex/Gradle Project Import/Export, ADB & Gradle Build menu, and resizable/maximizable multi-tab Terminal for `DeDex CLI`, `CMD`, `PowerShell`, and `ADB`).
  * `dedex-plugin` capability-gated plugin registry + optional `PyO3` (`python` feature) native Python module for **RAA**.

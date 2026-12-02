# Release Notes — DeDex

## v0.1.1 (Accuracy, Verification & IDE Polish)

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

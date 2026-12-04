# Product Requirements Document (PRD): DeDex

<p align="center">
  <img src="../images/DeDex_Android_Reverse_Engineering_01.png" alt="DeDex Android Reverse Engineering" width="720" />
</p>

## 1. Executive Summary
**DeDex** is a pure-Rust Android decompiler and static/emulated analysis engine built as an independent project to be later integrated into **RAA**. It combines:
- **Zero-JVM pure-Rust parsing & IDE** (`memmap2`, lenient ZIP/APK/AAB/APEX, AXML/ARSC, DEX/CDEX/VDEX/OAT, `egui` desktop UI).
- **Semantics-first native lifting & execution verification** (ELF32/ELF64 → NIR → HIR + zero-capability micro-emulation).
- **Evidence-backed MCP & Agent workflows** (JSON-RPC 2.0 stdio MCP server + OWASP MASVS / MITRE Mobile / CVE triage).
- **Differential behavioral reverification & A/A benchmarking** (`dedex reverify` + `criterion` benchmarks).
- **Closed-loop self-healing & failure-corpus evolution** (5-Tier Never-Fail Cascade + `dedex-learn`).

---

## 2. Goals & Non-Goals

### Goals
- **All-in-One Android Coverage:** Decompile Dalvik/ART bytecode, Android resources/manifests, Kotlin metadata, native `.so` libraries, JNI bridges, and hybrid frameworks (Flutter, React Native Hermes, Unity IL2CPP, Xamarin/.NET).
- **Zero Single-Point-of-Failure:** A crash, timeout, or malformed structure in one method or resource chunk must never abort decompilation of the rest of the package.
- **Zero Configuration:** Single self-contained binary with embedded Android API stubs; no Java/JVM, Apktool, Ghidra, or Android SDK required.
- **5 Delivery Modes:** CLI (`dedex`), MCP Server (`dedex mcp`), Autonomous Agent (`dedex agent`), Standalone GUI (`dedex-ui`), and Plugin (host custom plugins + run as an RAA plugin).
- **Self-Healing & Self-Evolving:** Automatically detect, repair, verify, and learn from past decompilation failures.

### Non-Goals
- Full Android OS / kernel / Binder / GPU emulation (only isolated method/function micro-emulation for unpacking, string decryption, and differential verification).
- Bypassing DRM/licensing or automated exploit generation.

---

## 3. Target Personas
1. **Security Analyst / Reverse Engineer:** Needs fast, zero-config, crash-proof APK + `.so` + JNI inspection via CLI or Standalone GUI.
2. **AI Coding / RE Agent (including RAA):** Needs deterministic, evidence-backed JSON/MCP tools (`inspect`, `search`, `decomp`, `jni-xrefs`, `verify`) with low latency.
3. **Malware / Obfuscation Researcher:** Needs 5-tier fallback, micro-emulated string/packer unfolding, and custom decryptor plugin hooks.

---

## 4. Functional Requirements

### FR-1: Container, Manifest & Resource Layer
- Parse `.apk`, `.aab`, `.xapk`, `.apks` (split APKs), and raw `.dex`/`.odex`/`.vdex`/`.oat`/`.art`.
- Lenient ZIP reader capable of handling tampered central directories, duplicate entries, and zip-bomb bounds.
- Verify APK Signature Schemes v1, v2, v3, and v4 and extract signing certificate fingerprints.
- Decode binary `AndroidManifest.xml` (`AXML`) and compiled `resources.arsc` (`ARSC`) in pure Rust.

### FR-2: Dalvik / ART & Kotlin Bytecode Decompilation
- Support DEX versions `035`–`041`, multi-DEX, `invoke-custom`, method handles, and lambdas.
- Decode `@kotlin.Metadata` protobufs to reconstruct `data class`, `suspend` coroutines, extension functions, sealed hierarchies, and nullability.
- Support ProGuard/R8 `mapping.txt` ingestion and round-trippable Smali output.

### FR-3: Native `.so` & Cross-Layer JNI Resolution
- Parse ELF `.so` binaries (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`).
- Lift machine instructions via pure-Rust SLEIGH → NIR → HIR into readable, type-recovered C pseudocode.
- Automatically correlate `Java_*` exports, `RegisterNatives` tables, `JNIEnv` calls, and `dlopen`/`dlsym` back to Java/Kotlin `native` declarations with cross-layer type propagation.

### FR-4: Hybrid Framework Modules
- **Flutter:** Dart AOT snapshot (`libapp.so`) object pool, strings, and function table extraction.
- **React Native:** Hermes bytecode (`.hbc`) disassembly/decompilation and JS bundle extraction.
- **Unity:** `libil2cpp.so` + `global-metadata.dat` symbol & method recovery.
- **Xamarin/.NET & WebView:** ECMA-335 `.dll` IL disassembly and bundled web assets.

### FR-5: Never-Fail, Self-Healing & Self-Evolving Engine
- **5-Tier Cascade:** Structured AST → Linearized `goto` IR → Untyped SSA → Micro-Emulated Unfolding → Annotated Smali/Disassembly + CFG.
- **3-Stage Self-Healing:** AST bisect → Type/compiler-in-the-loop repair → Differential micro-emulation verification.
- **Self-Evolving (`dedex-learn`):** Fingerprint failures into a local Failure Corpus, synthesize IR rewrite rules, and gate promotion on zero corpus regressions and A/A speed benchmarks.

### FR-6: Delivery Modes & RAA Integration
- **CLI:** Fast, scriptable commands with `--json` output.
- **MCP Server:** Stdio/SSE MCP server exposing evidence-backed Android RE tools.
- **Agent:** Built-in autonomous investigation & repair loop (local or API LLM-agnostic).
- **Standalone:** Pure-Rust `egui` desktop GUI with synchronized Java/Kotlin, Smali, Native C, and JNI views.
- **Plugin Capacity:**
  - *Plugin Host:* Load custom decryptor/unpacker/analyzer plugins (Wasm / native Rust ABI / CLI).
  - *As a Plugin for RAA:* Expose `dedex` via Python (`PyO3`) bindings, MCP server, or JSON CLI bridge.

---

## 5. Non-Functional Requirements & SLAs
- **Startup Latency:** `< 50 ms` to open and index a 100 MB APK via `memmap2` (no upfront full-DEX decompilation).
- **Crash Rate:** `0%` process-level panics on malformed inputs (all per-method/per-chunk work isolated).
- **Zero External Dependencies:** Single statically-linkable binary for Windows, Linux, and macOS.

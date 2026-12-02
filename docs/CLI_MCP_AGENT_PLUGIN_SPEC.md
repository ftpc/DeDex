# Interface Specification: CLI, MCP, Agent, Standalone UI & Plugin

DeDex exposes five first-class interfaces backed by the exact same `dedex-core` query engine.

---

## 1. CLI (`dedex`)
Fast, zero-config command-line tool with human-readable and `--json` outputs.

```bash
# Zero-config full inspection, search & decompilation
dedex info app.apk --json
dedex decomp app.apk --class com.example.Auth --out ./src --json
dedex search app.apk "Cipher" --fuzzy --json
dedex hybrid app.apk --json
dedex arsc app.apk --json

# Native & JNI cross-layer analysis (Two-Mode: auto/deep/fast + C99/CMake export)
dedex native app.apk --lib libnative.so --fn Java_com_example_Auth_sign --mode auto
dedex native app.apk --export-cmake ./dedex_native_cmake
dedex jni-xrefs app.apk --json

# Self-healing verification, behavioral reverification & learning
dedex verify app.apk --class com.example.Crypto
dedex reverify app.apk --compiler-roundtrip --json
dedex agent app.apk --json
dedex billing-audit app.apk --json
dedex learn status
dedex learn evolve --apply
dedex mcp
```

**Exit Codes:** `0` Success, `1` Partial/Fallback warnings (only if `--strict`), `2` Invalid CLI args, `3` Unreadable file.

---

## 2. MCP Server (`dedex mcp`)
Runs over `stdio` for AI coding assistants and **RAA**. All 8 tools advertise JSON `inputSchema` definitions, and decompilation responses include `tier_used`, `verification_status`, `assumptions`, and `evidence_offsets`.

| MCP Tool Name | Description |
| :--- | :--- |
| `dedex_inspect_package` | Package ID, version, permissions, exported components, APK v1–v4 signature & cert fingerprints |
| `dedex_search_classes` | Substring/regex search across all DEX/ART/hybrid symbols |
| `dedex_decompile_class` | Decompile a class (Java/Kotlin + Smali fallback) with 5-tier cascade |
| `dedex_decompile_method` | Targeted single-method decompilation + verification status |
| `dedex_jni_xrefs` | Map Java `native` methods ↔ `RegisterNatives` / `Java_*` ↔ `.so` HIR |
| `dedex_decompile_native` | Two-Mode (`auto`/`deep`/`fast`) NIR → HIR C pseudocode for a `.so` function |
| `dedex_emulate_decrypt` | Safely micro-emulate a string-decryption or unpacking routine |
| `dedex_verify_method` | Run 3-stage self-healing & differential check on a method |
| `dedex_analyze_billing` | Analyze subscription, billing, license verification & entitlement mechanisms with controlled sandbox testing |

---

## 3. Autonomous Agent (`dedex agent`)
Built-in agentic orchestrator (model-agnostic: works with local Ollama/llama.cpp or cloud APIs) that:
1. Automatically triages an APK (manifest, signatures, packers, hybrid frameworks, JNI surface).
2. Identifies obfuscated/Tier 2–5 methods and runs targeted micro-emulation or `LLM4Decompile`-style refinement.
3. Proposes and tests new `dedex-learn` rewrite rules against the Failure Corpus.

---

## 4. Standalone Desktop App (`dedex-ui`)
Pure-Rust `egui` desktop application compiled into a single binary:
* **4-Pane Synchronized View:** Package/Resource Tree & Class/DEX String Search ↔ Java/Kotlin AST ↔ Annotated Smali / Visual CFG / Native C HIR ↔ JNI Xrefs, Manifest/Hybrid/Signatures, Security & Reverify Inspector.
* **Interactive RE Workflows:** Non-blocking background APK loading, clickable JNI Xrefs (jump to Java class), Interactive Micro-Emulator (`F6`) with seed input and unfolded strings, ProGuard/R8 retracing, and Plugin Marketplace (`JD-GUI`, `Apktool`, `JADX`, `ADB`, `Uber APK Signer`) with top-bar decompiler selector.
* **Live Tier & Assumption Badges:** Visually highlights which methods are `Verified` (green), `Self-Healed` (gold), or `Fallback` (amber) with visual CFG rendering and `.dot` export.

---

## 5. Plugin Capacity (Host + RAA Integration)

### 5.1 Hosting Plugins (Extending DeDex)
DeDex supports plugins via **Wasm (wasmtime)** (sandboxed default) or **Native Rust ABI** for:
* Custom APK packers / DEX decryptors.
* Custom obfuscator IR rewrite passes.
* Custom output renderers (e.g., SARIF, Markdown audit reports).

### 5.2 Running as a Plugin inside **RAA**
DeDex integrates into `e:\MCP_Workspace\RAA` via three drop-in mechanisms:
1. **Python Native Extension (`PyO3` / `maturin`):**
   ```python
   import dedex

   pkg = dedex.open("sample.apk")
   print(pkg.manifest().package_name)
   res = pkg.decompile_method("Lcom/example/Main;->check()Z")
   print(res.code, res.tier_used, res.assumptions)
   ```
2. **MCP Sidecar:** Register `dedex mcp` in RAA's MCP config for instant agent tool access.
3. **JSON CLI Bridge:** Invoke `dedex <cmd> --json` from RAA's subprocess runner when process isolation is desired.

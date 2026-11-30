# System Architecture: DeDex

## 1. Workspace Layout (Cargo Workspace)
DeDex is structured as a modular Cargo workspace so it can compile into a single standalone binary, a Python/PyO3 plugin for **RAA**, or embedded library crates.

```text
DeDex/
├── Cargo.toml                  # Workspace manifest
├── crates/
│   ├── dedex-core/             # Core traits, Salsa-style query DB, embedded Android API stub trie, error/assumption types
│   ├── dedex-container/        # Lenient ZIP/APK/AAB/XAPK reader, v1-v4 signature verifier, AXML & ARSC decoders
│   ├── dedex-dex/              # Zero-copy mmap DEX (035-041), ODEX/VDEX/OAT/ART parser & @kotlin.Metadata decoder
│   ├── dedex-dalvik-ir/        # Dalvik -> SSA DIR -> 5-Tier CFG Structuring -> Java/Kotlin AST & Smali emitter
│   ├── dedex-native/           # Pure-Rust ELF parser + SLEIGH P-code lifter -> NIR -> HIR -> C pseudocode
│   ├── dedex-jni/              # Cross-layer Java <-> JNIEnv <-> RegisterNatives <-> .so resolver & type propagator
│   ├── dedex-hybrid/           # Flutter (Dart AOT), React Native (Hermes .hbc), Unity (IL2CPP), Xamarin/.NET
│   ├── dedex-verify/           # Sandboxed Dalvik & ARM64/ARMv7 micro-emulator + 3-stage self-healing verifier
│   ├── dedex-learn/            # Failure Corpus (redb/SQLite), structural fingerprinting, IR rule synthesis & A/A bench
│   ├── dedex-plugin/           # Plugin host (Wasm/native ABI) + PyO3/FFI export bindings for RAA
│   ├── dedex-cli/              # Fast JSON/human CLI (`dedex`)
│   ├── dedex-mcp/              # MCP Server (stdio / SSE) with evidence-backed tools
│   ├── dedex-agent/            # Autonomous RE & self-healing agent loop
│   └── dedex-ui/               # Standalone egui desktop GUI
└── docs/                       # Project documentation
```

---

## 2. End-to-End Data Flow

```mermaid
flowchart LR
    Input["APK / AAB / XAPK / DEX / SO"] --> Container["dedex-container\n(mmap, ZIP, AXML, ARSC, Sig)"]
    Container --> Dex["dedex-dex\n(DEX/ART/Kotlin Metadata)"]
    Container --> Native["dedex-native\n(ELF + SLEIGH -> NIR -> HIR)"]
    Container --> Hybrid["dedex-hybrid\n(Flutter, Hermes, IL2CPP, .NET)"]

    Dex --> DalvikIR["dedex-dalvik-ir\n(SSA DIR + 5-Tier Cascade)"]
    DalvikIR <--> JNI["dedex-jni\n(Cross-Layer Type & Xref Bridge)"]
    Native <--> JNI

    DalvikIR --> Verify["dedex-verify\n(3-Stage Self-Healing + Micro-Emulator)"]
    Native --> Verify

    Verify -- "Pass" --> Surfaces["CLI / MCP / Agent / egui UI / RAA Plugin"]
    Verify -- "Fallback / Mismatch" --> Learn["dedex-learn\n(Failure Corpus & Rule Synthesis)"]
    Learn -- "Promoted IR Rules" --> DalvikIR
```

---

## 3. Key Architectural Mechanisms

### 3.1 Lazy On-Demand Query Engine (`dedex-core`)
* **Memory-Mapped Loading (`memmap2`):** APKs and multi-DEX files are mapped directly into virtual memory without copying or decompressing non-requested entries.
* **Incremental Query Memoization:** Decompilation is driven by pure memoized queries (`QueryCache`) and `SymbolIndex` (inverted trigram + fuzzy search):
  * `parse_dex_header(dex_id)`
  * `class_outline(class_id)`
  * `decompile_method(method_id, target_tier)`
  * `jni_bindings_for_class(class_id)`
* **`rayon` Work-Stealing:** Independent methods and native functions are lifted and structured in parallel across CPU cores.

### 3.2 Embedded Android Type Trie (Zero-Config Type Resolution)
* Traditional JVM decompilers degrade to `Object` casts when `android.jar` is absent.
* DeDex compiles Android API level signatures (classes, methods, inheritance hierarchy) into a compact, read-only sorted lookup table (`AndroidApiStubs`) embedded directly in `dedex-core`, enabling instant, zero-config type inference offline.

### 3.3 Evidence-Backed Output Model
Every decompiled artifact carries structured metadata:
* `tier_used`: `Tier1Structured` .. `Tier5SmaliRaw`
* `assumptions`: Explicit list of any unproven type, dead-branch, or opaque-predicate deductions.
* `verification_status`: `Verified` | `Partial` | `Unverified`
* `evidence_offsets`: Exact DEX/ELF byte offsets for every statement, string, and JNI call.

---

## 4. Integration into RAA
DeDex is built as a standalone project (`DeDex/`) that integrates into **RAA** (`e:\MCP_Workspace\RAA`) via three clean paths:
1. **PyO3 Native Python Module (`dedex-plugin`):** RAA's Python runtime imports `dedex` directly (`import dedex`) for zero-overhead, in-process APK/DEX/JNI queries.
2. **MCP Server (`dedex mcp`):** RAA connects to DeDex as an external or sidecar MCP tool provider.
3. **JSON CLI (`dedex --json`):** Subprocess fallback for isolated execution.

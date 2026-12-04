# System Architecture: DeDex

<p align="center">
  <img src="../images/DeDex%20Evidence-Backed%20Android%20Decompiler.png" alt="DeDex Evidence-Backed Android Decompiler" width="740" />
</p>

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
    classDef input fill:#1e3a8a,stroke:#60a5fa,color:#ffffff,stroke-width:2px
    classDef parse fill:#065f46,stroke:#34d399,color:#ffffff,stroke-width:2px
    classDef ir fill:#5b21b6,stroke:#a78bfa,color:#ffffff,stroke-width:2px
    classDef verify fill:#9a3412,stroke:#fb923c,color:#ffffff,stroke-width:2px
    classDef ui fill:#0f766e,stroke:#2dd4bf,color:#ffffff,stroke-width:2px

    Input["APK / AAB / XAPK / APKS / DEX / SO"]:::input --> Container["dedex-container\n(mmap, ZIP, Nested Splits, AXML, ARSC, Sig)"]:::parse
    Container --> Dex["dedex-dex\n(DEX/CDEX/ART/Kotlin Metadata)"]:::parse
    Container --> Native["dedex-native\n(ELF + Two-Mode Lift -> NIR -> HIR -> C99)"]:::parse
    Container --> Hybrid["dedex-hybrid\n(Flutter, Hermes, IL2CPP, .NET, RN)"]:::parse

    Dex --> DalvikIR["dedex-dalvik-ir\n(SSA DIR + Human-Readable 5-Tier Cascade)"]:::ir
    DalvikIR <--> JNI["dedex-jni\n(Java_* & JNINativeMethod Bridge)"]:::ir
    Native <--> JNI

    DalvikIR --> Verify["dedex-verify\n(Before DEX vs After SSA & JVM .class)"]:::verify
    Native --> Verify

    Verify -- "Exact Match" --> Surfaces["CLI / MCP / Agent / egui IDE / RAA Plugin"]:::ui
    Verify -- "Fallback / Mismatch" --> Learn["dedex-learn\n(Failure Corpus & Rule Synthesis)"]:::ir
    Learn -- "Promoted IR Rules" --> DalvikIR
```

### 2.1 Before-and-After Equivalence Verification Flow

```mermaid
sequenceDiagram
    autonumber
    participant DEX as Original DEX Bytecode
    participant EMU as DalvikMicroEmulator (Before)
    participant IR as SsaInterpreter (After IR)
    participant JVM as javac + java Harness (After .class)
    participant UI as dedex-ui / CLI Report

    DEX->>EMU: Execute with SandboxHeap & deterministic seeds
    DEX->>IR: Lift to SSA + Phi + SandboxHeap
    DEX->>JVM: Emit human-readable Java + compile & run
    EMU-->>UI: Before return value / state
    IR-->>UI: After (SSA) return value / state
    JVM-->>UI: After (JVM .class) return value / state
    UI->>UI: Compare Before == After -> Exact Match / Diverged / Partial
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

# Self-Healing & Self-Evolving Engine Specification

<p align="center">
  <img src="../images/DeDex%20Evidence-Backed%20Android%20Decompiler.png" alt="DeDex Evidence-Backed Self-Healing Engine" width="720" />
</p>

## 1. Never-Fail Architecture: 5-Tier Per-Method Cascade
DeDex isolates every method/function inside a panic-safe, resource-bounded worker (`std::panic::catch_unwind` + instruction/step budget). If a higher tier fails, times out, or produces invalid syntax, DeDex automatically cascades down without crashing the process or dropping the method:

| Tier | Name | Description | Trigger Condition |
| :--- | :--- | :--- | :--- |
| **Tier 1** | **Full Structured AST** | Clean Java/Kotlin (`if/else`, loops, `switch`, `try/catch`, lambdas, coroutines) | Default path |
| **Tier 2** | **Linearized `goto` IR** | SSA statements with explicit `goto`s instead of structured loops/regions | Irreducible CFG, overlapping `try/catch` spills, or Tier 1 timeout |
| **Tier 3** | **Untyped SSA / Pseudo-Java** | Direct SSA register expressions without full generic/intersection type collapse | Type-inference cycle or conflict |
| **Tier 4** | **Micro-Emulated Unfolding** | Runs isolated Dalvik/ARM64 micro-emulator to resolve opaque predicates, string decryptors, and dispatcher loops, then re-attempts Tier 1 | High cyclomatic flattening or encrypted string/reflection patterns detected |
| **Tier 5** | **Annotated Smali / Disassembly + CFG** | Guaranteed 100% output with inline register/type annotations and `.dot` CFG | Any panic, budget exhaustion, or malformed bytecode in Tiers 1–4 |

---

## 2. 3-Stage Closed-Loop Self-Healing (`dedex-verify`)

```mermaid
flowchart TD
    Emit["Decompiled Method (Tier 1)"] --> S1["Stage 1: AST & Syntax Validation"]
    S1 -- "Syntax Error / Unstructured Block" --> Bisect["Bisect & Isolate Offending Block\n(Downgrade Block Only, Keep Method Tier 1)"]
    Bisect --> S1
    S1 -- "Valid Syntax" --> S2["Stage 2: Type & Signature Check"]
    S2 -- "Type / JNI Mismatch" --> TypeFix["Propagate Embedded Android Stubs\n& Cross-Layer JNI Types"]
    TypeFix --> S2
    S2 -- "Types Consistent" --> S3["Stage 3: Differential Micro-Emulation"]
    S3 -- "Behavior Mismatch" --> Repair["Flag Explicit Assumption +\nTrigger Unfolding / Repair Pass"]
    Repair --> S1
    S3 -- "Behavior Verified" --> Done["Emit Verified Output + Evidence"]
```

### Stage Details
1. **Stage 1 (AST Bisect & Local Fallback):** Instead of throwing away an entire 500-line method because 10 lines have a broken `try/catch` edge, DeDex bisects the CFG region, emits raw/linearized statements only for that region, and keeps the rest of the method in clean Tier 1 Java/Kotlin.
2. **Stage 2 (Type-Checker-in-the-Loop):** An embedded Rust Java/Kotlin type-checker validates method signatures, casts, and JNI argument types against the embedded Android API trie. Mismatches feed back into the SSA type solver.
3. **Stage 3 (Differential Micro-Emulation & Behavioral Reverification):** DeDex generates edge-case inputs (`0`, `1`, `-1`, `42`, `i32::MAX`, `i64::MAX`) and runs them through both the **original DEX bytecode** (`DalvikMicroEmulator`) and the **lifted SSA IR** (`SsaInterpreter`), with optional `javac` round-trip compilation verification. Any divergence is surfaced as an explicit `Divergence` / `Assumption` or triggers a targeted repair pass.

---

## 3. Self-Evolving Engine (`dedex-learn`)
DeDex learns from every past failure without manual developer intervention:

1. **Failure Fingerprinting:**
   * When any method hits Tier 2–5 or fails Stage 3 verification, `dedex-learn` records an entry in the local `redb`/SQLite **Failure Corpus**:
     * Structural fingerprint (opcode histogram, CFG shape hash, exception-table signature, packer/obfuscator markers).
     * Minimal isolated bytecode/CFG slice (no user PII or full proprietary APK required).
2. **Pattern Clustering & Rule Synthesis:**
   * Recurring failure fingerprints are clustered (e.g., a new DexGuard control-flow dispatcher or OLLVM flattening pattern).
   * DeDex's rule synthesizer proposes a new deterministic **IR rewrite pass** (`.dedex-rules`).
3. **Regression & Speed Gate:**
   * Before any synthesized rule is promoted to the active pipeline, `dedex-learn` automatically runs:
     * **Corpus Gate:** All previously passing cases + the new failure cluster must pass without regression.
     * **A/A Benchmark Gate:** Latency must stay within threshold (no slowdowns on normal APKs).
   * Verified rules are persisted locally and can be exported/imported as versioned rule packs.

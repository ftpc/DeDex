# Testing & Verification Strategy: DeDex

## 1. Testing Pyramid

### 1.1 Unit & Property-Based Testing (`cargo test` + `proptest`)
* **Container & Resource Parsers:** Round-trip tests for `AXML`, `ARSC`, ZIP central directory edge cases, and APK v1–v4 signatures.
* **Dalvik & Native IR:** Opcode-by-opcode lifting tests for DEX `035`–`041`, Kotlin `@Metadata`, and ARM64/ARMv7 SLEIGH instructions.
* **Property Tests:** Random valid/semi-valid CFG generation verifying that the 5-Tier Cascade **always** terminates and produces non-empty output.

### 1.2 Continuous Fuzzing (`cargo-fuzz` / `libFuzzer`)
Dedicated fuzz targets running in CI and nightly:
* `fuzz_apk_zip`: Malformed/tampered ZIP headers and zip-bomb bounds.
* `fuzz_axml_arsc`: Corrupt binary XML and resource chunk trees.
* `fuzz_dex_parser`: Truncated headers, cyclic type/proto IDs, invalid ULEB128.
* `fuzz_dalvik_cfg`: Arbitrary bytecode sequences fed into `dedex-dalvik-ir` (must **never** panic or OOM).
* `fuzz_elf_native`: Corrupt ELF sections/relocations fed into `dedex-native`.

### 1.3 Differential Testing (Golden & Cross-Engine)
* **Compiler Round-Trip Suite:** Compile reference Java + Kotlin + C/JNI test apps with `d8`/`r8`/`kotlinc`/`ndk-clang`, decompile with DeDex, and verify behavioral equivalence via `dedex-verify`.
* **Cross-Decompiler Comparison:** Track `Tier 1 %`, `Behavioral Equivalence %`, and `Method Completion %` (target: `100%`) across open-source F-Droid APKs.

### 1.4 Self-Evolving Failure Corpus Regression Gate
* Every bug fix or `dedex-learn` synthesized rule must pass the full **Failure Corpus** (`tests/corpus/failures/`) before merge.
* Verify that fixing an obfuscated pattern does not cause any previously Tier-1 method to regress to Tier 2–5.

### 1.5 Performance Benchmarks (`criterion`)
* Cold open (`memmap2` + manifest + class index) and `AndroidApiStubs` / `detect_file_kind` micro-benchmarks in `crates/dedex-core/benches/dedex_bench.rs`.
* Single-method decompilation latency (`p50`, `p99`) and parallel full-DEX throughput (`methods/sec`).

---

## 2. CI/CD Quality Gates
Every PR must pass:
1. `cargo fmt --check` & `cargo clippy --all-targets -- -D warnings`
2. `cargo test --workspace` (`43/43` unit tests, including 100% MCP tool coverage, MCP 4-hint annotation checks, DEX annotation/Kotlin metadata extraction, `synchronized` & `R.id.*` resolution, Frida hook generation, `cmp-long`/nullness verification regression, UI search/replace regression, and classpath verification)
3. `cargo audit` & `cargo deny check`
4. Failure Corpus regression suite (`0` regressions)
5. RAA `PyO3` & MCP integration smoke test

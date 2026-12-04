<h1><img src="../images/icon.png" alt="DeDex Icon" height="32" align="absmiddle" /> DeDex — Pure-Rust, Zero-Config, Self-Healing Android Decompiler</h1>

<p align="center">
  <img src="../images/DeDex%20Android%20Decompiler%20Banner.png" alt="DeDex Android Decompiler Banner" width="740" />
</p>

**DeDex** is a standalone, pure-Rust Android reverse-engineering and decompilation engine designed to run **without a JVM, Android SDK, Ghidra, or Apktool**, while offering **CLI**, **MCP Server**, **Autonomous Agent**, **Standalone Desktop UI**, and **Plugin** capabilities (both hosting plugins and integrating cleanly as a plugin inside **RAA**).

## Documentation Index

| Document | Purpose |
| :--- | :--- |
| [PRD.md](./PRD.md) | Product vision, target personas, functional & non-functional requirements, zero-config & never-fail SLAs |
| [ARCHITECTURE.md](./ARCHITECTURE.md) | Cargo workspace design, data-flow, `memmap2` + Salsa query engine, and RAA integration boundaries |
| [PHASES.md](./PHASES.md) | Step-by-step phased development roadmap (Phase 0 through Phase 6) with clear exit criteria |
| [SELF_HEALING_AND_EVOLUTION.md](./SELF_HEALING_AND_EVOLUTION.md) | 5-Tier Never-Fail Cascade, 3-Stage Self-Healing loop, and `dedex-learn` Failure Corpus evolution |
| [CLI_MCP_AGENT_PLUGIN_SPEC.md](./CLI_MCP_AGENT_PLUGIN_SPEC.md) | Contracts for CLI, MCP tools, Agent loop, Standalone `egui` app, and Plugin/RAA interfaces |
| [AUDIT_SECURITY.md](./AUDIT_SECURITY.md) | Threat model for malicious APKs, parser hardening, micro-emulator sandboxing, and MCP/plugin security |
| [TESTING.md](./TESTING.md) | Fuzzing, differential verification, Failure Corpus regression gates, and A/A benchmarking |
| [RELEASES.md](../RELEASES.md) | Release notes for `v0.1.0`, `v0.1.1`, and `v0.1.2` |

## Core Design Pillars

1. **Zero Configuration:** Drop in any `.apk`, `.aab`, `.xapk`, `.apks`, `.dex`, `.vdex`, `.oat`, or `.so`—DeDex auto-detects formats and ships embedded Android API type stubs.
2. **Never-Fail Cascade:** Per-method panic/timeout isolation with a 5-tier fallback ladder guarantees 100% output even on heavily obfuscated or malformed malware samples.
3. **Self-Healing:** 3-stage closed-loop verification (AST bisect, embedded type-check, and micro-emulated differential execution) repairs broken control flow and type inference automatically.
4. **Self-Evolving (`dedex-learn`):** Fingerprints every fallback/failure case into a local Failure Corpus, synthesizes deterministic IR rewrite rules, and gates promotion on zero regressions and A/A speed benchmarks.
5. **Everywhere Integration:** Single binary supporting **CLI**, **MCP**, **Agent**, **Standalone GUI**, and **Plugin** (for **RAA** and custom decryptor extensions).

## Download & Local Build

- **Prebuilt Releases:** Download `dedex-ui` and `dedex` binaries directly from [GitHub Releases](https://github.com/uditrajput/DeDex/releases/latest).
- **Generate `target\release\dedex-ui.exe` Locally:**
  ```powershell
  cargo build --release -p dedex-cli -p dedex-ui
  ```

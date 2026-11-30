//! Evidence-backed output model, fallback tiers, and Android file format detection.

use serde::{Deserialize, Serialize};

/// 5-Tier Never-Fail Cascade levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Clean structured Java/Kotlin AST (`if/else`, loops, `switch`, `try/catch`, lambdas).
    Tier1Structured = 1,
    /// SSA statements with explicit `goto`s for irreducible CFGs.
    Tier2LinearizedGoto = 2,
    /// Direct SSA register expressions without full generic/intersection type collapse.
    Tier3UntypedSsa = 3,
    /// Micro-emulated unfolding of opaque predicates / encrypted strings.
    Tier4MicroEmulated = 4,
    /// Guaranteed 100% annotated Smali / disassembly + CFG fallback.
    Tier5SmaliRaw = 5,
}

/// Verification status produced by `dedex-verify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    /// Passed syntax, type-check, and differential micro-emulation.
    Verified,
    /// Passed syntax/type-check or partial AST bisect; behavior not fully verified.
    Partial,
    /// Emitted without verification (e.g., Tier 5 raw fallback).
    Unverified,
}

/// Classification of an unproven deduction or fallback assumption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssumptionKind {
    /// Type could not be uniquely resolved without runtime context.
    UnprovenType,
    /// Branch judged dead or opaque-predicate folded.
    OpaqueOrDeadBranch,
    /// Control-flow region downgraded via AST bisect.
    BisectedRegion,
    /// Quickened ODEX/OAT opcode resolved heuristically.
    QuickenedOpcode,
    /// Instruction or recursion budget exceeded.
    BudgetFallback,
}

/// Explicit assumption recorded alongside decompiled output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assumption {
    /// Category of the assumption.
    pub kind: AssumptionKind,
    /// Human-readable explanation.
    pub message: String,
    /// Optional byte offset in the source DEX/ELF.
    pub offset: Option<u64>,
}

/// Exact byte-level evidence anchor into the original binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceOffset {
    /// File or section byte offset.
    pub offset: u64,
    /// Byte length of the referenced item.
    pub length: u32,
    /// Short label describing the anchor (e.g., `"method_code"`, `"jni_export"`).
    pub label: String,
}

/// Wrapper for every decompiled or inspected artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompiledArtifact<T> {
    /// Primary payload (e.g., Java source, Smali, C pseudocode, manifest summary).
    pub data: T,
    /// Highest tier achieved.
    pub tier_used: Tier,
    /// Verification status.
    pub verification_status: VerificationStatus,
    /// Explicit assumptions made during lifting/structuring.
    pub assumptions: Vec<Assumption>,
    /// Exact byte offsets linking output to input bytes.
    pub evidence_offsets: Vec<EvidenceOffset>,
}

impl<T> DecompiledArtifact<T> {
    /// Creates a new artifact with default `Unverified` status and empty metadata.
    pub fn new(data: T, tier_used: Tier) -> Self {
        Self {
            data,
            tier_used,
            verification_status: VerificationStatus::Unverified,
            assumptions: Vec::new(),
            evidence_offsets: Vec::new(),
        }
    }
}

/// All Android file formats recognized by DeDex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AndroidFileKind {
    /// Standard Android Package (`.apk`).
    Apk,
    /// Android App Bundle (`.aab`, Protobuf manifest/resources).
    Aab,
    /// Extended APK bundle with OBB/splits (`.xapk`).
    Xapk,
    /// Split APK archive (`.apks` / `.apkm`).
    Apks,
    /// Android Pony EXpress system module (`.apex`).
    Apex,
    /// Standard Dalvik Executable (`.dex`).
    Dex,
    /// Compact DEX (`.cdex`, Android 9–13).
    Cdex,
    /// Optimized DEX (`.odex`).
    Odex,
    /// Verified DEX container (`.vdex`, Android 8+).
    Vdex,
    /// Ahead-Of-Time compiled ELF/OAT binary (`.oat` / `.odex` ELF).
    Oat,
    /// ART runtime image (`.art`).
    Art,
    /// Native shared library (`.so` ELF).
    ElfSo,
    /// Unrecognized format.
    Unknown,
}

/// Auto-detects an Android file format from magic bytes and optional filename extension.
pub fn detect_file_kind(header: &[u8], filename: Option<&str>) -> AndroidFileKind {
    if header.starts_with(b"dex\n") && header.len() >= 8 {
        return AndroidFileKind::Dex;
    }
    if header.starts_with(b"cdex") && header.len() >= 8 {
        return AndroidFileKind::Cdex;
    }
    if header.starts_with(b"dey\n") && header.len() >= 8 {
        return AndroidFileKind::Odex;
    }
    if header.starts_with(b"vdex") && header.len() >= 8 {
        return AndroidFileKind::Vdex;
    }
    if header.starts_with(b"art\n") {
        return AndroidFileKind::Art;
    }
    if header.starts_with(b"\x7fELF") {
        if let Some(name) = filename {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".oat") || lower.ends_with(".odex") {
                return AndroidFileKind::Oat;
            }
        }
        return AndroidFileKind::ElfSo;
    }
    // ZIP local file header, empty archive EOCD, or spanned archive magic
    if header.starts_with(b"PK\x03\x04")
        || header.starts_with(b"PK\x05\x06")
        || header.starts_with(b"PK\x07\x08")
    {
        if let Some(name) = filename {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".aab") {
                return AndroidFileKind::Aab;
            }
            if lower.ends_with(".xapk") {
                return AndroidFileKind::Xapk;
            }
            if lower.ends_with(".apks") || lower.ends_with(".apkm") {
                return AndroidFileKind::Apks;
            }
            if lower.ends_with(".apex") {
                return AndroidFileKind::Apex;
            }
        }
        return AndroidFileKind::Apk;
    }
    AndroidFileKind::Unknown
}

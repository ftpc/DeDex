//! Core error types for DeDex.

use thiserror::Error;

/// Unified result type for DeDex operations.
pub type Result<T> = std::result::Result<T, DedexError>;

/// Errors produced across DeDex parsing, lifting, verification, and export.
#[derive(Debug, Error)]
pub enum DedexError {
    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Input does not match expected container or binary format.
    #[error("invalid {format} format: {reason}")]
    InvalidFormat {
        /// Format name (e.g. "ZIP", "DEX", "AXML", "OAT").
        format: &'static str,
        /// Human-readable reason.
        reason: String,
    },

    /// Unexpected EOF or out-of-bounds offset while parsing untrusted input.
    #[error("bounds exceeded in {context} at offset {offset:#x} (needed {needed} bytes)")]
    BoundsExceeded {
        /// Context where bounds check failed.
        context: &'static str,
        /// Byte offset where the read was attempted.
        offset: usize,
        /// Number of bytes requested.
        needed: usize,
    },

    /// Decompression or zip-bomb quota exceeded.
    #[error("decompression error: {0}")]
    Decompression(String),

    /// Format version is recognized but not supported.
    #[error("unsupported {format} version: {version}")]
    UnsupportedVersion {
        /// Format name.
        format: &'static str,
        /// Version string or number.
        version: String,
    },

    /// Per-method instruction, memory, or recursion budget exceeded.
    #[error("resource budget exhausted in {context}: {detail}")]
    BudgetExhausted {
        /// Stage or method identifier.
        context: String,
        /// Budget limit description.
        detail: String,
    },

    /// Isolated worker panicked (caught via `catch_unwind`).
    #[error("isolated worker panicked in {context}: {message}")]
    InternalPanic {
        /// Stage or method identifier.
        context: String,
        /// Panic payload message.
        message: String,
    },

    /// Path traversal or unsafe filename detected during export.
    #[error("unsafe export path rejected: {0}")]
    PathTraversal(String),
}

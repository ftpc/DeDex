//! Zero-copy memory-mapped and owned byte sources.

use std::fs::File;
use std::ops::Deref;
use std::path::Path;
use std::sync::Arc;

use memmap2::Mmap;

use crate::error::Result;

/// Backing storage for an input file or extracted buffer.
#[derive(Debug, Clone)]
pub enum ByteSource {
    /// Read-only memory-mapped file.
    Mapped(Arc<Mmap>),
    /// Shared in-memory byte buffer.
    Owned(Arc<[u8]>),
}

impl ByteSource {
    /// Opens a file and maps it read-only into virtual memory.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let file = File::open(path)?;
        // SAFETY: The file is opened read-only. Callers must tolerate OS-level
        // concurrent modification risks inherent to memory mapping, and all
        // downstream parsers perform strict bounds checks on every slice access.
        let mmap = unsafe { Mmap::map(&file)? };
        Ok(Self::Mapped(Arc::new(mmap)))
    }

    /// Wraps an owned byte vector without copying.
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self::Owned(Arc::from(bytes))
    }

    /// Returns the underlying byte slice.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Mapped(m) => m.as_ref(),
            Self::Owned(b) => b.as_ref(),
        }
    }

    /// Returns the byte length.
    #[inline]
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Returns `true` if empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }
}

impl Deref for ByteSource {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_bytes()
    }
}

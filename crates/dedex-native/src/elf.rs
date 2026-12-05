//! Pure-Rust, bounds-checked ELF32/ELF64 parser for all Android ABIs.

use dedex_core::{DedexError, Result};
use serde::{Deserialize, Serialize};

/// Target Android native ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AndroidAbi {
    Arm64V8a,
    ArmeabiV7a,
    X86_64,
    X86,
    Riscv64,
    Unknown(u16),
}

impl AndroidAbi {
    /// Maps ELF `e_machine` to `AndroidAbi`.
    pub const fn from_e_machine(e_machine: u16) -> Self {
        match e_machine {
            183 => Self::Arm64V8a,
            40 => Self::ArmeabiV7a,
            62 => Self::X86_64,
            3 => Self::X86,
            243 => Self::Riscv64,
            other => Self::Unknown(other),
        }
    }
}

/// Parsed ELF section header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfSection {
    pub name: String,
    pub sh_type: u32,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
}

/// Parsed ELF symbol (`.dynsym` or `.symtab`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfSymbol {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub is_defined: bool,
    pub is_function: bool,
    pub section_index: u16,
}

/// Parsed ELF program header (`PT_LOAD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfSegment {
    pub p_type: u32,
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
}

/// Zero-copy ELF binary view.
#[derive(Debug, Clone)]
pub struct ElfFile<'a> {
    data: &'a [u8],
    pub is_64: bool,
    pub abi: AndroidAbi,
    pub entry_point: u64,
    pub segments: Vec<ElfSegment>,
    pub sections: Vec<ElfSection>,
    pub dynamic_symbols: Vec<ElfSymbol>,
}

impl<'a> ElfFile<'a> {
    /// Parses an ELF32 or ELF64 shared library (`.so`) or OAT ELF wrapper.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < 52 || &data[0..4] != b"\x7fELF" {
            return Err(DedexError::InvalidFormat {
                format: "ELF",
                reason: "missing ELF magic or truncated header".to_string(),
            });
        }
        let ei_class = data[4];
        let ei_data = data[5];
        if ei_data != 1 {
            return Err(DedexError::UnsupportedVersion {
                format: "ELF",
                version: format!("big-endian ei_data={ei_data}"),
            });
        }

        let is_64 = match ei_class {
            1 => false,
            2 => true,
            other => {
                return Err(DedexError::UnsupportedVersion {
                    format: "ELF",
                    version: format!("ei_class={other}"),
                });
            }
        };

        let e_machine = read_u16(data, 18)?;
        let abi = AndroidAbi::from_e_machine(e_machine);

        let (entry_point, phoff, phentsize, phnum, shoff, shentsize, shnum, shstrndx) = if is_64 {
            if data.len() < 64 {
                return Err(DedexError::BoundsExceeded {
                    context: "ELF64 header",
                    offset: 0,
                    needed: 64,
                });
            }
            (
                read_u64(data, 24)?,
                read_u64(data, 32)? as usize,
                read_u16(data, 54)? as usize,
                read_u16(data, 56)? as usize,
                read_u64(data, 40)? as usize,
                read_u16(data, 58)? as usize,
                read_u16(data, 60)? as usize,
                read_u16(data, 62)? as usize,
            )
        } else {
            (
                read_u32(data, 24)? as u64,
                read_u32(data, 28)? as usize,
                read_u16(data, 42)? as usize,
                read_u16(data, 44)? as usize,
                read_u32(data, 32)? as usize,
                read_u16(data, 46)? as usize,
                read_u16(data, 48)? as usize,
                read_u16(data, 50)? as usize,
            )
        };

        let mut segments = Vec::new();
        if phoff > 0 && phentsize >= if is_64 { 56 } else { 32 } {
            for i in 0..phnum.min(1024) {
                let off = phoff.saturating_add(i.saturating_mul(phentsize));
                if off
                    .checked_add(phentsize)
                    .is_none_or(|end| end > data.len())
                {
                    break;
                }
                let (p_type, offset, vaddr, filesz) = if is_64 {
                    (
                        read_u32(data, off)?,
                        read_u64(data, off + 8)?,
                        read_u64(data, off + 16)?,
                        read_u64(data, off + 32)?,
                    )
                } else {
                    (
                        read_u32(data, off)?,
                        read_u32(data, off + 4)? as u64,
                        read_u32(data, off + 8)? as u64,
                        read_u32(data, off + 16)? as u64,
                    )
                };
                if p_type == 1 {
                    segments.push(ElfSegment {
                        p_type,
                        vaddr,
                        offset,
                        filesz,
                    });
                }
            }
        }

        let mut raw_sections = Vec::new();
        if shoff > 0 && shentsize >= if is_64 { 64 } else { 40 } {
            for i in 0..shnum.min(4096) {
                let off = shoff.saturating_add(i.saturating_mul(shentsize));
                if off
                    .checked_add(shentsize)
                    .is_none_or(|end| end > data.len())
                {
                    break;
                }
                let (sh_name, sh_type, addr, offset, size, link) = if is_64 {
                    (
                        read_u32(data, off)?,
                        read_u32(data, off + 4)?,
                        read_u64(data, off + 16)?,
                        read_u64(data, off + 24)?,
                        read_u64(data, off + 32)?,
                        read_u32(data, off + 40)?,
                    )
                } else {
                    (
                        read_u32(data, off)?,
                        read_u32(data, off + 4)?,
                        read_u32(data, off + 12)? as u64,
                        read_u32(data, off + 16)? as u64,
                        read_u32(data, off + 20)? as u64,
                        read_u32(data, off + 24)?,
                    )
                };
                raw_sections.push((sh_name, sh_type, addr, offset, size, link));
            }
        }

        let shstr_slice = raw_sections
            .get(shstrndx)
            .and_then(|s| slice_range(data, s.3, s.4))
            .unwrap_or(&[]);

        let sections: Vec<ElfSection> = raw_sections
            .into_iter()
            .map(|(sh_name, sh_type, addr, offset, size, link)| ElfSection {
                name: read_cstr(shstr_slice, sh_name as usize),
                sh_type,
                addr,
                offset,
                size,
                link,
            })
            .collect();

        let mut dynamic_symbols = Vec::new();
        let mut seen_syms = std::collections::HashSet::new();
        for sec in &sections {
            // SHT_DYNSYM (11) or SHT_SYMTAB (2)
            if sec.sh_type == 11 || sec.sh_type == 2 {
                let strtab = sections
                    .get(sec.link as usize)
                    .and_then(|s| slice_range(data, s.offset, s.size))
                    .unwrap_or(&[]);
                if let Some(sym_bytes) = slice_range(data, sec.offset, sec.size) {
                    let mut parsed = Vec::new();
                    parse_symbols(sym_bytes, strtab, is_64, &mut parsed);
                    for s in parsed {
                        if seen_syms.insert((s.name.clone(), s.addr)) {
                            dynamic_symbols.push(s);
                        }
                    }
                }
            }
        }

        Ok(Self {
            data,
            is_64,
            abi,
            entry_point,
            segments,
            sections,
            dynamic_symbols,
        })
    }

    /// Returns the raw file bytes for a section by name.
    pub fn section_bytes(&self, name: &str) -> Option<&'a [u8]> {
        self.sections
            .iter()
            .find(|s| s.name == name)
            .and_then(|s| slice_range(self.data, s.offset, s.size))
    }

    /// Converts a virtual address (`vaddr`) to a file offset using `PT_LOAD` segments or section mappings.
    pub fn vaddr_to_offset(&self, vaddr: u64) -> Option<usize> {
        let vaddr = if matches!(self.abi, AndroidAbi::ArmeabiV7a) {
            vaddr & !1
        } else {
            vaddr
        };
        for seg in &self.segments {
            if vaddr >= seg.vaddr && vaddr < seg.vaddr.saturating_add(seg.filesz) {
                let off = seg.offset.saturating_add(vaddr - seg.vaddr);
                return usize::try_from(off).ok();
            }
        }
        for s in &self.sections {
            if s.addr > 0 && vaddr >= s.addr && vaddr < s.addr.saturating_add(s.size) {
                let off = s.offset.saturating_add(vaddr - s.addr);
                return usize::try_from(off).ok();
            }
        }
        None
    }

    /// Returns all exported `Java_*` or `JNI_OnLoad` symbols.
    pub fn jni_exports(&self) -> Vec<&ElfSymbol> {
        self.dynamic_symbols
            .iter()
            .filter(|s| s.is_defined && (s.name.starts_with("Java_") || s.name == "JNI_OnLoad"))
            .collect()
    }

    /// Returns the underlying byte slice.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.data
    }
}

fn parse_symbols(sym_bytes: &[u8], strtab: &[u8], is_64: bool, out: &mut Vec<ElfSymbol>) {
    let entsize = if is_64 { 24 } else { 16 };
    let count = (sym_bytes.len() / entsize).min(131_072);
    for i in 0..count {
        let off = i * entsize;
        let (st_name, st_info, st_shndx, st_value, st_size) = if is_64 {
            let Ok(name) = read_u32(sym_bytes, off) else {
                break;
            };
            let info = sym_bytes[off + 4];
            let Ok(shndx) = read_u16(sym_bytes, off + 6) else {
                break;
            };
            let Ok(val) = read_u64(sym_bytes, off + 8) else {
                break;
            };
            let Ok(sz) = read_u64(sym_bytes, off + 16) else {
                break;
            };
            (name, info, shndx, val, sz)
        } else {
            let Ok(name) = read_u32(sym_bytes, off) else {
                break;
            };
            let Ok(val) = read_u32(sym_bytes, off + 4) else {
                break;
            };
            let Ok(sz) = read_u32(sym_bytes, off + 8) else {
                break;
            };
            let info = sym_bytes[off + 12];
            let Ok(shndx) = read_u16(sym_bytes, off + 14) else {
                break;
            };
            (name, info, shndx, val as u64, sz as u64)
        };
        let name = read_cstr(strtab, st_name as usize);
        if name.is_empty() {
            continue;
        }
        let st_type = st_info & 0x0f;
        out.push(ElfSymbol {
            name,
            addr: st_value,
            size: st_size,
            is_defined: st_shndx != 0,
            is_function: st_type == 2, // STT_FUNC
            section_index: st_shndx,
        });
    }
}

fn slice_range(data: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let end = start.checked_add(len)?;
    data.get(start..end)
}

fn read_cstr(table: &[u8], offset: usize) -> String {
    let Some(tail) = table.get(offset..) else {
        return String::new();
    };
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..end]).into_owned()
}

#[inline]
fn read_u16(data: &[u8], off: usize) -> Result<u16> {
    let s = data.get(off..off + 2).ok_or(DedexError::BoundsExceeded {
        context: "ELF read_u16",
        offset: off,
        needed: 2,
    })?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32(data: &[u8], off: usize) -> Result<u32> {
    let s = data.get(off..off + 4).ok_or(DedexError::BoundsExceeded {
        context: "ELF read_u32",
        offset: off,
        needed: 4,
    })?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64(data: &[u8], off: usize) -> Result<u64> {
    let s = data.get(off..off + 8).ok_or(DedexError::BoundsExceeded {
        context: "ELF read_u64",
        offset: off,
        needed: 8,
    })?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

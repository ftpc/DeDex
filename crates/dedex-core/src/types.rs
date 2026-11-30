//! Dalvik/JVM type descriptors and access flag helpers.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Parsed Dalvik/JVM type descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TypeDescriptor {
    /// `V`
    Void,
    /// `Z`
    Boolean,
    /// `B`
    Byte,
    /// `S`
    Short,
    /// `C`
    Char,
    /// `I`
    Int,
    /// `J`
    Long,
    /// `F`
    Float,
    /// `D`
    Double,
    /// `Lcom/example/Foo;` -> `"com/example/Foo"`
    Object(String),
    /// `[T`
    Array(Box<TypeDescriptor>),
}

impl TypeDescriptor {
    /// Parses a Dalvik type descriptor (e.g., `"[Ljava/lang/String;"`).
    pub fn parse(desc: &str) -> Option<Self> {
        let bytes = desc.as_bytes();
        if bytes.is_empty() {
            return None;
        }
        match bytes[0] {
            b'V' if desc.len() == 1 => Some(Self::Void),
            b'Z' if desc.len() == 1 => Some(Self::Boolean),
            b'B' if desc.len() == 1 => Some(Self::Byte),
            b'S' if desc.len() == 1 => Some(Self::Short),
            b'C' if desc.len() == 1 => Some(Self::Char),
            b'I' if desc.len() == 1 => Some(Self::Int),
            b'J' if desc.len() == 1 => Some(Self::Long),
            b'F' if desc.len() == 1 => Some(Self::Float),
            b'D' if desc.len() == 1 => Some(Self::Double),
            b'L' if desc.ends_with(';') && desc.len() >= 3 => {
                Some(Self::Object(desc[1..desc.len() - 1].to_string()))
            }
            b'[' => Self::parse(&desc[1..]).map(|inner| Self::Array(Box::new(inner))),
            _ => None,
        }
    }

    /// Formats the type as human-readable Java source (e.g., `"java.lang.String[]"`).
    pub fn to_java_name(&self) -> String {
        match self {
            Self::Void => "void".to_string(),
            Self::Boolean => "boolean".to_string(),
            Self::Byte => "byte".to_string(),
            Self::Short => "short".to_string(),
            Self::Char => "char".to_string(),
            Self::Int => "int".to_string(),
            Self::Long => "long".to_string(),
            Self::Float => "float".to_string(),
            Self::Double => "double".to_string(),
            Self::Object(internal) => internal.replace('/', "."),
            Self::Array(inner) => format!("{}[]", inner.to_java_name()),
        }
    }

    /// Returns `true` if this is a 64-bit wide primitive (`long` or `double`).
    pub fn is_wide(&self) -> bool {
        matches!(self, Self::Long | Self::Double)
    }

    /// Returns `true` if this is a reference type (`Object` or `Array`).
    pub fn is_reference(&self) -> bool {
        matches!(self, Self::Object(_) | Self::Array(_))
    }
}

impl fmt::Display for TypeDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Void => f.write_str("V"),
            Self::Boolean => f.write_str("Z"),
            Self::Byte => f.write_str("B"),
            Self::Short => f.write_str("S"),
            Self::Char => f.write_str("C"),
            Self::Int => f.write_str("I"),
            Self::Long => f.write_str("J"),
            Self::Float => f.write_str("F"),
            Self::Double => f.write_str("D"),
            Self::Object(internal) => write!(f, "L{internal};"),
            Self::Array(inner) => write!(f, "[{inner}"),
        }
    }
}

/// Dalvik class/method/field access flags (DEX specification).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AccessFlags(pub u32);

impl AccessFlags {
    pub const PUBLIC: u32 = 0x0001;
    pub const PRIVATE: u32 = 0x0002;
    pub const PROTECTED: u32 = 0x0004;
    pub const STATIC: u32 = 0x0008;
    pub const FINAL: u32 = 0x0010;
    pub const SYNCHRONIZED: u32 = 0x0020;
    pub const VOLATILE: u32 = 0x0040;
    pub const BRIDGE: u32 = 0x0040;
    pub const TRANSIENT: u32 = 0x0080;
    pub const VARARGS: u32 = 0x0080;
    pub const NATIVE: u32 = 0x0100;
    pub const INTERFACE: u32 = 0x0200;
    pub const ABSTRACT: u32 = 0x0400;
    pub const STRICT: u32 = 0x0800;
    pub const SYNTHETIC: u32 = 0x1000;
    pub const ANNOTATION: u32 = 0x2000;
    pub const ENUM: u32 = 0x4000;
    pub const CONSTRUCTOR: u32 = 0x10000;
    pub const DECLARED_SYNCHRONIZED: u32 = 0x20000;

    /// Checks whether a flag bitmask is set.
    #[inline]
    pub const fn has(self, mask: u32) -> bool {
        (self.0 & mask) != 0
    }

    /// Formats method/class visibility modifiers as Java keywords.
    pub fn to_java_modifiers(self, is_method: bool) -> String {
        let mut out = Vec::new();
        if self.has(Self::PUBLIC) {
            out.push("public");
        } else if self.has(Self::PRIVATE) {
            out.push("private");
        } else if self.has(Self::PROTECTED) {
            out.push("protected");
        }
        if self.has(Self::STATIC) {
            out.push("static");
        }
        if self.has(Self::FINAL) {
            out.push("final");
        }
        if is_method {
            if self.has(Self::SYNCHRONIZED | Self::DECLARED_SYNCHRONIZED) {
                out.push("synchronized");
            }
            if self.has(Self::NATIVE) {
                out.push("native");
            }
            if self.has(Self::ABSTRACT) {
                out.push("abstract");
            }
        } else if self.has(Self::ABSTRACT) && !self.has(Self::INTERFACE) {
            out.push("abstract");
        }
        out.join(" ")
    }
}

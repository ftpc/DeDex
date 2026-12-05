//! Bounds-checked Dalvik bytecode decoder (DEX 035–041).

use serde::{Deserialize, Serialize};

/// Decoded Dalvik instruction with word offset and operands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedInsn {
    /// Code-unit (16-bit word) offset from start of `code_item.insns`.
    pub offset: u32,
    /// Raw primary opcode (`0x00..=0xff`).
    pub opcode: u8,
    /// Human-readable mnemonic (e.g., `"invoke-virtual"`, `"const/4"`).
    #[serde(skip_deserializing)]
    pub mnemonic: &'static str,
    /// Number of 16-bit code units consumed.
    pub width: u32,
    /// Decoded instruction kind & operands.
    pub kind: InsnKind,
}

/// Semantic classification of a Dalvik instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InsnKind {
    Nop,
    Move {
        dst: u16,
        src: u16,
        is_object: bool,
        is_wide: bool,
    },
    MoveResult {
        dst: u16,
        is_object: bool,
        is_wide: bool,
    },
    MoveException {
        dst: u16,
    },
    ReturnVoid,
    Return {
        reg: u16,
        is_object: bool,
        is_wide: bool,
    },
    ConstInt {
        dst: u16,
        value: i64,
        is_wide: bool,
    },
    ConstString {
        dst: u16,
        string_idx: u32,
    },
    ConstClass {
        dst: u16,
        type_idx: u32,
    },
    Monitor {
        reg: u16,
        enter: bool,
    },
    CheckCast {
        reg: u16,
        type_idx: u32,
    },
    InstanceOf {
        dst: u16,
        obj: u16,
        type_idx: u32,
    },
    ArrayLength {
        dst: u16,
        arr: u16,
    },
    NewInstance {
        dst: u16,
        type_idx: u32,
    },
    NewArray {
        dst: u16,
        len: u16,
        type_idx: u32,
    },
    FilledNewArray {
        type_idx: u32,
        args: Vec<u16>,
    },
    FillArrayData {
        reg: u16,
        payload_off: i32,
    },
    ConstMethodHandle {
        dst: u16,
        handle_idx: u32,
    },
    ConstMethodType {
        dst: u16,
        proto_idx: u32,
    },
    Throw {
        reg: u16,
    },
    Goto {
        target: i32,
    },
    IfCmp {
        cond: CmpOp,
        a: u16,
        b: Option<u16>,
        target: i32,
    },
    Switch {
        reg: u16,
        payload_off: i32,
        sparse: bool,
    },
    ArrayGet {
        dst: u16,
        arr: u16,
        idx: u16,
    },
    ArrayPut {
        src: u16,
        arr: u16,
        idx: u16,
    },
    InstanceGet {
        dst: u16,
        obj: u16,
        field_idx: u32,
    },
    InstancePut {
        src: u16,
        obj: u16,
        field_idx: u32,
    },
    StaticGet {
        dst: u16,
        field_idx: u32,
    },
    StaticPut {
        src: u16,
        field_idx: u32,
    },
    Invoke {
        kind: InvokeKind,
        method_idx: u32,
        args: Vec<u16>,
    },
    InvokeCustom {
        call_site_idx: u32,
        args: Vec<u16>,
    },
    Unary {
        #[serde(skip_deserializing)]
        op: &'static str,
        dst: u16,
        src: u16,
    },
    Binary {
        #[serde(skip_deserializing)]
        op: &'static str,
        dst: u16,
        lhs: u16,
        rhs: u16,
    },
    BinaryLit {
        #[serde(skip_deserializing)]
        op: &'static str,
        dst: u16,
        lhs: u16,
        lit: i32,
    },
    Unknown {
        raw_word: u16,
    },
}

/// Branch comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Ge,
    Gt,
    Le,
}

impl CmpOp {
    /// Java operator string.
    pub const fn as_java(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Ge => ">=",
            Self::Gt => ">",
            Self::Le => "<=",
        }
    }
}

/// Method invocation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvokeKind {
    Virtual,
    Super,
    Direct,
    Static,
    Interface,
    Polymorphic,
}

/// Decodes a `code_item.insns` slice up to `max_insns` instructions.
pub fn decode_instructions(insns: &[u16], max_insns: usize) -> Vec<DecodedInsn> {
    let mut out = Vec::new();
    let mut pc: usize = 0;

    while pc < insns.len() && out.len() < max_insns {
        let w0 = insns[pc];
        let op = (w0 & 0xff) as u8;
        let off = pc as u32;

        // Handle payload pseudo-opcodes (nop with non-zero high byte)
        if op == 0x00 && w0 != 0x0000 {
            let width = match w0 {
                0x0100 => {
                    // packed-switch-payload: size at +1
                    let size = insns.get(pc + 1).copied().unwrap_or(0) as usize;
                    4 + size * 2
                }
                0x0200 => {
                    // sparse-switch-payload
                    let size = insns.get(pc + 1).copied().unwrap_or(0) as usize;
                    2 + size * 4
                }
                0x0300 => {
                    // fill-array-data-payload
                    let elem_w = insns.get(pc + 1).copied().unwrap_or(1) as usize;
                    let size = insns.get(pc + 2).copied().unwrap_or(0) as usize
                        | ((insns.get(pc + 3).copied().unwrap_or(0) as usize) << 16);
                    4 + (size * elem_w).div_ceil(2)
                }
                _ => 1,
            };
            out.push(DecodedInsn {
                offset: off,
                opcode: op,
                mnemonic: "payload-data",
                width: (width.max(1)) as u32,
                kind: InsnKind::Nop,
            });
            pc = pc.saturating_add(width.max(1));
            continue;
        }

        let (mnemonic, width, kind) = decode_one(insns, pc, w0, op);
        out.push(DecodedInsn {
            offset: off,
            opcode: op,
            mnemonic,
            width,
            kind,
        });
        pc = pc.saturating_add(width.max(1) as usize);
    }

    out
}

fn u16_at(insns: &[u16], idx: usize) -> u16 {
    insns.get(idx).copied().unwrap_or(0)
}

fn u32_at(insns: &[u16], idx: usize) -> u32 {
    let lo = u16_at(insns, idx) as u32;
    let hi = u16_at(insns, idx + 1) as u32;
    lo | (hi << 16)
}

fn i32_at(insns: &[u16], idx: usize) -> i32 {
    u32_at(insns, idx) as i32
}

fn decode_35c_args(insns: &[u16], pc: usize, w0: u16) -> Vec<u16> {
    let count = ((w0 >> 12) & 0xf) as usize;
    let g = (w0 >> 8) & 0xf;
    let w2 = u16_at(insns, pc + 2);
    let mut args = Vec::with_capacity(count.min(5));
    let regs = [
        w2 & 0xf,
        (w2 >> 4) & 0xf,
        (w2 >> 8) & 0xf,
        (w2 >> 12) & 0xf,
        g,
    ];
    for &r in regs.iter().take(count.min(5)) {
        args.push(r);
    }
    args
}

fn decode_3rc_args(insns: &[u16], pc: usize, w0: u16) -> Vec<u16> {
    let count = (w0 >> 8) & 0xff;
    let start = u16_at(insns, pc + 2);
    (0..count.min(255))
        .map(|i| start.saturating_add(i))
        .collect()
}

/// Parses `(case_key, target_pc)` pairs from a `packed-switch` or `sparse-switch` payload.
pub fn parse_switch_targets(
    insns: &[u16],
    switch_pc: u32,
    payload_off: i32,
    sparse: bool,
) -> Vec<(i32, u32)> {
    let payload_pc_i64 = switch_pc as i64 + payload_off as i64;
    if payload_pc_i64 < 0 || (payload_pc_i64 as usize) + 1 >= insns.len() {
        return Vec::new();
    }
    let p = payload_pc_i64 as usize;
    let ident = insns[p];
    let size = insns[p + 1] as usize;
    if sparse && ident == 0x0200 {
        let mut out = Vec::with_capacity(size.min(4096));
        let keys_start = p + 2;
        let targets_start = keys_start + size * 2;
        for i in 0..size.min(4096) {
            if targets_start + i * 2 + 1 >= insns.len() {
                break;
            }
            let key = i32_at(insns, keys_start + i * 2);
            let rel = i32_at(insns, targets_start + i * 2);
            let tgt = (switch_pc as i64 + rel as i64).max(0) as u32;
            out.push((key, tgt));
        }
        out
    } else if !sparse && ident == 0x0100 && p + 3 < insns.len() {
        let first_key = i32_at(insns, p + 2);
        let targets_start = p + 4;
        let mut out = Vec::with_capacity(size.min(4096));
        for i in 0..size.min(4096) {
            if targets_start + i * 2 + 1 >= insns.len() {
                break;
            }
            let rel = i32_at(insns, targets_start + i * 2);
            let tgt = (switch_pc as i64 + rel as i64).max(0) as u32;
            out.push((first_key.wrapping_add(i as i32), tgt));
        }
        out
    } else {
        Vec::new()
    }
}

fn decode_one(insns: &[u16], pc: usize, w0: u16, op: u8) -> (&'static str, u32, InsnKind) {
    let aa = (w0 >> 8) & 0xff;
    let a4 = (w0 >> 8) & 0xf;
    let b4 = (w0 >> 12) & 0xf;

    match op {
        0x00 => ("nop", 1, InsnKind::Nop),
        0x01 => (
            "move",
            1,
            InsnKind::Move {
                dst: a4,
                src: b4,
                is_object: false,
                is_wide: false,
            },
        ),
        0x02 => (
            "move/from16",
            2,
            InsnKind::Move {
                dst: aa,
                src: u16_at(insns, pc + 1),
                is_object: false,
                is_wide: false,
            },
        ),
        0x03 => (
            "move/16",
            3,
            InsnKind::Move {
                dst: u16_at(insns, pc + 1),
                src: u16_at(insns, pc + 2),
                is_object: false,
                is_wide: false,
            },
        ),
        0x04 => (
            "move-wide",
            1,
            InsnKind::Move {
                dst: a4,
                src: b4,
                is_object: false,
                is_wide: true,
            },
        ),
        0x05 => (
            "move-wide/from16",
            2,
            InsnKind::Move {
                dst: aa,
                src: u16_at(insns, pc + 1),
                is_object: false,
                is_wide: true,
            },
        ),
        0x06 => (
            "move-wide/16",
            3,
            InsnKind::Move {
                dst: u16_at(insns, pc + 1),
                src: u16_at(insns, pc + 2),
                is_object: false,
                is_wide: true,
            },
        ),
        0x07 => (
            "move-object",
            1,
            InsnKind::Move {
                dst: a4,
                src: b4,
                is_object: true,
                is_wide: false,
            },
        ),
        0x08 => (
            "move-object/from16",
            2,
            InsnKind::Move {
                dst: aa,
                src: u16_at(insns, pc + 1),
                is_object: true,
                is_wide: false,
            },
        ),
        0x09 => (
            "move-object/16",
            3,
            InsnKind::Move {
                dst: u16_at(insns, pc + 1),
                src: u16_at(insns, pc + 2),
                is_object: true,
                is_wide: false,
            },
        ),
        0x0a => (
            "move-result",
            1,
            InsnKind::MoveResult {
                dst: aa,
                is_object: false,
                is_wide: false,
            },
        ),
        0x0b => (
            "move-result-wide",
            1,
            InsnKind::MoveResult {
                dst: aa,
                is_object: false,
                is_wide: true,
            },
        ),
        0x0c => (
            "move-result-object",
            1,
            InsnKind::MoveResult {
                dst: aa,
                is_object: true,
                is_wide: false,
            },
        ),
        0x0d => ("move-exception", 1, InsnKind::MoveException { dst: aa }),
        0x0e => ("return-void", 1, InsnKind::ReturnVoid),
        0x0f => (
            "return",
            1,
            InsnKind::Return {
                reg: aa,
                is_object: false,
                is_wide: false,
            },
        ),
        0x10 => (
            "return-wide",
            1,
            InsnKind::Return {
                reg: aa,
                is_object: false,
                is_wide: true,
            },
        ),
        0x11 => (
            "return-object",
            1,
            InsnKind::Return {
                reg: aa,
                is_object: true,
                is_wide: false,
            },
        ),
        0x12 => {
            let val = ((b4 as i8) << 4) >> 4;
            (
                "const/4",
                1,
                InsnKind::ConstInt {
                    dst: a4,
                    value: val as i64,
                    is_wide: false,
                },
            )
        }
        0x13 => (
            "const/16",
            2,
            InsnKind::ConstInt {
                dst: aa,
                value: (u16_at(insns, pc + 1) as i16) as i64,
                is_wide: false,
            },
        ),
        0x14 => (
            "const",
            3,
            InsnKind::ConstInt {
                dst: aa,
                value: i32_at(insns, pc + 1) as i64,
                is_wide: false,
            },
        ),
        0x15 => (
            "const/high16",
            2,
            InsnKind::ConstInt {
                dst: aa,
                value: ((u16_at(insns, pc + 1) as i32) << 16) as i64,
                is_wide: false,
            },
        ),
        0x16 => (
            "const-wide/16",
            2,
            InsnKind::ConstInt {
                dst: aa,
                value: (u16_at(insns, pc + 1) as i16) as i64,
                is_wide: true,
            },
        ),
        0x17 => (
            "const-wide/32",
            3,
            InsnKind::ConstInt {
                dst: aa,
                value: i32_at(insns, pc + 1) as i64,
                is_wide: true,
            },
        ),
        0x18 => {
            let lo = u32_at(insns, pc + 1) as u64;
            let hi = u32_at(insns, pc + 3) as u64;
            (
                "const-wide",
                5,
                InsnKind::ConstInt {
                    dst: aa,
                    value: (lo | (hi << 32)) as i64,
                    is_wide: true,
                },
            )
        }
        0x19 => (
            "const-wide/high16",
            2,
            InsnKind::ConstInt {
                dst: aa,
                value: ((u16_at(insns, pc + 1) as u64) << 48) as i64,
                is_wide: true,
            },
        ),
        0x1a => (
            "const-string",
            2,
            InsnKind::ConstString {
                dst: aa,
                string_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0x1b => (
            "const-string/jumbo",
            3,
            InsnKind::ConstString {
                dst: aa,
                string_idx: u32_at(insns, pc + 1),
            },
        ),
        0x1c => (
            "const-class",
            2,
            InsnKind::ConstClass {
                dst: aa,
                type_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0x1d => (
            "monitor-enter",
            1,
            InsnKind::Monitor {
                reg: aa,
                enter: true,
            },
        ),
        0x1e => (
            "monitor-exit",
            1,
            InsnKind::Monitor {
                reg: aa,
                enter: false,
            },
        ),
        0x1f => (
            "check-cast",
            2,
            InsnKind::CheckCast {
                reg: aa,
                type_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0x20 => (
            "instance-of",
            2,
            InsnKind::InstanceOf {
                dst: a4,
                obj: b4,
                type_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0x21 => (
            "array-length",
            1,
            InsnKind::ArrayLength { dst: a4, arr: b4 },
        ),
        0x22 => (
            "new-instance",
            2,
            InsnKind::NewInstance {
                dst: aa,
                type_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0x23 => (
            "new-array",
            2,
            InsnKind::NewArray {
                dst: a4,
                len: b4,
                type_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0x24 => (
            "filled-new-array",
            3,
            InsnKind::FilledNewArray {
                type_idx: u16_at(insns, pc + 1) as u32,
                args: decode_35c_args(insns, pc, w0),
            },
        ),
        0x25 => (
            "filled-new-array/range",
            3,
            InsnKind::FilledNewArray {
                type_idx: u16_at(insns, pc + 1) as u32,
                args: decode_3rc_args(insns, pc, w0),
            },
        ),
        0x26 => (
            "fill-array-data",
            3,
            InsnKind::FillArrayData {
                reg: aa,
                payload_off: i32_at(insns, pc + 1),
            },
        ),
        0x27 => ("throw", 1, InsnKind::Throw { reg: aa }),
        0x28 => (
            "goto",
            1,
            InsnKind::Goto {
                target: (aa as i8) as i32,
            },
        ),
        0x29 => (
            "goto/16",
            2,
            InsnKind::Goto {
                target: (u16_at(insns, pc + 1) as i16) as i32,
            },
        ),
        0x2a => (
            "goto/32",
            3,
            InsnKind::Goto {
                target: i32_at(insns, pc + 1),
            },
        ),
        0x2b => (
            "packed-switch",
            3,
            InsnKind::Switch {
                reg: aa,
                payload_off: i32_at(insns, pc + 1),
                sparse: false,
            },
        ),
        0x2c => (
            "sparse-switch",
            3,
            InsnKind::Switch {
                reg: aa,
                payload_off: i32_at(insns, pc + 1),
                sparse: true,
            },
        ),
        0x32..=0x37 => {
            let cond = match op {
                0x32 => CmpOp::Eq,
                0x33 => CmpOp::Ne,
                0x34 => CmpOp::Lt,
                0x35 => CmpOp::Ge,
                0x36 => CmpOp::Gt,
                _ => CmpOp::Le,
            };
            (
                "if-cmp",
                2,
                InsnKind::IfCmp {
                    cond,
                    a: a4,
                    b: Some(b4),
                    target: (u16_at(insns, pc + 1) as i16) as i32,
                },
            )
        }
        0x38..=0x3d => {
            let cond = match op {
                0x38 => CmpOp::Eq,
                0x39 => CmpOp::Ne,
                0x3a => CmpOp::Lt,
                0x3b => CmpOp::Ge,
                0x3c => CmpOp::Gt,
                _ => CmpOp::Le,
            };
            (
                "if-cmpz",
                2,
                InsnKind::IfCmp {
                    cond,
                    a: aa,
                    b: None,
                    target: (u16_at(insns, pc + 1) as i16) as i32,
                },
            )
        }
        0x44..=0x4a => {
            let w1 = u16_at(insns, pc + 1);
            (
                "aget",
                2,
                InsnKind::ArrayGet {
                    dst: aa,
                    arr: w1 & 0xff,
                    idx: w1 >> 8,
                },
            )
        }
        0x4b..=0x51 => {
            let w1 = u16_at(insns, pc + 1);
            (
                "aput",
                2,
                InsnKind::ArrayPut {
                    src: aa,
                    arr: w1 & 0xff,
                    idx: w1 >> 8,
                },
            )
        }
        0x52..=0x58 => (
            "iget",
            2,
            InsnKind::InstanceGet {
                dst: a4,
                obj: b4,
                field_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0x59..=0x5f => (
            "iput",
            2,
            InsnKind::InstancePut {
                src: a4,
                obj: b4,
                field_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0x60..=0x66 => (
            "sget",
            2,
            InsnKind::StaticGet {
                dst: aa,
                field_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0x67..=0x6d => (
            "sput",
            2,
            InsnKind::StaticPut {
                src: aa,
                field_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0x6e..=0x72 => {
            let kind = match op {
                0x6e => InvokeKind::Virtual,
                0x6f => InvokeKind::Super,
                0x70 => InvokeKind::Direct,
                0x71 => InvokeKind::Static,
                _ => InvokeKind::Interface,
            };
            (
                "invoke",
                3,
                InsnKind::Invoke {
                    kind,
                    method_idx: u16_at(insns, pc + 1) as u32,
                    args: decode_35c_args(insns, pc, w0),
                },
            )
        }
        0x74..=0x78 => {
            let kind = match op {
                0x74 => InvokeKind::Virtual,
                0x75 => InvokeKind::Super,
                0x76 => InvokeKind::Direct,
                0x77 => InvokeKind::Static,
                _ => InvokeKind::Interface,
            };
            (
                "invoke/range",
                3,
                InsnKind::Invoke {
                    kind,
                    method_idx: u16_at(insns, pc + 1) as u32,
                    args: decode_3rc_args(insns, pc, w0),
                },
            )
        }
        0x90..=0xaf => {
            let w1 = u16_at(insns, pc + 1);
            let sym = binop_sym(op - 0x90);
            (
                "binop",
                2,
                InsnKind::Binary {
                    op: sym,
                    dst: aa,
                    lhs: w1 & 0xff,
                    rhs: w1 >> 8,
                },
            )
        }
        0xb0..=0xcf => {
            let sym = binop_sym(op - 0xb0);
            (
                "binop/2addr",
                1,
                InsnKind::Binary {
                    op: sym,
                    dst: a4,
                    lhs: a4,
                    rhs: b4,
                },
            )
        }
        0xd0..=0xd7 => {
            let sym = match op {
                0xd0 => "+",
                0xd1 => "rsub",
                0xd2 => "*",
                0xd3 => "/",
                0xd4 => "%",
                0xd5 => "&",
                0xd6 => "|",
                _ => "^",
            };
            (
                if op == 0xd1 {
                    "rsub-int"
                } else {
                    "binop/lit16"
                },
                2,
                InsnKind::BinaryLit {
                    op: sym,
                    dst: a4,
                    lhs: b4,
                    lit: (u16_at(insns, pc + 1) as i16) as i32,
                },
            )
        }
        0xd8..=0xe2 => {
            let w1 = u16_at(insns, pc + 1);
            let sym = match op {
                0xd8 => "+",
                0xd9 => "rsub",
                0xda => "*",
                0xdb => "/",
                0xdc => "%",
                0xdd => "&",
                0xde => "|",
                0xdf => "^",
                0xe0 => "<<",
                0xe1 => ">>",
                _ => ">>>",
            };
            (
                if op == 0xd9 {
                    "rsub-int/lit8"
                } else {
                    "binop/lit8"
                },
                2,
                InsnKind::BinaryLit {
                    op: sym,
                    dst: aa,
                    lhs: w1 & 0xff,
                    lit: ((w1 >> 8) as i8) as i32,
                },
            )
        }
        0xfa => (
            "invoke-polymorphic",
            4,
            InsnKind::Invoke {
                kind: InvokeKind::Polymorphic,
                method_idx: u16_at(insns, pc + 1) as u32,
                args: decode_35c_args(insns, pc, w0),
            },
        ),
        0xfb => (
            "invoke-polymorphic/range",
            4,
            InsnKind::Invoke {
                kind: InvokeKind::Polymorphic,
                method_idx: u16_at(insns, pc + 1) as u32,
                args: decode_3rc_args(insns, pc, w0),
            },
        ),
        0xfc => (
            "invoke-custom",
            3,
            InsnKind::InvokeCustom {
                call_site_idx: u16_at(insns, pc + 1) as u32,
                args: decode_35c_args(insns, pc, w0),
            },
        ),
        0xfd => (
            "invoke-custom/range",
            3,
            InsnKind::InvokeCustom {
                call_site_idx: u16_at(insns, pc + 1) as u32,
                args: decode_3rc_args(insns, pc, w0),
            },
        ),
        0xfe => (
            "const-method-handle",
            2,
            InsnKind::ConstMethodHandle {
                dst: aa,
                handle_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0xff => (
            "const-method-type",
            2,
            InsnKind::ConstMethodType {
                dst: aa,
                proto_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0x2d..=0x31 => {
            let w1 = u16_at(insns, pc + 1);
            let (mnemonic, sym) = match op {
                0x2d => ("cmpl-float", "cmpl-float"),
                0x2e => ("cmpg-float", "cmpg-float"),
                0x2f => ("cmpl-double", "cmpl-double"),
                0x30 => ("cmpg-double", "cmpg-double"),
                _ => ("cmp-long", "cmp-long"),
            };
            (
                mnemonic,
                2,
                InsnKind::Binary {
                    op: sym,
                    dst: aa,
                    lhs: w1 & 0xff,
                    rhs: (w1 >> 8) & 0xff,
                },
            )
        }
        0x7b..=0x8f => {
            let (mnemonic, sym) = match op {
                0x7b => ("neg-int", "-"),
                0x7c => ("not-int", "~"),
                0x7d => ("neg-long", "-"),
                0x7e => ("not-long", "~"),
                0x7f => ("neg-float", "-"),
                0x80 => ("neg-double", "-"),
                0x81 => ("int-to-long", "(long)"),
                0x82 => ("int-to-float", "(float)"),
                0x83 => ("int-to-double", "(double)"),
                0x84 => ("long-to-int", "(int)"),
                0x85 => ("long-to-float", "(float)"),
                0x86 => ("long-to-double", "(double)"),
                0x87 => ("float-to-int", "(int)"),
                0x88 => ("float-to-long", "(long)"),
                0x89 => ("float-to-double", "(double)"),
                0x8a => ("double-to-int", "(int)"),
                0x8b => ("double-to-long", "(long)"),
                0x8c => ("double-to-float", "(float)"),
                0x8d => ("int-to-byte", "(byte)"),
                0x8e => ("int-to-char", "(char)"),
                _ => ("int-to-short", "(short)"),
            };
            (
                mnemonic,
                1,
                InsnKind::Unary {
                    op: sym,
                    dst: a4,
                    src: b4,
                },
            )
        }
        0x73 => ("return-void-no-barrier", 1, InsnKind::ReturnVoid),
        0xe3..=0xe5 | 0xef..=0xf2 => (
            dedex_dex::cdex::unquicken_opcode_name(op).unwrap_or("iget-quick"),
            2,
            InsnKind::InstanceGet {
                dst: a4,
                obj: b4,
                field_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0xe6..=0xe8 | 0xeb..=0xee => (
            dedex_dex::cdex::unquicken_opcode_name(op).unwrap_or("iput-quick"),
            2,
            InsnKind::InstancePut {
                src: a4,
                obj: b4,
                field_idx: u16_at(insns, pc + 1) as u32,
            },
        ),
        0xe9 => (
            "invoke-virtual-quick",
            3,
            InsnKind::Invoke {
                kind: InvokeKind::Virtual,
                method_idx: u16_at(insns, pc + 1) as u32,
                args: decode_35c_args(insns, pc, w0),
            },
        ),
        0xea => (
            "invoke-virtual/range-quick",
            3,
            InsnKind::Invoke {
                kind: InvokeKind::Virtual,
                method_idx: u16_at(insns, pc + 1) as u32,
                args: decode_3rc_args(insns, pc, w0),
            },
        ),
        _ => ("unknown", 1, InsnKind::Unknown { raw_word: w0 }),
    }
}

fn binop_sym(off: u8) -> &'static str {
    let idx = if off < 22 { off % 11 } else { (off - 22) % 5 };
    match idx {
        0 => "+",
        1 => "-",
        2 => "*",
        3 => "/",
        4 => "%",
        5 => "&",
        6 => "|",
        7 => "^",
        8 => "<<",
        9 => ">>",
        _ => ">>>",
    }
}

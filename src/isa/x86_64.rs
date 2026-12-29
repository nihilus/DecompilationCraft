//! A small x86-64 disassembler: enough of the instruction set to list and
//! lift ordinary `gcc -O0/-O1` code (the shape HexCraft's much larger
//! multi-ISA decoder covers for firmware). Unknown encodings decode to
//! `None`; the linear sweep then emits a one-byte `db` line, like IDA
//! falling back to data.
//!
//! Also decodes common VEX/AVX/AVX2, FMA3, BMI1/BMI2, AES-NI/PCLMUL and
//! SSE4.1/4.2 forms (length and operands; not every encoding or
//! semantics is lifted) plus a subset of EVEX/AVX-512.
//!
//! Intel syntax, IDA-flavoured immediates (`0x48`, `-8`).

use crate::model::{InstrKind, Instruction, fmt_imm};

/// Condition-code suffixes/names. Index 0..=15 is the CC field.
const CC_JUMP: [&str; 16] = [
    "jo", "jno", "jb", "jnb", "jz", "jnz", "jbe", "jnbe", "js", "jns", "jp", "jnp", "jl", "jnl",
    "jle", "jnle",
];
const CC_SUFFIX: [&str; 16] = [
    "o", "no", "b", "nb", "e", "ne", "be", "nbe", "s", "ns", "p", "np", "l", "nl", "le", "nle",
];
const ALU: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
const SHIFT: [&str; 8] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"];
const SEG: [&str; 8] = ["es", "cs", "ss", "ds", "fs", "gs", "?", "?"];

#[derive(Clone, Debug)]
pub struct Decoded {
    pub mnemonic: String,
    pub operands: String,
    pub len: usize,
    pub target: Option<u64>,
    pub rip_target: Option<u64>,
    pub kind: InstrKind,
}

/// Register name for `idx` (with REX.B/R/X already folded in) at `size`
/// bytes. Byte registers need to know whether any REX prefix was present.
pub fn reg_name(idx: u8, size: usize, has_rex: bool) -> String {
    let base64 = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    let i = idx as usize;
    match size {
        8 => base64[i % 16].to_string(),
        4 => match i {
            0..=6 => format!("e{}", &base64[i][1..]),
            7 => "edi".to_string(),
            _ => format!("r{}d", i),
        },
        2 => match i {
            0..=7 => format!("{}{}", &base64[i][..1], &base64[i][1..]),
            _ => format!("r{}w", i),
        },
        _ => match i {
            0..=3 => ["al", "cl", "dl", "bl"][i].to_string(),
            4..=7 => {
                if has_rex {
                    ["spl", "bpl", "sil", "dil"][i - 4].to_string()
                } else {
                    ["ah", "ch", "dh", "bh"][i - 4].to_string()
                }
            }
            _ => format!("r{}b", i),
        },
    }
}

/// Canonical 64-bit register for any sub-register spelling (`eax` -> `rax`,
/// `sil` -> `rsi`, `r8d` -> `r8`); other names pass through unchanged.
pub fn canonical_reg(name: &str) -> String {
    let n = name.trim();
    let base = match n {
        "al" | "ah" | "ax" | "eax" | "rax" => "rax",
        "bl" | "bh" | "bx" | "ebx" | "rbx" => "rbx",
        "cl" | "ch" | "cx" | "ecx" | "rcx" => "rcx",
        "dl" | "dh" | "dx" | "edx" | "rdx" => "rdx",
        "sil" | "si" | "esi" | "rsi" => "rsi",
        "dil" | "di" | "edi" | "rdi" => "rdi",
        "bpl" | "bp" | "ebp" | "rbp" => "rbp",
        "spl" | "sp" | "esp" | "rsp" => "rsp",
        _ => {
            // r8b/r8w/r8d/r8 continue the pattern; rip/eip are their own.
            if let Some(rest) = n.strip_prefix('r') {
                let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if !num.is_empty()
                    && matches!(
                        rest[num.len()..].chars().next(),
                        None | Some('b' | 'w' | 'd')
                    )
                    && rest.len() == num.len() + (rest.len() > num.len()) as usize
                {
                    return format!("r{num}");
                }
            }
            return n.to_string();
        }
    };
    base.to_string()
}

struct ModRm {
    reg: u8,
    /// Register index when mod == 3, else the memory text (without size word).
    rm_reg: Option<u8>,
    mem: Option<String>,
    rip_disp: Option<i64>,
}

struct Decoder<'a> {
    bytes: &'a [u8],
    pos: usize,
    rex: u8,
    has_rex: bool,
    op66: bool,
    addr67: bool,
}

impl<'a> Decoder<'a> {
    fn u8(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.bytes.get(self.pos..self.pos + n)?;
        self.pos += n;
        Some(s)
    }
    fn u16le(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.bytes(2)?.try_into().ok()?))
    }
    fn u32le(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(4)?.try_into().ok()?))
    }
    fn i8(&mut self) -> Option<i64> {
        Some(self.u8()? as i8 as i64)
    }
    fn i32(&mut self) -> Option<i64> {
        Some(self.u32le()? as i32 as i64)
    }

    fn rex_w(&self) -> bool {
        self.rex & 0x08 != 0
    }
    fn rex_r(&self) -> u8 {
        ((self.rex >> 2) & 1) << 3
    }
    fn rex_x(&self) -> u8 {
        ((self.rex >> 1) & 1) << 3
    }
    fn rex_b(&self) -> u8 {
        (self.rex & 1) << 3
    }
    fn op_size(&self) -> usize {
        if self.rex_w() {
            8
        } else if self.op66 {
            2
        } else {
            4
        }
    }
    fn z_size(&self) -> usize {
        if self.op66 { 2 } else { 4 }
    }
    fn reg(&self, idx: u8, size: usize) -> String {
        reg_name(idx, size, self.has_rex)
    }
    fn imm_z(&mut self) -> Option<i64> {
        if self.op66 {
            Some(self.u16le()? as i16 as i64)
        } else {
            self.i32()
        }
    }

    fn modrm(&mut self) -> Option<ModRm> {
        self.modrm_ext(
            self.rex_r(),
            0,
            self.rex_b(),
            0,
            self.rex_x(),
            self.rex_b(),
            1,
        )
    }

    /// ModRM with explicit register-extension bits and an EVEX disp8 scale
    /// (`disp8 * disp_scale`; 1 for legacy/VEX, where disp8 is unscaled).
    #[allow(clippy::too_many_arguments)]
    fn modrm_ext(
        &mut self,
        reg3: u8,
        reg4: u8,
        rm3: u8,
        rm4: u8,
        idx3: u8,
        base3: u8,
        disp_scale: i64,
    ) -> Option<ModRm> {
        let b = self.u8()?;
        let modu = b >> 6;
        let reg = ((b >> 3) & 7) | reg3 | reg4;
        let rm_low = b & 7;
        if modu == 3 {
            return Some(ModRm {
                reg,
                rm_reg: Some(rm_low | rm3 | rm4),
                mem: None,
                rip_disp: None,
            });
        }
        let mut parts: Vec<String> = Vec::new();
        let mut rip_disp: Option<i64> = None;
        let mut disp: i64 = 0;
        let mut have_disp = false;
        if rm_low == 4 {
            // SIB
            let sib = self.u8()?;
            let scale = 1usize << (sib >> 6);
            let index_raw = (sib >> 3) & 7;
            let base_raw = sib & 7;
            if !(index_raw == 4 && idx3 == 0) {
                let idx = index_raw | idx3;
                let name = self.reg(idx, if self.addr67 { 4 } else { 8 });
                if scale == 1 {
                    parts.push(name);
                } else {
                    parts.push(format!("{name}*{scale}"));
                }
            }
            if modu == 0 && base_raw == 5 {
                disp = self.i32()?;
                have_disp = true;
            } else {
                let base = base_raw | base3;
                parts.push(self.reg(base, if self.addr67 { 4 } else { 8 }));
            }
        } else if modu == 0 && rm_low == 5 {
            disp = self.i32()?;
            have_disp = true;
            if self.addr67 {
                parts.push(format!("0x{:X}", disp as u32));
            } else {
                rip_disp = Some(disp);
                parts.push("rip".to_string());
            }
        } else {
            let base = rm_low | base3;
            parts.push(self.reg(base, if self.addr67 { 4 } else { 8 }));
        }
        if modu == 1 {
            disp = self.i8()? * disp_scale;
            have_disp = true;
        } else if modu == 2 {
            disp = self.i32()?;
            have_disp = true;
        }
        let mut text = parts.join("+");
        if have_disp && rip_disp.is_none() {
            if disp >= 0 {
                if !text.is_empty() {
                    text.push('+');
                }
                text.push_str(&disp.to_string());
            } else {
                text.push_str(&fmt_imm(disp));
            }
        } else if let Some(d) = rip_disp {
            if d >= 0 {
                text.push_str(&format!("+{d}"));
            } else {
                text.push_str(&fmt_imm(d));
            }
        }
        if text.is_empty() {
            text = "0".to_string();
        }
        Some(ModRm {
            reg,
            rm_reg: None,
            mem: Some(format!("[{text}]")),
            rip_disp,
        })
    }

    /// `/r` operand pair: register operand and r/m operand at the given sizes.
    fn rm_operand(&self, m: &ModRm, rm_size: usize, size_word: Option<&str>) -> String {
        if let Some(r) = m.rm_reg {
            self.reg(r, rm_size)
        } else {
            let mem = m.mem.clone().unwrap_or_default();
            match size_word {
                Some(w) => format!("{w} {mem}"),
                None => mem,
            }
        }
    }

    /// Decode a VEX (C4/C5) or EVEX (62) instruction. Field layout follows
    /// binutils `opcodes/i386-dis.c`: VEX at `USE_VEX_C4_TABLE` /
    /// `USE_VEX_C5_TABLE`, EVEX at `USE_EVEX_TABLE` (P0/P1/P2, map and
    /// vector length), disp8 scaling in `OP_E_memory`.
    fn decode_vec(&mut self, addr: u64) -> Option<Decoded> {
        let start = self.pos;
        let first = self.u8()?;
        let mut evex = false;
        let mut classic = true;
        let mut map: u8 = 1;
        let pp: u8;
        let mut w = false;
        let vvvv: u8;
        let ll: u8;
        let mut b = false;
        let mut z = false;
        let mut aaa: u8 = 0;
        let (mut reg3, mut reg4, mut rm3, mut rm4, mut idx3, mut base3) =
            (0u8, 0u8, 0u8, 0u8, 0u8, 0u8);
        if first == 0xc5 {
            // 2-byte VEX: ~R, ~vvvv, L, pp; map 0F and W=0 implied.
            let p = self.u8()?;
            if p & 0x80 == 0 {
                reg3 = 8;
            }
            vvvv = (!p >> 3) & 0xf;
            ll = if p & 0x04 != 0 { 1 } else { 0 };
            pp = p & 0x3;
        } else if first == 0xc4 {
            // 3-byte VEX: ~R ~X ~B m-mmmm, then W ~vvvv L pp.
            let p0 = self.u8()?;
            let p1 = self.u8()?;
            if p0 & 0x80 == 0 {
                reg3 = 8;
            }
            if p0 & 0x40 == 0 {
                idx3 = 8;
            }
            if p0 & 0x20 == 0 {
                rm3 = 8;
            }
            base3 = rm3;
            map = p0 & 0x1f;
            w = p1 & 0x80 != 0;
            vvvv = (!p1 >> 3) & 0xf;
            ll = if p1 & 0x04 != 0 { 1 } else { 0 };
            pp = p1 & 0x3;
        } else {
            // EVEX P0/P1/P2 after 62: ~R ~X ~B ~R' 0 mmm / W ~vvvv 1 pp /
            // z L'L b ~V' aaa. Register bits are the inverted fields.
            evex = true;
            let p0 = self.u8()?;
            let p1 = self.u8()?;
            let p2 = self.u8()?;
            if p0 & 0x80 == 0 {
                reg3 = 8;
            }
            if p0 & 0x40 == 0 {
                idx3 = 8;
                rm4 = 16;
            }
            if p0 & 0x20 == 0 {
                rm3 = 8;
            }
            base3 = rm3;
            if p0 & 0x10 == 0 {
                reg4 = 16;
            }
            map = p0 & 0x7;
            w = p1 & 0x80 != 0;
            vvvv = ((!p1 >> 3) & 0xf) | if p2 & 0x08 == 0 { 16 } else { 0 };
            pp = p1 & 0x3;
            ll = (p2 >> 5) & 0x3;
            b = p2 & 0x10 != 0;
            z = p2 & 0x80 != 0;
            aaa = p2 & 0x7;
            // Classic AVX-512 forms only: maps 1..=3, P1 bit2 set, P0 bit3
            // clear. Anything else (APX/AVX10 maps, reserved bits) takes
            // the length-only fallback below.
            classic = (1..=3).contains(&map) && p1 & 0x04 != 0 && p0 & 0x08 == 0;
        }
        let opcode = self.u8()?;
        if !evex && map == 1 && opcode == 0x77 && pp == 0 {
            // VEX 0F77 has no ModRM byte.
            let mnemonic = if ll == 1 { "vzeroall" } else { "vzeroupper" };
            return Some(Decoded {
                mnemonic: mnemonic.to_string(),
                operands: String::new(),
                len: self.pos,
                target: None,
                rip_target: None,
                kind: crate::model::classify_kind(mnemonic),
            });
        }
        let modrm_byte = *self.bytes.get(self.pos)?;
        let modu = modrm_byte >> 6;
        let reg_field = (modrm_byte >> 3) & 7;
        // BMI1/BMI2 VEX-encoded GPR forms (map 0F38) and RORX (0F3A).
        if !evex && classic && ll == 0 {
            if map == 2 {
                if let Some(d) =
                    self.decode_bmi(addr, opcode, pp, w, vvvv, reg3, reg4, rm3, rm4, idx3, base3)
                {
                    return Some(d);
                }
            }
            if map == 3 && opcode == 0xf0 && pp == 3 && vvvv == 0 {
                let m = self.modrm_ext(reg3, reg4, rm3, rm4, idx3, base3, 1)?;
                let imm = self.u8()? as i64;
                let sz = if w { 8 } else { 4 };
                let dst = reg_name(m.reg, sz, false);
                let src = if let Some(r) = m.rm_reg {
                    reg_name(r, sz, false)
                } else {
                    m.mem.clone().unwrap_or_default()
                };
                let len = self.pos;
                let rip_target = m
                    .rip_disp
                    .map(|d| (addr + len as u64).wrapping_add(d as u64));
                return Some(Decoded {
                    mnemonic: "rorx".to_string(),
                    operands: format!("{dst}, {src}, {}", fmt_imm(imm)),
                    len,
                    target: None,
                    rip_target,
                    kind: crate::model::classify_kind("rorx"),
                });
            }
        }
        // VEX scalar VMOVSS/VMOVSD: opcode 10 load/reg-reg (three
        // operands when ModRM is register form, two when memory load
        // with vvvv=0), opcode 11 memory store.
        if !evex && classic && map == 1 && matches!(opcode, 0x10 | 0x11) && pp >= 2 {
            let is_sd = pp == 3;
            let name = if is_sd { "vmovsd" } else { "vmovss" };
            let valid = opcode == 0x10 && (modu == 3 || vvvv == 0)
                || opcode == 0x11 && modu != 3 && vvvv == 0;
            if valid {
                let m = self.modrm_ext(reg3, reg4, rm3, rm4, idx3, base3, 1)?;
                let rip_target = m
                    .rip_disp
                    .map(|d| (addr + self.pos as u64).wrapping_add(d as u64));
                let src_reg = format!("xmm{}", m.reg);
                let mem = m.mem.clone().unwrap_or_default();
                let operands = if opcode == 0x10 {
                    let rm_op = if let Some(r) = m.rm_reg {
                        format!("xmm{r}")
                    } else {
                        mem
                    };
                    if modu == 3 {
                        format!("{src_reg}, xmm{vvvv}, {rm_op}")
                    } else {
                        format!("{src_reg}, {rm_op}")
                    }
                } else {
                    format!("{mem}, {src_reg}")
                };
                let len = self.pos;
                return Some(Decoded {
                    mnemonic: name.to_string(),
                    operands,
                    len,
                    target: None,
                    rip_target,
                    kind: crate::model::classify_kind(name),
                });
            }
        }
        let mut known = if classic && (1..=3).contains(&map) {
            vec_op_lookup(map, opcode, pp, w, evex, reg_field)
        } else {
            None
        };
        // L'L=3 is reserved except as a rounding mode (mod=3, b=1), and
        // rounding only applies to FP arithmetic forms.
        let rounding = evex && modu == 3 && b;
        if evex && ll == 3 && !(rounding && known.is_some_and(|k| k.rounding)) {
            known = None;
        }
        // Forms without a vvvv operand require the inverted field to be
        // all ones, i.e. decoded vvvv == 0; binutils rejects the rest.
        if known.is_some_and(|k| {
            matches!(
                k.form,
                VecForm::Load2
                    | VecForm::Load2Imm
                    | VecForm::Store2
                    | VecForm::GprFromVec
                    | VecForm::ExtractImm
            ) && vvvv != 0
        }) {
            known = None;
        }
        if let Some(op) = known {
            let mut ll_eff = ll;
            if rounding {
                ll_eff = 2;
            }
            let vec_bytes: i64 = match ll_eff {
                0 => 16,
                1 => 32,
                _ => 64,
            };
            let scale: i64 = if !evex {
                1
            } else {
                match op.scale {
                    VecScale::Vec => vec_bytes,
                    VecScale::FpBcst => {
                        if modu != 3 && b {
                            if w { 8 } else { 4 }
                        } else {
                            vec_bytes
                        }
                    }
                    VecScale::Scalar => {
                        if w {
                            8
                        } else {
                            4
                        }
                    }
                    VecScale::Fixed(n) => n,
                }
            };
            let m = self.modrm_ext(reg3, reg4, rm3, rm4, idx3, base3, scale)?;
            let rip_disp = m.rip_disp;
            let gpr_size = if op.gpr_size != 0 {
                op.gpr_size as usize
            } else if w {
                8
            } else {
                4
            };
            let reg_of = |idx: u8| {
                if op.reg_gpr {
                    reg_name(idx, gpr_size, false)
                } else {
                    vec_reg_name(idx, ll_eff, op.scalar)
                }
            };
            let mut rm_op = if let Some(r) = m.rm_reg {
                if op.rm_gpr {
                    reg_name(r, gpr_size, false)
                } else if op.rm_xmm || op.scalar {
                    format!("xmm{r}")
                } else {
                    vec_reg_name(r, ll_eff, false)
                }
            } else {
                m.mem.clone().unwrap_or_default()
            };
            if evex && modu != 3 && b && matches!(op.scale, VecScale::FpBcst) {
                let elem_bits: u32 = if w { 64 } else { 32 };
                let n = (128u32 << ll_eff) / elem_bits;
                rm_op = format!("{rm_op}{{1to{n}}}");
            }
            if rounding && op.rounding {
                let sae = match ll {
                    0 => "{rn-sae}",
                    1 => "{rd-sae}",
                    2 => "{ru-sae}",
                    _ => "{rz-sae}",
                };
                rm_op = format!("{rm_op}{sae}");
            }
            let dst = apply_mask(reg_of(m.reg), aaa, z);
            let mut operands: Vec<String> = match op.form {
                VecForm::Three | VecForm::ThreeImm => {
                    vec![dst, vec_reg_name(vvvv, ll_eff, op.scalar), rm_op]
                }
                VecForm::Load2 | VecForm::Load2Imm => vec![dst, rm_op],
                VecForm::Store2 => vec![apply_mask(rm_op, aaa, z), reg_of(m.reg)],
                VecForm::ShiftImm => {
                    vec![vec_reg_name(vvvv, ll_eff, false), rm_op]
                }
                VecForm::GprFromVec => vec![dst, rm_op],
                VecForm::ExtractImm => vec![rm_op, reg_of(m.reg)],
            };
            if matches!(
                op.form,
                VecForm::ThreeImm | VecForm::Load2Imm | VecForm::ShiftImm | VecForm::ExtractImm
            ) {
                let imm = self.u8()? as i64;
                operands.push(fmt_imm(imm));
            }
            let len = self.pos;
            let rip_target = rip_disp.map(|d| (addr + len as u64).wrapping_add(d as u64));
            return Some(Decoded {
                mnemonic: op.name.to_string(),
                operands: operands.join(", "),
                len,
                target: None,
                rip_target,
                kind: crate::model::classify_kind(op.name),
            });
        }
        // Unknown VEX/EVEX form: walk the ModRM/SIB/displacement (disp8 is
        // one byte whether scaled or not) and any imm8 the map/opcode
        // implies, so the sweep stays in sync and emits one `.inst`.
        let m = self.modrm_ext(reg3, reg4, rm3, rm4, idx3, base3, 1)?;
        let rip_disp = m.rip_disp;
        let has_imm8 = map == 3
            || (map == 1
                && matches!(
                    opcode,
                    0x70 | 0x71 | 0x72 | 0x73 | 0xc2 | 0xc4 | 0xc5 | 0xc6
                ));
        if has_imm8 {
            self.u8()?;
        }
        let len = self.pos;
        let rip_target = rip_disp.map(|d| (addr + len as u64).wrapping_add(d as u64));
        Some(Decoded {
            mnemonic: ".inst".to_string(),
            operands: self.bytes[start..len]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(""),
            len,
            target: None,
            rip_target,
            kind: InstrKind::Normal,
        })
    }

    fn decode_map38_3a(&mut self, map: u8, op3: u8, rep: Option<u8>, addr: u64) -> Option<Decoded> {
        let done = |mnemonic: String, operands: String, len: usize, rip: Option<i64>| {
            let rip_target = rip.map(|d| (addr + len as u64).wrapping_add(d as u64));
            Some(Decoded {
                kind: crate::model::classify_kind(&mnemonic),
                mnemonic,
                operands,
                len,
                target: None,
                rip_target,
            })
        };
        if map == 0x38 {
            // CRC32 (F2 0F 38 F0/F1) and MOVBE (no mandatory prefix).
            if rep == Some(0xf2) && matches!(op3, 0xf0 | 0xf1) {
                let m = self.modrm()?;
                let dst_sz = if self.rex_w() { 8 } else { 4 };
                let src_sz = if op3 == 0xf0 {
                    1
                } else if self.rex_w() {
                    8
                } else {
                    4
                };
                let dst = self.reg(m.reg, dst_sz);
                let src = self.rm_operand(
                    &m,
                    src_sz,
                    if op3 == 0xf0 { Some("byte ptr") } else { None },
                );
                return done(
                    "crc32".into(),
                    format!("{dst}, {src}"),
                    self.pos,
                    m.rip_disp,
                );
            }
            if rep.is_none() && matches!(op3, 0xf0 | 0xf1) {
                let m = self.modrm()?;
                if m.rm_reg.is_some() {
                    return None;
                }
                let sz = self.op_size();
                let reg = self.reg(m.reg, sz);
                let mem = m.mem.clone().unwrap_or_default();
                let operands = if op3 == 0xf0 {
                    format!("{reg}, {mem}")
                } else {
                    format!("{mem}, {reg}")
                };
                return done("movbe".into(), operands, self.pos, m.rip_disp);
            }
            // ADCX / ADOX share 0F 38 F6, selected by 66 vs F3.
            if op3 == 0xf6 && (self.op66 || rep == Some(0xf3)) {
                let m = self.modrm()?;
                let sz = if self.rex_w() { 8 } else { 4 };
                let dst = self.reg(m.reg, sz);
                let src = self.rm_operand(&m, sz, None);
                let name = if rep == Some(0xf3) { "adox" } else { "adcx" };
                return done(name.into(), format!("{dst}, {src}"), self.pos, m.rip_disp);
            }
            if !self.op66 || rep.is_some() {
                return None;
            }
            if matches!(op3, 0x10 | 0x14 | 0x15) {
                let m = self.modrm()?;
                let name = match op3 {
                    0x10 => "pblendvb",
                    0x14 => "blendvps",
                    _ => "blendvpd",
                };
                let dst = format!("xmm{}", m.reg);
                let src = if let Some(r) = m.rm_reg {
                    format!("xmm{r}")
                } else {
                    m.mem.clone().unwrap_or_default()
                };
                return done(
                    name.into(),
                    format!("{dst}, {src}, xmm0"),
                    self.pos,
                    m.rip_disp,
                );
            }
            let name = match op3 {
                0x00 => "pshufb",
                0x01 => "phaddw",
                0x02 => "phaddd",
                0x03 => "phaddsw",
                0x04 => "pmaddubsw",
                0x05 => "phsubw",
                0x06 => "phsubd",
                0x07 => "phsubsw",
                0x08 => "psignb",
                0x09 => "psignw",
                0x0a => "psignd",
                0x0b => "pmulhrsw",
                0x17 => "ptest",
                0x1c => "pabsb",
                0x1d => "pabsw",
                0x1e => "pabsd",
                0x20 => "pmovsxbw",
                0x21 => "pmovsxbd",
                0x22 => "pmovsxbq",
                0x23 => "pmovsxwd",
                0x24 => "pmovsxwq",
                0x25 => "pmovsxdq",
                0x28 => "pmuldq",
                0x29 => "pcmpeqq",
                0x2a => "movntdqa",
                0x2b => "packusdw",
                0x30 => "pmovzxbw",
                0x31 => "pmovzxbd",
                0x32 => "pmovzxbq",
                0x33 => "pmovzxwd",
                0x34 => "pmovzxwq",
                0x35 => "pmovzxdq",
                0x37 => "pcmpgtq",
                0x38 => "pminsb",
                0x39 => "pminsd",
                0x3a => "pminuw",
                0x3b => "pminud",
                0x3c => "pmaxsb",
                0x3d => "pmaxsd",
                0x3e => "pmaxuw",
                0x3f => "pmaxud",
                0x40 => "pmulld",
                0x41 => "phminposuw",
                0xdb => "aesimc",
                0xdc => "aesenc",
                0xdd => "aesenclast",
                0xde => "aesdec",
                0xdf => "aesdeclast",
                _ => return None,
            };
            let m = self.modrm()?;
            let dst = format!("xmm{}", m.reg);
            let src = if let Some(r) = m.rm_reg {
                format!("xmm{r}")
            } else {
                m.mem.clone().unwrap_or_default()
            };
            return done(name.into(), format!("{dst}, {src}"), self.pos, m.rip_disp);
        }
        // 0F 3A map: 66-prefixed SSE4/SSSE3/AES forms with imm8.
        if !self.op66 || rep.is_some() {
            return None;
        }
        let name = match op3 {
            0x08 => "roundps",
            0x09 => "roundpd",
            0x0a => "roundss",
            0x0b => "roundsd",
            0x0c => "blendps",
            0x0d => "blendpd",
            0x0e => "pblendw",
            0x0f => "palignr",
            0x14 => "pextrb",
            0x15 => "pextrw",
            0x16 => {
                if self.rex_w() {
                    "pextrq"
                } else {
                    "pextrd"
                }
            }
            0x17 => "extractps",
            0x20 => "pinsrb",
            0x21 => "insertps",
            0x22 => {
                if self.rex_w() {
                    "pinsrq"
                } else {
                    "pinsrd"
                }
            }
            0x40 => "dpps",
            0x41 => "dppd",
            0x42 => "mpsadbw",
            0x44 => "pclmulqdq",
            0xdf => "aeskeygenassist",
            _ => return None,
        };
        let m = self.modrm()?;
        let imm = self.u8()? as i64;
        let dst_xmm = format!("xmm{}", m.reg);
        let rm_xmm = if let Some(r) = m.rm_reg {
            format!("xmm{r}")
        } else {
            m.mem.clone().unwrap_or_default()
        };
        let operands = match op3 {
            0x14 | 0x15 | 0x17 => {
                let dst = self.rm_operand(&m, 4, None);
                format!("{dst}, {dst_xmm}, {}", fmt_imm(imm))
            }
            0x16 => {
                let sz = if self.rex_w() { 8 } else { 4 };
                let dst = self.rm_operand(&m, sz, None);
                format!("{dst}, {dst_xmm}, {}", fmt_imm(imm))
            }
            0x21 => format!("{dst_xmm}, {rm_xmm}, {}", fmt_imm(imm)),
            0x20 | 0x22 => {
                let sz = if op3 == 0x22 && self.rex_w() { 8 } else { 4 };
                let src = self.rm_operand(&m, sz, None);
                format!("{dst_xmm}, {src}, {}", fmt_imm(imm))
            }
            _ => format!("{dst_xmm}, {rm_xmm}, {}", fmt_imm(imm)),
        };
        done(name.into(), operands, self.pos, m.rip_disp)
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_bmi(
        &mut self,
        addr: u64,
        opcode: u8,
        pp: u8,
        w: bool,
        vvvv: u8,
        reg3: u8,
        reg4: u8,
        rm3: u8,
        rm4: u8,
        idx3: u8,
        base3: u8,
    ) -> Option<Decoded> {
        enum Kind {
            RegVvvvRm(&'static str),
            RegRmVvvv(&'static str),
            RegVvvvRm2(&'static str),
            Bls,
        }
        let kind = match (opcode, pp) {
            (0xf2, 0) => Kind::RegVvvvRm("andn"),
            (0xf7, 0) => Kind::RegRmVvvv("bextr"),
            (0xf7, 1) => Kind::RegRmVvvv("shlx"),
            (0xf7, 2) => Kind::RegRmVvvv("sarx"),
            (0xf7, 3) => Kind::RegRmVvvv("shrx"),
            (0xf5, 0) => Kind::RegRmVvvv("bzhi"),
            (0xf5, 2) => Kind::RegVvvvRm2("pext"),
            (0xf5, 3) => Kind::RegVvvvRm2("pdep"),
            (0xf6, 3) => Kind::RegVvvvRm("mulx"),
            (0xf3, 0) => Kind::Bls,
            _ => return None,
        };
        let m = self.modrm_ext(reg3, reg4, rm3, rm4, idx3, base3, 1)?;
        let sz = if w { 8 } else { 4 };
        let rm = if let Some(r) = m.rm_reg {
            reg_name(r, sz, false)
        } else {
            m.mem.clone().unwrap_or_default()
        };
        let (mnemonic, operands) = match kind {
            Kind::RegVvvvRm(n) => (
                n,
                format!(
                    "{}, {}, {}",
                    reg_name(m.reg, sz, false),
                    reg_name(vvvv, sz, false),
                    rm
                ),
            ),
            Kind::RegVvvvRm2(n) => (
                n,
                format!(
                    "{}, {}, {}",
                    reg_name(m.reg, sz, false),
                    reg_name(vvvv, sz, false),
                    rm
                ),
            ),
            Kind::RegRmVvvv(n) => (
                n,
                format!(
                    "{}, {}, {}",
                    reg_name(m.reg, sz, false),
                    rm,
                    reg_name(vvvv, sz, false)
                ),
            ),
            Kind::Bls => {
                let n = match m.reg & 7 {
                    1 => "blsr",
                    2 => "blsmsk",
                    3 => "blsi",
                    _ => return None,
                };
                (n, format!("{}, {}", reg_name(vvvv, sz, false), rm))
            }
        };
        let len = self.pos;
        let rip_target = m
            .rip_disp
            .map(|d| (addr + len as u64).wrapping_add(d as u64));
        Some(Decoded {
            mnemonic: mnemonic.to_string(),
            operands,
            len,
            target: None,
            rip_target,
            kind: crate::model::classify_kind(mnemonic),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VecForm {
    Three,
    ThreeImm,
    Load2,
    Load2Imm,
    Store2,
    /// VEX shift-by-immediate group (/2,/4,/6,/7): VEX.vvvv is the
    /// destination, ModRM:reg selects the opcode, ModRM:rm the source.
    ShiftImm,
    /// GPR destination in ModRM:reg, vector source in ModRM:rm
    /// (vpmovmskb, vmovmskps/pd, vcvttss2si family).
    GprFromVec,
    /// Extract to xmm/memory in ModRM:rm from vector ModRM:reg, imm8
    /// (vextractf128/vextracti128).
    ExtractImm,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VecScale {
    /// Full vector operand: disp8*N with N = vector size.
    Vec,
    /// Packed FP: broadcast memory operand scales by element size.
    FpBcst,
    /// Scalar FP: disp8*N with N = element (4 or 8) size.
    Scalar,
    /// Fixed memory operand size (broadcast loads).
    Fixed(i64),
}

#[derive(Clone, Copy)]
struct VecOp {
    name: &'static str,
    form: VecForm,
    scale: VecScale,
    rounding: bool,
    scalar: bool,
    rm_xmm: bool,
    /// Register operand renderings that are GPRs instead of vectors
    /// (vmovd/vmovq, masked moves, BMI-style vector/GPR conversions).
    reg_gpr: bool,
    rm_gpr: bool,
    /// 0 = GPR size from VEX.W (8 if set, else 4), otherwise fixed bytes.
    gpr_size: u8,
}

fn vec_op(name: &'static str, form: VecForm, scale: VecScale) -> VecOp {
    VecOp {
        name,
        form,
        scale,
        rounding: false,
        scalar: false,
        rm_xmm: false,
        reg_gpr: false,
        rm_gpr: false,
        gpr_size: 0,
    }
}

/// Common VEX/EVEX mnemonics, keyed by (map, opcode, pp, W).
/// Spellings and the (pp, W) pairings were checked against GNU
/// as/objdump output (`gcc -c -mavx2 -mfma -mbmi -mbmi2 -maes
/// -mpclmul -msse4.2`); unmatched forms fall back to a length-correct
/// `.inst`. AVX/AVX2 additions are VEX-only here so the existing EVEX
/// paths stay unchanged (EVEX variants with different mnemonics or
/// operand widths stay `.inst`).
fn vec_op_lookup(map: u8, opcode: u8, pp: u8, w: bool, evex: bool, reg_field: u8) -> Option<VecOp> {
    let three = VecForm::Three;
    let load2 = VecForm::Load2;
    let store2 = VecForm::Store2;
    let load2imm = VecForm::Load2Imm;
    let threeimm = VecForm::ThreeImm;
    let vec = VecScale::Vec;
    let op = match (map, opcode) {
        (1, 0x10) => match (pp, w) {
            (0, _) => vec_op("vmovups", load2, vec),
            (1, _) => vec_op("vmovupd", load2, vec),
            _ => return None,
        },
        (1, 0x11) => match (pp, w) {
            (0, _) => vec_op("vmovups", store2, vec),
            (1, _) => vec_op("vmovupd", store2, vec),
            _ => return None,
        },
        (1, 0x28) | (1, 0x29) => {
            let form = if opcode == 0x28 { load2 } else { store2 };
            match pp {
                0 => vec_op("vmovaps", form, vec),
                1 => vec_op("vmovapd", form, vec),
                _ => return None,
            }
        }
        (1, 0x50) if pp <= 1 && !evex => {
            let mut o = vec_op(
                if pp == 0 { "vmovmskps" } else { "vmovmskpd" },
                VecForm::GprFromVec,
                vec,
            );
            o.reg_gpr = true;
            o.gpr_size = 4;
            o
        }
        (1, 0x51) if !evex => match (pp, w) {
            (0, _) => vec_op("vsqrtps", load2, VecScale::FpBcst),
            (1, _) => vec_op("vsqrtpd", load2, VecScale::FpBcst),
            (2, _) => VecOp {
                scalar: true,
                ..vec_op("vsqrtss", three, VecScale::Scalar)
            },
            (3, _) => VecOp {
                scalar: true,
                ..vec_op("vsqrtsd", three, VecScale::Scalar)
            },
            _ => return None,
        },
        (1, 0x52) if !evex => match (pp, w) {
            (0, _) => vec_op("vrsqrtps", load2, VecScale::FpBcst),
            (2, _) => VecOp {
                scalar: true,
                ..vec_op("vrsqrtss", three, VecScale::Scalar)
            },
            _ => return None,
        },
        (1, 0x53) if !evex => match (pp, w) {
            (0, _) => vec_op("vrcpps", load2, VecScale::FpBcst),
            (2, _) => VecOp {
                scalar: true,
                ..vec_op("vrcpss", three, VecScale::Scalar)
            },
            _ => return None,
        },
        (1, 0x54) | (1, 0x55) | (1, 0x56) | (1, 0x57) => match (pp, w) {
            (0, false) => vec_op(
                match opcode {
                    0x54 => "vandps",
                    0x55 => "vandnps",
                    0x56 => "vorps",
                    _ => "vxorps",
                },
                three,
                VecScale::FpBcst,
            ),
            (1, true) => vec_op(
                match opcode {
                    0x54 => "vandpd",
                    0x55 => "vandnpd",
                    0x56 => "vorpd",
                    _ => "vxorpd",
                },
                three,
                VecScale::FpBcst,
            ),
            // 2-byte VEX has no W bit, and VEX.W is ignored for the
            // packed logical forms (objdump: c5 fd 54 = vandpd).
            (1, false) => vec_op(
                match opcode {
                    0x54 => "vandpd",
                    0x55 => "vandnpd",
                    0x56 => "vorpd",
                    _ => "vxorpd",
                },
                three,
                VecScale::FpBcst,
            ),
            _ => return None,
        },
        (1, 0x58) | (1, 0x59) | (1, 0x5c) | (1, 0x5d) | (1, 0x5e) | (1, 0x5f) => {
            let (ps, pd, ss, sd) = match opcode {
                0x58 => ("vaddps", "vaddpd", "vaddss", "vaddsd"),
                0x59 => ("vmulps", "vmulpd", "vmulss", "vmulsd"),
                0x5c => ("vsubps", "vsubpd", "vsubss", "vsubsd"),
                0x5d => ("vminps", "vminpd", "vminss", "vminsd"),
                0x5e => ("vdivps", "vdivpd", "vdivss", "vdivsd"),
                _ => ("vmaxps", "vmaxpd", "vmaxss", "vmaxsd"),
            };
            match (pp, w) {
                (0, _) => VecOp {
                    rounding: true,
                    ..vec_op(ps, three, VecScale::FpBcst)
                },
                (1, _) => VecOp {
                    rounding: true,
                    ..vec_op(pd, three, VecScale::FpBcst)
                },
                (2, false) => VecOp {
                    rounding: true,
                    scalar: true,
                    ..vec_op(ss, three, VecScale::Scalar)
                },
                (3, true) => VecOp {
                    rounding: true,
                    scalar: true,
                    ..vec_op(sd, three, VecScale::Scalar)
                },
                _ => return None,
            }
        }
        (1, 0x5a) if !evex => match (pp, w) {
            // vcvtps2pd xmm/ymm, xmm/m64/128; vcvtpd2ps handled below
            // only in its 128-bit form (same register width).
            (0, _) => VecOp {
                rm_xmm: true,
                ..vec_op("vcvtps2pd", load2, VecScale::FpBcst)
            },
            (2, _) => VecOp {
                scalar: true,
                ..vec_op("vcvtss2sd", three, VecScale::Scalar)
            },
            (3, _) => VecOp {
                scalar: true,
                ..vec_op("vcvtsd2ss", three, VecScale::Scalar)
            },
            _ => return None,
        },
        (1, 0x5b) if !evex => match (pp, w) {
            (0, _) => vec_op("vcvtdq2ps", load2, VecScale::FpBcst),
            (1, _) => vec_op("vcvtps2dq", load2, VecScale::FpBcst),
            (2, _) => vec_op("vcvttps2dq", load2, VecScale::FpBcst),
            _ => return None,
        },
        (1, 0xe6) if pp == 2 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vcvtdq2pd", load2, VecScale::FpBcst)
        },
        (1, 0x6e) if pp == 1 && !evex => {
            let name = if w { "vmovq" } else { "vmovd" };
            VecOp {
                scalar: true,
                rm_gpr: true,
                ..vec_op(name, load2, vec)
            }
        }
        (1, 0x6f) | (1, 0x7f) => {
            let form = if opcode == 0x6f { load2 } else { store2 };
            match (pp, w) {
                (1, _) => vec_op(
                    if evex {
                        if w { "vmovdqa64" } else { "vmovdqa32" }
                    } else {
                        "vmovdqa"
                    },
                    form,
                    vec,
                ),
                (2, _) => vec_op(
                    if evex {
                        if w { "vmovdqu64" } else { "vmovdqu32" }
                    } else {
                        "vmovdqu"
                    },
                    form,
                    vec,
                ),
                (3, _) if evex => vec_op(if w { "vmovdqu16" } else { "vmovdqu8" }, form, vec),
                _ => return None,
            }
        }
        (1, 0x70) if !evex => match pp {
            1 => vec_op("vpshufd", load2imm, vec),
            2 => vec_op("vpshufhw", load2imm, vec),
            3 => vec_op("vpshuflw", load2imm, vec),
            _ => return None,
        },
        (1, 0x71) | (1, 0x72) | (1, 0x73) if pp == 1 && !evex => {
            let name = match (opcode, reg_field) {
                (0x71, 2) => "vpsrlw",
                (0x71, 4) => "vpsraw",
                (0x71, 6) => "vpsllw",
                (0x72, 2) => "vpsrld",
                (0x72, 4) => "vpsrad",
                (0x72, 6) => "vpslld",
                (0x73, 2) => "vpsrlq",
                (0x73, 3) => "vpsrldq",
                (0x73, 6) => "vpsllq",
                (0x73, 7) => "vpslldq",
                _ => return None,
            };
            vec_op(name, VecForm::ShiftImm, vec)
        }
        (1, 0x7e) if pp == 2 && !evex => VecOp {
            scalar: true,
            ..vec_op("vmovq", load2, vec)
        },
        (1, 0x7e) if pp == 1 && !evex => VecOp {
            scalar: true,
            rm_gpr: true,
            ..vec_op(if w { "vmovq" } else { "vmovd" }, store2, vec)
        },
        (1, 0xc2) if !evex => {
            let (name, scalar, scale) = match (pp, w) {
                (0, _) => ("vcmpps", false, VecScale::FpBcst),
                (1, _) => ("vcmppd", false, VecScale::FpBcst),
                (2, _) => ("vcmpss", true, VecScale::Scalar),
                (3, _) => ("vcmpsd", true, VecScale::Scalar),
                _ => return None,
            };
            VecOp {
                scalar,
                ..vec_op(name, threeimm, scale)
            }
        }
        (1, 0xc6) => match (pp, w) {
            (0, _) => vec_op("vshufps", threeimm, vec),
            (1, true) => vec_op("vshufpd", threeimm, vec),
            _ => return None,
        },
        (1, 0xd1) if pp == 1 && !evex => vec_op("vpsrlw", three, vec),
        (1, 0xd2) if pp == 1 && !evex => vec_op("vpsrld", three, vec),
        (1, 0xd3) if pp == 1 && !evex => vec_op("vpsrlq", three, vec),
        (1, 0xd6) if pp == 1 && !evex => VecOp {
            scalar: true,
            ..vec_op("vmovq", store2, vec)
        },
        (1, 0xd7) if pp == 1 && !evex => {
            let mut o = vec_op("vpmovmskb", VecForm::GprFromVec, vec);
            o.reg_gpr = true;
            o.gpr_size = 4;
            o
        }
        (1, 0xdb) | (1, 0xdf) | (1, 0xeb) | (1, 0xef) => {
            if pp != 1 {
                return None;
            }
            let name = match (opcode, w, evex) {
                (0xdb, _, false) => "vpand",
                (0xdb, false, true) => "vpandd",
                (0xdb, true, true) => "vpandq",
                (0xdf, _, false) => "vpandn",
                (0xdf, false, true) => "vpandnd",
                (0xdf, true, true) => "vpandnq",
                (0xeb, _, false) => "vpor",
                (0xeb, false, true) => "vpord",
                (0xeb, true, true) => "vporq",
                (0xef, _, false) => "vpxor",
                (0xef, false, true) => "vpxord",
                _ => "vpxorq",
            };
            vec_op(name, three, vec)
        }
        (1, 0xfc) if pp == 1 && !w => vec_op("vpaddb", three, vec),
        (1, 0xfd) if pp == 1 && !w => vec_op("vpaddw", three, vec),
        (1, 0xfe) if pp == 1 && !w => vec_op("vpaddd", three, vec),
        (1, 0xd4) if pp == 1 && w => vec_op("vpaddq", three, vec),
        // AVX/AVX2 integer packed operations (VEX.66.0F).
        (1, 0xf8) if pp == 1 && !evex => vec_op("vpsubb", three, vec),
        (1, 0xf9) if pp == 1 && !evex => vec_op("vpsubw", three, vec),
        (1, 0xfa) if pp == 1 && !evex => vec_op("vpsubd", three, vec),
        (1, 0xfb) if pp == 1 && !evex => vec_op("vpsubq", three, vec),
        (1, 0xd5) if pp == 1 && !evex => vec_op("vpmullw", three, vec),
        (1, 0xd8) if pp == 1 && !evex => vec_op("vpsubusb", three, vec),
        (1, 0xd9) if pp == 1 && !evex => vec_op("vpsubusw", three, vec),
        (1, 0xdc) if pp == 1 && !evex => vec_op("vpaddusb", three, vec),
        (1, 0xdd) if pp == 1 && !evex => vec_op("vpaddusw", three, vec),
        (1, 0xe8) if pp == 1 && !evex => vec_op("vpsubsb", three, vec),
        (1, 0xe9) if pp == 1 && !evex => vec_op("vpsubsw", three, vec),
        (1, 0xec) if pp == 1 && !evex => vec_op("vpaddsb", three, vec),
        (1, 0xed) if pp == 1 && !evex => vec_op("vpaddsw", three, vec),
        (1, 0xe4) if pp == 1 && !evex => vec_op("vpmulhuw", three, vec),
        (1, 0xe5) if pp == 1 && !evex => vec_op("vpmulhw", three, vec),
        (1, 0xf4) if pp == 1 && !evex => vec_op("vpmuludq", three, vec),
        (1, 0xf5) if pp == 1 && !evex => vec_op("vpmaddwd", three, vec),
        (1, 0xe0) if pp == 1 && !evex => vec_op("vpavgb", three, vec),
        (1, 0xe3) if pp == 1 && !evex => vec_op("vpavgw", three, vec),
        (1, 0xda) if pp == 1 && !evex => vec_op("vpminub", three, vec),
        (1, 0xde) if pp == 1 && !evex => vec_op("vpmaxub", three, vec),
        (1, 0xea) if pp == 1 && !evex => vec_op("vpminsw", three, vec),
        (1, 0xee) if pp == 1 && !evex => vec_op("vpmaxsw", three, vec),
        (1, 0x74) if pp == 1 && !evex => vec_op("vpcmpeqb", three, vec),
        (1, 0x75) if pp == 1 && !evex => vec_op("vpcmpeqw", three, vec),
        (1, 0x76) if pp == 1 && !evex => vec_op("vpcmpeqd", three, vec),
        (1, 0x64) if pp == 1 && !evex => vec_op("vpcmpgtb", three, vec),
        (1, 0x65) if pp == 1 && !evex => vec_op("vpcmpgtw", three, vec),
        (1, 0x66) if pp == 1 && !evex => vec_op("vpcmpgtd", three, vec),
        (1, 0x60) if pp == 1 && !evex => vec_op("vpunpcklbw", three, vec),
        (1, 0x61) if pp == 1 && !evex => vec_op("vpunpcklwd", three, vec),
        (1, 0x62) if pp == 1 && !evex => vec_op("vpunpckldq", three, vec),
        (1, 0x68) if pp == 1 && !evex => vec_op("vpunpckhbw", three, vec),
        (1, 0x69) if pp == 1 && !evex => vec_op("vpunpckhwd", three, vec),
        (1, 0x6a) if pp == 1 && !evex => vec_op("vpunpckhdq", three, vec),
        (1, 0x6c) if pp == 1 && !evex => vec_op("vpunpcklqdq", three, vec),
        (1, 0x6d) if pp == 1 && !evex => vec_op("vpunpckhqdq", three, vec),
        (1, 0x63) if pp == 1 && !evex => vec_op("vpacksswb", three, vec),
        (1, 0x67) if pp == 1 && !evex => vec_op("vpackuswb", three, vec),
        (1, 0x6b) if pp == 1 && !evex => vec_op("vpackssdw", three, vec),
        (1, 0xe1) if pp == 1 && !evex => vec_op("vpsraw", three, vec),
        (1, 0xe2) if pp == 1 && !evex => vec_op("vpsrad", three, vec),
        (1, 0xf1) if pp == 1 && !evex => vec_op("vpsllw", three, vec),
        (1, 0xf2) if pp == 1 && !evex => vec_op("vpslld", three, vec),
        (1, 0xf3) if pp == 1 && !evex => vec_op("vpsllq", three, vec),
        (1, 0x2a) if pp == 2 && !evex => VecOp {
            scalar: true,
            rm_gpr: true,
            ..vec_op("vcvtsi2ss", three, VecScale::Scalar)
        },
        (1, 0x2a) if pp == 3 && !evex => VecOp {
            scalar: true,
            rm_gpr: true,
            ..vec_op("vcvtsi2sd", three, VecScale::Scalar)
        },
        (1, 0x2c) | (1, 0x2d) if !evex && pp >= 2 => {
            let (name, _) = match (opcode, pp) {
                (0x2c, 2) => ("vcvttss2si", false),
                (0x2c, 3) => ("vcvttsd2si", false),
                (0x2d, 2) => ("vcvtss2si", false),
                (0x2d, 3) => ("vcvtsd2si", false),
                _ => return None,
            };
            let mut o = vec_op(name, VecForm::GprFromVec, VecScale::Scalar);
            o.reg_gpr = true;
            o.scalar = true;
            o
        }
        (1, 0x2e) | (1, 0x2f) | (1, 0x2d) if false => return None,
        (1, 0x12) | (1, 0x16) if !evex && pp >= 2 => match (opcode, pp) {
            (0x12, 2) => vec_op("vmovsldup", load2, vec),
            (0x12, 3) => vec_op("vmovddup", load2, vec),
            (0x16, 2) => vec_op("vmovshdup", load2, vec),
            _ => return None,
        },
        (1, 0xa5) if pp == 1 && !evex => vec_op("vpmaddwd", three, vec),
        (1, 0xe7) if pp == 1 && !evex => vec_op("vmovntdq", store2, vec),
        (1, 0xf0) if pp == 3 && !evex => vec_op("vlddqu", load2, vec),
        // AVX2 map 0F38.
        (2, 0x00) if pp == 1 => vec_op("vpshufb", three, vec),
        (2, 0x01) if pp == 1 && !evex => vec_op("vphaddw", three, vec),
        (2, 0x02) if pp == 1 && !evex => vec_op("vphaddd", three, vec),
        (2, 0x03) if pp == 1 && !evex => vec_op("vphaddsw", three, vec),
        (2, 0x04) if pp == 1 && !evex => vec_op("vpmaddubsw", three, vec),
        (2, 0x05) if pp == 1 && !evex => vec_op("vphsubw", three, vec),
        (2, 0x06) if pp == 1 && !evex => vec_op("vphsubd", three, vec),
        (2, 0x07) if pp == 1 && !evex => vec_op("vphsubsw", three, vec),
        (2, 0x08) if pp == 1 && !evex => vec_op("vpsignb", three, vec),
        (2, 0x09) if pp == 1 && !evex => vec_op("vpsignw", three, vec),
        (2, 0x0a) if pp == 1 && !evex => vec_op("vpsignd", three, vec),
        (2, 0x0b) if pp == 1 && !evex => vec_op("vpmulhrsw", three, vec),
        (2, 0x0c) if pp == 1 && !evex => vec_op("vpermilps", three, vec),
        (2, 0x0d) if pp == 1 && !evex => vec_op("vpermilpd", three, vec),
        (2, 0x16) if pp == 1 && !w && evex => vec_op("vpermps", three, vec),
        (2, 0x18) if pp == 1 => VecOp {
            rm_xmm: true,
            ..vec_op("vbroadcastss", load2, VecScale::Fixed(4))
        },
        (2, 0x19) if pp == 1 => VecOp {
            rm_xmm: true,
            ..vec_op("vbroadcastsd", load2, VecScale::Fixed(8))
        },
        (2, 0x1a) if pp == 1 && !evex => vec_op("vbroadcastf128", load2, VecScale::Fixed(16)),
        (2, 0x1c) if pp == 1 && !evex => vec_op("vpabsb", load2, vec),
        (2, 0x1d) if pp == 1 && !evex => vec_op("vpabsw", load2, vec),
        (2, 0x1e) if pp == 1 && !evex => vec_op("vpabsd", load2, vec),
        (2, 0x20) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpmovsxbw", load2, vec)
        },
        (2, 0x21) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpmovsxbd", load2, vec)
        },
        (2, 0x22) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpmovsxbq", load2, vec)
        },
        (2, 0x23) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpmovsxwd", load2, vec)
        },
        (2, 0x24) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpmovsxwq", load2, vec)
        },
        (2, 0x25) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpmovsxdq", load2, vec)
        },
        (2, 0x28) if pp == 1 && !evex => vec_op("vpmuldq", three, vec),
        (2, 0x29) if pp == 1 && !evex => vec_op("vpcmpeqq", three, vec),
        (2, 0x2a) if pp == 1 && !evex => vec_op("vmovntdqa", load2, vec),
        (2, 0x2b) if pp == 1 && !evex => vec_op("vpackusdw", three, vec),
        (2, 0x30) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpmovzxbw", load2, vec)
        },
        (2, 0x31) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpmovzxbd", load2, vec)
        },
        (2, 0x32) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpmovzxbq", load2, vec)
        },
        (2, 0x33) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpmovzxwd", load2, vec)
        },
        (2, 0x34) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpmovzxwq", load2, vec)
        },
        (2, 0x35) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpmovzxdq", load2, vec)
        },
        (2, 0x36) if pp == 1 && (evex || !w) => {
            vec_op(if w { "vpermq" } else { "vpermd" }, three, vec)
        }
        (2, 0x37) if pp == 1 && !evex => vec_op("vpcmpgtq", three, vec),
        (2, 0x38) if pp == 1 && !evex => vec_op("vpminsb", three, vec),
        (2, 0x39) if pp == 1 && !evex => vec_op("vpminsd", three, vec),
        (2, 0x3a) if pp == 1 && !evex => vec_op("vpminuw", three, vec),
        (2, 0x3b) if pp == 1 && !evex => vec_op("vpminud", three, vec),
        (2, 0x3c) if pp == 1 && !evex => vec_op("vpmaxsb", three, vec),
        (2, 0x3d) if pp == 1 && !evex => vec_op("vpmaxsd", three, vec),
        (2, 0x3e) if pp == 1 && !evex => vec_op("vpmaxuw", three, vec),
        (2, 0x3f) if pp == 1 && !evex => vec_op("vpmaxud", three, vec),
        (2, 0x40) if pp == 1 && !evex => vec_op("vpmulld", three, vec),
        (2, 0x41) if pp == 1 && !evex => vec_op("vphminposuw", load2, vec),
        (2, 0x45) if pp == 1 && !evex => vec_op(if w { "vpsrlvq" } else { "vpsrlvd" }, three, vec),
        (2, 0x46) if pp == 1 && !evex && !w => vec_op("vpsravd", three, vec),
        (2, 0x47) if pp == 1 && !evex => vec_op(if w { "vpsllvq" } else { "vpsllvd" }, three, vec),
        (2, 0x58) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpbroadcastd", load2, VecScale::Fixed(4))
        },
        (2, 0x59) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpbroadcastq", load2, VecScale::Fixed(8))
        },
        (2, 0x5a) if pp == 1 && !evex => vec_op("vbroadcasti128", load2, VecScale::Fixed(16)),
        (2, 0x78) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpbroadcastb", load2, VecScale::Fixed(1))
        },
        (2, 0x79) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vpbroadcastw", load2, VecScale::Fixed(2))
        },
        // FMA3 (VEX.66.0F38): 132/213/231 groups at 96/A6/B6.
        (2, 0x96..=0x9f) | (2, 0xa6..=0xaf) | (2, 0xb6..=0xbf) if pp == 1 && !evex => {
            let (group, low) = match opcode {
                0x96..=0x9f => ("132", opcode - 0x96 + 6),
                0xa6..=0xaf => ("213", opcode - 0xa6 + 6),
                _ => ("231", opcode - 0xb6 + 6),
            };
            let stem = match low {
                6 => Some(("vfmaddsub", false)),
                7 => Some(("vfmsubadd", false)),
                8 => Some(("vfmadd", false)),
                9 => Some(("vfmadd", true)),
                10 => Some(("vfmsub", false)),
                11 => Some(("vfmsub", true)),
                12 => Some(("vfnmadd", false)),
                13 => Some(("vfnmadd", true)),
                14 => Some(("vfnmsub", false)),
                15 => Some(("vfnmsub", true)),
                _ => None,
            };
            let (stem, scalar) = stem?;
            let name = fma_name(stem, group, w, scalar);
            VecOp {
                scalar,
                rounding: true,
                ..vec_op(
                    name,
                    three,
                    if scalar {
                        VecScale::Scalar
                    } else {
                        VecScale::FpBcst
                    },
                )
            }
        }
        // AVX map 0F3A.
        (3, 0x00) if pp == 1 && !evex && w => vec_op("vpermq", load2imm, vec),
        (3, 0x01) if pp == 1 && !evex && w => vec_op("vpermpd", load2imm, vec),
        (3, 0x02) if pp == 1 && !evex => vec_op("vpblendd", threeimm, vec),
        (3, 0x03) if pp == 1 && evex => {
            vec_op(if w { "valignq" } else { "valignd" }, threeimm, vec)
        }
        (3, 0x04) if pp == 1 && !evex => vec_op("vpermilps", load2imm, vec),
        (3, 0x05) if pp == 1 && !evex => vec_op("vpermilpd", load2imm, vec),
        (3, 0x06) if pp == 1 && !evex => vec_op("vperm2f128", threeimm, vec),
        (3, 0x08) if pp == 1 => match (evex, w) {
            (true, false) => vec_op("vrndscaleps", load2imm, vec),
            (true, true) => return None,
            (false, _) => vec_op("vroundps", load2imm, vec),
        },
        (3, 0x09) if pp == 1 => match (evex, w) {
            (true, true) => vec_op("vrndscalepd", load2imm, vec),
            (true, false) => return None,
            (false, _) => vec_op("vroundpd", load2imm, vec),
        },
        (3, 0x0a) if pp == 1 && !evex => vec_op("vroundss", threeimm, VecScale::Scalar),
        (3, 0x0b) if pp == 1 && !evex => vec_op("vroundsd", threeimm, VecScale::Scalar),
        (3, 0x0c) if pp == 1 && !evex => vec_op("vblendps", threeimm, vec),
        (3, 0x0d) if pp == 1 && !evex => vec_op("vblendpd", threeimm, vec),
        (3, 0x0e) if pp == 1 && !evex => vec_op("vpblendw", threeimm, vec),
        (3, 0x0f) if pp == 1 && !evex => vec_op("vpalignr", threeimm, vec),
        (3, 0x18) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vinsertf128", threeimm, vec)
        },
        (3, 0x19) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vextractf128", VecForm::ExtractImm, vec)
        },
        (3, 0x38) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vinserti128", threeimm, vec)
        },
        (3, 0x39) if pp == 1 && !evex => VecOp {
            rm_xmm: true,
            ..vec_op("vextracti128", VecForm::ExtractImm, vec)
        },
        (3, 0x44) if pp == 1 && !evex => vec_op("vpclmulqdq", threeimm, vec),
        (3, 0x46) if pp == 1 && !evex => vec_op("vperm2i128", threeimm, vec),
        _ => return None,
    };
    // A few EVEX additions above inherit the VEX lookup; reject scalar
    // forms with L'L other than 0 only via the existing checks, and
    // leave everything else unchanged.
    let _ = reg_field;
    Some(op)
}

fn fma_name(stem: &str, group: &str, w: bool, scalar: bool) -> &'static str {
    match (stem, group, w, scalar) {
        ("vfmaddsub", "132", false, _) => "vfmaddsub132ps",
        ("vfmaddsub", "132", true, _) => "vfmaddsub132pd",
        ("vfmsubadd", "132", false, _) => "vfmsubadd132ps",
        ("vfmsubadd", "132", true, _) => "vfmsubadd132pd",
        ("vfmaddsub", "213", false, _) => "vfmaddsub213ps",
        ("vfmaddsub", "213", true, _) => "vfmaddsub213pd",
        ("vfmsubadd", "213", false, _) => "vfmsubadd213ps",
        ("vfmsubadd", "213", true, _) => "vfmsubadd213pd",
        ("vfmaddsub", "231", false, _) => "vfmaddsub231ps",
        ("vfmaddsub", "231", true, _) => "vfmaddsub231pd",
        ("vfmsubadd", "231", false, _) => "vfmsubadd231ps",
        ("vfmsubadd", "231", true, _) => "vfmsubadd231pd",
        ("vfmadd", "132", false, false) => "vfmadd132ps",
        ("vfmadd", "132", true, false) => "vfmadd132pd",
        ("vfmadd", "132", false, true) => "vfmadd132ss",
        ("vfmadd", "132", true, true) => "vfmadd132sd",
        ("vfmadd", "213", false, false) => "vfmadd213ps",
        ("vfmadd", "213", true, false) => "vfmadd213pd",
        ("vfmadd", "213", false, true) => "vfmadd213ss",
        ("vfmadd", "213", true, true) => "vfmadd213sd",
        ("vfmadd", "231", false, false) => "vfmadd231ps",
        ("vfmadd", "231", true, false) => "vfmadd231pd",
        ("vfmadd", "231", false, true) => "vfmadd231ss",
        ("vfmadd", "231", true, true) => "vfmadd231sd",
        ("vfmsub", "132", false, false) => "vfmsub132ps",
        ("vfmsub", "132", true, false) => "vfmsub132pd",
        ("vfmsub", "132", false, true) => "vfmsub132ss",
        ("vfmsub", "132", true, true) => "vfmsub132sd",
        ("vfmsub", "213", false, false) => "vfmsub213ps",
        ("vfmsub", "213", true, false) => "vfmsub213pd",
        ("vfmsub", "213", false, true) => "vfmsub213ss",
        ("vfmsub", "213", true, true) => "vfmsub213sd",
        ("vfmsub", "231", false, false) => "vfmsub231ps",
        ("vfmsub", "231", true, false) => "vfmsub231pd",
        ("vfmsub", "231", false, true) => "vfmsub231ss",
        ("vfmsub", "231", true, true) => "vfmsub231sd",
        ("vfnmadd", "132", false, false) => "vfnmadd132ps",
        ("vfnmadd", "132", true, false) => "vfnmadd132pd",
        ("vfnmadd", "132", false, true) => "vfnmadd132ss",
        ("vfnmadd", "132", true, true) => "vfnmadd132sd",
        ("vfnmadd", "213", false, false) => "vfnmadd213ps",
        ("vfnmadd", "213", true, false) => "vfnmadd213pd",
        ("vfnmadd", "213", false, true) => "vfnmadd213ss",
        ("vfnmadd", "213", true, true) => "vfnmadd213sd",
        ("vfnmadd", "231", false, false) => "vfnmadd231ps",
        ("vfnmadd", "231", true, false) => "vfnmadd231pd",
        ("vfnmadd", "231", false, true) => "vfnmadd231ss",
        ("vfnmadd", "231", true, true) => "vfnmadd231sd",
        ("vfnmsub", "132", false, false) => "vfnmsub132ps",
        ("vfnmsub", "132", true, false) => "vfnmsub132pd",
        ("vfnmsub", "132", false, true) => "vfnmsub132ss",
        ("vfnmsub", "132", true, true) => "vfnmsub132sd",
        ("vfnmsub", "213", false, false) => "vfnmsub213ps",
        ("vfnmsub", "213", true, false) => "vfnmsub213pd",
        ("vfnmsub", "213", false, true) => "vfnmsub213ss",
        ("vfnmsub", "213", true, true) => "vfnmsub213sd",
        ("vfnmsub", "231", false, false) => "vfnmsub231ps",
        ("vfnmsub", "231", true, false) => "vfnmsub231pd",
        ("vfnmsub", "231", false, true) => "vfnmsub231ss",
        ("vfnmsub", "231", true, true) => "vfnmsub231sd",
        _ => "vfmadd132ps",
    }
}

fn vec_reg_name(idx: u8, ll: u8, scalar: bool) -> String {
    let prefix = if scalar {
        "xmm"
    } else {
        match ll {
            0 => "xmm",
            1 => "ymm",
            _ => "zmm",
        }
    };
    format!("{prefix}{idx}")
}

fn apply_mask(operand: String, aaa: u8, z: bool) -> String {
    if aaa == 0 {
        operand
    } else if z {
        format!("{operand}{{k{aaa}}}{{z}}")
    } else {
        format!("{operand}{{k{aaa}}}")
    }
}

/// Decode one instruction at `addr`. `None` when the encoding is outside
/// the supported subset or the bytes run out.
pub fn decode(bytes: &[u8], addr: u64) -> Option<Decoded> {
    let mut dec = Decoder {
        bytes,
        pos: 0,
        rex: 0,
        has_rex: false,
        op66: false,
        addr67: false,
    };
    let mut rep: Option<u8> = None;
    loop {
        match dec.peek()? {
            0x66 => {
                dec.op66 = true;
                dec.pos += 1;
            }
            0x67 => {
                dec.addr67 = true;
                dec.pos += 1;
            }
            0xf2 | 0xf3 => {
                rep = Some(dec.u8()?);
                dec.pos -= 0; // u8 already advanced
            }
            0xf0 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 => {
                dec.pos += 1;
            }
            _ => break,
        }
    }
    // In 64-bit mode C4/C5 are VEX and 62 is EVEX (LES/LDS/BOUND are
    // invalid); they replace any REX/legacy prefix, so dispatch first.
    if matches!(dec.peek(), Some(0x62 | 0xc4 | 0xc5)) {
        return dec.decode_vec(addr);
    }
    if (0x40..=0x4f).contains(&dec.peek()?) {
        dec.rex = dec.u8()?;
        dec.has_rex = true;
    }
    let opcode = dec.u8()?;
    let mut mnemonic: String;
    let mut operands: Vec<String> = Vec::new();
    let mut target: Option<u64> = None;
    let mut m: Option<ModRm>;
    let mut rip_disp: Option<i64> = None;

    macro_rules! take_modrm {
        () => {
            match dec.modrm()? {
                v => {
                    rip_disp = v.rip_disp;
                    m = Some(v);
                    m.as_ref().unwrap()
                }
            }
        };
    }

    if opcode == 0x0f {
        let op2 = dec.u8()?;
        match op2 {
            0x05 => mnemonic = "syscall".to_string(),
            0x0b => mnemonic = "ud2".to_string(),
            0x31 => mnemonic = "rdtsc".to_string(),
            0xa2 => mnemonic = "cpuid".to_string(),
            0xa8 => mnemonic = "push".into(),
            0xa9 => mnemonic = "pop".into(),
            0xaa => mnemonic = "rsm".into(),
            0x1f => {
                let mm = take_modrm!();
                mnemonic = "nop".into();
                operands.push(dec.rm_operand(mm, dec.op_size(), None));
            }
            0x1e => {
                let b = dec.u8()?;
                if rep == Some(0xf3) && b == 0xfa {
                    mnemonic = "endbr64".into();
                } else if rep == Some(0xf3) && b == 0xfb {
                    mnemonic = "endbr32".into();
                } else {
                    return None;
                }
            }
            0x28 | 0x29 => {
                let mm = take_modrm!();
                mnemonic = if op2 == 0x28 { "movaps" } else { "movaps" }.into();
                let dst = format!("xmm{}", mm.reg);
                let src = if let Some(r) = mm.rm_reg {
                    format!("xmm{r}")
                } else {
                    mm.mem.clone().unwrap_or_default()
                };
                if op2 == 0x28 {
                    operands = vec![dst, src];
                } else {
                    operands = vec![src, dst];
                }
            }
            0x40..=0x4f => {
                let mm = take_modrm!();
                mnemonic = format!("cmov{}", CC_SUFFIX[(op2 - 0x40) as usize]);
                operands = vec![
                    dec.reg(mm.reg, dec.op_size()),
                    dec.rm_operand(mm, dec.op_size(), None),
                ];
            }
            0x80..=0x8f => {
                let rel = dec.i32()?;
                mnemonic = CC_JUMP[(op2 - 0x80) as usize].into();
                target = Some(addr.wrapping_add(dec.pos as u64).wrapping_add(rel as u64));
                operands.push(format_addr_operand(target.unwrap()));
            }
            0x90..=0x9f => {
                let mm = take_modrm!();
                mnemonic = format!("set{}", CC_SUFFIX[(op2 - 0x90) as usize]);
                operands.push(dec.rm_operand(mm, 1, None));
            }
            0xab => {
                let mm = take_modrm!();
                mnemonic = "bts".into();
                operands = vec![
                    dec.rm_operand(mm, dec.op_size(), None),
                    dec.reg(mm.reg, dec.op_size()),
                ];
            }
            0xaf => {
                let mm = take_modrm!();
                mnemonic = "imul".into();
                operands = vec![
                    dec.reg(mm.reg, dec.op_size()),
                    dec.rm_operand(mm, dec.op_size(), None),
                ];
            }
            0xb0 | 0xb1 => {
                let mm = take_modrm!();
                mnemonic = "cmpxchg".into();
                let sz = if op2 == 0xb0 { 1 } else { dec.op_size() };
                operands = vec![dec.rm_operand(mm, sz, None), dec.reg(mm.reg, sz)];
            }
            0xb3 => {
                let mm = take_modrm!();
                mnemonic = "btr".into();
                operands = vec![
                    dec.rm_operand(mm, dec.op_size(), None),
                    dec.reg(mm.reg, dec.op_size()),
                ];
            }
            0xb6 | 0xb7 | 0xbe | 0xbf => {
                let mm = take_modrm!();
                mnemonic = format!(
                    "{}",
                    match op2 {
                        0xb6 => "movzx",
                        0xb7 => "movzx",
                        0xbe => "movsx",
                        _ => "movsx",
                    }
                );
                let ssz = if matches!(op2, 0xb6 | 0xbe) { 1 } else { 2 };
                operands = vec![
                    dec.reg(mm.reg, dec.op_size()),
                    dec.rm_operand(mm, ssz, Some(size_word(ssz))),
                ];
            }
            0xba => {
                let mm = take_modrm!();
                let imm = dec.u8()? as i64;
                mnemonic =
                    ["", "", "", "", "bt", "bts", "btr", "btc"][(mm.reg & 7) as usize].to_string();
                if mnemonic.is_empty() {
                    return None;
                }
                operands = vec![dec.rm_operand(mm, dec.op_size(), None), fmt_imm(imm)];
            }
            0xbb => {
                let mm = take_modrm!();
                mnemonic = "btc".into();
                operands = vec![
                    dec.rm_operand(mm, dec.op_size(), None),
                    dec.reg(mm.reg, dec.op_size()),
                ];
            }
            0x38 | 0x3a => {
                let op3 = dec.u8()?;
                return dec.decode_map38_3a(op2, op3, rep, addr);
            }
            0xb8 => {
                if rep != Some(0xf3) {
                    return None;
                }
                let mm = take_modrm!();
                mnemonic = "popcnt".into();
                let sz = dec.op_size();
                operands = vec![dec.reg(mm.reg, sz), dec.rm_operand(mm, sz, None)];
            }
            0xbc => {
                let mm = take_modrm!();
                mnemonic = if rep == Some(0xf3) { "tzcnt" } else { "bsf" }.into();
                operands = vec![
                    dec.reg(mm.reg, dec.op_size()),
                    dec.rm_operand(mm, dec.op_size(), None),
                ];
            }
            0xbd => {
                let mm = take_modrm!();
                mnemonic = if rep == Some(0xf3) { "lzcnt" } else { "bsr" }.into();
                operands = vec![
                    dec.reg(mm.reg, dec.op_size()),
                    dec.rm_operand(mm, dec.op_size(), None),
                ];
            }
            0xc0 | 0xc1 => {
                let mm = take_modrm!();
                mnemonic = "xadd".into();
                let sz = if op2 == 0xc0 { 1 } else { dec.op_size() };
                operands = vec![dec.rm_operand(mm, sz, None), dec.reg(mm.reg, sz)];
            }
            0xc8..=0xcf => {
                mnemonic = "bswap".into();
                let reg = (op2 - 0xc8) | dec.rex_b();
                operands.push(dec.reg(reg, if dec.rex_w() { 8 } else { 4 }));
            }
            0xae => {
                let mm = take_modrm!();
                if mm.rm_reg.is_some() {
                    mnemonic = match mm.reg & 7 {
                        5 => "lfence".into(),
                        6 => "mfence".into(),
                        7 => "sfence".into(),
                        _ => return None,
                    };
                } else {
                    mnemonic = if mm.reg & 7 == 7 {
                        "clflush".into()
                    } else {
                        "fxsave".into()
                    };
                    operands.push(dec.rm_operand(mm, 1, None));
                }
            }
            _ => return None,
        }
        if op2 == 0xa8 {
            operands.push("gs".into());
        } else if op2 == 0xa9 {
            operands.push("gs".into());
        }
    } else {
        match opcode {
            0x00..=0x03
            | 0x08..=0x0b
            | 0x10..=0x13
            | 0x18..=0x1b
            | 0x20..=0x23
            | 0x28..=0x2b
            | 0x30..=0x33
            | 0x38..=0x3b => {
                let mm = take_modrm!();
                mnemonic = ALU[(opcode >> 3) as usize & 7].into();
                let form = opcode & 7;
                let (dst, src) = if form <= 1 {
                    (
                        dec.rm_operand(mm, dec.op_size(), None),
                        dec.reg(mm.reg, if form == 0 { 1 } else { dec.op_size() }),
                    )
                } else {
                    (
                        dec.reg(mm.reg, if form == 2 { 1 } else { dec.op_size() }),
                        dec.rm_operand(mm, if form == 2 { 1 } else { dec.op_size() }, None),
                    )
                };
                operands = vec![dst, src];
            }
            0x04 | 0x0c | 0x14 | 0x1c | 0x24 | 0x2c | 0x34 | 0x3c => {
                mnemonic = ALU[((opcode - 4) >> 3) as usize].into();
                let imm = dec.u8()? as i64;
                operands = vec!["al".into(), fmt_imm(imm)];
            }
            0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d => {
                mnemonic = ALU[((opcode - 5) >> 3) as usize].into();
                let imm = dec.imm_z()?;
                operands = vec![dec.reg(0, dec.op_size()), fmt_imm(imm)];
            }
            0x50..=0x57 => {
                mnemonic = "push".into();
                let reg = (opcode - 0x50) | dec.rex_b();
                operands.push(dec.reg(reg, if dec.op66 { 2 } else { 8 }));
            }
            0x58..=0x5f => {
                mnemonic = "pop".into();
                let reg = (opcode - 0x58) | dec.rex_b();
                operands.push(dec.reg(reg, if dec.op66 { 2 } else { 8 }));
            }
            0x63 => {
                let mm = take_modrm!();
                mnemonic = "movsxd".into();
                operands = vec![
                    dec.reg(mm.reg, dec.op_size()),
                    dec.rm_operand(mm, 4, Some("dword ptr")),
                ];
            }
            0x68 => {
                mnemonic = "push".into();
                let imm = dec.i32()?;
                operands.push(fmt_imm(imm));
            }
            0x6a => {
                mnemonic = "push".into();
                let imm = dec.i8()?;
                operands.push(fmt_imm(imm));
            }
            0x69 => {
                let mm = take_modrm!();
                mnemonic = "imul".into();
                let imm = dec.imm_z()?;
                operands = vec![
                    dec.reg(mm.reg, dec.op_size()),
                    dec.rm_operand(mm, dec.op_size(), None),
                    fmt_imm(imm),
                ];
            }
            0x6b => {
                let mm = take_modrm!();
                mnemonic = "imul".into();
                let imm = dec.i8()?;
                operands = vec![
                    dec.reg(mm.reg, dec.op_size()),
                    dec.rm_operand(mm, dec.op_size(), None),
                    fmt_imm(imm),
                ];
            }
            0x70..=0x7f => {
                let rel = dec.i8()?;
                mnemonic = CC_JUMP[(opcode - 0x70) as usize].into();
                target = Some(addr.wrapping_add(dec.pos as u64).wrapping_add(rel as u64));
                operands.push(format_addr_operand(target.unwrap()));
            }
            0x80 => {
                let mm = take_modrm!();
                let imm = dec.u8()? as i64;
                mnemonic = ALU[(mm.reg & 7) as usize].into();
                operands = vec![dec.rm_operand(mm, 1, Some("byte ptr")), fmt_imm(imm)];
            }
            0x81 => {
                let mm = take_modrm!();
                let imm = dec.imm_z()?;
                mnemonic = ALU[(mm.reg & 7) as usize].into();
                operands = vec![dec.rm_operand(mm, dec.z_size(), None), fmt_imm(imm)];
            }
            0x83 => {
                let mm = take_modrm!();
                let imm = dec.i8()?;
                mnemonic = ALU[(mm.reg & 7) as usize].into();
                operands = vec![dec.rm_operand(mm, dec.op_size(), None), fmt_imm(imm)];
            }
            0x84 | 0x86 | 0x88 => {
                let mm = take_modrm!();
                mnemonic = match opcode {
                    0x84 => "test",
                    0x86 => "xchg",
                    _ => "mov",
                }
                .into();
                operands = vec![dec.rm_operand(mm, 1, None), dec.reg(mm.reg, 1)];
            }
            0x85 | 0x87 | 0x89 => {
                let mm = take_modrm!();
                mnemonic = match opcode {
                    0x85 => "test",
                    0x87 => "xchg",
                    _ => "mov",
                }
                .into();
                let sz = dec.op_size();
                operands = vec![dec.rm_operand(mm, sz, None), dec.reg(mm.reg, sz)];
            }
            0x8a => {
                let mm = take_modrm!();
                mnemonic = "mov".into();
                operands = vec![dec.reg(mm.reg, 1), dec.rm_operand(mm, 1, None)];
            }
            0x8b => {
                let mm = take_modrm!();
                mnemonic = "mov".into();
                let sz = dec.op_size();
                operands = vec![dec.reg(mm.reg, sz), dec.rm_operand(mm, sz, None)];
            }
            0x8c => {
                let mm = take_modrm!();
                mnemonic = "mov".into();
                operands = vec![
                    dec.rm_operand(mm, dec.op_size(), None),
                    SEG[(mm.reg & 7) as usize].into(),
                ];
            }
            0x8d => {
                let mm = take_modrm!();
                if mm.rm_reg.is_some() {
                    return None;
                }
                mnemonic = "lea".into();
                operands = vec![dec.reg(mm.reg, dec.op_size()), mm.mem.clone().unwrap()];
            }
            0x8e => {
                let mm = take_modrm!();
                mnemonic = "mov".into();
                operands = vec![
                    SEG[(mm.reg & 7) as usize].into(),
                    dec.rm_operand(mm, dec.op_size(), None),
                ];
            }
            0x8f => {
                let mm = take_modrm!();
                if mm.reg & 7 != 0 {
                    return None;
                }
                mnemonic = "pop".into();
                operands.push(dec.rm_operand(mm, dec.op_size(), None));
            }
            0x90 => {
                if dec.rex_b() != 0 || dec.rex != 0 && (dec.rex & 1) != 0 {
                    mnemonic = "xchg".into();
                    operands = vec![
                        dec.reg(0, dec.op_size()),
                        dec.reg(dec.rex_b(), dec.op_size()),
                    ];
                } else {
                    mnemonic = "nop".into();
                }
            }
            0x91..=0x97 => {
                mnemonic = "xchg".into();
                let reg = (opcode - 0x90) | dec.rex_b();
                operands = vec![dec.reg(0, dec.op_size()), dec.reg(reg, dec.op_size())];
            }
            0x98 => mnemonic = if dec.rex_w() { "cdqe" } else { "cwde" }.into(),
            0x99 => mnemonic = if dec.rex_w() { "cqo" } else { "cdq" }.into(),
            0x9b => mnemonic = "wait".into(),
            0x9c => mnemonic = "pushf".into(),
            0x9d => mnemonic = "popf".into(),
            0xa0..=0xa3 => {
                // mov moffs (address-size immediate)
                let n = if dec.addr67 { 4 } else { 8 };
                let a = dec.bytes(n)?;
                let _ = a;
                mnemonic = "mov".into();
                let acc = dec.reg(0, if opcode <= 0xa1 { 1 } else { dec.op_size() });
                operands = vec![format!("[0x{}]", hex_bytes(a)), acc.clone()];
                if opcode == 0xa1 || opcode == 0xa3 {
                    operands.swap(0, 1);
                    // mov [addr], rax form for a2/a3 handled below by swap logic
                }
                if opcode == 0xa2 || opcode == 0xa3 {
                    operands = vec![format!("[0x{}]", hex_bytes(a)), acc];
                }
            }
            0xa4..=0xa7 | 0xaa..=0xaf => {
                let names = [
                    "movs", "movs", "cmps", "cmps", "", "", "stos", "stos", "lods", "lods", "scas",
                    "scas",
                ];
                let idx = (opcode - 0xa4) as usize;
                let byte_op = opcode % 2 == 0;
                let suffix = if byte_op {
                    "b"
                } else if dec.op66 {
                    "w"
                } else if dec.rex_w() {
                    "q"
                } else {
                    "d"
                };
                mnemonic = format!("{}{suffix}", names[idx]);
                if rep == Some(0xf3) && matches!(opcode, 0xa4 | 0xa5 | 0xaa | 0xab | 0xac | 0xad) {
                    mnemonic = format!("rep {mnemonic}");
                } else if rep == Some(0xf3) && matches!(opcode, 0xa6 | 0xa7) {
                    mnemonic = format!("repe {mnemonic}");
                } else if rep == Some(0xf2) && matches!(opcode, 0xa6 | 0xa7 | 0xae | 0xaf) {
                    mnemonic = format!("repne {mnemonic}");
                }
            }
            0xa8 => {
                let imm = dec.u8()? as i64;
                mnemonic = "test".into();
                operands = vec!["al".into(), fmt_imm(imm)];
            }
            0xa9 => {
                let imm = dec.imm_z()?;
                mnemonic = "test".into();
                operands = vec![dec.reg(0, dec.op_size()), fmt_imm(imm)];
            }
            0xb0..=0xb7 => {
                mnemonic = "mov".into();
                let reg = (opcode - 0xb0) | dec.rex_b();
                let imm = dec.u8()? as i64;
                operands = vec![dec.reg(reg, 1), fmt_imm(imm)];
            }
            0xb8..=0xbf => {
                mnemonic = "mov".into();
                let reg = (opcode - 0xb8) | dec.rex_b();
                if dec.rex_w() {
                    let raw = dec.bytes(8)?;
                    let v = u64::from_le_bytes(raw.try_into().ok()?);
                    operands = vec![dec.reg(reg, 8), format!("0x{v:X}")];
                } else {
                    let imm = dec.imm_z()?;
                    operands = vec![dec.reg(reg, dec.op_size()), fmt_imm(imm)];
                }
            }
            0xc0 | 0xc1 => {
                let mm = take_modrm!();
                let imm = dec.u8()? as i64;
                mnemonic = SHIFT[(mm.reg & 7) as usize].into();
                let sz = if opcode == 0xc0 { 1 } else { dec.op_size() };
                operands = vec![dec.rm_operand(mm, sz, None), fmt_imm(imm)];
            }
            0xc2 => {
                let imm = dec.u16le()? as i64;
                mnemonic = "ret".into();
                operands.push(fmt_imm(imm));
            }
            0xc3 => mnemonic = "ret".into(),
            0xc6 => {
                let mm = take_modrm!();
                if mm.reg & 7 != 0 {
                    return None;
                }
                let imm = dec.u8()? as i64;
                mnemonic = "mov".into();
                operands = vec![dec.rm_operand(mm, 1, Some("byte ptr")), fmt_imm(imm)];
            }
            0xc7 => {
                let mm = take_modrm!();
                if mm.reg & 7 != 0 {
                    return None;
                }
                let imm = dec.imm_z()?;
                mnemonic = "mov".into();
                operands = vec![
                    dec.rm_operand(mm, dec.z_size(), Some(size_word(dec.z_size()))),
                    fmt_imm(imm),
                ];
            }
            0xc8 => {
                let frame = dec.u16le()? as i64;
                let nest = dec.u8()? as i64;
                mnemonic = "enter".into();
                operands = vec![fmt_imm(frame), fmt_imm(nest)];
            }
            0xc9 => mnemonic = "leave".into(),
            0xcc => mnemonic = "int3".into(),
            0xcd => {
                let imm = dec.u8()? as i64;
                mnemonic = "int".into();
                operands.push(fmt_imm(imm));
            }
            0xcf => mnemonic = "iret".into(),
            0xd0..=0xd3 => {
                let mm = take_modrm!();
                mnemonic = SHIFT[(mm.reg & 7) as usize].into();
                let sz = if opcode <= 0xd1 { 1 } else { dec.op_size() };
                let cnt = if opcode % 2 == 0 {
                    "1".to_string()
                } else {
                    "cl".to_string()
                };
                operands = vec![dec.rm_operand(mm, sz, None), cnt];
            }
            0xd7 => {
                mnemonic = "xlat".into();
                operands.push("byte ptr [rbx]".into());
            }
            0xe0..=0xe3 => {
                let rel = dec.i8()?;
                mnemonic = ["loopne", "loope", "loop", "jrcxz"][(opcode - 0xe0) as usize].into();
                target = Some(addr.wrapping_add(dec.pos as u64).wrapping_add(rel as u64));
                operands.push(format_addr_operand(target.unwrap()));
            }
            0xe4 | 0xe6 => {
                let imm = dec.u8()? as i64;
                mnemonic = if opcode == 0xe4 { "in" } else { "out" }.into();
                operands = vec!["al".into(), fmt_imm(imm)];
            }
            0xe5 | 0xe7 => {
                let imm = dec.u8()? as i64;
                mnemonic = if opcode == 0xe5 { "in" } else { "out" }.into();
                operands = vec![dec.reg(0, dec.op_size()), fmt_imm(imm)];
            }
            0xe8 => {
                let rel = dec.i32()?;
                mnemonic = "call".into();
                target = Some(addr.wrapping_add(dec.pos as u64).wrapping_add(rel as u64));
                operands.push(format_addr_operand(target.unwrap()));
            }
            0xe9 => {
                let rel = dec.i32()?;
                mnemonic = "jmp".into();
                target = Some(addr.wrapping_add(dec.pos as u64).wrapping_add(rel as u64));
                operands.push(format_addr_operand(target.unwrap()));
            }
            0xeb => {
                let rel = dec.i8()?;
                mnemonic = "jmp".into();
                target = Some(addr.wrapping_add(dec.pos as u64).wrapping_add(rel as u64));
                operands.push(format_addr_operand(target.unwrap()));
            }
            0xec | 0xed => {
                mnemonic = "in".into();
                let acc = if opcode == 0xec {
                    "al".to_string()
                } else {
                    dec.reg(0, dec.op_size())
                };
                operands = vec![acc, "dx".into()];
            }
            0xee | 0xef => {
                mnemonic = "out".into();
                let acc = if opcode == 0xee {
                    "al".to_string()
                } else {
                    dec.reg(0, dec.op_size())
                };
                operands = vec!["dx".into(), acc];
            }
            0xf1 => mnemonic = "int1".into(),
            0xf4 => mnemonic = "hlt".into(),
            0xf5 => mnemonic = "cmc".into(),
            0xf6 | 0xf7 => {
                let mm = take_modrm!();
                let sz = if opcode == 0xf6 { 1 } else { dec.op_size() };
                mnemonic = match mm.reg & 7 {
                    0 | 1 => "test".into(),
                    2 => "not".into(),
                    3 => "neg".into(),
                    4 => "mul".into(),
                    5 => "imul".into(),
                    6 => "div".into(),
                    _ => "idiv".into(),
                };
                operands.push(dec.rm_operand(mm, sz, None));
                if mm.reg & 7 <= 1 {
                    let imm = if opcode == 0xf6 {
                        dec.u8()? as i64
                    } else {
                        dec.imm_z()?
                    };
                    operands.push(fmt_imm(imm));
                }
            }
            0xf8 => mnemonic = "clc".into(),
            0xf9 => mnemonic = "stc".into(),
            0xfa => mnemonic = "cli".into(),
            0xfb => mnemonic = "sti".into(),
            0xfc => mnemonic = "cld".into(),
            0xfd => mnemonic = "std".into(),
            0xfe => {
                let mm = take_modrm!();
                mnemonic = match mm.reg & 7 {
                    0 => "inc".into(),
                    1 => "dec".into(),
                    _ => return None,
                };
                operands.push(dec.rm_operand(mm, 1, None));
            }
            0xff => {
                let mm = take_modrm!();
                mnemonic = match mm.reg & 7 {
                    0 => "inc".into(),
                    1 => "dec".into(),
                    2 => "call".into(),
                    3 => "callf".into(),
                    4 => "jmp".into(),
                    5 => "jmpf".into(),
                    6 => "push".into(),
                    _ => return None,
                };
                operands.push(dec.rm_operand(mm, dec.op_size(), None));
                if mm.mem.is_some() {
                    // rip_target already captured through rip_disp below.
                } else if let Some(r) = mm.rm_reg {
                    let _ = r;
                }
            }
            _ => return None,
        }
    }

    let len = dec.pos;
    let rip_target = rip_disp.map(|d| (addr + len as u64).wrapping_add(d as u64));
    // A direct call/jmp through FF /2 /4 to a register has no target; direct
    // relative targets were computed at their instruction end already.
    let kind = crate::model::classify_kind(&mnemonic);
    Some(Decoded {
        mnemonic,
        operands: operands.join(", "),
        len,
        target,
        rip_target,
        kind,
    })
}

fn size_word(size: usize) -> &'static str {
    match size {
        1 => "byte ptr",
        2 => "word ptr",
        4 => "dword ptr",
        _ => "qword ptr",
    }
}

fn format_addr_operand(addr: u64) -> String {
    format!("0x{addr:X}")
}

fn hex_bytes(b: &[u8]) -> String {
    b.iter()
        .rev()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join("")
}

/// Convert an Intel-syntax x86 instruction to AT&T syntax.
/// Returns `(mnemonic, operands)`. Unknown/db forms pass through unchanged.
pub fn to_att_ins(ins: &crate::model::Instruction) -> (String, String) {
    to_att(&ins.mnemonic, &ins.operands)
}

/// Convert Intel-syntax mnemonic/operands to AT&T syntax.
pub fn to_att(mnemonic: &str, operands: &str) -> (String, String) {
    if mnemonic == "db" || mnemonic == ".inst" {
        return (mnemonic.to_string(), operands.to_string());
    }
    if operands.is_empty() {
        return (mnemonic.to_string(), String::new());
    }
    let (prefix, mnem) = split_rep_prefix(mnemonic);
    let ops: Vec<&str> = split_operands(operands);
    let mut converted: Vec<String> = ops.iter().map(|o| att_operand(o.trim())).collect();
    // Direct branches/calls take a bare target in AT&T, not $imm.
    // Indirect call/jmp use *operand.
    if matches!(mnem, "call" | "jmp" | "jmpf" | "callf") {
        for (c, o) in converted.iter_mut().zip(ops.iter()) {
            let ot = o.trim();
            if is_register(ot) || parse_mem(ot).is_some() {
                *c = format!("*{c}");
            } else if is_immediate_like(ot) && c.starts_with('$') {
                *c = c[1..].to_string();
            }
        }
    } else if mnem.starts_with('j') || matches!(mnem, "loop" | "loope" | "loopne" | "jrcxz") {
        for (c, o) in converted.iter_mut().zip(ops.iter()) {
            let ot = o.trim();
            if is_immediate_like(ot) && c.starts_with('$') {
                *c = c[1..].to_string();
            }
        }
    }
    let (new_mnem, new_ops) = att_mnemonic_and_ops(mnem, &converted, &ops);
    let full = if prefix.is_empty() {
        new_mnem
    } else {
        format!("{prefix} {new_mnem}")
    };
    (full, new_ops)
}

fn split_rep_prefix(mnemonic: &str) -> (&str, &str) {
    for p in ["repne ", "repe ", "rep "] {
        if let Some(rest) = mnemonic.strip_prefix(p) {
            return (p.trim(), rest);
        }
    }
    ("", mnemonic)
}

fn split_operands(operands: &str) -> Vec<&str> {
    if operands.is_empty() {
        return Vec::new();
    }
    operands.split(", ").collect()
}

fn is_register(name: &str) -> bool {
    matches!(
        name,
        "al" | "cl"
            | "dl"
            | "bl"
            | "ah"
            | "ch"
            | "dh"
            | "bh"
            | "spl"
            | "bpl"
            | "sil"
            | "dil"
            | "ax"
            | "cx"
            | "dx"
            | "bx"
            | "sp"
            | "bp"
            | "si"
            | "di"
            | "eax"
            | "ecx"
            | "edx"
            | "ebx"
            | "esp"
            | "ebp"
            | "esi"
            | "edi"
            | "rax"
            | "rcx"
            | "rdx"
            | "rbx"
            | "rsp"
            | "rbp"
            | "rsi"
            | "rdi"
            | "rip"
            | "r8"
            | "r9"
            | "r10"
            | "r11"
            | "r12"
            | "r13"
            | "r14"
            | "r15"
            | "r8d"
            | "r9d"
            | "r10d"
            | "r11d"
            | "r12d"
            | "r13d"
            | "r14d"
            | "r15d"
            | "r8w"
            | "r9w"
            | "r10w"
            | "r11w"
            | "r12w"
            | "r13w"
            | "r14w"
            | "r15w"
            | "r8b"
            | "r9b"
            | "r10b"
            | "r11b"
            | "r12b"
            | "r13b"
            | "r14b"
            | "r15b"
            | "st"
            | "st(0)"
            | "st(1)"
            | "st(2)"
            | "st(3)"
            | "st(4)"
            | "st(5)"
            | "st(6)"
            | "st(7)"
    ) || is_xmm_reg(name)
}

fn is_xmm_reg(name: &str) -> bool {
    for p in ["xmm", "ymm", "zmm", "mm"] {
        if let Some(rest) = name.strip_prefix(p) {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

fn reg_size(name: &str) -> Option<usize> {
    match name {
        "al" | "cl" | "dl" | "bl" | "ah" | "ch" | "dh" | "bh" | "spl" | "bpl" | "sil" | "dil" => {
            Some(1)
        }
        "ax" | "cx" | "dx" | "bx" | "sp" | "bp" | "si" | "di" => Some(2),
        "eax" | "ecx" | "edx" | "ebx" | "esp" | "ebp" | "esi" | "edi" => Some(4),
        "rax" | "rcx" | "rdx" | "rbx" | "rsp" | "rbp" | "rsi" | "rdi" | "rip" => Some(8),
        _ => {
            if let Some(rest) = name.strip_prefix('r') {
                let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if !num.is_empty() {
                    return match &rest[num.len()..] {
                        "" => Some(8),
                        "d" => Some(4),
                        "w" => Some(2),
                        "b" => Some(1),
                        _ => None,
                    };
                }
            }
            None
        }
    }
}

fn att_size_suffix(size: usize) -> &'static str {
    match size {
        1 => "b",
        2 => "w",
        4 => "l",
        8 => "q",
        _ => "",
    }
}

fn mem_size_suffix(op: &str) -> Option<&'static str> {
    let t = op.trim();
    if t.starts_with("byte ptr ") {
        Some("b")
    } else if t.starts_with("word ptr ") {
        Some("w")
    } else if t.starts_with("dword ptr ") {
        Some("l")
    } else if t.starts_with("qword ptr ") {
        Some("q")
    } else {
        None
    }
}

fn is_immediate_like(op: &str) -> bool {
    let s = op.trim_start_matches('-');
    if s.is_empty() {
        return false;
    }
    s.starts_with("0x") || s.starts_with("0X") || s.chars().all(|c| c.is_ascii_digit())
}

fn parse_mem(op: &str) -> Option<(Option<&'static str>, &str)> {
    let (size, rest) = if let Some(r) = op.strip_prefix("byte ptr ") {
        (Some("byte"), r)
    } else if let Some(r) = op.strip_prefix("word ptr ") {
        (Some("word"), r)
    } else if let Some(r) = op.strip_prefix("dword ptr ") {
        (Some("dword"), r)
    } else if let Some(r) = op.strip_prefix("qword ptr ") {
        (Some("qword"), r)
    } else if op.starts_with('[') {
        (None, op)
    } else {
        return None;
    };
    let inner = rest.strip_prefix('[')?.strip_suffix(']')?;
    Some((size, inner))
}

fn parse_mem_inner(inner: &str) -> (Option<String>, Option<String>, Option<String>, u32) {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    for c in inner.chars() {
        if c == '+' {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else if c == '-' {
            if cur.is_empty() {
                cur.push(c);
            } else {
                tokens.push(std::mem::take(&mut cur));
                cur.push('-');
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }

    let mut disp: Option<String> = None;
    let mut base: Option<String> = None;
    let mut index: Option<String> = None;
    let mut scale: u32 = 1;
    for tok in tokens {
        if let Some((idx, sc)) = tok.split_once('*') {
            index = Some(idx.to_string());
            scale = sc.parse().unwrap_or(1);
        } else if is_register(&tok) {
            if base.is_none() {
                base = Some(tok);
            } else if index.is_none() {
                index = Some(tok);
            }
        } else if is_immediate_like(&tok) {
            disp = Some(tok);
        } else if !tok.is_empty() && tok.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
            if base.is_none() {
                base = Some(tok);
            } else {
                disp = Some(tok);
            }
        } else {
            disp = Some(tok);
        }
    }
    (disp, base, index, scale)
}

fn att_memory(_size: Option<&str>, inner: &str) -> String {
    let (disp, base, index, scale) = parse_mem_inner(inner);
    let disp_s = disp.unwrap_or_default();
    match (base, index) {
        (None, None) => disp_s,
        (Some(b), None) => format!("{disp_s}(%{b})"),
        (Some(b), Some(i)) => format!("{disp_s}(%{b},%{i},{scale})"),
        (None, Some(i)) => format!("{disp_s}(,%{i},{scale})"),
    }
}

fn att_operand(op: &str) -> String {
    let op = op.trim();
    if matches!(op, "es" | "cs" | "ss" | "ds" | "fs" | "gs") {
        return format!("%{op}");
    }
    if is_register(op) {
        return format!("%{op}");
    }
    if let Some((size, inner)) = parse_mem(op) {
        return att_memory(size, inner);
    }
    if is_immediate_like(op) {
        return format!("${op}");
    }
    // shift count "1" is already handled; fallback
    op.to_string()
}

fn infer_suffix_from_orig(op: &str) -> Option<&'static str> {
    let t = op.trim();
    if let Some(s) = mem_size_suffix(t) {
        return Some(s);
    }
    if let Some(sz) = reg_size(t) {
        return Some(att_size_suffix(sz));
    }
    None
}

fn infer_suffix(orig_ops: &[&str]) -> Option<&'static str> {
    for op in orig_ops {
        if let Some(s) = mem_size_suffix(op.trim()) {
            return Some(s);
        }
    }
    for op in orig_ops {
        let t = op.trim();
        if t.contains('[') {
            continue;
        }
        if let Some(sz) = reg_size(t) {
            return Some(att_size_suffix(sz));
        }
    }
    for op in orig_ops {
        if let Some((_, inner)) = parse_mem(op.trim()) {
            let (_, base, index, _) = parse_mem_inner(inner);
            for r in [base, index].into_iter().flatten() {
                if let Some(sz) = reg_size(&r) {
                    return Some(if sz == 4 { "l" } else { "q" });
                }
            }
        }
    }
    None
}

fn att_mnemonic_and_ops(mnem: &str, converted: &[String], orig_ops: &[&str]) -> (String, String) {
    let no_suffix = matches!(
        mnem,
        "nop"
            | "syscall"
            | "cpuid"
            | "rdtsc"
            | "hlt"
            | "leave"
            | "wait"
            | "int3"
            | "int1"
            | "int"
            | "iret"
            | "clc"
            | "stc"
            | "cli"
            | "sti"
            | "cld"
            | "std"
            | "cmc"
            | "cdq"
            | "cqo"
            | "cdqe"
            | "cwde"
            | "cbw"
            | "pushf"
            | "popf"
            | "ret"
            | "endbr64"
            | "endbr32"
            | "ud2"
            | "rsm"
            | "lfence"
            | "mfence"
            | "sfence"
            | "xlat"
            | "clflush"
    ) || mnem.starts_with('j')
        || matches!(
            mnem,
            "call" | "loop" | "loope" | "loopne" | "jrcxz" | "jmpf" | "callf"
        );

    let already_sized = matches!(
        mnem,
        "movsb"
            | "movsw"
            | "movsd"
            | "movsq"
            | "stosb"
            | "stosw"
            | "stosd"
            | "stosq"
            | "lodsb"
            | "lodsw"
            | "lodsd"
            | "lodsq"
            | "cmpsb"
            | "cmpsw"
            | "cmpsd"
            | "cmpsq"
            | "scasb"
            | "scasw"
            | "scasd"
            | "scasq"
    );

    let mut ops = converted.to_vec();
    let is_movsxz = matches!(mnem, "movsx" | "movzx" | "movsxd");
    if !is_movsxz && ops.len() == 2 {
        ops.swap(0, 1);
    } else if !is_movsxz && ops.len() == 3 {
        ops.reverse();
    }

    if mnem == "movsxd" {
        if ops.len() == 2 {
            ops.swap(0, 1);
        }
        return ("movslq".to_string(), ops.join(", "));
    }
    if mnem == "movsx" || mnem == "movzx" {
        if ops.len() == 2 {
            ops.swap(0, 1);
        }
        let src_suf = infer_suffix_from_orig(orig_ops.get(1).copied().unwrap_or(""))
            .or_else(|| mem_size_suffix(orig_ops.get(1).copied().unwrap_or("")));
        let dst_suf = infer_suffix_from_orig(orig_ops.get(0).copied().unwrap_or(""));
        let base = if mnem == "movsx" { "movs" } else { "movz" };
        return (
            format!("{base}{}{}", src_suf.unwrap_or(""), dst_suf.unwrap_or("")),
            ops.join(", "),
        );
    }

    if no_suffix || already_sized {
        if mnem == "push" || mnem == "pop" {
            let suf = infer_suffix(orig_ops).unwrap_or("q");
            return (format!("{mnem}{suf}"), ops.join(", "));
        }
        if mnem.starts_with("set") {
            return (mnem.to_string(), ops.join(", "));
        }
        return (mnem.to_string(), ops.join(", "));
    }

    if mnem.starts_with("set") {
        return (mnem.to_string(), ops.join(", "));
    }

    let suf = infer_suffix(orig_ops).unwrap_or("");
    if suf.is_empty() {
        (mnem.to_string(), ops.join(", "))
    } else {
        (format!("{mnem}{suf}"), ops.join(", "))
    }
}

/// Linear-sweep `bytes` starting at `base`.
pub fn linear_sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr) {
            Some(d) if d.len > 0 => {
                let mut ins = Instruction::new(
                    addr,
                    bytes[off..off + d.len].to_vec(),
                    &d.mnemonic,
                    &d.operands,
                );
                ins.target = d.target;
                ins.rip_target = d.rip_target;
                off += d.len;
                out.push(ins);
            }
            _ => {
                let mut ins =
                    Instruction::new(addr, vec![bytes[off]], "db", &format!("{:02X}", bytes[off]));
                ins.kind = InstrKind::Normal;
                off += 1;
                out.push(ins);
            }
        }
    }
    out
}

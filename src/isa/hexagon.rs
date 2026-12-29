//! Qualcomm Hexagon subset decoder: 32-bit words grouped into
//! packets, one `Instruction` per packet word.
//!
//! Sources, checked before writing: QEMU `target/hexagon/imported/`
//! `encode_pp.def` (32-bit `DEF_ENC32` patterns), `encode_subinsn.def`
//! (13-bit duplex sub-instruction patterns) and the semantics
//! tables `subinsns.idef` / `ldst.idef` / `branch.idef` (Qualcomm
//! imported tables); Qualcomm Hexagon V79 Programmer's Reference
//! Manual 80-N2040-60 (instruction classes, duplex table, packet
//! and loop parse-field tables). `nop` was verified against LLVM
//! r222791 ("[Hexagon] Adding NOP encoding bits": A2_nop, IClass
//! 0b0111, Inst{27-24} = 0b1111) and QEMU's
//! `DEF_ENC32(A2_nop, ICLASS_ALU2op" 1111 0------- PP------ --------")`;
//! upstream binutils-gdb has no `opcodes/hexagon-opc.c` (checked
//! the googlesource tree listing), so the QEMU/LLVM tables stand
//! in for it. Encodings in the tests below are derived from those
//! patterns by field, with the derivation in each test.
//!
//! Packets: bits 15-14 are the parse field: 01/10 = not the last
//! word, 11 = last word, 00 = duplex (a word holding two 13-bit
//! sub-instructions, slot 0 in bits 12-0 and slot 1 in bits 28-16;
//! bits 31-29 plus bit 13 are its 4-bit class, not a bits15-13
//! marker -- bit 13 is the class LSB, so half the duplex classes
//! have bit 13 set). One `Instruction` per WORD (32-bit unit):
//! `mnemonic`/`operands` are split from the slot's native text
//! (`r1 = add(r2, r3)` -> `add` / `r1, r2, r3`), kind/target come
//! from the word (or, for a duplex, its first control-flow half,
//! else `Nop` when every half is a nop). The operands are
//! annotated with the packet parse facts: `packet_end` on a
//! parse-11 or duplex word, and `endloop0`/`endloop1` on a
//! parse-10 first/second packet word (V79 loop packet table;
//! parse 10 does not end the packet). A duplex word is one
//! instruction with mnemonic `duplex` and both half texts
//! joined by `;` in the operands. Jump/call targets are
//! PC-relative to the packet base address (the PC every word
//! in a packet reads). Constant extenders (ICLASS 0000) print
//! as their own `immext` instruction and do not end the packet;
//! the extender supplies bits 31-6 of the following word's
//! immediate and that word supplies bits 5-0 of its already
//! scaled/sign-extended semantic immediate (V79 Table 10-10),
//! for the extendable forms decoded here (transfer/add
//! immediate, load/store io offsets, plain `allocframe`,
//! direct jump/call and conditional call, and a duplex
//! slot-1 A addi/seti sub-instruction). Unknown words
//! become `.inst` (32-bit hex); an unknown duplex half becomes
//! a 13-bit `.inst` segment inside the duplex operands. A
//! trailing partial word (<4 bytes) becomes one `.inst`.
//!
//! Subset: ALU32_3op reg-reg `add sub and or xor andn orn`;
//! ALU32_2op `tfr` (register), transfer-immediate `tfrsi`
//! (Rd=#s16) and `tfril`/`tfrih` (Rx.l/.h=#u16), `nop`; ADDI
//! `add(Rs,#s16)`; LD io-addressing `memb memub memh memuh memw
//! memd` (signed 11-bit scaled offset, pair destination for
//! memd); ST io-addressing `memb memh memh(.H) memw memd`;
//! `allocframe`/`allocframe_rb`, `deallocframe`,
//! `dealloc_return` (plain and predicated, canonical r31:30/r30
//! forms shortened as in LLVM's remap); J-class `jump`/`call`
//! (imm22), conditional `jump`/`call` (imm15), `jumpr`/`jumprh`,
//! `callr`/`callrh` and their conditional jumpr/callr forms,
//! with PC-relative targets (`imm << 2`); duplex sub-instructions
//! of all classes (A: addi/seti/addsp/inc/dec/and1/ext/addrx/
//! cmpeqi/setin1/clr/combine; L1/L2 loads, deallocframe/return/
//! jumpr31; S1/S2 stores, allocframe forms); `immext` slots.
//! Everything else (post-increment/circular modes, GP-relative,
//! predicated loads/stores, XTYPE/vector/FPU, CR-class loop setup
//! other than the endloop annotation, ...) is `.inst`.
//!
//! No `:co` completer exists in `encode_pp.def` or the V79
//! load/store tables (checked both): the doubleword forms are
//! the pair-register `memd` load/store and the duplex stack-pair
//! store, which are covered. Registers print plain `r0`..`r31`
//! (no sp/fp/lr aliases, matching binutils output).

use crate::model::{InstrKind, Instruction, fmt_imm};

fn sext(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value as u64) << shift) as i64 >> shift
}

/// Constant-extender value in a word: u26 = bits27-16,13-8,7-0.
fn immext_raw(w: u32) -> u32 {
    ((w >> 16) & 0xfff) << 14 | ((w >> 8) & 0x3f) << 8 | (w & 0xff)
}

/// Combine a pending extender (bits 31-6) with a following
/// instruction's semantic immediate (bits 5-0).
fn extend_imm(ext: u32, semantic: i64) -> u32 {
    (ext << 6) | ((semantic as u32) & 0x3f)
}

fn extend_signed(ext: u32, semantic: i64) -> i64 {
    extend_imm(ext, semantic) as i32 as i64
}

fn extend_unsigned(ext: u32, semantic: i64) -> i64 {
    extend_imm(ext, semantic) as i64
}

fn reg(n: u32) -> String {
    format!("r{}", n & 0x1f)
}

/// Register pair printed high:low, e.g. `r17:16` for base 16
/// (Hexagon syntax drops the `r` on the low register).
fn pair(base: u32) -> String {
    format!("r{}:{}", (base & 0x1f) + 1, base & 0x1f)
}

/// Duplex 4-bit register encoding: 0-7 = r0-r7, 8-15 = r16-r23.
fn subreg(n: u32) -> String {
    let n = n & 0xf;
    if n < 8 {
        format!("r{n}")
    } else {
        format!("r{}", n + 8)
    }
}

/// Duplex 3-bit pair encoding: 0 = r1:0, 1 = r3:2, ..., 4 = r17:16.
fn subpair(n: u32) -> String {
    let base = match n & 7 {
        k @ 0..=3 => k * 2,
        k => 16 + (k - 4) * 2,
    };
    format!("r{}:{}", base + 1, base)
}

/// One decoded slot (a word, or one duplex sub-instruction).
struct Slot {
    text: String,
    kind: InstrKind,
    target: Option<u64>,
}

impl Slot {
    fn new(text: String) -> Self {
        Self {
            text,
            kind: InstrKind::Normal,
            target: None,
        }
    }

    fn nop(text: String) -> Self {
        Self {
            text,
            kind: InstrKind::Nop,
            target: None,
        }
    }

    fn flow(text: String, kind: InstrKind, target: Option<u64>) -> Self {
        Self { text, kind, target }
    }

    fn inst32(w: u32) -> Self {
        Self::new(format!(".inst 0x{w:08X}"))
    }

    fn inst13(v: u32) -> Self {
        Self::new(format!(".inst 0x{:04X}", v & 0x1fff))
    }
}

fn parse_bits(w: u32) -> u32 {
    (w >> 14) & 3
}

fn iclass(w: u32) -> u32 {
    (w >> 28) & 0xf
}

// ---------------------------------------------------------- ALU32_3op

fn decode_alu3op(w: u32) -> Option<Slot> {
    // ICLASS_ALU3op (1111) MajOp(27-24) MinOp(23-21) Rs(20-16)
    // PP(15-14) -(13) Rt(12-8) ---(7-5) Rd(4-0), per V2A32_RRR_ENC.
    let maj = (w >> 24) & 0xf;
    let min = (w >> 21) & 7;
    let rs = (w >> 16) & 0x1f;
    let rt = (w >> 8) & 0x1f;
    let rd = w & 0x1f;
    let name = match (maj, min) {
        (1, 0) => "and",
        (1, 1) => "or",
        (1, 3) => "xor",
        (1, 4) => "andn",
        (1, 5) => "orn",
        (3, 0) => "add",
        (3, 1) => "sub",
        _ => return None,
    };
    // sub computes Rt - Rs (the Rs field holds the subtrahend);
    // the rest are Rd = op(Rs, Rt) in field order.
    let text = if name == "sub" {
        format!("{} = sub({}, {})", reg(rd), reg(rt), reg(rs))
    } else {
        format!("{} = {}({}, {})", reg(rd), name, reg(rs), reg(rt))
    };
    Some(Slot::new(text))
}

// ---------------------------------------------------------- ALU32_2op

fn decode_alu2op(w: u32, ext: Option<u32>) -> Option<Slot> {
    // ICLASS_ALU2op (0111) MajOp(27-24) MinOp(23-21) Rs(20-16)
    // PP(15-14) s(13) imm/reg (12-8) v(7-5) Rd(4-0).
    let maj = (w >> 24) & 0xf;
    let min = (w >> 21) & 7;
    let rs = (w >> 16) & 0x1f;
    let rd = w & 0x1f;
    // A2_nop: MajOp 1111 (either bit-23 variant), rest don't care.
    if maj == 0xf {
        return Some(Slot::nop("nop".to_string()));
    }
    // A2_tfr: MajOp 0000, MinOp 011, s=0. Rd = Rs.
    if maj == 0 && min == 3 && (w >> 13) & 1 == 0 {
        return Some(Slot::new(format!("{} = {}", reg(rd), reg(rs))));
    }
    // A2_tfrsi: MajOp 1000, s16 = bits23-22,20-16,13-8,7-5 (bit21
    // is '-'), Rd = #s16.
    if maj == 8 {
        let raw = ((w >> 22) & 3) << 14
            | ((w >> 16) & 0x1f) << 9
            | ((w >> 8) & 0x3f) << 3
            | ((w >> 5) & 7);
        let base = sext(raw, 16);
        let imm = match ext {
            Some(e) => extend_signed(e, base),
            None => base,
        };
        return Some(Slot::new(format!("{} = #{}", reg(rd), fmt_imm(imm))));
    }
    // A2_tfril / A2_tfrih: MajOp 0001/0010, bit21=1, Rx in the Rs
    // field, u16 = bits23-22,13-8,7-0. Rx.l/.h = #u16.
    if (maj == 1 || maj == 2) && (w >> 21) & 1 == 1 {
        let imm = ((w >> 22) & 3) << 14 | ((w >> 8) & 0x3f) << 8 | (w & 0xff);
        let half = if maj == 1 { ".l" } else { ".h" };
        return Some(Slot::new(format!(
            "{}{} = #{}",
            reg(rs),
            half,
            fmt_imm(imm as i64)
        )));
    }
    None
}

fn decode_addi(w: u32, ext: Option<u32>) -> Option<Slot> {
    // A2_addi (ICLASS_ADDI 1011): s16 = bits27-21,13-8,7-5,
    // Rs(20-16), Rd(4-0). Rd = add(Rs, #s16).
    let raw = ((w >> 21) & 0x7f) << 9 | ((w >> 8) & 0x3f) << 3 | ((w >> 5) & 7);
    let rs = (w >> 16) & 0x1f;
    let rd = w & 0x1f;
    let base = sext(raw, 16);
    let imm = match ext {
        Some(e) => extend_signed(e, base),
        None => base,
    };
    Some(Slot::new(format!(
        "{} = add({}, #{})",
        reg(rd),
        reg(rs),
        fmt_imm(imm)
    )))
}

// ------------------------------------------------------------------ LD

/// Load type (bits 24-21) -> (mnemonic, scale) for the io form.
fn load_type(typ: u32) -> Option<(&'static str, u32)> {
    Some(match typ {
        0b1000 => ("memb", 0),
        0b1001 => ("memub", 0),
        0b1010 => ("memh", 1),
        0b1011 => ("memuh", 1),
        0b1100 => ("memw", 2),
        0b1110 => ("memd", 3),
        _ => return None,
    })
}

fn decode_ld(w: u32, ext: Option<u32>) -> Option<Slot> {
    let rs = (w >> 16) & 0x1f;
    let rd = w & 0x1f;
    // L2_deallocframe: bits27-21 = 0000000, bit13 = 0.
    // Canonical Rdd=r31:30, Rs=r30 prints plain (LLVM remap).
    if (w >> 21) & 0x7f == 0 && (w >> 13) & 1 == 0 {
        if rd & 1 != 0 {
            return None;
        }
        let text = if rd == 30 && rs == 30 {
            "deallocframe".to_string()
        } else {
            format!("{} = deallocframe({})", pair(rd), reg(rs))
        };
        return Some(Slot::new(text));
    }
    // L4_return family: bits27-21 = 0110000. bits13-10 select
    // plain/predicated, bits9-8 the predicate. Canonical
    // r31:30 = dealloc_return(r30) prints plain.
    if (w >> 21) & 0x7f == 0b0110000 {
        if rd & 1 != 0 {
            return None;
        }
        let pu = (w >> 8) & 3;
        let body = |completer: &str| -> String {
            if rd == 30 && rs == 30 {
                format!("dealloc_return{completer}")
            } else {
                format!("{} = dealloc_return({}){completer}", pair(rd), reg(rs))
            }
        };
        let pred = |sense_neg: bool, new: bool, completer: &str| -> String {
            format!(
                "if ({}{}{}) {}",
                if sense_neg { "!" } else { "" },
                reg_p(pu),
                if new { ".new" } else { "" },
                body(completer)
            )
        };
        let text = match (w >> 10) & 0xf {
            0b0000 => body(""),
            0b0100 => pred(false, false, ""),
            0b1100 => pred(true, false, ""),
            0b0110 => pred(false, true, ":t"),
            0b1110 => pred(true, true, ":t"),
            0b0010 => pred(false, true, ":nt"),
            0b1010 => pred(true, true, ":nt"),
            _ => return None,
        };
        return Some(Slot::flow(text, InstrKind::Ret, None));
    }
    // L2_load*_io: bit27=0, Type(24-21), Rs(20-16), s11 =
    // bits26-25,13-8,7-5 scaled by the access size, Rd(4-0).
    if (w >> 27) & 1 == 0 {
        let (name, scale) = load_type((w >> 21) & 0xf)?;
        let raw = ((w >> 25) & 3) << 9 | ((w >> 8) & 0x3f) << 3 | ((w >> 5) & 7);
        let base_off = sext(raw, 11) << scale;
        let off = match ext {
            Some(e) => extend_signed(e, base_off),
            None => base_off,
        };
        let text = if name == "memd" {
            if rd & 1 != 0 {
                return None;
            }
            format!("{} = memd({}+#{})", pair(rd), reg(rs), fmt_imm(off))
        } else {
            format!("{} = {}({}+#{})", reg(rd), name, reg(rs), fmt_imm(off))
        };
        return Some(Slot::new(text));
    }
    None
}

fn reg_p(n: u32) -> String {
    format!("p{}", n & 3)
}

// ------------------------------------------------------------------ ST

/// Store type (bits 24-21) -> (mnemonic, scale, upper-half source).
fn store_type(typ: u32) -> Option<(&'static str, u32, bool)> {
    Some(match typ {
        0b1000 => ("memb", 0, false),
        0b1010 => ("memh", 1, false),
        0b1011 => ("memh", 1, true),
        0b1100 => ("memw", 2, false),
        0b1110 => ("memd", 3, false),
        _ => return None,
    })
}

fn decode_st(w: u32, ext: Option<u32>) -> Option<Slot> {
    // S2_allocframe / _rb: bits27-21 = 0000100, bits13-11 =
    // 000 (plain) or 100 (rb), Rx(20-16), u11 = bits10-8,7-0
    // scaled by 8. Canonical Rx=r29 prints plain (LLVM remap).
    if (w >> 21) & 0x7f == 0b0000100 {
        let rx = (w >> 16) & 0x1f;
        let raw = ((w >> 8) & 7) << 8 | (w & 0xff);
        let name = match (w >> 11) & 7 {
            0b000 => "allocframe",
            0b100 => "allocframe_rb",
            _ => return None,
        };
        let base = (raw as i64) << 3;
        let off = match (ext, name) {
            (Some(e), "allocframe") => fmt_imm(extend_unsigned(e, base)),
            _ => fmt_imm(base),
        };
        let text = if rx == 29 {
            format!("{name}(#{off})")
        } else {
            format!("{name}({}, #{off})", reg(rx))
        };
        return Some(Slot::new(text));
    }
    // S2_store*_io: bit27=0, Type(24-21), Rs(20-16), s11 =
    // bits26-25,13,7-0 scaled, Rt(12-8).
    if (w >> 27) & 1 == 0 {
        let (name, scale, upper) = store_type((w >> 21) & 0xf)?;
        let rs = (w >> 16) & 0x1f;
        let rt = (w >> 8) & 0x1f;
        let raw = ((w >> 25) & 3) << 9 | ((w >> 13) & 1) << 8 | (w & 0xff);
        let base_off = sext(raw, 11) << scale;
        let off = match ext {
            Some(e) => extend_signed(e, base_off),
            None => base_off,
        };
        let src = if name == "memd" {
            if rt & 1 != 0 {
                return None;
            }
            pair(rt)
        } else if upper {
            format!("{}.H", reg(rt))
        } else {
            reg(rt)
        };
        return Some(Slot::new(format!(
            "{}({}+#{}) = {}",
            name,
            reg(rs),
            fmt_imm(off),
            src
        )));
    }
    None
}

// ------------------------------------------------------------------- J

fn imm22(w: u32) -> i64 {
    // J2_jump/J2_call: bit24,23-16,13-8,7-1, scaled by 4.
    let raw = ((w >> 24) & 1) << 21
        | ((w >> 16) & 0xff) << 13
        | ((w >> 8) & 0x3f) << 7
        | ((w >> 1) & 0x7f);
    sext(raw, 22) << 2
}

fn imm15(w: u32) -> i64 {
    // Conditional jump/call: bits23-22,20-16,13,7-1, scaled by 4.
    let raw =
        ((w >> 22) & 3) << 13 | ((w >> 16) & 0x1f) << 8 | ((w >> 13) & 1) << 7 | ((w >> 1) & 0x7f);
    sext(raw, 15) << 2
}

fn decode_j(w: u32, addr: u64, ext: Option<u32>) -> Option<Slot> {
    // ICLASS_J (0101). top = bits27-24, mid = bits23-21.
    let top = (w >> 24) & 0xf;
    let mid = (w >> 21) & 7;
    let rs = (w >> 16) & 0x1f;
    let pu = (w >> 8) & 3;
    // Unconditional immediate: bits27-25 = 100 jump, 101 call.
    if top >> 1 == 0b100 || top >> 1 == 0b101 {
        let call = top >> 1 == 0b101;
        if call && w & 1 != 0 {
            return None;
        }
        let base_off = imm22(w);
        let off = match ext {
            Some(e) => extend_signed(e, base_off),
            None => base_off,
        };
        let target = addr.wrapping_add(off as u64);
        let name = if call { "call" } else { "jump" };
        let kind = if call {
            InstrKind::Call
        } else {
            InstrKind::Jump
        };
        return Some(Slot::flow(
            format!("{name} 0x{target:X}"),
            kind,
            Some(target),
        ));
    }
    // jumpr / jumprh: top 0010, mid 100/110.
    if top == 0b0010 && mid == 0b100 {
        return Some(Slot::flow(
            format!("jumpr {}", reg(rs)),
            InstrKind::Jump,
            None,
        ));
    }
    if top == 0b0010 && mid == 0b110 {
        return Some(Slot::flow(
            format!("jumprh {}", reg(rs)),
            InstrKind::Jump,
            None,
        ));
    }
    // callr / callrh: top 0000, mid 101/110.
    if top == 0b0000 && mid == 0b101 {
        return Some(Slot::flow(
            format!("callr {}", reg(rs)),
            InstrKind::Call,
            None,
        ));
    }
    if top == 0b0000 && mid == 0b110 {
        return Some(Slot::flow(
            format!("callrh {}", reg(rs)),
            InstrKind::Call,
            None,
        ));
    }
    // Conditional jumpr: top 0011, mid 010 (t) / 011 (f);
    // PT = bit12 (:t when set, else :nt), DN = bit11 (.new).
    if top == 0b0011 && (mid == 0b010 || mid == 0b011) {
        let pred = format!(
            "{}{}{}",
            if mid == 0b011 { "!" } else { "" },
            reg_p(pu),
            if (w >> 11) & 1 == 1 { ".new" } else { "" }
        );
        let suf = if (w >> 12) & 1 == 1 { ":t" } else { ":nt" };
        return Some(Slot::flow(
            format!("if ({pred}) jumpr{suf} {}", reg(rs)),
            InstrKind::CondJump,
            None,
        ));
    }
    // Conditional callr: top 0001, mid 000 (t) / 001 (f).
    if top == 0b0001 && (mid == 0b000 || mid == 0b001) {
        let pred = format!("{}{}", if mid == 1 { "!" } else { "" }, reg_p(pu));
        return Some(Slot::flow(
            format!("if ({pred}) callr {}", reg(rs)),
            InstrKind::Call,
            None,
        ));
    }
    // Conditional immediate jump: top 1100. Sense = bit21,
    // PT = bit12 (:t/:nt), DN = bit11 (.new), Pu = bits9-8.
    if top == 0b1100 {
        let target = addr.wrapping_add(imm15(w) as u64);
        let pred = format!(
            "{}{}{}",
            if (w >> 21) & 1 == 1 { "!" } else { "" },
            reg_p(pu),
            if (w >> 11) & 1 == 1 { ".new" } else { "" }
        );
        let suf = if (w >> 12) & 1 == 1 { ":t" } else { ":nt" };
        return Some(Slot::flow(
            format!("if ({pred}) jump{suf} 0x{target:X}"),
            InstrKind::CondJump,
            Some(target),
        ));
    }
    // Conditional immediate call: top 1101, bit11 fixed 0.
    if top == 0b1101 && (w >> 11) & 1 == 0 {
        let base_off = imm15(w);
        let off = match ext {
            Some(e) => extend_signed(e, base_off),
            None => base_off,
        };
        let target = addr.wrapping_add(off as u64);
        let pred = format!("{}{}", if (w >> 21) & 1 == 1 { "!" } else { "" }, reg_p(pu));
        return Some(Slot::flow(
            format!("if ({pred}) call 0x{target:X}"),
            InstrKind::Call,
            Some(target),
        ));
    }
    None
}

// -------------------------------------------------------------- duplex

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubClass {
    A,
    L1,
    L2,
    S1,
    S2,
}

/// (slot0 class, slot1 class) by duplex ICLASS (bits31-29,bit13):
/// 0:L1/L1 1:L2/L1 2:L2/L2 3:A/A 4:L1/A 5:L2/A 6:S1/A 7:S2/A
/// 8:S1/L1 9:S1/L2 10:S1/S1 11:S2/S1 12:S2/L1 13:S2/L2 14:S2/S2.
const DUPLEX_CLASSES: [(SubClass, SubClass); 15] = [
    (SubClass::L1, SubClass::L1),
    (SubClass::L2, SubClass::L1),
    (SubClass::L2, SubClass::L2),
    (SubClass::A, SubClass::A),
    (SubClass::L1, SubClass::A),
    (SubClass::L2, SubClass::A),
    (SubClass::S1, SubClass::A),
    (SubClass::S2, SubClass::A),
    (SubClass::S1, SubClass::L1),
    (SubClass::S1, SubClass::L2),
    (SubClass::S1, SubClass::S1),
    (SubClass::S2, SubClass::S1),
    (SubClass::S2, SubClass::L1),
    (SubClass::S2, SubClass::L2),
    (SubClass::S2, SubClass::S2),
];

fn duplex_slots(w: u32, ext: Option<u32>) -> Vec<Slot> {
    let class4 = ((w >> 29) & 7) << 1 | ((w >> 13) & 1);
    if class4 == 0xf {
        return vec![Slot::inst32(w)];
    }
    let (low_class, high_class) = DUPLEX_CLASSES[class4 as usize];
    let low = w & 0x1fff;
    let high = (w >> 16) & 0x1fff;
    // Extension applies only to the slot-1 (high) sub-instruction.
    vec![
        decode_sub(low_class, low, None),
        decode_sub(high_class, high, ext),
    ]
}

fn decode_sub(cls: SubClass, v: u32, ext: Option<u32>) -> Slot {
    match cls {
        SubClass::A => decode_sub_a(v, ext).unwrap_or_else(|| Slot::inst13(v)),
        SubClass::L1 => {
            // 0iiiissssdddd memw u4:2 / 1... memub u4:0.
            let imm = ((v >> 8) & 0xf) as i64;
            let rs = subreg((v >> 4) & 0xf);
            let rd = subreg(v & 0xf);
            if (v >> 12) & 1 == 0 {
                Slot::new(format!("{rd} = memw({rs}+#{})", fmt_imm(imm << 2)))
            } else {
                Slot::new(format!("{rd} = memub({rs}+#{})", fmt_imm(imm)))
            }
        }
        SubClass::L2 => decode_sub_l2(v).unwrap_or_else(|| Slot::inst13(v)),
        SubClass::S1 => {
            // 0iiiisssstttt memw u4:2 / 1... memb u4:0.
            let imm = ((v >> 8) & 0xf) as i64;
            let rs = subreg((v >> 4) & 0xf);
            let rt = subreg(v & 0xf);
            if (v >> 12) & 1 == 0 {
                Slot::new(format!("memw({rs}+#{}) = {rt}", fmt_imm(imm << 2)))
            } else {
                Slot::new(format!("memb({rs}+#{}) = {rt}", fmt_imm(imm)))
            }
        }
        SubClass::S2 => decode_sub_s2(v).unwrap_or_else(|| Slot::inst13(v)),
    }
}

fn decode_sub_a(v: u32, ext: Option<u32>) -> Option<Slot> {
    let rd = subreg(v & 0xf);
    // 00iiiiiiixxxx: Rx = add(Rx, #s7).
    if (v >> 11) & 3 == 0 {
        let base = sext((v >> 4) & 0x7f, 7);
        let imm = match ext {
            Some(e) => extend_signed(e, base),
            None => base,
        };
        return Some(Slot::new(format!("{rd} = add({rd}, #{})", fmt_imm(imm))));
    }
    // 010iiiiiidddd: Rd = #u6. 011iiiiiidddd: Rd = add(r29, #u6:2).
    if (v >> 10) & 7 == 0b010 {
        let base = ((v >> 4) & 0x3f) as i64;
        let imm = match ext {
            Some(e) => extend_unsigned(e, base),
            None => base,
        };
        return Some(Slot::new(format!("{rd} = #{}", fmt_imm(imm))));
    }
    if (v >> 10) & 7 == 0b011 {
        let imm = ((v >> 4) & 0x3f) << 2;
        return Some(Slot::new(format!(
            "{rd} = add(r29, #{})",
            fmt_imm(imm as i64)
        )));
    }
    // 100xxssssdddd / 101xxssssdddd register forms.
    let top5 = (v >> 8) & 0x1f;
    let rs = subreg((v >> 4) & 0xf);
    match top5 {
        0b10000 => return Some(Slot::new(format!("{rd} = {rs}"))),
        0b10001 => return Some(Slot::new(format!("{rd} = add({rs}, #1)"))),
        0b10010 => return Some(Slot::new(format!("{rd} = and({rs}, #1)"))),
        0b10011 => return Some(Slot::new(format!("{rd} = add({rs}, #-1)"))),
        0b10100 => return Some(Slot::new(format!("{rd} = sxth({rs})"))),
        0b10101 => return Some(Slot::new(format!("{rd} = sxtb({rs})"))),
        0b10110 => return Some(Slot::new(format!("{rd} = zxth({rs})"))),
        0b10111 => return Some(Slot::new(format!("{rd} = zxtb({rs})"))),
        0b11000 => return Some(Slot::new(format!("{rd} = add({rd}, {rs})"))),
        0b11001 => {
            let imm = v & 3;
            return Some(Slot::new(format!(
                "p0 = cmp.eq({rs}, #{})",
                fmt_imm(imm as i64)
            )));
        }
        _ => {}
    }
    // 1101--x--dddd: setin1 (x=0) / conditional clear (x=1,
    // bits5-4: 00 t.new, 01 f.new, 10 t, 11 f).
    if (v >> 9) & 0xf == 0b1101 {
        if (v >> 6) & 1 == 0 {
            return Some(Slot::new(format!("{rd} = #-1")));
        }
        let cond = match (v >> 4) & 3 {
            0b00 => "if (p0.new)",
            0b01 => "if (!p0.new)",
            0b10 => "if (p0)",
            _ => "if (!p0)",
        };
        return Some(Slot::new(format!("{cond} {rd} = #0")));
    }
    // 111-x-iiVVddd combine(#V,#u2) / 111-1ssssxddd combine reg.
    if (v >> 10) & 7 == 0b111 {
        let rdd = subpair(v & 7);
        if (v >> 8) & 1 == 0 {
            let hi = (v >> 4) & 3;
            let lo = (v >> 6) & 3;
            return Some(Slot::new(format!(
                "{rdd} = combine(#{hi}, #{})",
                fmt_imm(lo as i64)
            )));
        }
        let text = if (v >> 3) & 1 == 0 {
            format!("{rdd} = combine(#0, {rs})")
        } else {
            format!("{rdd} = combine({rs}, #0)")
        };
        return Some(Slot::new(text));
    }
    None
}

fn decode_sub_l2(v: u32) -> Option<Slot> {
    let rd = subreg(v & 0xf);
    let rs = subreg((v >> 4) & 0xf);
    // 00iiissssdddd memh u3:1 / 01... memuh / 10... memb u3:0.
    match (v >> 11) & 3 {
        0b00 => {
            let off = fmt_imm((((v >> 8) & 7) << 1) as i64);
            return Some(Slot::new(format!("{rd} = memh({rs}+#{off})")));
        }
        0b01 => {
            let off = fmt_imm((((v >> 8) & 7) << 1) as i64);
            return Some(Slot::new(format!("{rd} = memuh({rs}+#{off})")));
        }
        0b10 => {
            let off = fmt_imm(((v >> 8) & 7) as i64);
            return Some(Slot::new(format!("{rd} = memb({rs}+#{off})")));
        }
        _ => {}
    }
    // 1110iiiiiidddd: Rd = memw(r29 + #u5:2).
    if (v >> 9) & 0xf == 0b1110 {
        let off = fmt_imm((((v >> 4) & 0x1f) << 2) as i64);
        return Some(Slot::new(format!("{rd} = memw(r29+#{off})")));
    }
    // 11110iiiiiddd: Rdd = memd(r29 + #u5:3).
    if (v >> 8) & 0x1f == 0b11110 {
        let off = fmt_imm((((v >> 3) & 0x1f) << 3) as i64);
        return Some(Slot::new(format!("{} = memd(r29+#{off})", subpair(v & 7))));
    }
    let top7 = (v >> 6) & 0x7f;
    // 1111100---0--: deallocframe.
    if top7 == 0b1111100 && (v >> 2) & 1 == 0 {
        return Some(Slot::new("deallocframe".to_string()));
    }
    // 1111101---xxx: dealloc_return variants by bits2-0.
    if top7 == 0b1111101 {
        let text = match v & 7 {
            0..=3 => "dealloc_return".to_string(),
            4 => "if (p0) dealloc_return".to_string(),
            5 => "if (!p0) dealloc_return".to_string(),
            6 => "if (p0.new) dealloc_return:nt".to_string(),
            _ => "if (!p0.new) dealloc_return:nt".to_string(),
        };
        return Some(Slot::flow(text, InstrKind::Ret, None));
    }
    // 1111111---xxx: jumpr r31 variants by bits2-0.
    if top7 == 0b1111111 {
        let (text, kind) = match v & 7 {
            0..=3 => ("jumpr r31".to_string(), InstrKind::Jump),
            4 => ("if (p0) jumpr r31".to_string(), InstrKind::CondJump),
            5 => ("if (!p0) jumpr r31".to_string(), InstrKind::CondJump),
            6 => ("if (p0.new) jumpr:nt r31".to_string(), InstrKind::CondJump),
            _ => ("if (!p0.new) jumpr:nt r31".to_string(), InstrKind::CondJump),
        };
        return Some(Slot::flow(text, kind, None));
    }
    None
}

fn decode_sub_s2(v: u32) -> Option<Slot> {
    let rs = subreg((v >> 4) & 0xf);
    let rt = subreg(v & 0xf);
    // 00iiisssstttt: memh(Rs + #u3:1) = Rt.
    if (v >> 11) & 3 == 0 {
        let off = fmt_imm((((v >> 8) & 7) << 1) as i64);
        return Some(Slot::new(format!("memh({rs}+#{off}) = {rt}")));
    }
    // 0100iiiiiitttt: memw(r29 + #u5:2) = Rt.
    if (v >> 9) & 0xf == 0b0100 {
        let off = fmt_imm((((v >> 4) & 0x1f) << 2) as i64);
        return Some(Slot::new(format!("memw(r29+#{off}) = {rt}")));
    }
    // 0101iiiiiittt: memd(r29 + #s6:3) = Rtt.
    if (v >> 9) & 0xf == 0b0101 {
        let off = sext((v >> 3) & 0x3f, 6) << 3;
        return Some(Slot::new(format!(
            "memd(r29+#{}) = {}",
            fmt_imm(off),
            subpair(v & 7)
        )));
    }
    // 100xxssssiiii: memw/memb(Rs + #u4:scale) = #0/#1.
    match (v >> 8) & 0x1f {
        0b10000 | 0b10001 => {
            let val = (v >> 8) & 1;
            let off = fmt_imm(((v & 0xf) << 2) as i64);
            return Some(Slot::new(format!("memw({rs}+#{off}) = #{val}")));
        }
        0b10010 | 0b10011 => {
            let val = (v >> 8) & 1;
            let off = fmt_imm((v & 0xf) as i64);
            return Some(Slot::new(format!("memb({rs}+#{off}) = #{val}")));
        }
        _ => {}
    }
    // 1110iiiii---- allocframe(#u5:3) / 1111... allocframe_rb.
    match (v >> 9) & 0xf {
        0b1110 | 0b1111 => {
            let name = if (v >> 9) & 0xf == 0b1110 {
                "allocframe"
            } else {
                "allocframe_rb"
            };
            let off = fmt_imm((((v >> 4) & 0x1f) << 3) as i64);
            return Some(Slot::new(format!("{name}(#{off})")));
        }
        _ => {}
    }
    None
}

// ------------------------------------------------------------ dispatch

fn decode_word(w: u32, addr: u64, ext: Option<u32>) -> Slot {
    let decoded = match iclass(w) {
        0b0000 => {
            // A4_ext: u26 = bits27-16,13-8,7-0.
            let raw = immext_raw(w);
            Some(Slot::new(format!("immext(#0x{raw:X})")))
        }
        0b0101 => decode_j(w, addr, ext),
        0b0111 => decode_alu2op(w, ext),
        0b1001 => decode_ld(w, ext),
        0b1010 => decode_st(w, ext),
        0b1011 => decode_addi(w, ext),
        0b1111 => decode_alu3op(w),
        _ => None,
    };
    decoded.unwrap_or_else(|| Slot::inst32(w))
}

/// Split a slot's native Hexagon text into (mnemonic, operands):
/// `r1 = add(r2, r3)` -> (`add`, `r1, r2, r3`),
/// `memw(r29+#-4) = r31` -> (`memw`, `r29+#-4, r31`),
/// `r17 = r21` / `r1 = #5` -> (`mov`, ...), a leading
/// `if (pred)` is kept at the front of the operands.
fn split_slot(text: &str) -> (String, String) {
    if let Some(rest) = text.strip_prefix("if (") {
        if let Some(close) = rest.find(") ") {
            let pred = format!("if ({})", &rest[..close]);
            let (mn, ops) = split_slot(&rest[close + 2..]);
            let ops = if ops.is_empty() {
                pred
            } else {
                format!("{pred} {ops}")
            };
            return (mn, ops);
        }
    }
    if let Some((lhs, rhs)) = text.split_once(" = ") {
        // Store form: the left side is the memory operand.
        if let Some(lp) = lhs.find('(') {
            let inside = lhs[lp + 1..lhs.len().saturating_sub(1)].trim_end_matches(')');
            return (lhs[..lp].to_string(), format!("{inside}, {rhs}"));
        }
        if rhs.starts_with('#') || !rhs.contains(['(', ' ']) {
            return ("mov".to_string(), format!("{lhs}, {rhs}"));
        }
        if let Some(lp) = rhs.find('(') {
            let after = &rhs[lp + 1..];
            let (inside, suffix) = match after.find(')') {
                Some(cp) => (&after[..cp], &after[cp + 1..]),
                None => (after, ""),
            };
            return (
                format!("{}{suffix}", &rhs[..lp]),
                format!("{lhs}, {inside}"),
            );
        }
        return ("mov".to_string(), format!("{lhs}, {rhs}"));
    }
    if let Some(lp) = text.find('(') {
        let after = &text[lp + 1..];
        let (inside, suffix) = match after.find(')') {
            Some(cp) => (&after[..cp], &after[cp + 1..]),
            None => (after, ""),
        };
        return (text[..lp].to_string(), format!("{inside}{suffix}"));
    }
    match text.split_once(' ') {
        Some((head, rest)) => (head.to_string(), rest.to_string()),
        None => (text.to_string(), String::new()),
    }
}

pub fn sweep(bytes: &[u8], base: u64, little_endian: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    // Index of the current word within its packet (for the
    // endloop annotations) and the packet base address (the PC
    // jump/call immediates are relative to).
    let mut pkt_idx = 0usize;
    let mut packet_addr = base;
    // Pending constant extender from the previous word, consumed
    // by the next word and cleared at packet end.
    let mut pending_extender: Option<u32> = None;
    while off + 4 <= bytes.len() {
        let chunk = &bytes[off..off + 4];
        let w = if little_endian {
            u32::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u32::from_be_bytes(chunk.try_into().unwrap())
        };
        let addr = base.wrapping_add(off as u64);
        if pkt_idx == 0 {
            packet_addr = addr;
        }
        let pp = parse_bits(w);
        let duplex_class = ((w >> 29) & 7) << 1 | ((w >> 13) & 1);
        let is_duplex_word = pp == 0;
        let is_duplex = is_duplex_word && duplex_class != 0xf;
        let packet_end = pp == 3 || is_duplex_word;
        let is_extender = !is_duplex_word && iclass(w) == 0b0000;
        let ext = if is_extender {
            None
        } else {
            pending_extender.take()
        };
        let (mnemonic, mut operands, kind, target) = if is_duplex {
            let slots = duplex_slots(w, ext);
            let text = slots
                .iter()
                .map(|s| s.text.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            let mut kind = InstrKind::Normal;
            let mut target = None;
            for s in &slots {
                if matches!(
                    s.kind,
                    InstrKind::Call | InstrKind::Jump | InstrKind::CondJump | InstrKind::Ret
                ) {
                    kind = s.kind;
                    target = s.target;
                    break;
                }
            }
            if kind == InstrKind::Normal && slots.iter().all(|s| s.kind == InstrKind::Nop) {
                kind = InstrKind::Nop;
            }
            ("duplex".to_string(), text, kind, target)
        } else if pp == 0 {
            // Reserved duplex class 0xF: a plain .inst word.
            (
                ".inst".to_string(),
                format!("0x{w:08X}"),
                InstrKind::Normal,
                None,
            )
        } else {
            let slot = decode_word(w, packet_addr, ext);
            let (mn, ops) = split_slot(&slot.text);
            (mn, ops, slot.kind, slot.target)
        };
        let mut ann: Vec<&str> = Vec::new();
        if pp == 2 {
            match pkt_idx {
                0 => ann.push("endloop0"),
                1 => ann.push("endloop1"),
                _ => {}
            }
        }
        if packet_end {
            ann.push("packet_end");
        }
        if !ann.is_empty() {
            let a = ann.join("; ");
            operands = if operands.is_empty() {
                a
            } else {
                format!("{operands}; {a}")
            };
        }
        let mut ins = Instruction::new(addr, chunk.to_vec(), &mnemonic, &operands);
        ins.kind = kind;
        ins.target = target;
        out.push(ins);
        if packet_end {
            pending_extender = None;
        } else if is_extender {
            pending_extender = Some(immext_raw(w));
        }
        off += 4;
        if packet_end || pkt_idx == 3 {
            pkt_idx = 0;
        } else {
            pkt_idx += 1;
        }
    }
    if off < bytes.len() {
        let hex: String = bytes[off..]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        out.push(Instruction::new(
            base.wrapping_add(off as u64),
            bytes[off..].to_vec(),
            ".inst",
            &hex,
        ));
    }
    out
}

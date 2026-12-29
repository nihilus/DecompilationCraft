//! Subset Tilera TILE-Gx decoder: 64-bit bundles, little-endian
//! by default (`le=false` reads big-endian bundle words). The
//! TILEPro subset decoder (`sweep_tilepro`, below) shares the
//! bundle/`Instruction` conventions.
//!
//! Sources, checked before writing: GNU binutils
//! `opcodes/tilegx-opc.c` (per-pipe `fixed_bit_masks` /
//! `fixed_bit_values` for every mnemonic, the bundle decoder FSMs,
//! and `parse_insn_tilegx`), `include/opcode/tilegx.h` (field
//! getters `get_Dest_*` / `get_SrcA_*` / `get_SrcB_*` /
//! `get_Imm8_*` / `get_BrOff_X1` / `get_JumpOff_X1`, pipeline enum
//! X0/X1/Y0/Y1/Y2, bundle mode mask bits 63-62) and
//! `opcodes/tilegx-dis.c`. The `OPS` table below is generated
//! verbatim from the `fixed_bit_masks`/`fixed_bit_values` arrays
//! of the listed mnemonics in tilegx-opc.c; operand field
//! positions are the tilegx.h getters. Register names are
//! binutils': r0-r52, tp, sp, lr, sn, idn0, idn1, udn0-udn3, zero.
//!
//! Bundle format: bits 63-62 are the bundle mode. Mode 0 is an X
//! bundle (X0 in bits 31-0, X1 in bits 63-31); any nonzero mode is
//! a Y bundle (Y0 bits 31-0, Y1 bits 63-31, Y2 spread over bits
//! 20-25 / 26 / 51-57 with its opcode partly in the mode bits, as
//! the Y2 masks in the table show). Following this tree's IA-64
//! decoder, one `Instruction` is emitted per bundle: `addr` is the
//! bundle address, `bytes` the 8 bundle bytes, and `mnemonic`
//! holds the slot texts joined by `" ; "` (`operands` empty), with
//! kind/target from the first control-flow slot, else `Nop` when
//! every slot is a nop/fnop. Slots outside the subset print as
//! `.inst` with the 32-bit half (X0/X1/Y0/Y1) or the whole bundle
//! (Y2) in hex.
//!
//! Subset (specials are tried before the generic ALU forms, so
//! `move` beats an `or` with SrcB=zero and `movei`/`moveli` beat
//! `addi`/`addli` with SrcA=zero, matching the binutils FSMs):
//! RRR ALU/shift/compare/cmove/multiply low forms (`add sub and or
//! xor nor addx subx shl shrs shru rotl mulx mul_hs_hs mula_hs_hs
//! cmpeq cmpne cmplts cmpltu cmples cmpleu cmoveqz cmovnez mz
//! mnz`), imm8 forms (`addi andi ori xori addxi cmpeqi cmpltsi
//! cmpltui`, signed imm8), `addli` (signed imm16), `move`, `movei`,
//! `moveli`, unary `clz ctz pcnt revbytes revbits`, loads (`ld ld1s
//! ld1u ld2s ld2u ld4s ld4u`, dest + address register, no offset --
//! TILE-Gx loads take a pure register address), stores (`st st1
//! st2 st4`, operands in binutils order: address register first,
//! value register second, no offset), conditional branches on a
//! register against zero (`beqz bnez bgtz bltz bgez blez blbc blbs`
//! and their `t` forms, signed 17-bit BrOff scaled by 8), `j`/`jal`
//! (signed 27-bit JumpOff scaled by 8), register jumps `jr jrp
//! jalr jalrp`, and nullary `swint0`-`swint3`, `ill`, `bpt`, `mf`,
//! `iret`, `nop`, `fnop`. There is no `halt` or `subi` mnemonic in
//! TILE-Gx binutils (tests below use `ill`/`swint0`/`bpt`).
//! Everything else (SIMD, FP, atomics, SPR moves, prefetch -- note
//! a Y2 `ld*` with dest r63/zero is the prefetch encoding space and
//! is reported as the load here) is `.inst` per slot.
//!
//! TILEPro (`sweep_tilepro`): the sibling 32-bit-datapath
//! Tilera ISA also uses 64-bit bundles
//! (`TILEPRO_BUNDLE_SIZE_IN_BYTES = 8`), but a different
//! encoding. Sources, via the NetBSD src mirror of binutils on
//! GitHub: `include/opcode/tilepro.h` (getters `get_Opcode_X0`
//! bits 28-30, `get_Opcode_X1`/`get_Opcode_Y1` bits 59-62,
//! `get_Opcode_Y0` bits 27-30, `get_Opcode_Y2` bits 56-58,
//! `get_Mode` bit 63, `get_S_*` bits 27/58, `get_BrOff_X1`
//! 17 bits, `get_JOffLong_X1` 29 bits, `get_SrcA_Y2` split
//! bit 26 + bits 50-55), `opcodes/tilepro-opc.c`
//! (`fixed_bit_masks`/`fixed_bit_values` per pipe X0/X1/Y0/
//! Y1/Y2, `parse_insn_tilepro`, `tilepro_operands`) and
//! `opcodes/tilepro-dis.c` (`bfd_getl64`). Unlike TILE-Gx
//! (mode bits 63-62), TILEPro mode is the single bit 63
//! (`TILEPRO_BUNDLE_Y_ENCODING_MASK` and `get_Mode` in
//! tilepro.h; `parse_insn_tilepro` selects X0/X1 when it is
//! clear, Y0/Y1/Y2 when set): one `Instruction` per bundle,
//! slots joined `" ; "` as in `sweep`. The `.sn` main-table
//! variants (S bit set; they write the sn register
//! implicitly) and the separate 16-bit `tilepro_sn_opcodes`
//! (`halt`, `route`, ...), which `parse_insn_tilepro` does
//! not decode as bundle slots, are outside the subset and
//! print as `.inst` segments.
//!
//! TILEPro subset (specials first, as above): `nop`/`fnop`,
//! `move`/`movei`/`moveli`, RRR ALU/shift/compare/move-if
//! (`add sub and or xor nor shl shr sra rl seq sne slt slt_u
//! slte slte_u mz mnz`), imm8 (`addi andi ori xori seqi slti
//! slti_u`, signed imm8), `addli` (signed imm16),
//! shift-by-immediate (`shli shri srai rli`, 5-bit ShAmt),
//! unary RR (`clz ctz pcnt bitx bytex`), loads (`lb lb_u lh
//! lh_u lw`) and stores (`sb sh sw`; X1/Y2 only, stores take
//! the address register first, Y2 fields are `SrcBDest_Y2`
//! bits 20-25 and split `SrcA_Y2`), X1 branches `bz bnz bgz
//! blz bgez blez bbs bbns` and their `t` forms (signed
//! 17-bit BrOff scaled by 8), `j`/`jal` (signed 29-bit
//! JOffLong scaled by 8), register jumps `jr jrp jalr jalrp`,
//! `lnk`, and nullary `swint0`-`swint3`, `ill`, `bpt`, `mf`,
//! `iret`. There is no bundle `halt` in TILEPro binutils
//! (only the 16-bit SN `halt`). Everything else (vector and
//! saturating ops, multiplies, atomics, SPR moves, prefetch,
//! `mm`, `.sn` forms) is `.inst` per slot.

use crate::model::{InstrKind, Instruction, fmt_imm};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cat {
    Null,
    Rr,
    Rrr,
    Rri8,
    Rri16,
    Ri8,
    Ri16,
    Ld,
    St,
    Br,
    Jmp,
    Jr,
}

struct TileOp {
    name: &'static str,
    cat: Cat,
    /// (pipe, fixed_bit_mask, fixed_bit_value); pipes X0=0, X1=1,
    /// Y0=2, Y1=3, Y2=4.
    entries: &'static [(u8, u64, u64)],
}

const OPS: &[TileOp] = &[
    TileOp {
        name: "nop",
        cat: Cat::Null,
        entries: &[
            (0, 0xc00000007ffff000, 0x0000000051485000),
            (1, 0xfffff80000000000, 0x286b080000000000),
            (2, 0x00000000780ff000, 0x00000000300c5000),
            (3, 0x3c07f80000000000, 0x1c06780000000000),
        ],
    },
    TileOp {
        name: "fnop",
        cat: Cat::Null,
        entries: &[
            (0, 0xc00000007ffff000, 0x0000000051483000),
            (1, 0xfffff80000000000, 0x286a300000000000),
            (2, 0x00000000780ff000, 0x00000000300c3000),
            (3, 0x3c07f80000000000, 0x1c06400000000000),
        ],
    },
    TileOp {
        name: "move",
        cat: Cat::Rr,
        entries: &[
            (0, 0xc00000007ffff000, 0x000000005107f000),
            (1, 0xfffff80000000000, 0x283bf80000000000),
            (2, 0x00000000780ff000, 0x00000000500bf000),
            (3, 0x3c07f80000000000, 0x2c05f80000000000),
        ],
    },
    TileOp {
        name: "movei",
        cat: Cat::Ri8,
        entries: &[
            (0, 0xc00000007ff00fc0, 0x0000000040100fc0),
            (1, 0xfff807e000000000, 0x180807e000000000),
            (2, 0x0000000078000fc0, 0x0000000000000fc0),
            (3, 0x3c0007e000000000, 0x040007e000000000),
        ],
    },
    TileOp {
        name: "moveli",
        cat: Cat::Ri16,
        entries: &[
            (0, 0xc000000070000fc0, 0x0000000010000fc0),
            (1, 0xf80007e000000000, 0x000007e000000000),
        ],
    },
    TileOp {
        name: "bpt",
        cat: Cat::Null,
        entries: &[(1, 0xffffffff80000000, 0x286a44ae00000000)],
    },
    TileOp {
        name: "ill",
        cat: Cat::Null,
        entries: &[
            (1, 0xfffff80000000000, 0x286a400000000000),
            (3, 0x3c07f80000000000, 0x1c06480000000000),
        ],
    },
    TileOp {
        name: "swint0",
        cat: Cat::Null,
        entries: &[(1, 0xfffff80000000000, 0x286b100000000000)],
    },
    TileOp {
        name: "swint1",
        cat: Cat::Null,
        entries: &[(1, 0xfffff80000000000, 0x286b180000000000)],
    },
    TileOp {
        name: "swint2",
        cat: Cat::Null,
        entries: &[(1, 0xfffff80000000000, 0x286b200000000000)],
    },
    TileOp {
        name: "swint3",
        cat: Cat::Null,
        entries: &[(1, 0xfffff80000000000, 0x286b280000000000)],
    },
    TileOp {
        name: "mf",
        cat: Cat::Null,
        entries: &[(1, 0xfffff80000000000, 0x286af80000000000)],
    },
    TileOp {
        name: "iret",
        cat: Cat::Null,
        entries: &[(1, 0xfffff80000000000, 0x286a500000000000)],
    },
    TileOp {
        name: "jalr",
        cat: Cat::Jr,
        entries: &[
            (1, 0xfffff80000000000, 0x286a600000000000),
            (3, 0x3c07f80000000000, 0x1c06580000000000),
        ],
    },
    TileOp {
        name: "jalrp",
        cat: Cat::Jr,
        entries: &[
            (1, 0xfffff80000000000, 0x286a580000000000),
            (3, 0x3c07f80000000000, 0x1c06500000000000),
        ],
    },
    TileOp {
        name: "jr",
        cat: Cat::Jr,
        entries: &[
            (1, 0xfffff80000000000, 0x286a700000000000),
            (3, 0x3c07f80000000000, 0x1c06680000000000),
        ],
    },
    TileOp {
        name: "jrp",
        cat: Cat::Jr,
        entries: &[
            (1, 0xfffff80000000000, 0x286a680000000000),
            (3, 0x3c07f80000000000, 0x1c06600000000000),
        ],
    },
    TileOp {
        name: "j",
        cat: Cat::Jmp,
        entries: &[(1, 0xfc00000000000000, 0x2400000000000000)],
    },
    TileOp {
        name: "jal",
        cat: Cat::Jmp,
        entries: &[(1, 0xfc00000000000000, 0x2000000000000000)],
    },
    TileOp {
        name: "beqz",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x1440000000000000)],
    },
    TileOp {
        name: "bnez",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x17c0000000000000)],
    },
    TileOp {
        name: "bgtz",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x1540000000000000)],
    },
    TileOp {
        name: "bltz",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x1740000000000000)],
    },
    TileOp {
        name: "bgez",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x14c0000000000000)],
    },
    TileOp {
        name: "blez",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x16c0000000000000)],
    },
    TileOp {
        name: "blbc",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x15c0000000000000)],
    },
    TileOp {
        name: "blbs",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x1640000000000000)],
    },
    TileOp {
        name: "beqzt",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x1400000000000000)],
    },
    TileOp {
        name: "bnezt",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x1780000000000000)],
    },
    TileOp {
        name: "bgezt",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x1480000000000000)],
    },
    TileOp {
        name: "bgtzt",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x1500000000000000)],
    },
    TileOp {
        name: "blbct",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x1580000000000000)],
    },
    TileOp {
        name: "blbst",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x1600000000000000)],
    },
    TileOp {
        name: "blezt",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x1680000000000000)],
    },
    TileOp {
        name: "bltzt",
        cat: Cat::Br,
        entries: &[(1, 0xffc0000000000000, 0x1700000000000000)],
    },
    TileOp {
        name: "ld",
        cat: Cat::Ld,
        entries: &[
            (1, 0xfffff80000000000, 0x286ae80000000000),
            (4, 0xc200000004000000, 0x8200000004000000),
        ],
    },
    TileOp {
        name: "ld1s",
        cat: Cat::Ld,
        entries: &[
            (1, 0xfffff80000000000, 0x286a780000000000),
            (4, 0xc200000004000000, 0x4000000000000000),
        ],
    },
    TileOp {
        name: "ld1u",
        cat: Cat::Ld,
        entries: &[
            (1, 0xfffff80000000000, 0x286a800000000000),
            (4, 0xc200000004000000, 0x4000000004000000),
        ],
    },
    TileOp {
        name: "ld2s",
        cat: Cat::Ld,
        entries: &[
            (1, 0xfffff80000000000, 0x286a880000000000),
            (4, 0xc200000004000000, 0x4200000000000000),
        ],
    },
    TileOp {
        name: "ld2u",
        cat: Cat::Ld,
        entries: &[
            (1, 0xfffff80000000000, 0x286a900000000000),
            (4, 0xc200000004000000, 0x4200000004000000),
        ],
    },
    TileOp {
        name: "ld4s",
        cat: Cat::Ld,
        entries: &[
            (1, 0xfffff80000000000, 0x286a980000000000),
            (4, 0xc200000004000000, 0x8000000004000000),
        ],
    },
    TileOp {
        name: "ld4u",
        cat: Cat::Ld,
        entries: &[
            (1, 0xfffff80000000000, 0x286aa00000000000),
            (4, 0xc200000004000000, 0x8200000000000000),
        ],
    },
    TileOp {
        name: "st",
        cat: Cat::St,
        entries: &[
            (1, 0xfffe000000000000, 0x2862000000000000),
            (4, 0xc200000004000000, 0xc200000004000000),
        ],
    },
    TileOp {
        name: "st1",
        cat: Cat::St,
        entries: &[
            (1, 0xfffe000000000000, 0x2854000000000000),
            (4, 0xc200000004000000, 0xc000000000000000),
        ],
    },
    TileOp {
        name: "st2",
        cat: Cat::St,
        entries: &[
            (1, 0xfffe000000000000, 0x2856000000000000),
            (4, 0xc200000004000000, 0xc000000004000000),
        ],
    },
    TileOp {
        name: "st4",
        cat: Cat::St,
        entries: &[
            (1, 0xfffe000000000000, 0x2858000000000000),
            (4, 0xc200000004000000, 0xc200000000000000),
        ],
    },
    TileOp {
        name: "addli",
        cat: Cat::Rri16,
        entries: &[
            (0, 0xc000000070000000, 0x0000000010000000),
            (1, 0xf800000000000000, 0x0000000000000000),
        ],
    },
    TileOp {
        name: "addi",
        cat: Cat::Rri8,
        entries: &[
            (0, 0xc00000007ff00000, 0x0000000040100000),
            (1, 0xfff8000000000000, 0x1808000000000000),
            (2, 0x0000000078000000, 0x0000000000000000),
            (3, 0x3c00000000000000, 0x0400000000000000),
        ],
    },
    TileOp {
        name: "andi",
        cat: Cat::Rri8,
        entries: &[
            (0, 0xc00000007ff00000, 0x0000000040300000),
            (1, 0xfff8000000000000, 0x1818000000000000),
            (2, 0x0000000078000000, 0x0000000010000000),
            (3, 0x3c00000000000000, 0x0c00000000000000),
        ],
    },
    TileOp {
        name: "ori",
        cat: Cat::Rri8,
        entries: &[
            (0, 0xc00000007ff00000, 0x0000000040700000),
            (1, 0xfff8000000000000, 0x18c0000000000000),
        ],
    },
    TileOp {
        name: "xori",
        cat: Cat::Rri8,
        entries: &[
            (0, 0xc00000007ff00000, 0x0000000041400000),
            (1, 0xfff8000000000000, 0x1968000000000000),
        ],
    },
    TileOp {
        name: "addxi",
        cat: Cat::Rri8,
        entries: &[
            (0, 0xc00000007ff00000, 0x0000000040200000),
            (1, 0xfff8000000000000, 0x1810000000000000),
            (2, 0x0000000078000000, 0x0000000008000000),
            (3, 0x3c00000000000000, 0x0800000000000000),
        ],
    },
    TileOp {
        name: "cmpeqi",
        cat: Cat::Rri8,
        entries: &[
            (0, 0xc00000007ff00000, 0x0000000040400000),
            (1, 0xfff8000000000000, 0x1820000000000000),
            (2, 0x0000000078000000, 0x0000000018000000),
            (3, 0x3c00000000000000, 0x1000000000000000),
        ],
    },
    TileOp {
        name: "cmpltsi",
        cat: Cat::Rri8,
        entries: &[
            (0, 0xc00000007ff00000, 0x0000000040500000),
            (1, 0xfff8000000000000, 0x1828000000000000),
            (2, 0x0000000078000000, 0x0000000020000000),
            (3, 0x3c00000000000000, 0x1400000000000000),
        ],
    },
    TileOp {
        name: "cmpltui",
        cat: Cat::Rri8,
        entries: &[
            (0, 0xc00000007ff00000, 0x0000000040600000),
            (1, 0xfff8000000000000, 0x1830000000000000),
        ],
    },
    TileOp {
        name: "add",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x00000000500c0000),
            (1, 0xfffe000000000000, 0x2806000000000000),
            (2, 0x00000000780c0000, 0x0000000028040000),
            (3, 0x3c06000000000000, 0x1802000000000000),
        ],
    },
    TileOp {
        name: "sub",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000051440000),
            (1, 0xfffe000000000000, 0x2868000000000000),
            (2, 0x00000000780c0000, 0x00000000280c0000),
            (3, 0x3c06000000000000, 0x1806000000000000),
        ],
    },
    TileOp {
        name: "and",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000050100000),
            (1, 0xfffe000000000000, 0x2808000000000000),
            (2, 0x00000000780c0000, 0x0000000050000000),
            (3, 0x3c06000000000000, 0x2c00000000000000),
        ],
    },
    TileOp {
        name: "or",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000051040000),
            (1, 0xfffe000000000000, 0x283a000000000000),
            (2, 0x00000000780c0000, 0x0000000050080000),
            (3, 0x3c06000000000000, 0x2c04000000000000),
        ],
    },
    TileOp {
        name: "xor",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000052800000),
            (1, 0xfffe000000000000, 0x28d6000000000000),
            (2, 0x00000000780c0000, 0x00000000500c0000),
            (3, 0x3c06000000000000, 0x2c06000000000000),
        ],
    },
    TileOp {
        name: "nor",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000051000000),
            (1, 0xfffe000000000000, 0x2838000000000000),
            (2, 0x00000000780c0000, 0x0000000050040000),
            (3, 0x3c06000000000000, 0x2c02000000000000),
        ],
    },
    TileOp {
        name: "addx",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000050080000),
            (1, 0xfffe000000000000, 0x2804000000000000),
            (2, 0x00000000780c0000, 0x0000000028000000),
            (3, 0x3c06000000000000, 0x1800000000000000),
        ],
    },
    TileOp {
        name: "subx",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000051400000),
            (1, 0xfffe000000000000, 0x2866000000000000),
            (2, 0x00000000780c0000, 0x0000000028080000),
            (3, 0x3c06000000000000, 0x1804000000000000),
        ],
    },
    TileOp {
        name: "shl",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000051280000),
            (1, 0xfffe000000000000, 0x284c000000000000),
            (2, 0x00000000780c0000, 0x0000000058040000),
            (3, 0x3c06000000000000, 0x3002000000000000),
        ],
    },
    TileOp {
        name: "shrs",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x00000000512c0000),
            (1, 0xfffe000000000000, 0x284e000000000000),
            (2, 0x00000000780c0000, 0x0000000058080000),
            (3, 0x3c06000000000000, 0x3004000000000000),
        ],
    },
    TileOp {
        name: "shru",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000051340000),
            (1, 0xfffe000000000000, 0x2852000000000000),
            (2, 0x00000000780c0000, 0x00000000580c0000),
            (3, 0x3c06000000000000, 0x3006000000000000),
        ],
    },
    TileOp {
        name: "rotl",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000051080000),
            (1, 0xfffe000000000000, 0x283c000000000000),
            (2, 0x00000000780c0000, 0x0000000058000000),
            (3, 0x3c06000000000000, 0x3000000000000000),
        ],
    },
    TileOp {
        name: "mulx",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000050d00000),
            (2, 0x00000000780c0000, 0x00000000400c0000),
        ],
    },
    TileOp {
        name: "mul_hs_hs",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000050d40000),
            (2, 0x00000000780c0000, 0x0000000068000000),
        ],
    },
    TileOp {
        name: "mula_hs_hs",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000050a80000),
            (2, 0x00000000780c0000, 0x0000000070000000),
        ],
    },
    TileOp {
        name: "cmpeq",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x00000000501c0000),
            (1, 0xfffe000000000000, 0x280a000000000000),
            (2, 0x00000000780c0000, 0x0000000040000000),
            (3, 0x3c06000000000000, 0x2404000000000000),
        ],
    },
    TileOp {
        name: "cmpne",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000050300000),
            (1, 0xfffe000000000000, 0x2818000000000000),
            (2, 0x00000000780c0000, 0x0000000040040000),
            (3, 0x3c06000000000000, 0x2406000000000000),
        ],
    },
    TileOp {
        name: "cmplts",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000050280000),
            (1, 0xfffe000000000000, 0x2814000000000000),
            (2, 0x00000000780c0000, 0x0000000038080000),
            (3, 0x3c06000000000000, 0x2004000000000000),
        ],
    },
    TileOp {
        name: "cmpltu",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x00000000502c0000),
            (1, 0xfffe000000000000, 0x2816000000000000),
            (2, 0x00000000780c0000, 0x00000000380c0000),
            (3, 0x3c06000000000000, 0x2006000000000000),
        ],
    },
    TileOp {
        name: "cmples",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000050200000),
            (1, 0xfffe000000000000, 0x2810000000000000),
            (2, 0x00000000780c0000, 0x0000000038000000),
            (3, 0x3c06000000000000, 0x2000000000000000),
        ],
    },
    TileOp {
        name: "cmpleu",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000050240000),
            (1, 0xfffe000000000000, 0x2812000000000000),
            (2, 0x00000000780c0000, 0x0000000038040000),
            (3, 0x3c06000000000000, 0x2002000000000000),
        ],
    },
    TileOp {
        name: "cmoveqz",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000050140000),
            (2, 0x00000000780c0000, 0x0000000048000000),
        ],
    },
    TileOp {
        name: "cmovnez",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000050180000),
            (2, 0x00000000780c0000, 0x0000000048040000),
        ],
    },
    TileOp {
        name: "mz",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000050fc0000),
            (1, 0xfffe000000000000, 0x2836000000000000),
            (2, 0x00000000780c0000, 0x00000000480c0000),
            (3, 0x3c06000000000000, 0x2806000000000000),
        ],
    },
    TileOp {
        name: "mnz",
        cat: Cat::Rrr,
        entries: &[
            (0, 0xc00000007ffc0000, 0x0000000050a00000),
            (1, 0xfffe000000000000, 0x2834000000000000),
            (2, 0x00000000780c0000, 0x0000000048080000),
            (3, 0x3c06000000000000, 0x2804000000000000),
        ],
    },
    TileOp {
        name: "clz",
        cat: Cat::Rr,
        entries: &[
            (0, 0xc00000007ffff000, 0x0000000051481000),
            (2, 0x00000000780ff000, 0x00000000300c1000),
        ],
    },
    TileOp {
        name: "ctz",
        cat: Cat::Rr,
        entries: &[
            (0, 0xc00000007ffff000, 0x0000000051482000),
            (2, 0x00000000780ff000, 0x00000000300c2000),
        ],
    },
    TileOp {
        name: "pcnt",
        cat: Cat::Rr,
        entries: &[
            (0, 0xc00000007ffff000, 0x0000000051486000),
            (2, 0x00000000780ff000, 0x00000000300c6000),
        ],
    },
    TileOp {
        name: "revbytes",
        cat: Cat::Rr,
        entries: &[
            (0, 0xc00000007ffff000, 0x0000000051488000),
            (2, 0x00000000780ff000, 0x00000000300c8000),
        ],
    },
    TileOp {
        name: "revbits",
        cat: Cat::Rr,
        entries: &[
            (0, 0xc00000007ffff000, 0x0000000051487000),
            (2, 0x00000000780ff000, 0x00000000300c7000),
        ],
    },
];

fn reg(n: u64) -> String {
    match n {
        53 => "tp".to_string(),
        54 => "sp".to_string(),
        55 => "lr".to_string(),
        56 => "sn".to_string(),
        57 => "idn0".to_string(),
        58 => "idn1".to_string(),
        59 => "udn0".to_string(),
        60 => "udn1".to_string(),
        61 => "udn2".to_string(),
        62 => "udn3".to_string(),
        63 => "zero".to_string(),
        _ => format!("r{n}"),
    }
}

fn sext(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// One decoded bundle slot.
struct Slot {
    text: String,
    kind: InstrKind,
    target: Option<u64>,
}

fn decode_slot(pipe: u8, w: u64, addr: u64) -> Slot {
    for op in OPS {
        for &(p, mask, value) in op.entries {
            if p == pipe && w & mask == value {
                return render(op, pipe, w, addr);
            }
        }
    }
    let text = if pipe == 4 {
        format!(".inst 0x{w:016X}")
    } else if pipe == 1 || pipe == 3 {
        format!(".inst 0x{:08X}", (w >> 32) as u32)
    } else {
        format!(".inst 0x{:08X}", w as u32)
    };
    Slot {
        text,
        kind: InstrKind::Normal,
        target: None,
    }
}

fn render(op: &TileOp, pipe: u8, w: u64, addr: u64) -> Slot {
    // Field getters per tilegx.h: low pipes (X0/Y0) fields start at
    // bit 0, high pipes (X1/Y1) at bit 31; Y2 fields are special.
    let (dest, src_a, src_b, imm8, imm16) = if pipe == 1 || pipe == 3 {
        (
            (w >> 31) & 0x3f,
            (w >> 37) & 0x3f,
            (w >> 43) & 0x3f,
            sext((w >> 43) & 0xff, 8),
            sext((w >> 43) & 0xffff, 16),
        )
    } else {
        (
            w & 0x3f,
            (w >> 6) & 0x3f,
            (w >> 12) & 0x3f,
            sext((w >> 12) & 0xff, 8),
            sext((w >> 12) & 0xffff, 16),
        )
    };
    let mut kind = match op.cat {
        Cat::Br => InstrKind::CondJump,
        _ => match op.name {
            "jal" | "jalr" | "jalrp" => InstrKind::Call,
            "j" | "jr" | "jrp" => InstrKind::Jump,
            "iret" => InstrKind::Ret,
            "nop" | "fnop" => InstrKind::Nop,
            _ => InstrKind::Normal,
        },
    };
    let mut target = None;
    let operands = match op.cat {
        Cat::Null => String::new(),
        Cat::Rrr => format!("{}, {}, {}", reg(dest), reg(src_a), reg(src_b)),
        Cat::Rri8 => format!("{}, {}, {}", reg(dest), reg(src_a), fmt_imm(imm8)),
        Cat::Rri16 => format!("{}, {}, {}", reg(dest), reg(src_a), fmt_imm(imm16)),
        Cat::Ri8 => format!("{}, {}", reg(dest), fmt_imm(imm8)),
        Cat::Ri16 => format!("{}, {}", reg(dest), fmt_imm(imm16)),
        Cat::Rr => format!("{}, {}", reg(dest), reg(src_a)),
        Cat::Ld => {
            let (d, a) = if pipe == 4 {
                ((w >> 51) & 0x3f, (w >> 20) & 0x3f)
            } else {
                (dest, src_a)
            };
            format!("{}, {}", reg(d), reg(a))
        }
        Cat::St => {
            let (a, v) = if pipe == 4 {
                ((w >> 20) & 0x3f, (w >> 51) & 0x3f)
            } else {
                (src_a, src_b)
            };
            format!("{}, {}", reg(a), reg(v))
        }
        Cat::Br => {
            // get_BrOff_X1 verbatim; scaled by the 8-byte bundle.
            let broff = (((w >> 31) as u32) & 0x3f) | (((w >> 37) as u32) & 0x0001_ffc0);
            let t = addr.wrapping_add((sext(u64::from(broff), 17) * 8) as u64);
            target = Some(t);
            format!("{}, 0x{t:X}", reg(src_a))
        }
        Cat::Jmp => {
            // get_JumpOff_X1: 27 bits at bits 31-57, scaled by 8.
            let off = (w >> 31) & 0x7ff_ffff;
            let t = addr.wrapping_add((sext(off, 27) * 8) as u64);
            target = Some(t);
            if op.name == "jal" {
                kind = InstrKind::Call;
            }
            format!("0x{t:X}")
        }
        Cat::Jr => reg(src_a),
    };
    let text = if operands.is_empty() {
        op.name.to_string()
    } else {
        format!("{} {}", op.name, operands)
    };
    Slot { text, kind, target }
}

pub fn sweep(bytes: &[u8], base: u64, little_endian: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= bytes.len() {
        let chunk = &bytes[off..off + 8];
        let addr = base.wrapping_add(off as u64);
        let w = if little_endian {
            u64::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u64::from_be_bytes(chunk.try_into().unwrap())
        };
        let pipes: [u8; 3] = if w >> 62 & 3 == 0 {
            [0, 1, 0]
        } else {
            [2, 3, 4]
        };
        let npipes = if w >> 62 & 3 == 0 { 2 } else { 3 };
        let slots: Vec<Slot> = pipes[..npipes]
            .iter()
            .map(|&p| decode_slot(p, w, addr))
            .collect();
        let text = slots
            .iter()
            .map(|s| s.text.as_str())
            .collect::<Vec<_>>()
            .join(" ; ");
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
        let mut ins = Instruction::new(addr, chunk.to_vec(), &text, "");
        ins.kind = kind;
        ins.target = target;
        out.push(ins);
        off += 8;
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProCat {
    Null,
    R1,
    Rr,
    Rrr,
    Rri8,
    Rri16,
    RriShamt,
    Ri8,
    Ri16,
    Ld,
    St,
    Br,
    Jmp,
    Jr,
}

struct ProOp {
    name: &'static str,
    cat: ProCat,
    /// (pipe, fixed_bit_mask, fixed_bit_value); pipes X0=0, X1=1,
    /// Y0=2, Y1=3, Y2=4.
    entries: &'static [(u8, u64, u64)],
}

const PRO_OPS: &[ProOp] = &[
    ProOp {
        name: "nop",
        cat: ProCat::Null,
        entries: &[
            (0, 0x8000000077fff000, 0x0000000070166000),
            (1, 0xfbfff80000000000, 0x400b880000000000),
            (2, 0x80000000780ff000, 0x80000000680a6000),
            (3, 0xf807f80000000000, 0xd805180000000000),
        ],
    },
    ProOp {
        name: "fnop",
        cat: ProCat::Null,
        entries: &[
            (0, 0x8000000077fff000, 0x0000000070165000),
            (1, 0xfbfff80000000000, 0x400b280000000000),
            (2, 0x80000000780ff000, 0x80000000680a5000),
            (3, 0xf807f80000000000, 0xd805080000000000),
        ],
    },
    ProOp {
        name: "move",
        cat: ProCat::Rr,
        entries: &[
            (0, 0x800000007ffff000, 0x0000000000cff000),
            (1, 0xfffff80000000000, 0x0833f80000000000),
            (2, 0x80000000780ff000, 0x80000000180bf000),
            (3, 0xf807f80000000000, 0x9805f80000000000),
        ],
    },
    ProOp {
        name: "movei",
        cat: ProCat::Ri8,
        entries: &[
            (0, 0x800000007ff00fc0, 0x0000000040800fc0),
            (1, 0xfff807e000000000, 0x305807e000000000),
            (2, 0x8000000078000fc0, 0x8000000058000fc0),
            (3, 0xf80007e000000000, 0xc80007e000000000),
        ],
    },
    ProOp {
        name: "moveli",
        cat: ProCat::Ri16,
        entries: &[
            (0, 0x8000000070000fc0, 0x0000000020000fc0),
            (1, 0xf80007e000000000, 0x180007e000000000),
        ],
    },
    ProOp {
        name: "bpt",
        cat: ProCat::Null,
        entries: &[(1, 0xfbffffff80000000, 0x400b3cae00000000)],
    },
    ProOp {
        name: "ill",
        cat: ProCat::Null,
        entries: &[
            (1, 0xfbfff80000000000, 0x400b380000000000),
            (3, 0xf807f80000000000, 0xd805100000000000),
        ],
    },
    ProOp {
        name: "swint0",
        cat: ProCat::Null,
        entries: &[(1, 0xfbfff80000000000, 0x400b900000000000)],
    },
    ProOp {
        name: "swint1",
        cat: ProCat::Null,
        entries: &[(1, 0xfbfff80000000000, 0x400b980000000000)],
    },
    ProOp {
        name: "swint2",
        cat: ProCat::Null,
        entries: &[(1, 0xfbfff80000000000, 0x400ba00000000000)],
    },
    ProOp {
        name: "swint3",
        cat: ProCat::Null,
        entries: &[(1, 0xfbfff80000000000, 0x400ba80000000000)],
    },
    ProOp {
        name: "mf",
        cat: ProCat::Null,
        entries: &[(1, 0xfbfff80000000000, 0x400b780000000000)],
    },
    ProOp {
        name: "iret",
        cat: ProCat::Null,
        entries: &[(1, 0xfbfff80000000000, 0x400b480000000000)],
    },
    ProOp {
        name: "jalr",
        cat: ProCat::Jr,
        entries: &[(1, 0xfbfe000000000000, 0x0814000000000000)],
    },
    ProOp {
        name: "jalrp",
        cat: ProCat::Jr,
        entries: &[(1, 0xfbfe000000000000, 0x0812000000000000)],
    },
    ProOp {
        name: "jr",
        cat: ProCat::Jr,
        entries: &[(1, 0xfbfe000000000000, 0x0818000000000000)],
    },
    ProOp {
        name: "jrp",
        cat: ProCat::Jr,
        entries: &[(1, 0xfbfe000000000000, 0x0816000000000000)],
    },
    ProOp {
        name: "lnk",
        cat: ProCat::R1,
        entries: &[(1, 0xfffe000000000000, 0x081a000000000000)],
    },
    ProOp {
        name: "j",
        cat: ProCat::Jmp,
        entries: &[(1, 0xf000000000000000, 0x5000000000000000)],
    },
    ProOp {
        name: "jal",
        cat: ProCat::Jmp,
        entries: &[(1, 0xf000000000000000, 0x6000000000000000)],
    },
    ProOp {
        name: "bz",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000000000000)],
    },
    ProOp {
        name: "bnz",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000100000000)],
    },
    ProOp {
        name: "bgz",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000200000000)],
    },
    ProOp {
        name: "blz",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000400000000)],
    },
    ProOp {
        name: "bgez",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000300000000)],
    },
    ProOp {
        name: "blez",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000500000000)],
    },
    ProOp {
        name: "bbs",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000600000000)],
    },
    ProOp {
        name: "bbns",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000700000000)],
    },
    ProOp {
        name: "bzt",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000080000000)],
    },
    ProOp {
        name: "bnzt",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000180000000)],
    },
    ProOp {
        name: "bgzt",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000280000000)],
    },
    ProOp {
        name: "blzt",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000480000000)],
    },
    ProOp {
        name: "bgezt",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000380000000)],
    },
    ProOp {
        name: "blezt",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000580000000)],
    },
    ProOp {
        name: "bbst",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000680000000)],
    },
    ProOp {
        name: "bbnst",
        cat: ProCat::Br,
        entries: &[(1, 0xfc00000780000000, 0x2800000780000000)],
    },
    ProOp {
        name: "lb",
        cat: ProCat::Ld,
        entries: &[
            (1, 0xfffff80000000000, 0x400b500000000000),
            (4, 0x8700000000000000, 0x8000000000000000),
        ],
    },
    ProOp {
        name: "lb_u",
        cat: ProCat::Ld,
        entries: &[
            (1, 0xfffff80000000000, 0x400b580000000000),
            (4, 0x8700000000000000, 0x8100000000000000),
        ],
    },
    ProOp {
        name: "lh",
        cat: ProCat::Ld,
        entries: &[
            (1, 0xfffff80000000000, 0x400b600000000000),
            (4, 0x8700000000000000, 0x8200000000000000),
        ],
    },
    ProOp {
        name: "lh_u",
        cat: ProCat::Ld,
        entries: &[
            (1, 0xfffff80000000000, 0x400b680000000000),
            (4, 0x8700000000000000, 0x8300000000000000),
        ],
    },
    ProOp {
        name: "lw",
        cat: ProCat::Ld,
        entries: &[
            (1, 0xfffff80000000000, 0x400b700000000000),
            (4, 0x8700000000000000, 0x8400000000000000),
        ],
    },
    ProOp {
        name: "sb",
        cat: ProCat::St,
        entries: &[
            (1, 0xfbfe000000000000, 0x0840000000000000),
            (4, 0x8700000000000000, 0x8500000000000000),
        ],
    },
    ProOp {
        name: "sh",
        cat: ProCat::St,
        entries: &[
            (1, 0xfbfe000000000000, 0x0854000000000000),
            (4, 0x8700000000000000, 0x8600000000000000),
        ],
    },
    ProOp {
        name: "sw",
        cat: ProCat::St,
        entries: &[
            (1, 0xfbfe000000000000, 0x0880000000000000),
            (4, 0x8700000000000000, 0x8700000000000000),
        ],
    },
    ProOp {
        name: "addli",
        cat: ProCat::Rri16,
        entries: &[
            (0, 0x8000000070000000, 0x0000000020000000),
            (1, 0xf800000000000000, 0x1800000000000000),
        ],
    },
    ProOp {
        name: "addi",
        cat: ProCat::Rri8,
        entries: &[
            (0, 0x800000007ff00000, 0x0000000040300000),
            (1, 0xfff8000000000000, 0x3018000000000000),
            (2, 0x8000000078000000, 0x8000000048000000),
            (3, 0xf800000000000000, 0xb800000000000000),
        ],
    },
    ProOp {
        name: "andi",
        cat: ProCat::Rri8,
        entries: &[
            (0, 0x800000007ff00000, 0x0000000050100000),
            (1, 0xfff8000000000000, 0x3020000000000000),
            (2, 0x8000000078000000, 0x8000000050000000),
            (3, 0xf800000000000000, 0xc000000000000000),
        ],
    },
    ProOp {
        name: "ori",
        cat: ProCat::Rri8,
        entries: &[
            (0, 0x800000007ff00000, 0x0000000040800000),
            (1, 0xfff8000000000000, 0x3058000000000000),
            (2, 0x8000000078000000, 0x8000000058000000),
            (3, 0xf800000000000000, 0xc800000000000000),
        ],
    },
    ProOp {
        name: "xori",
        cat: ProCat::Rri8,
        entries: &[
            (0, 0x800000007ff00000, 0x0000000050200000),
            (1, 0xfff8000000000000, 0x30a8000000000000),
        ],
    },
    ProOp {
        name: "seqi",
        cat: ProCat::Rri8,
        entries: &[
            (0, 0x800000007ff00000, 0x0000000040b00000),
            (1, 0xfff8000000000000, 0x3070000000000000),
            (2, 0x8000000078000000, 0x8000000060000000),
            (3, 0xf800000000000000, 0xd000000000000000),
        ],
    },
    ProOp {
        name: "slti",
        cat: ProCat::Rri8,
        entries: &[
            (0, 0x800000007ff00000, 0x0000000041000000),
            (1, 0xfff8000000000000, 0x3098000000000000),
            (2, 0x8000000078000000, 0x8000000070000000),
            (3, 0xf800000000000000, 0xe000000000000000),
        ],
    },
    ProOp {
        name: "slti_u",
        cat: ProCat::Rri8,
        entries: &[
            (0, 0x800000007ff00000, 0x0000000041100000),
            (1, 0xfff8000000000000, 0x30a0000000000000),
            (2, 0x8000000078000000, 0x8000000078000000),
            (3, 0xf800000000000000, 0xe800000000000000),
        ],
    },
    ProOp {
        name: "shli",
        cat: ProCat::RriShamt,
        entries: &[
            (0, 0x800000007ffe0000, 0x0000000070080000),
            (1, 0xffff000000000000, 0x4004000000000000),
            (2, 0x80000000780e0000, 0x8000000068040000),
            (3, 0xf807000000000000, 0xd802000000000000),
        ],
    },
    ProOp {
        name: "shri",
        cat: ProCat::RriShamt,
        entries: &[
            (0, 0x800000007ffe0000, 0x00000000700e0000),
            (1, 0xffff000000000000, 0x4007000000000000),
            (2, 0x80000000780e0000, 0x8000000068060000),
            (3, 0xf807000000000000, 0xd803000000000000),
        ],
    },
    ProOp {
        name: "srai",
        cat: ProCat::RriShamt,
        entries: &[
            (0, 0x800000007ffe0000, 0x0000000070140000),
            (1, 0xffff000000000000, 0x400a000000000000),
            (2, 0x80000000780e0000, 0x8000000068080000),
            (3, 0xf807000000000000, 0xd804000000000000),
        ],
    },
    ProOp {
        name: "rli",
        cat: ProCat::RriShamt,
        entries: &[
            (0, 0x800000007ffe0000, 0x0000000070020000),
            (1, 0xffff000000000000, 0x4001000000000000),
            (2, 0x80000000780e0000, 0x8000000068020000),
            (3, 0xf807000000000000, 0xd801000000000000),
        ],
    },
    ProOp {
        name: "add",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x00000000000c0000),
            (1, 0xfffe000000000000, 0x0806000000000000),
            (2, 0x80000000780c0000, 0x8000000008000000),
            (3, 0xf806000000000000, 0x8800000000000000),
        ],
    },
    ProOp {
        name: "sub",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000001740000),
            (1, 0xfffe000000000000, 0x087e000000000000),
            (2, 0x80000000780c0000, 0x80000000080c0000),
            (3, 0xf806000000000000, 0x8806000000000000),
        ],
    },
    ProOp {
        name: "and",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000000180000),
            (1, 0xfffe000000000000, 0x0808000000000000),
            (2, 0x80000000780c0000, 0x8000000018000000),
            (3, 0xf806000000000000, 0x9800000000000000),
        ],
    },
    ProOp {
        name: "or",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000000cc0000),
            (1, 0xfffe000000000000, 0x0832000000000000),
            (2, 0x80000000780c0000, 0x8000000018080000),
            (3, 0xf806000000000000, 0x9804000000000000),
        ],
    },
    ProOp {
        name: "xor",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000001780000),
            (1, 0xfffe000000000000, 0x0882000000000000),
            (2, 0x80000000780c0000, 0x80000000180c0000),
            (3, 0xf806000000000000, 0x9806000000000000),
        ],
    },
    ProOp {
        name: "nor",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000000c80000),
            (1, 0xfffe000000000000, 0x0830000000000000),
            (2, 0x80000000780c0000, 0x8000000018040000),
            (3, 0xf806000000000000, 0x9802000000000000),
        ],
    },
    ProOp {
        name: "shl",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000001140000),
            (1, 0xfffe000000000000, 0x084c000000000000),
            (2, 0x80000000780c0000, 0x8000000020040000),
            (3, 0xf806000000000000, 0xa002000000000000),
        ],
    },
    ProOp {
        name: "shr",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000001200000),
            (1, 0xfffe000000000000, 0x0852000000000000),
            (2, 0x80000000780c0000, 0x8000000020080000),
            (3, 0xf806000000000000, 0xa004000000000000),
        ],
    },
    ProOp {
        name: "sra",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000001680000),
            (1, 0xfffe000000000000, 0x0878000000000000),
            (2, 0x80000000780c0000, 0x80000000200c0000),
            (3, 0xf806000000000000, 0xa006000000000000),
        ],
    },
    ProOp {
        name: "rl",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000000d80000),
            (1, 0xfffe000000000000, 0x0838000000000000),
            (2, 0x80000000780c0000, 0x8000000020000000),
            (3, 0xf806000000000000, 0xa000000000000000),
        ],
    },
    ProOp {
        name: "seq",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000001080000),
            (1, 0xfffe000000000000, 0x0846000000000000),
            (2, 0x80000000780c0000, 0x8000000030080000),
            (3, 0xf806000000000000, 0xb004000000000000),
        ],
    },
    ProOp {
        name: "sne",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x00000000015c0000),
            (1, 0xfffe000000000000, 0x0872000000000000),
            (2, 0x80000000780c0000, 0x80000000300c0000),
            (3, 0xf806000000000000, 0xb006000000000000),
        ],
    },
    ProOp {
        name: "slt",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x00000000014c0000),
            (1, 0xfffe000000000000, 0x086a000000000000),
            (2, 0x80000000780c0000, 0x8000000028080000),
            (3, 0xf806000000000000, 0xa804000000000000),
        ],
    },
    ProOp {
        name: "slt_u",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000001500000),
            (1, 0xfffe000000000000, 0x086c000000000000),
            (2, 0x80000000780c0000, 0x80000000280c0000),
            (3, 0xf806000000000000, 0xa806000000000000),
        ],
    },
    ProOp {
        name: "slte",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x00000000013c0000),
            (1, 0xfffe000000000000, 0x0862000000000000),
            (2, 0x80000000780c0000, 0x8000000028000000),
            (3, 0xf806000000000000, 0xa800000000000000),
        ],
    },
    ProOp {
        name: "slte_u",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000001400000),
            (1, 0xfffe000000000000, 0x0864000000000000),
            (2, 0x80000000780c0000, 0x8000000028040000),
            (3, 0xf806000000000000, 0xa802000000000000),
        ],
    },
    ProOp {
        name: "mz",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000000c40000),
            (1, 0xfffe000000000000, 0x082e000000000000),
            (2, 0x80000000780c0000, 0x80000000100c0000),
            (3, 0xf806000000000000, 0x9004000000000000),
        ],
    },
    ProOp {
        name: "mnz",
        cat: ProCat::Rrr,
        entries: &[
            (0, 0x800000007ffc0000, 0x0000000000540000),
            (1, 0xfffe000000000000, 0x0828000000000000),
            (2, 0x80000000780c0000, 0x8000000010000000),
            (3, 0xf806000000000000, 0x9002000000000000),
        ],
    },
    ProOp {
        name: "clz",
        cat: ProCat::Rr,
        entries: &[
            (0, 0x800000007ffff000, 0x0000000070163000),
            (2, 0x80000000780ff000, 0x80000000680a3000),
        ],
    },
    ProOp {
        name: "ctz",
        cat: ProCat::Rr,
        entries: &[
            (0, 0x800000007ffff000, 0x0000000070164000),
            (2, 0x80000000780ff000, 0x80000000680a4000),
        ],
    },
    ProOp {
        name: "pcnt",
        cat: ProCat::Rr,
        entries: &[
            (0, 0x800000007ffff000, 0x0000000070167000),
            (2, 0x80000000780ff000, 0x80000000680a7000),
        ],
    },
    ProOp {
        name: "bitx",
        cat: ProCat::Rr,
        entries: &[
            (0, 0x800000007ffff000, 0x0000000070161000),
            (2, 0x80000000780ff000, 0x80000000680a1000),
        ],
    },
    ProOp {
        name: "bytex",
        cat: ProCat::Rr,
        entries: &[
            (0, 0x800000007ffff000, 0x0000000070162000),
            (2, 0x80000000780ff000, 0x80000000680a2000),
        ],
    },
];

fn decode_pro_slot(pipe: u8, w: u64, addr: u64) -> Slot {
    for op in PRO_OPS {
        for &(p, mask, value) in op.entries {
            if p == pipe && w & mask == value {
                return render_pro(op, pipe, w, addr);
            }
        }
    }
    let text = if pipe == 4 {
        format!(".inst 0x{w:016X}")
    } else if pipe == 1 || pipe == 3 {
        format!(".inst 0x{:08X}", (w >> 32) as u32)
    } else {
        format!(".inst 0x{:08X}", w as u32)
    };
    Slot {
        text,
        kind: InstrKind::Normal,
        target: None,
    }
}

fn render_pro(op: &ProOp, pipe: u8, w: u64, addr: u64) -> Slot {
    // Field getters per tilepro.h: low pipes (X0/Y0) fields start
    // at bit 0, high pipes (X1/Y1) at bit 31; Y2 fields are
    // SrcA_Y2 (bit 26 + bits 50-55) and SrcBDest_Y2 (bits 20-25).
    let base = if pipe == 1 || pipe == 3 { 31 } else { 0 };
    let dest = (w >> base) & 0x3f;
    let src_a = (w >> (base + 6)) & 0x3f;
    let src_b = (w >> (base + 12)) & 0x3f;
    let imm8 = sext((w >> (base + 12)) & 0xff, 8);
    let imm16 = sext((w >> (base + 12)) & 0xffff, 16);
    let shamt = (w >> (base + 12)) & 0x1f;
    let src_a_y2 = ((w >> 26) & 1) | ((w >> 50) & 0x3e);
    let src_b_dest_y2 = (w >> 20) & 0x3f;
    let mut kind = match op.cat {
        ProCat::Br => InstrKind::CondJump,
        _ => match op.name {
            "jal" | "jalr" | "jalrp" => InstrKind::Call,
            "j" | "jr" | "jrp" => InstrKind::Jump,
            "iret" => InstrKind::Ret,
            "nop" | "fnop" => InstrKind::Nop,
            _ => InstrKind::Normal,
        },
    };
    let mut target = None;
    let operands = match op.cat {
        ProCat::Null => String::new(),
        ProCat::Rrr => format!("{}, {}, {}", reg(dest), reg(src_a), reg(src_b)),
        ProCat::Rri8 => format!("{}, {}, {}", reg(dest), reg(src_a), fmt_imm(imm8)),
        ProCat::Rri16 => format!("{}, {}, {}", reg(dest), reg(src_a), fmt_imm(imm16)),
        ProCat::RriShamt => {
            format!("{}, {}, {}", reg(dest), reg(src_a), fmt_imm(shamt as i64))
        }
        ProCat::Ri8 => format!("{}, {}", reg(dest), fmt_imm(imm8)),
        ProCat::Ri16 => format!("{}, {}", reg(dest), fmt_imm(imm16)),
        ProCat::Rr => format!("{}, {}", reg(dest), reg(src_a)),
        ProCat::R1 => reg(dest),
        ProCat::Ld => {
            let (d, a) = if pipe == 4 {
                (src_b_dest_y2, src_a_y2)
            } else {
                (dest, src_a)
            };
            format!("{}, {}", reg(d), reg(a))
        }
        ProCat::St => {
            let (a, v) = if pipe == 4 {
                (src_a_y2, src_b_dest_y2)
            } else {
                (src_a, src_b)
            };
            format!("{}, {}", reg(a), reg(v))
        }
        ProCat::Br => {
            // get_BrOff_X1 verbatim; scaled by the 8-byte bundle.
            let broff = ((w >> 43) & 0x7fff) | ((w >> 20) & 0x18000);
            let t = addr.wrapping_add((sext(broff, 17) * 8) as u64);
            target = Some(t);
            format!("{}, 0x{t:X}", reg(src_a))
        }
        ProCat::Jmp => {
            // get_JOffLong_X1: 29 bits scattered over the X1 slot,
            // scaled by 8.
            let off = ((w >> 43) & 0x7fff)
                | ((w >> 20) & 0x18000)
                | ((w >> 14) & 0x1e0000)
                | ((w >> 16) & 0x7e00000)
                | ((w >> 31) & 0x18000000);
            let t = addr.wrapping_add((sext(off, 29) * 8) as u64);
            target = Some(t);
            if op.name == "jal" {
                kind = InstrKind::Call;
            }
            format!("0x{t:X}")
        }
        ProCat::Jr => reg(src_a),
    };
    let text = if operands.is_empty() {
        op.name.to_string()
    } else {
        format!("{} {}", op.name, operands)
    };
    Slot { text, kind, target }
}

/// TILEPro subset sweep (see header): one `Instruction` per
/// 64-bit bundle, mode in bit 63 (X0/X1 when clear, Y0/Y1/Y2
/// when set), slots joined by `" ; "`.
pub fn sweep_tilepro(bytes: &[u8], base: u64, little_endian: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= bytes.len() {
        let chunk = &bytes[off..off + 8];
        let addr = base.wrapping_add(off as u64);
        let w = if little_endian {
            u64::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u64::from_be_bytes(chunk.try_into().unwrap())
        };
        let pipes: [u8; 3] = if w >> 63 & 1 == 0 {
            [0, 1, 0]
        } else {
            [2, 3, 4]
        };
        let npipes = if w >> 63 & 1 == 0 { 2 } else { 3 };
        let slots: Vec<Slot> = pipes[..npipes]
            .iter()
            .map(|&p| decode_pro_slot(p, w, addr))
            .collect();
        let text = slots
            .iter()
            .map(|s| s.text.as_str())
            .collect::<Vec<_>>()
            .join(" ; ");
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
        let mut ins = Instruction::new(addr, chunk.to_vec(), &text, "");
        ins.kind = kind;
        ins.target = target;
        out.push(ins);
        off += 8;
    }
    out
}

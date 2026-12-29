//! JVM tableswitch/lookupswitch lifting: hand-assembled method code
//! through the decoder (`isa::jvm::sweep`) and through the public
//! `formats::load` + Java frontend path on a synthetic `.class`.
//!
//! Bytecode layouts (offsets are from the start of the code array;
//! JVMS tableswitch/lookupswitch insert 0..3 padding bytes after the
//! opcode so the default field starts at a 4-byte boundary):
//!
//! table method `(I)I`, iload_0 at pc0, tableswitch at pc1:
//!   pad = (4 - ((1 + 1) % 4)) % 4 = 2, so default is at pc4.
//!   default=42 -> pc43, low=10, high=12, jump offsets 27/32/37
//!   -> pc28 (case 10), pc33 (case 11), pc38 (case 12).
//!   Table occupies pc4..pc28; each handler is 5 bytes
//!   (iconst, ireturn, 3 nops) except the default (pc43, 2 bytes).
//!
//! lookup method `(I)I`, iload_0 at pc0, lookupswitch at pc1:
//!   same padding: default at pc4 (=37 -> pc38), npairs at pc8 (=2),
//!   pairs at pc12: (100 -> +27 -> pc28), (-5 -> +32 -> pc33).
//!   Handlers at pc28/pc33 are 5 bytes, default at pc38 is 2 bytes.

use decompilation_craft::decompilers::frontends::java::decompile as java_decompile;
use decompilation_craft::formats::load;
use decompilation_craft::isa::jvm::sweep;

fn tableswitch_code() -> Vec<u8> {
    let mut c = Vec::new();
    c.push(0x1a); // pc0: iload_0
    c.push(0xaa); // pc1: tableswitch
    c.extend([0, 0]); // pc2..4: padding to the 4-byte boundary
    c.extend(42i32.to_be_bytes()); // default -> pc43
    c.extend(10i32.to_be_bytes()); // low
    c.extend(12i32.to_be_bytes()); // high
    for off in [27i32, 32, 37] {
        c.extend(off.to_be_bytes()); // -> pc28, pc33, pc38
    }
    debug_assert_eq!(c.len(), 28);
    c.extend([0x04, 0xac, 0, 0, 0]); // pc28: case 10
    c.extend([0x05, 0xac, 0, 0, 0]); // pc33: case 11
    c.extend([0x06, 0xac, 0, 0, 0]); // pc38: case 12
    c.extend([0x02, 0xac]); // pc43: default (iconst_m1; ireturn)
    c
}

fn lookupswitch_code() -> Vec<u8> {
    let mut c = Vec::new();
    c.push(0x1a); // pc0: iload_0
    c.push(0xab); // pc1: lookupswitch
    c.extend([0, 0]); // pc2..4: padding to the 4-byte boundary
    c.extend(37i32.to_be_bytes()); // default -> pc38
    c.extend(2i32.to_be_bytes()); // npairs
    c.extend(100i32.to_be_bytes()); // match
    c.extend(27i32.to_be_bytes()); // -> pc28
    c.extend((-5i32).to_be_bytes()); // match
    c.extend(32i32.to_be_bytes()); // -> pc33
    debug_assert_eq!(c.len(), 28);
    c.extend([0x04, 0xac, 0, 0, 0]); // pc28: case 100
    c.extend([0x05, 0xac, 0, 0, 0]); // pc33: case -5
    c.extend([0x02, 0xac]); // pc38: default (iconst_m1; ireturn)
    c
}

#[test]
fn decoder_switch_operands_carry_count_range_and_all_targets() {
    let insns = sweep(&tableswitch_code(), 0);
    let ts = insns
        .iter()
        .find(|i| i.mnemonic == "tableswitch")
        .expect("tableswitch decoded");
    assert_eq!(ts.addr, 1);
    assert_eq!(ts.bytes.len(), 27, "opcode+pad+3 fields+3 jumps: pc1..pc28");
    assert_eq!(ts.target, Some(43));
    for needle in [
        "low=10",
        "high=12",
        "count=3",
        "default=0x2b",
        "10:0x1c",
        "11:0x21",
        "12:0x26",
    ] {
        assert!(
            ts.operands.contains(needle),
            "tableswitch operands {:?} missing {needle}",
            ts.operands
        );
    }

    let insns = sweep(&lookupswitch_code(), 0);
    let ls = insns
        .iter()
        .find(|i| i.mnemonic == "lookupswitch")
        .expect("lookupswitch decoded");
    assert_eq!(ls.addr, 1);
    assert_eq!(ls.bytes.len(), 27, "opcode+pad+default+npairs+2 pairs");
    assert_eq!(ls.target, Some(38));
    for needle in ["npairs=2", "default=0x26", "100:0x1c", "-5:0x21"] {
        assert!(
            ls.operands.contains(needle),
            "lookupswitch operands {:?} missing {needle}",
            ls.operands
        );
    }
}

fn push_u2(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_u4(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn cp_utf8(out: &mut Vec<u8>, s: &str) {
    out.push(1);
    push_u2(out, s.len() as u16);
    out.extend_from_slice(s.as_bytes());
}

fn cp_class(out: &mut Vec<u8>, name_idx: u16) {
    out.push(7);
    push_u2(out, name_idx);
}

/// Minimal class: cp indices 1..8 are
/// "Switches", Class(1), "java/lang/Object", Class(3),
/// "table", "(I)I", "Code", "lookup"; two static `(I)I` methods.
fn synthetic_class() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    push_u2(&mut out, 0); // minor
    push_u2(&mut out, 52); // major
    push_u2(&mut out, 9); // constant_pool_count
    cp_utf8(&mut out, "Switches"); // 1
    cp_class(&mut out, 1); // 2
    cp_utf8(&mut out, "java/lang/Object"); // 3
    cp_class(&mut out, 3); // 4
    cp_utf8(&mut out, "table"); // 5
    cp_utf8(&mut out, "(I)I"); // 6
    cp_utf8(&mut out, "Code"); // 7
    cp_utf8(&mut out, "lookup"); // 8
    push_u2(&mut out, 0x0021); // access: public, super
    push_u2(&mut out, 2); // this_class
    push_u2(&mut out, 4); // super_class
    push_u2(&mut out, 0); // interfaces
    push_u2(&mut out, 0); // fields
    push_u2(&mut out, 2); // methods
    for (name_idx, code) in [(5u16, tableswitch_code()), (8u16, lookupswitch_code())] {
        push_u2(&mut out, 0x0009); // public static
        push_u2(&mut out, name_idx);
        push_u2(&mut out, 6); // "(I)I"
        push_u2(&mut out, 1); // one attribute: Code
        let mut attr = Vec::new();
        push_u2(&mut attr, 1); // max_stack
        push_u2(&mut attr, 1); // max_locals
        push_u4(&mut attr, code.len() as u32);
        attr.extend_from_slice(&code);
        push_u2(&mut attr, 0); // exception table
        push_u2(&mut attr, 0); // code attributes
        push_u2(&mut out, 7); // "Code"
        push_u4(&mut out, attr.len() as u32);
        out.extend_from_slice(&attr);
    }
    push_u2(&mut out, 0); // class attributes
    out
}

#[test]
fn java_frontend_expands_switch_with_case_values() {
    let db = load(&synthetic_class(), None).expect("synthetic class should load");
    assert_eq!(db.format, "java", "load messages: {:?}", db.load_messages);

    let render = |needle: &str| {
        let func = db
            .functions
            .iter()
            .find(|f| f.name.contains(needle))
            .unwrap_or_else(|| {
                panic!(
                    "no function matching {needle}: {:?}",
                    db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
                )
            });
        java_decompile(&db, func)
            .iter()
            .map(|l| l.plain())
            .collect::<Vec<_>>()
            .join("\n")
    };

    let table = render(".table");
    for needle in ["switch (", "case 10:", "case 11:", "case 12:", "default:"] {
        assert!(
            table.contains(needle),
            "tableswitch rendering missing {needle}:\n{table}"
        );
    }

    let lookup = render(".lookup");
    for needle in ["switch (", "case 100:", "case -5:", "default:"] {
        assert!(
            lookup.contains(needle),
            "lookupswitch rendering missing {needle}:\n{lookup}"
        );
    }
}

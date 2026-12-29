//! DWARF type-graph coverage: arrays (subrange count/bounds), pointer
//! chains, typedef chains to canonical names, qualifier/base encodings,
//! v2-4/v5 bitfields, unions, subroutine types (function pointers), and
//! abstract_origin-variable resolution, plus propagation into the
//! decompiler's typed locals and `p->field` member rewrite.

use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::model::{Database, Function};
use decompilation_craft::symbols::dwarf::parse_with_types;

fn uleb(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            return out;
        }
    }
}

fn abbrev_row(code: u64, tag: u64, children: u8, attrs: &[(u64, u64)]) -> Vec<u8> {
    let mut out = uleb(code);
    out.extend(uleb(tag));
    out.push(children);
    for &(attr, form) in attrs {
        out.extend(uleb(attr));
        out.extend(uleb(form));
    }
    out.extend([0, 0]);
    out
}

fn abbrev_table(rows: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in rows {
        out.extend_from_slice(r);
    }
    out.push(0);
    out
}

fn cu_v4(dies: &[u8]) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(&(11 + dies.len() as u32).to_le_bytes());
    info.extend_from_slice(&4u16.to_le_bytes());
    info.extend_from_slice(&0u32.to_le_bytes());
    info.push(8);
    info.extend_from_slice(dies);
    info
}

fn db_with_sections(sections: Vec<(&str, Vec<u8>)>) -> Database {
    let mut db = Database::new("t", "x86-64");
    for (name, data) in sections {
        db.debug_sections.push((name.to_string(), data));
    }
    db
}

fn emit_ref(dies: &mut Vec<u8>, tag: u8, name: Option<&str>, type_off: Option<u32>) -> u32 {
    let off = 11 + dies.len() as u32;
    dies.push(tag);
    if let Some(name) = name {
        dies.extend_from_slice(name.as_bytes());
        dies.push(0);
    }
    if let Some(t) = type_off {
        dies.extend_from_slice(&t.to_le_bytes());
    }
    if matches!(tag, 0x0d) {
        dies.extend(uleb(0)); // offset helper only for member_offset row
    }
    off
}

/// Build one v4 CU with:
/// - base types `int`, `unsigned int`, `float`, and an unnamed
///   encoding-float `double` (8 bytes);
/// - `struct Bits { unsigned int a:3; unsigned int b:5; int c; }`
///   with v4 `DW_AT_bit_offset` + exprloc locations;
/// - `union U { int i; double d; }` without byte_size or offsets;
/// - `struct Node { int value; struct Node *next; }`, `NodePtr`
///   typedef to the pointer, `IntAlias -> IntAlias2` typedef chain;
/// - pointer chain `int **`, array types `int [3]` (count) and
///   `int [4]` (upper/lower bounds), and a subroutine type
///   `int (int, double)` behind a pointer;
/// - a concrete formal parameter whose name/type come only through
///   `DW_AT_abstract_origin`;
/// - subprogram `f` carrying parameters/locals typed by those DIEs.
fn typegraph_db() -> Database {
    let abbrev = abbrev_table(&[
        abbrev_row(1, 0x11, 1, &[]),
        abbrev_row(2, 0x24, 0, &[(0x03, 0x08), (0x0b, 0x0b), (0x3e, 0x0b)]),
        abbrev_row(3, 0x24, 0, &[(0x0b, 0x0b), (0x3e, 0x0b)]),
        abbrev_row(4, 0x13, 1, &[(0x03, 0x08), (0x0b, 0x0b)]),
        abbrev_row(
            5,
            0x0d,
            0,
            &[
                (0x03, 0x08),
                (0x49, 0x13),
                (0x0b, 0x0b),
                (0x0d, 0x0b),
                (0x0c, 0x0b),
                (0x38, 0x18),
            ],
        ),
        abbrev_row(6, 0x0d, 0, &[(0x03, 0x08), (0x49, 0x13), (0x38, 0x0f)]),
        abbrev_row(7, 0x0d, 0, &[(0x03, 0x08), (0x49, 0x13)]),
        abbrev_row(8, 0x17, 1, &[(0x03, 0x08)]),
        abbrev_row(9, 0x16, 0, &[(0x03, 0x08), (0x49, 0x13)]),
        abbrev_row(10, 0x0f, 0, &[(0x49, 0x13), (0x0b, 0x0b)]),
        abbrev_row(11, 0x01, 1, &[(0x49, 0x13)]),
        abbrev_row(12, 0x21, 0, &[(0x37, 0x0b)]),
        abbrev_row(13, 0x21, 0, &[(0x22, 0x0b), (0x2f, 0x0b)]),
        abbrev_row(14, 0x15, 1, &[(0x49, 0x13)]),
        abbrev_row(15, 0x05, 0, &[(0x49, 0x13)]),
        abbrev_row(
            16,
            0x2e,
            1,
            &[(0x03, 0x08), (0x11, 0x01), (0x12, 0x01), (0x49, 0x13)],
        ),
        abbrev_row(17, 0x05, 0, &[(0x03, 0x08), (0x49, 0x13), (0x02, 0x18)]),
        abbrev_row(18, 0x34, 0, &[(0x03, 0x08), (0x49, 0x13), (0x02, 0x18)]),
        abbrev_row(19, 0x05, 0, &[(0x31, 0x13), (0x02, 0x18)]),
        abbrev_row(20, 0x05, 0, &[(0x03, 0x08), (0x49, 0x13)]),
        abbrev_row(
            21,
            0x0d,
            0,
            &[(0x03, 0x08), (0x49, 0x13), (0x0d, 0x0b), (0x6b, 0x0b)],
        ),
        abbrev_row(22, 0x26, 0, &[(0x49, 0x13)]), // const_type
        abbrev_row(23, 0x37, 0, &[(0x49, 0x13)]), // restrict_type
    ]);
    let mut d: Vec<u8> = vec![1];

    let base = |d: &mut Vec<u8>, name: Option<&str>, size: u8, enc: u8| -> u32 {
        let off = 11 + d.len() as u32;
        d.push(if name.is_some() { 2 } else { 3 });
        if let Some(name) = name {
            d.extend_from_slice(name.as_bytes());
            d.push(0);
        }
        d.push(size);
        d.push(enc);
        off
    };
    let int_off = base(&mut d, Some("int"), 4, 0x05);
    let uint_off = base(&mut d, Some("unsigned int"), 4, 0x07);
    let float_off = base(&mut d, Some("float"), 4, 0x04);
    let double_off = base(&mut d, None, 8, 0x04);

    let const_int = 11 + d.len() as u32;
    d.push(22);
    d.extend_from_slice(&int_off.to_le_bytes());
    let restrict_int = 11 + d.len() as u32;
    d.push(23);
    d.extend_from_slice(&int_off.to_le_bytes());
    let ptr_const_int = 11 + d.len() as u32;
    d.push(10);
    d.extend_from_slice(&const_int.to_le_bytes());
    d.push(8);

    // struct Bits { unsigned int a:3; unsigned int b:5; int c@4 }
    let bits_off = 11 + d.len() as u32;
    d.push(4);
    d.extend_from_slice(b"Bits\0");
    d.push(8);
    for (name, bit_size, bit_offset) in [("a", 3u8, 29u8), ("b", 5u8, 24u8)] {
        d.push(5);
        d.extend_from_slice(name.as_bytes());
        d.push(0);
        d.extend_from_slice(&uint_off.to_le_bytes());
        d.push(4); // DW_AT_byte_size storage unit
        d.push(bit_size);
        d.push(bit_offset);
        d.extend([2, 0x23, 0x00]); // exprloc DW_OP_plus_uconst 0
    }
    d.push(6);
    d.extend_from_slice(b"c\0");
    d.extend_from_slice(&int_off.to_le_bytes());
    d.extend(uleb(4));
    d.push(0);

    // struct Bits5 { int x:4; int y:4; } via DW_AT_data_bit_offset
    let bits5_off = 11 + d.len() as u32;
    d.push(4);
    d.extend_from_slice(b"Bits5\0");
    d.push(4);
    for (name, data_bit_offset) in [("x", 0u8), ("y", 4u8)] {
        d.push(21);
        d.extend_from_slice(name.as_bytes());
        d.push(0);
        d.extend_from_slice(&int_off.to_le_bytes());
        d.push(4);
        d.push(data_bit_offset);
    }
    d.push(0);

    // union U { int i; double d; } (no byte_size, no offsets)
    let u_off = 11 + d.len() as u32;
    d.push(8);
    d.extend_from_slice(b"U\0");
    for (name, ty) in [("i", int_off), ("d", double_off)] {
        d.push(7);
        d.extend_from_slice(name.as_bytes());
        d.push(0);
        d.extend_from_slice(&ty.to_le_bytes());
    }
    d.push(0);

    // struct Node { int value@0; struct Node *next@8 }
    let node_off = 11 + d.len() as u32;
    d.push(4);
    d.extend_from_slice(b"Node\0");
    d.push(16);
    d.push(6);
    d.extend_from_slice(b"value\0");
    d.extend_from_slice(&int_off.to_le_bytes());
    d.extend(uleb(0));
    d.push(6);
    d.extend_from_slice(b"next\0");
    let next_type_patch = d.len();
    d.extend_from_slice(&[0; 4]);
    d.extend(uleb(8));
    d.push(0);
    let ptr_node_off = 11 + d.len() as u32;
    d.push(10);
    d.extend_from_slice(&node_off.to_le_bytes());
    d.push(8);
    d[next_type_patch..next_type_patch + 4].copy_from_slice(&ptr_node_off.to_le_bytes());

    let alias1 = emit_ref(&mut d, 9, Some("IntAlias"), Some(int_off));
    let alias2 = emit_ref(&mut d, 9, Some("IntAlias2"), Some(alias1));
    let node_ptr_ty = emit_ref(&mut d, 9, Some("NodePtr"), Some(ptr_node_off));

    // int ** pointer chain
    let ptr_int_off = 11 + d.len() as u32;
    d.push(10);
    d.extend_from_slice(&int_off.to_le_bytes());
    d.push(8);
    let ptr_ptr_int_off = 11 + d.len() as u32;
    d.push(10);
    d.extend_from_slice(&ptr_int_off.to_le_bytes());
    d.push(8);

    // int [3] (DW_AT_count)
    let arr_count_off = 11 + d.len() as u32;
    d.push(11);
    d.extend_from_slice(&int_off.to_le_bytes());
    d.push(12);
    d.push(3);
    d.push(0);
    // int [4] (lower_bound 1, upper_bound 4 => 4 elements)
    let arr_bounds_off = 11 + d.len() as u32;
    d.push(11);
    d.extend_from_slice(&int_off.to_le_bytes());
    d.push(13);
    d.push(1);
    d.push(4);
    d.push(0);

    // subroutine type: int (int, double)
    let sub_off = 11 + d.len() as u32;
    d.push(14);
    d.extend_from_slice(&int_off.to_le_bytes());
    d.push(15);
    d.extend_from_slice(&int_off.to_le_bytes());
    d.push(15);
    d.extend_from_slice(&double_off.to_le_bytes());
    d.push(0);
    let ptr_fn_off = 11 + d.len() as u32;
    d.push(10);
    d.extend_from_slice(&sub_off.to_le_bytes());
    d.push(8);

    // abstract formal parameter carrying name/type, referenced only by
    // abstract_origin from the concrete function parameter below.
    let abstract_param_off = 11 + d.len() as u32;
    d.push(20);
    d.extend_from_slice(b"origin_param\0");
    d.extend_from_slice(&int_off.to_le_bytes());

    // subprogram f with the typed parameters/locals
    d.push(16);
    d.extend_from_slice(b"f\0");
    d.extend_from_slice(&0x401000u64.to_le_bytes());
    d.extend_from_slice(&0x401040u64.to_le_bytes());
    d.extend_from_slice(&int_off.to_le_bytes());
    let param = |d: &mut Vec<u8>, name: &str, ty: u32, reg: u8| {
        d.push(17);
        d.extend_from_slice(name.as_bytes());
        d.push(0);
        d.extend_from_slice(&ty.to_le_bytes());
        d.extend([1, reg]);
    };
    param(&mut d, "p", node_ptr_ty, 0x55);
    param(&mut d, "arr", arr_count_off, 0x54);
    param(&mut d, "pp", ptr_ptr_int_off, 0x52);
    d.push(19);
    d.extend_from_slice(&abstract_param_off.to_le_bytes());
    d.extend([1, 0x51]);
    let local = |d: &mut Vec<u8>, name: &str, ty: u32| {
        d.push(18);
        d.extend_from_slice(name.as_bytes());
        d.push(0);
        d.extend_from_slice(&ty.to_le_bytes());
        d.extend([2, 0x91, 0x78]); // fbreg -8
    };
    local(&mut d, "local_bits", bits_off);
    local(&mut d, "u_var", u_off);
    local(&mut d, "ratio", double_off);
    local(&mut d, "f32_var", float_off);
    local(&mut d, "bits5_var", bits5_off);
    local(&mut d, "cp", ptr_const_int);
    local(&mut d, "rp", restrict_int);
    local(&mut d, "alias_var", alias2);
    local(&mut d, "arr2", arr_bounds_off);
    local(&mut d, "cb", ptr_fn_off);
    d.push(0); // end subprogram children
    d.push(0); // end CU children

    db_with_sections(vec![("debug_info", cu_v4(&d)), ("debug_abbrev", abbrev)])
}

fn var_type<'a>(
    funcs: &'a [decompilation_craft::symbols::dwarf::DwarfFunction],
    name: &str,
) -> &'a str {
    funcs
        .iter()
        .find(|f| f.name == "f")
        .expect("function f")
        .var_types
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, t)| t.as_str())
        .unwrap_or_else(|| panic!("var type for {name}"))
}

#[test]
fn type_dies_resolve_arrays_pointers_typedefs_bitfields_unions_and_functions() {
    let db = typegraph_db();
    let (funcs, _, _, _, types, _) = parse_with_types(&db).expect("typegraph CU parses");
    let find = |name: &str| {
        types.iter().find(|t| t.name == name).unwrap_or_else(|| {
            panic!(
                "LocalType {name} missing: {:?}",
                types.iter().map(|t| &t.name).collect::<Vec<_>>()
            )
        })
    };

    let bits = find("Bits");
    assert_eq!(bits.size, 8);
    assert_eq!(
        bits.fields,
        vec![
            ("unsigned int".to_string(), "a:3".to_string(), 0usize),
            ("unsigned int".to_string(), "b:5".to_string(), 0),
            ("int".to_string(), "c".to_string(), 4),
        ],
        "v4 bitfield widths/offsets and exprloc member locations"
    );

    let bits5 = find("Bits5");
    assert_eq!(bits5.size, 4);
    assert_eq!(
        bits5.fields,
        vec![
            ("int".to_string(), "x:4".to_string(), 0usize),
            ("int".to_string(), "y:4".to_string(), 0),
        ],
        "DW_AT_data_bit_offset bitfield layout"
    );

    let u = find("U");
    assert_eq!(u.size, 8, "union size falls back to largest member");
    assert_eq!(
        u.fields,
        vec![
            ("int".to_string(), "i".to_string(), 0usize),
            ("double".to_string(), "d".to_string(), 0),
        ],
        "union members default to offset 0"
    );

    let node = find("Node");
    assert_eq!(node.size, 16);
    assert_eq!(
        node.fields,
        vec![
            ("int".to_string(), "value".to_string(), 0usize),
            ("Node *".to_string(), "next".to_string(), 8),
        ]
    );

    let alias = find("IntAlias");
    assert_eq!(alias.size, 4, "typedef of int takes base byte size");
    let alias2 = find("IntAlias2");
    assert_eq!(alias2.size, 4, "typedef chain follows to the base size");
    let node_ptr = find("NodePtr");
    assert_eq!(node_ptr.size, 8);
    assert!(node_ptr.fields.is_empty());

    assert_eq!(var_type(&funcs, "p"), "Node *", "typedef pointer canonical");
    assert_eq!(var_type(&funcs, "arr"), "int [3]", "subrange count");
    assert_eq!(var_type(&funcs, "arr2"), "int [4]", "upper/lower bounds");
    assert_eq!(var_type(&funcs, "pp"), "int **", "pointer chain");
    assert_eq!(var_type(&funcs, "local_bits"), "Bits");
    assert_eq!(var_type(&funcs, "u_var"), "U");
    assert_eq!(
        var_type(&funcs, "ratio"),
        "double",
        "unnamed float encoding+size"
    );
    assert_eq!(var_type(&funcs, "f32_var"), "float");
    assert_eq!(var_type(&funcs, "bits5_var"), "Bits5");
    assert_eq!(var_type(&funcs, "cp"), "const int *");
    assert_eq!(var_type(&funcs, "rp"), "restrict int");
    assert_eq!(
        var_type(&funcs, "alias_var"),
        "int",
        "typedef chain canonical"
    );
    assert_eq!(
        var_type(&funcs, "cb"),
        "int (*)(int, double)",
        "subroutine type function pointer prototype"
    );
    assert_eq!(
        var_type(&funcs, "origin_param"),
        "int",
        "abstract_origin name and type resolution"
    );
}

#[test]
fn dwarf_types_feed_decompiler_priors_and_struct_member_rewrite() {
    let mut db = typegraph_db();
    let msgs = decompilation_craft::symbols::apply(&mut db);
    assert!(
        msgs.iter()
            .any(|m| m.contains("[DWARF]") && m.contains("subprograms")),
        "DWARF apply summary: {msgs:?}"
    );
    let bytes = [
        0x8B, 0x07, // mov eax, [rdi]      (p->value)
        0x8B, 0x4F, 0x08, // mov ecx, [rdi+8] (p->next, for offset rewrite)
        0x01, 0xC8, // add eax, ecx
        0xC3,
    ];
    db.format = "raw".to_string();
    db.isa = "x86_64".to_string();
    db.functions = vec![Function {
        addr: 0x401000,
        end: 0x401000 + bytes.len() as u64,
        name: "f".to_string(),
        instructions: linear_sweep(&bytes, 0x401000),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }];
    let func = db.functions[0].clone();
    let text = decompilation_craft::decompilers::by_id("hexrays")
        .decompile(&db, &func)
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        text.contains("p->value"),
        "DWARF-derived struct field rewrite at offset 0:\n{text}"
    );
    assert!(
        text.contains("p->next"),
        "DWARF-derived struct field rewrite at offset 8:\n{text}"
    );
}

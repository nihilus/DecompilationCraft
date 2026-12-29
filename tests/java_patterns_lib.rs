//! Java 21+ pattern-matching reconstruction (JVMS class files >= 65,
//! preview minor 65535) on hand-built `.class` files loaded through
//! `formats::load` and rendered through the Java frontend backend.

mod common;

use common::classfile::{ClassBuilder, push_attr, push_u2, push_u4};
use decompilation_craft::decompiler::{DecompilerBackend, JavaBackend};
use decompilation_craft::formats::load;
use std::collections::HashMap;

/// Minimal bytecode assembler with named labels and 16-bit branches.
#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: HashMap<String, u16>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }
    fn op(&mut self, b: u8) {
        self.code.push(b);
    }
    fn ops(&mut self, bs: &[u8]) {
        self.code.extend_from_slice(bs);
    }
    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len() as u16);
    }
    fn branch(&mut self, opcode: u8, target: &str) {
        self.fixups.push((self.code.len(), target.to_string()));
        self.code.push(opcode);
        self.code.extend_from_slice(&[0, 0]);
    }
    fn aload(&mut self, slot: u16) {
        if slot < 4 {
            self.op(0x2a + slot as u8);
        } else {
            self.ops(&[0x19, slot as u8]);
        }
    }
    fn astore(&mut self, slot: u16) {
        if slot < 4 {
            self.op(0x4b + slot as u8);
        } else {
            self.ops(&[0x3a, slot as u8]);
        }
    }
    fn cp_ref(&mut self, opcode: u8, idx: u16) {
        self.ops(&[opcode, (idx >> 8) as u8, (idx & 0xff) as u8]);
    }
    fn finish(mut self) -> Vec<u8> {
        for (pos, target) in &self.fixups {
            let rel = self.labels[target] as i32 - *pos as i32;
            let rel = rel as i16;
            self.code[pos + 1..pos + 3].copy_from_slice(&rel.to_be_bytes());
        }
        self.code
    }
}

fn type_test(a: &mut Asm, scrut_slot: u16, ty_idx: u16, var_slot: u16, fail_label: &str) {
    a.aload(scrut_slot);
    a.cp_ref(0xc1, ty_idx); // instanceof
    a.branch(0x99, fail_label); // ifeq
    a.aload(scrut_slot);
    a.cp_ref(0xc0, ty_idx); // checkcast
    a.astore(var_slot);
}

struct MethodSpec {
    access: u16,
    name: String,
    desc: String,
    max_stack: u16,
    max_locals: u16,
    code: Vec<u8>,
}

fn build_class(
    cp: &mut ClassBuilder,
    this: &str,
    super_name: &str,
    access: u16,
    minor: u16,
    major: u16,
    methods: Vec<MethodSpec>,
    record: Option<Vec<(&str, &str)>>,
) -> Vec<u8> {
    let this_class = cp.class(this);
    let super_class = cp.class(super_name);
    let code_name = cp.utf8("Code");
    let record_name = cp.utf8("Record");
    let method_indices: Vec<(u16, u16)> = methods
        .iter()
        .map(|m| (cp.utf8(&m.name), cp.utf8(&m.desc)))
        .collect();
    let record_indices: Vec<(u16, u16)> = record
        .as_ref()
        .map(|comps| {
            comps
                .iter()
                .map(|(n, d)| (cp.utf8(n), cp.utf8(d)))
                .collect()
        })
        .unwrap_or_default();

    let mut out = Vec::new();
    out.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    push_u2(&mut out, minor);
    push_u2(&mut out, major);
    push_u2(&mut out, cp.count());
    out.extend_from_slice(&cp.bytes);
    push_u2(&mut out, access);
    push_u2(&mut out, this_class);
    push_u2(&mut out, super_class);
    push_u2(&mut out, 0); // interfaces
    push_u2(&mut out, 0); // fields
    push_u2(&mut out, methods.len() as u16);
    for (m, (name_idx, desc_idx)) in methods.iter().zip(method_indices.iter()) {
        push_u2(&mut out, m.access);
        push_u2(&mut out, *name_idx);
        push_u2(&mut out, *desc_idx);
        push_u2(&mut out, 1); // one attribute: Code
        let mut attr = Vec::new();
        push_u2(&mut attr, m.max_stack);
        push_u2(&mut attr, m.max_locals);
        push_u4(&mut attr, m.code.len() as u32);
        attr.extend_from_slice(&m.code);
        push_u2(&mut attr, 0); // exception_table_length
        push_u2(&mut attr, 0); // code attributes_count
        push_attr(&mut out, code_name, &attr);
    }
    match &record {
        Some(comps) => {
            push_u2(&mut out, 1); // class attributes
            let mut body = Vec::new();
            push_u2(&mut body, comps.len() as u16);
            for (n, d) in &record_indices {
                push_u2(&mut body, *n);
                push_u2(&mut body, *d);
                push_u2(&mut body, 0); // component attributes_count
            }
            push_attr(&mut out, record_name, &body);
        }
        None => push_u2(&mut out, 0),
    }
    out
}

/// `static int describe(Object o)`:
/// `if (o instanceof String s) return s.length(); return 0;`
fn instanceof_class(minor: u16, major: u16) -> Vec<u8> {
    let mut cp = ClassBuilder::new();
    let string_idx = cp.class("java/lang/String");
    let length_ref = cp.method_ref("java/lang/String", "length", "()I");
    let mut a = Asm::new();
    type_test(&mut a, 0, string_idx, 1, "L1");
    a.aload(1);
    a.cp_ref(0xb6, length_ref); // invokevirtual
    a.op(0xac); // ireturn
    a.label("L1");
    a.op(0x03); // iconst_0
    a.op(0xac); // ireturn
    build_class(
        &mut cp,
        "PatternsTest",
        "java/lang/Object",
        0x0021,
        minor,
        major,
        vec![MethodSpec {
            access: 0x0009,
            name: "describe".to_string(),
            desc: "(Ljava/lang/Object;)I".to_string(),
            max_stack: 2,
            max_locals: 2,
            code: a.finish(),
        }],
        None,
    )
}

fn pseudo_of(bytes: &[u8], method: &str) -> (decompilation_craft::model::Database, String) {
    let db = load(bytes, None).expect("synthetic class should load");
    let func = db
        .functions
        .iter()
        .find(|f| f.name.contains(method))
        .unwrap_or_else(|| panic!("{method} method loaded; have {:?}", db.functions.len()));
    let pseudo = JavaBackend
        .decompile(&db, func)
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");
    (db, pseudo)
}

#[test]
fn instanceof_type_pattern_renders_binding() {
    let (_, pseudo) = pseudo_of(&instanceof_class(0, 65), "describe");
    assert!(
        pseudo.contains("instanceof java.lang.String local1"),
        "instanceof pattern not rendered:\n{pseudo}"
    );
}

#[test]
fn type_switch_with_three_cases_and_default() {
    let mut cp = ClassBuilder::new();
    let string_idx = cp.class("java/lang/String");
    let integer_idx = cp.class("java/lang/Integer");
    let builder_idx = cp.class("java/lang/StringBuilder");
    let length_ref = cp.method_ref("java/lang/String", "length", "()I");
    let int_value_ref = cp.method_ref("java/lang/Integer", "intValue", "()I");
    let builder_len_ref = cp.method_ref("java/lang/StringBuilder", "length", "()I");

    let mut a = Asm::new();
    // case String s -> result = s.length()
    type_test(&mut a, 0, string_idx, 1, "T2");
    a.aload(1);
    a.cp_ref(0xb6, length_ref);
    a.op(0x3d); // istore_2
    a.branch(0xa7, "END"); // goto
    // case Integer i -> result = i.intValue()
    a.label("T2");
    type_test(&mut a, 0, integer_idx, 1, "T3");
    a.aload(1);
    a.cp_ref(0xb6, int_value_ref);
    a.op(0x3d);
    a.branch(0xa7, "END");
    // case StringBuilder b -> result = b.length()
    a.label("T3");
    type_test(&mut a, 0, builder_idx, 1, "DEF");
    a.aload(1);
    a.cp_ref(0xb6, builder_len_ref);
    a.op(0x3d);
    a.branch(0xa7, "END");
    // default -> result = 0 (falls through into END)
    a.label("DEF");
    a.op(0x03); // iconst_0
    a.op(0x3d); // istore_2
    a.label("END");
    a.op(0x1c); // iload_2
    a.op(0xac); // ireturn

    let bytes = build_class(
        &mut cp,
        "PatternsTest",
        "java/lang/Object",
        0x0021,
        0,
        65,
        vec![MethodSpec {
            access: 0x0009,
            name: "classify".to_string(),
            desc: "(Ljava/lang/Object;)I".to_string(),
            max_stack: 2,
            max_locals: 3,
            code: a.finish(),
        }],
        None,
    );
    let (_, pseudo) = pseudo_of(&bytes, "classify");
    for needle in [
        "switch (",
        "case java.lang.String local1 ->",
        "case java.lang.Integer local1 ->",
        "case java.lang.StringBuilder local1 ->",
        "default ->",
    ] {
        assert!(
            pseudo.contains(needle),
            "pseudo missing {needle:?}:\n{pseudo}"
        );
    }
}

#[test]
fn guarded_type_pattern_in_switch() {
    let mut cp = ClassBuilder::new();
    let string_idx = cp.class("java/lang/String");
    let integer_idx = cp.class("java/lang/Integer");
    let length_ref = cp.method_ref("java/lang/String", "length", "()I");
    let int_value_ref = cp.method_ref("java/lang/Integer", "intValue", "()I");

    let mut a = Asm::new();
    // case String s when (s.length() > 0) -> result = s.length()
    type_test(&mut a, 0, string_idx, 1, "T2");
    a.aload(1);
    a.cp_ref(0xb6, length_ref);
    a.op(0x03); // iconst_0
    a.branch(0xa4, "T2"); // if_icmple -> next case when guard fails
    a.aload(1);
    a.cp_ref(0xb6, length_ref);
    a.op(0x3d); // istore_2
    a.branch(0xa7, "END");
    // case Integer i -> result = i.intValue()
    a.label("T2");
    type_test(&mut a, 0, integer_idx, 1, "DEF");
    a.aload(1);
    a.cp_ref(0xb6, int_value_ref);
    a.op(0x3d);
    a.branch(0xa7, "END");
    a.label("DEF");
    a.op(0x02); // iconst_m1
    a.op(0x3d);
    a.label("END");
    a.op(0x1c); // iload_2
    a.op(0xac);

    let bytes = build_class(
        &mut cp,
        "PatternsTest",
        "java/lang/Object",
        0x0021,
        0,
        65,
        vec![MethodSpec {
            access: 0x0009,
            name: "guarded".to_string(),
            desc: "(Ljava/lang/Object;)I".to_string(),
            max_stack: 2,
            max_locals: 3,
            code: a.finish(),
        }],
        None,
    );
    let (_, pseudo) = pseudo_of(&bytes, "guarded");
    for needle in [
        "switch (",
        "case java.lang.String local1 when (",
        "default ->",
    ] {
        assert!(
            pseudo.contains(needle),
            "pseudo missing {needle:?}:\n{pseudo}"
        );
    }
}

#[test]
fn record_pattern_renders_components_in_order() {
    let mut cp = ClassBuilder::new();
    let point_idx = cp.class("Point");
    let x_ref = cp.method_ref("Point", "x", "()I");
    let y_ref = cp.method_ref("Point", "y", "()I");

    let mut a = Asm::new();
    // if (o instanceof Point(int x, int y)) return x + y; return 0;
    type_test(&mut a, 0, point_idx, 1, "L1");
    a.aload(1);
    a.cp_ref(0xb6, x_ref); // invokevirtual Point.x()I
    a.op(0x3d); // istore_2
    a.aload(1);
    a.cp_ref(0xb6, y_ref); // invokevirtual Point.y()I
    a.op(0x3e); // istore_3
    a.op(0x1c); // iload_2
    a.op(0x1d); // iload_3
    a.op(0x60); // iadd
    a.op(0xac); // ireturn
    a.label("L1");
    a.op(0x03);
    a.op(0xac);

    let bytes = build_class(
        &mut cp,
        "Point",
        "java/lang/Record",
        0x0031, // public | final (record) | super
        0,
        65,
        vec![MethodSpec {
            access: 0x0009,
            name: "sum".to_string(),
            desc: "(Ljava/lang/Object;)I".to_string(),
            max_stack: 2,
            max_locals: 4,
            code: a.finish(),
        }],
        Some(vec![("x", "I"), ("y", "I")]),
    );
    let (_, pseudo) = pseudo_of(&bytes, "sum");
    for needle in ["instanceof Point(int local2, int local3)"] {
        assert!(
            pseudo.contains(needle),
            "pseudo missing {needle:?}:\n{pseudo}"
        );
    }
}

#[test]
fn class_version_69_preview_accepted_and_noted() {
    let bytes = instanceof_class(65535, 69);
    let db = load(&bytes, None).expect("version 69.65535 (preview) should load");
    let messages = db.load_messages.join("\n");
    for needle in ["69.65535", "Java 25", "preview"] {
        assert!(
            messages.contains(needle),
            "load messages missing {needle:?}:\n{messages}"
        );
    }
    let err = load(&instanceof_class(65535, 70), None)
        .err()
        .expect("version 70 must be rejected");
    assert!(err.contains("70"), "unexpected error: {err}");
}

#[test]
fn lone_guarded_instanceof_keeps_guard_lines() {
    let mut cp = ClassBuilder::new();
    let string_idx = cp.class("java/lang/String");
    let length_ref = cp.method_ref("java/lang/String", "length", "()I");

    let mut a = Asm::new();
    // if (o instanceof String s && s.length() > 0) return s.length(); return -1;
    type_test(&mut a, 0, string_idx, 1, "L1");
    a.aload(1);
    a.cp_ref(0xb6, length_ref);
    a.op(0x03); // iconst_0
    a.branch(0xa4, "L1"); // if_icmple L1 (guard fails)
    a.aload(1);
    a.cp_ref(0xb6, length_ref);
    a.op(0xac); // ireturn
    a.label("L1");
    a.op(0x02); // iconst_m1
    a.op(0xac); // ireturn

    let bytes = build_class(
        &mut cp,
        "PatternsTest",
        "java/lang/Object",
        0x0021,
        0,
        65,
        vec![MethodSpec {
            access: 0x0009,
            name: "positive".to_string(),
            desc: "(Ljava/lang/Object;)I".to_string(),
            max_stack: 2,
            max_locals: 2,
            code: a.finish(),
        }],
        None,
    );
    let (_, pseudo) = pseudo_of(&bytes, "positive");
    assert!(
        pseudo.contains("instanceof java.lang.String local1"),
        "instanceof pattern not rendered:\n{pseudo}"
    );
    let compact: String = pseudo.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(
        compact.contains(".length()") && compact.contains("t0<=0"),
        "lone guard condition not kept:\n{pseudo}"
    );
    assert!(
        !compact.contains("((java.lang.String)"),
        "raw checkcast line not dropped:\n{pseudo}"
    );
}

#[test]
fn record_pattern_in_type_switch() {
    let mut cp = ClassBuilder::new();
    let point_idx = cp.class("Point");
    let x_ref = cp.method_ref("Point", "x", "()I");
    let y_ref = cp.method_ref("Point", "y", "()I");
    let string_idx = cp.class("java/lang/String");
    let length_ref = cp.method_ref("java/lang/String", "length", "()I");

    let mut a = Asm::new();
    // case Point(int x, int y) -> result = x + y
    type_test(&mut a, 0, point_idx, 1, "T2");
    a.aload(1);
    a.cp_ref(0xb6, x_ref);
    a.op(0x3d); // istore_2
    a.aload(1);
    a.cp_ref(0xb6, y_ref);
    a.op(0x3e); // istore_3
    a.op(0x1c); // iload_2
    a.op(0x1d); // iload_3
    a.op(0x60); // iadd
    a.ops(&[0x36, 4]); // istore 4
    a.branch(0xa7, "END"); // goto
    // case String s -> result = s.length()
    a.label("T2");
    type_test(&mut a, 0, string_idx, 1, "DEF");
    a.aload(1);
    a.cp_ref(0xb6, length_ref);
    a.ops(&[0x36, 4]); // istore 4
    a.branch(0xa7, "END");
    // default -> result = 0 (falls through into END)
    a.label("DEF");
    a.op(0x03); // iconst_0
    a.ops(&[0x36, 4]); // istore 4
    a.label("END");
    a.ops(&[0x15, 4]); // iload 4
    a.op(0xac); // ireturn

    let bytes = build_class(
        &mut cp,
        "Point",
        "java/lang/Record",
        0x0031, // public | final (record) | super
        0,
        65,
        vec![MethodSpec {
            access: 0x0009,
            name: "classify".to_string(),
            desc: "(Ljava/lang/Object;)I".to_string(),
            max_stack: 2,
            max_locals: 5,
            code: a.finish(),
        }],
        Some(vec![("x", "I"), ("y", "I")]),
    );
    let (_, pseudo) = pseudo_of(&bytes, "classify");
    for needle in [
        "switch (",
        "case Point(int local2, int local3) ->",
        "case java.lang.String local1 ->",
        "default ->",
    ] {
        assert!(
            pseudo.contains(needle),
            "pseudo missing {needle:?}:\n{pseudo}"
        );
    }
    let compact: String = pseudo.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(
        !compact.contains(".x()") && !compact.contains(".y()"),
        "record accessor lines not dropped inside switch:\n{pseudo}"
    );
}

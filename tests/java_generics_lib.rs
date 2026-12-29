//! JVM `Signature` attribute generics (JVMS §4.7.9, §4.7.9.1): class,
//! field and method signatures rendered as Java source on hand-built
//! `.class` files loaded through `formats::load` and rendered through the
//! Java frontend backend.

mod common;

use common::classfile::{ClassBuilder, push_attr, push_u2, push_u4};
use decompilation_craft::decompiler::{DecompilerBackend, JavaBackend};
use decompilation_craft::formats::load;

struct MethodFixture<'a> {
    access: u16,
    name: &'a str,
    desc: &'a str,
    signature: Option<&'a str>,
    max_stack: u16,
    max_locals: u16,
    code: &'a [u8],
}

struct FieldFixture<'a> {
    access: u16,
    name: &'a str,
    desc: &'a str,
    signature: Option<&'a str>,
}

struct ClassFixture<'a> {
    this: &'a str,
    super_name: &'a str,
    access: u16,
    signature: Option<&'a str>,
    fields: Vec<FieldFixture<'a>>,
    methods: Vec<MethodFixture<'a>>,
}

fn build_class(fixture: &ClassFixture<'_>) -> Vec<u8> {
    let mut cp = ClassBuilder::new();
    let this_class = cp.class(fixture.this);
    let super_class = cp.class(fixture.super_name);
    let code_attr_idx = cp.utf8("Code");
    let sig_attr_idx = cp.utf8("Signature");

    let class_sig_body = fixture.signature.map(|sig| {
        let mut body = Vec::new();
        push_u2(&mut body, cp.utf8(sig));
        body
    });

    let field_entries: Vec<(u16, u16, u16, Vec<(u16, Vec<u8>)>)> = fixture
        .fields
        .iter()
        .map(|f| {
            let name_idx = cp.utf8(f.name);
            let desc_idx = cp.utf8(f.desc);
            let mut attrs = Vec::new();
            if let Some(sig) = f.signature {
                let mut body = Vec::new();
                push_u2(&mut body, cp.utf8(sig));
                attrs.push((sig_attr_idx, body));
            }
            (f.access, name_idx, desc_idx, attrs)
        })
        .collect();

    let method_entries: Vec<(u16, u16, u16, Vec<(u16, Vec<u8>)>)> = fixture
        .methods
        .iter()
        .map(|m| {
            let name_idx = cp.utf8(m.name);
            let desc_idx = cp.utf8(m.desc);
            let mut code_body = Vec::new();
            push_u2(&mut code_body, m.max_stack);
            push_u2(&mut code_body, m.max_locals);
            push_u4(&mut code_body, m.code.len() as u32);
            code_body.extend_from_slice(m.code);
            push_u2(&mut code_body, 0); // exception_table_length
            push_u2(&mut code_body, 0); // nested attributes
            let mut attrs = vec![(code_attr_idx, code_body)];
            if let Some(sig) = m.signature {
                let mut body = Vec::new();
                push_u2(&mut body, cp.utf8(sig));
                attrs.push((sig_attr_idx, body));
            }
            (m.access, name_idx, desc_idx, attrs)
        })
        .collect();

    let mut out = Vec::new();
    out.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    push_u2(&mut out, 0); // minor
    push_u2(&mut out, 65); // major (Java 21)
    push_u2(&mut out, cp.count());
    out.extend_from_slice(&cp.bytes);
    push_u2(&mut out, fixture.access);
    push_u2(&mut out, this_class);
    push_u2(&mut out, super_class);
    push_u2(&mut out, 0); // interfaces
    push_u2(&mut out, fixture.fields.len() as u16);
    for (access, name_idx, desc_idx, attrs) in &field_entries {
        push_u2(&mut out, *access);
        push_u2(&mut out, *name_idx);
        push_u2(&mut out, *desc_idx);
        push_u2(&mut out, attrs.len() as u16);
        for (attr_idx, body) in attrs {
            push_attr(&mut out, *attr_idx, body);
        }
    }
    push_u2(&mut out, fixture.methods.len() as u16);
    for (access, name_idx, desc_idx, attrs) in &method_entries {
        push_u2(&mut out, *access);
        push_u2(&mut out, *name_idx);
        push_u2(&mut out, *desc_idx);
        push_u2(&mut out, attrs.len() as u16);
        for (attr_idx, body) in attrs {
            push_attr(&mut out, *attr_idx, body);
        }
    }
    push_u2(&mut out, u16::from(class_sig_body.is_some()));
    if let Some(body) = &class_sig_body {
        push_attr(&mut out, sig_attr_idx, body);
    }
    out
}

const RETURN_NULL: &[u8] = &[0x01, 0xb0]; // aconst_null; areturn
const RETURN_ONE: &[u8] = &[0x04, 0xac]; // iconst_1; ireturn
const RETURN_VOID: &[u8] = &[0xb1]; // return

fn generic_class() -> Vec<u8> {
    build_class(&ClassFixture {
        this: "Box",
        super_name: "java/lang/Object",
        access: 0x0021,
        signature: Some("<T:Ljava/lang/Object;>Ljava/lang/Object;Ljava/lang/Iterable<TT;>;"),
        fields: vec![FieldFixture {
            access: 0x0002,
            name: "values",
            desc: "Ljava/util/List;",
            signature: Some("Ljava/util/List<TT;>;"),
        }],
        methods: vec![
            MethodFixture {
                access: 0x0009,
                name: "f",
                desc: "([Ljava/lang/Object;)Ljava/util/List;",
                signature: Some("<T:Ljava/lang/Object;>([TT;)Ljava/util/List<+TT;>;"),
                max_stack: 1,
                max_locals: 1,
                code: RETURN_NULL,
            },
            MethodFixture {
                access: 0x0001,
                name: "getNames",
                desc: "()Ljava/util/List;",
                signature: Some("()Ljava/util/List<Ljava/lang/String;>;"),
                max_stack: 1,
                max_locals: 1,
                code: RETURN_NULL,
            },
            MethodFixture {
                access: 0x0009,
                name: "g",
                desc: "(Ljava/util/Map;LOuter$Inner;)Ljava/lang/Object;",
                signature: Some(
                    "<U::Ljava/lang/Comparable<TU;>;>\
                     (Ljava/util/Map<Ljava/lang/String;-TU;>;\
                     LOuter<TU;>.Inner<Ljava/lang/String;>;)TU;\
                     ^Ljava/io/IOException;",
                ),
                max_stack: 1,
                max_locals: 2,
                code: RETURN_NULL,
            },
            MethodFixture {
                access: 0x0009,
                name: "compare",
                desc: "(Ljava/lang/Object;Ljava/lang/Object;)I",
                signature: Some("<T:Ljava/lang/Object;:Ljava/lang/Comparable<TT;>;>(TT;TT;)I"),
                max_stack: 1,
                max_locals: 2,
                code: RETURN_ONE,
            },
        ],
    })
}

fn method_func<'a>(
    db: &'a decompilation_craft::model::Database,
    name: &str,
) -> &'a decompilation_craft::model::Function {
    db.functions
        .iter()
        .find(|f| f.name.contains(&format!(".{name}(")))
        .unwrap_or_else(|| panic!("method {name} loaded; have {:?}", db.functions.len()))
}

fn render(db: &decompilation_craft::model::Database, name: &str) -> String {
    JavaBackend
        .decompile(db, method_func(db, name))
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn class_field_and_method_signatures_render_generic_java() {
    let db = load(&generic_class(), None).expect("synthetic generic class should load");
    assert_eq!(db.format, "java", "load messages: {:?}", db.load_messages);

    let messages = db.load_messages.join("\n");
    for needle in [
        "[java] class Signature Box<T> extends java.lang.Object implements java.lang.Iterable<T>",
        "[java] Field Box.values: java.util.List<T>",
    ] {
        assert!(
            messages.contains(needle),
            "load messages missing {needle:?}:\n{messages}"
        );
    }
    assert!(
        !messages.contains("skipped malformed Signature"),
        "well-formed signatures must not be reported malformed:\n{messages}"
    );

    assert_eq!(
        db.java_method_signatures
            .get(&method_func(&db, "f").addr)
            .map(String::as_str),
        Some("public static <T> java.util.List<? extends T> f(T[] arg0)")
    );
    assert_eq!(
        method_func(&db, "f").prototype,
        "public static <T> java.util.List<? extends T> f(T[] arg0)"
    );

    let f = render(&db, "f");
    assert!(
        f.contains("public static <T> java.util.List<? extends T> f(T[] arg0)"),
        "generic method header not rendered:\n{f}"
    );
    assert!(f.contains("return null;"), "method body lost:\n{f}");

    let get_names = render(&db, "getNames");
    assert!(
        get_names.contains("public java.util.List<java.lang.String> getNames()"),
        "generic return type not rendered:\n{get_names}"
    );

    let g = render(&db, "g");
    assert!(
        g.contains(
            "public static <U extends java.lang.Comparable<U>> \
             U g(java.util.Map<java.lang.String, ? super U> arg0, \
             Outer<U>.Inner<java.lang.String> arg1) throws java.io.IOException"
        ),
        "interface bound, wildcard super, nested class or throws not rendered:\n{g}"
    );

    let compare = render(&db, "compare");
    assert!(
        compare.contains(
            "public static <T extends java.lang.Comparable<T>> int compare(T arg0, T arg1)"
        ),
        "multi-bound type parameter not rendered:\n{compare}"
    );
}

#[test]
fn malformed_signatures_are_skipped_without_losing_descriptor_fallback() {
    let bytes = build_class(&ClassFixture {
        this: "Bad",
        super_name: "java/lang/Object",
        access: 0x0021,
        signature: Some("<T:Ljava/lang/Object;"),
        fields: vec![FieldFixture {
            access: 0x0002,
            name: "broken",
            desc: "Ljava/util/List;",
            signature: Some("Ljava/util/List<"),
        }],
        methods: vec![MethodFixture {
            access: 0x0009,
            name: "m",
            desc: "(I)V",
            signature: Some("(I"),
            max_stack: 0,
            max_locals: 1,
            code: RETURN_VOID,
        }],
    });
    let db = load(&bytes, None).expect("class with malformed signatures should still load");
    assert_eq!(
        db.functions.len(),
        1,
        "load messages: {:?}",
        db.load_messages
    );

    let messages = db.load_messages.join("\n");
    assert_eq!(
        messages.matches("skipped malformed Signature").count(),
        3,
        "expected class, field and method Signature notes:\n{messages}"
    );
    assert!(
        !messages.contains("[java] class Signature Bad"),
        "malformed class Signature must not render:\n{messages}"
    );
    assert!(
        !messages.contains("[java] Field Bad.broken"),
        "malformed field Signature must not render:\n{messages}"
    );
    assert!(
        db.java_method_signatures.is_empty(),
        "malformed method Signature must not enter metadata: {:?}",
        db.java_method_signatures
    );

    let pseudo = render(&db, "m");
    assert!(
        pseudo.contains("public static void m(int arg0)"),
        "descriptor fallback header lost:\n{pseudo}"
    );
}

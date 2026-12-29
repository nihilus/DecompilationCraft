//! Java Record / NestHost / NestMembers / InnerClasses attributes
//! (JVMS §4.7.30, §4.7.28, §4.7.29, §4.7.6) on hand-built `.class`
//! files loaded through `formats::load`.
//!
//! The main fixture is a record class `Point` with components
//! `x D`, `y D`, a `NestHost` pointing at `Outer`, and an
//! `InnerClasses` entry for `Point$Inner`. A record class carries
//! `ACC_FINAL` (0x0010, JVMS Table 4.1-B) plus `ACC_SUPER`; its
//! superclass here is `java.lang.Record`, as `javac` emits.

mod common;

use common::classfile::{ClassBuilder, push_attr, push_u2, push_u4};
use decompilation_craft::formats::load;

#[derive(Clone, Copy)]
struct InnerSpec {
    inner: &'static str,
    outer: Option<&'static str>,
    name: Option<&'static str>,
    flags: u16,
}

#[derive(Clone)]
struct ClassSpec {
    this: &'static str,
    super_name: &'static str,
    access: u16,
    record: Option<Vec<(&'static str, &'static str)>>,
    record_attr_name: &'static str,
    nest_host: Option<&'static str>,
    nest_members: Option<Vec<&'static str>>,
    inner: Vec<InnerSpec>,
    malformed_record: bool,
    malformed_nest_host: bool,
}

impl Default for ClassSpec {
    fn default() -> Self {
        Self {
            this: "Point",
            super_name: "java/lang/Record",
            access: 0x0031, // public | final (0x0010) | super
            record: None,
            record_attr_name: "Record",
            nest_host: None,
            nest_members: None,
            inner: Vec::new(),
            malformed_record: false,
            malformed_nest_host: false,
        }
    }
}

fn build_class(spec: &ClassSpec) -> Vec<u8> {
    let mut cp = ClassBuilder::new();

    // Attribute bodies are built first so every cp entry they refer
    // to is registered before the pool is serialised.
    let record_body = spec.record.as_ref().map(|components| {
        let mut body = Vec::new();
        let count = if spec.malformed_record {
            components.len() as u16 + 1
        } else {
            components.len() as u16
        };
        push_u2(&mut body, count);
        for (i, (name, desc)) in components.iter().enumerate() {
            push_u2(&mut body, cp.utf8(name));
            push_u2(&mut body, cp.utf8(desc));
            if i == 0 {
                // One nested dummy attribute; the parser must skip it.
                push_u2(&mut body, 1);
                push_u2(&mut body, cp.utf8("Signature"));
                push_u4(&mut body, 2);
                body.extend_from_slice(b"D\x00");
            } else {
                push_u2(&mut body, 0);
            }
        }
        body
    });
    let record_attr_idx = cp.utf8(spec.record_attr_name);

    let nest_host_body = spec.nest_host.map(|host| {
        let idx = cp.class(host);
        if spec.malformed_nest_host {
            vec![0x12]
        } else {
            let mut body = Vec::new();
            push_u2(&mut body, idx);
            body
        }
    });
    let nest_host_attr_idx = cp.utf8("NestHost");

    let nest_members_body = spec.nest_members.as_ref().map(|members| {
        let mut body = Vec::new();
        push_u2(&mut body, members.len() as u16);
        for m in members {
            push_u2(&mut body, cp.class(m));
        }
        body
    });
    let nest_members_attr_idx = cp.utf8("NestMembers");

    let inner_body = if spec.inner.is_empty() {
        None
    } else {
        let mut body = Vec::new();
        push_u2(&mut body, spec.inner.len() as u16);
        for e in &spec.inner {
            push_u2(&mut body, cp.class(e.inner));
            match e.outer {
                Some(outer) => push_u2(&mut body, cp.class(outer)),
                None => push_u2(&mut body, 0),
            }
            match e.name {
                Some(name) => push_u2(&mut body, cp.utf8(name)),
                None => push_u2(&mut body, 0),
            }
            push_u2(&mut body, e.flags);
        }
        Some(body)
    };
    let inner_attr_idx = cp.utf8("InnerClasses");

    let this_class = cp.class(spec.this);
    let super_class = cp.class(spec.super_name);

    let mut out = Vec::new();
    out.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    push_u2(&mut out, 0); // minor
    push_u2(&mut out, 60); // major (Java 16: Record attribute exists)
    push_u2(&mut out, cp.count());
    out.extend_from_slice(&cp.bytes);
    push_u2(&mut out, spec.access);
    push_u2(&mut out, this_class);
    push_u2(&mut out, super_class);
    push_u2(&mut out, 0); // interfaces
    push_u2(&mut out, 0); // fields
    push_u2(&mut out, 0); // methods

    let n_attrs = [
        record_body.is_some(),
        nest_host_body.is_some(),
        nest_members_body.is_some(),
        inner_body.is_some(),
    ]
    .iter()
    .filter(|&&b| b)
    .count() as u16;
    push_u2(&mut out, n_attrs);
    if let Some(body) = &record_body {
        push_attr(&mut out, record_attr_idx, body);
    }
    if let Some(body) = &nest_host_body {
        push_attr(&mut out, nest_host_attr_idx, body);
    }
    if let Some(body) = &nest_members_body {
        push_attr(&mut out, nest_members_attr_idx, body);
    }
    if let Some(body) = &inner_body {
        push_attr(&mut out, inner_attr_idx, body);
    }
    out
}

fn messages(db: &decompilation_craft::model::Database) -> String {
    db.load_messages.join("\n")
}

#[test]
fn record_components_nest_host_and_inner_classes_surface() {
    let spec = ClassSpec {
        record: Some(vec![("x", "D"), ("y", "D")]),
        nest_host: Some("Outer"),
        inner: vec![InnerSpec {
            inner: "Point$Inner",
            outer: Some("Point"),
            name: Some("Inner"),
            flags: 0x0009, // public static
        }],
        ..Default::default()
    };
    let db = load(&build_class(&spec), None).expect("synthetic record class should load");
    assert_eq!(db.format, "java", "load messages: {:?}", db.load_messages);

    let messages = messages(&db);
    for needle in [
        "[java] Record Point: x double (D), y double (D)",
        "[java] NestHost: Outer members=[Point]",
        "[java] Point: InnerClasses entries=[Point$Inner (public static)]",
    ] {
        assert!(
            messages.contains(needle),
            "load messages missing {needle:?}:\n{messages}"
        );
    }

    // LocalType: components in order, sequential guessed offsets.
    let lt = db
        .local_types
        .iter()
        .find(|t| t.name == "Point")
        .expect("Point LocalType present");
    assert_eq!(lt.size, 16, "two 8-byte double components");
    assert_eq!(
        lt.fields,
        vec![
            ("double".to_string(), "x".to_string(), 0usize),
            ("double".to_string(), "y".to_string(), 8usize),
        ]
    );
}

#[test]
fn nested_record_self_inner_class_entry_surfaces() {
    let spec = ClassSpec {
        this: "Outer$Point",
        record: Some(vec![("x", "D")]),
        nest_host: Some("Outer"),
        inner: vec![InnerSpec {
            inner: "Outer$Point",
            outer: Some("Outer"),
            name: Some("Point"),
            flags: 0x0019, // public static final
        }],
        ..Default::default()
    };
    let db = load(&build_class(&spec), None).expect("synthetic nested record should load");
    let messages = messages(&db);
    for needle in [
        "[java] Record Outer$Point: x double (D)",
        "[java] NestHost: Outer members=[Outer$Point]",
        "[java] Outer$Point: InnerClasses inner=Outer$Point name=Point outer=Outer \
         flags=public static final (0x0019)",
    ] {
        assert!(
            messages.contains(needle),
            "load messages missing {needle:?}:\n{messages}"
        );
    }
}

#[test]
fn nest_members_host_surfaces_member_list_and_self_entry() {
    let spec = ClassSpec {
        this: "Outer",
        super_name: "java/lang/Object",
        access: 0x0021, // public super
        nest_members: Some(vec!["Outer$Point", "Outer$Inner"]),
        inner: vec![
            InnerSpec {
                inner: "Outer",
                outer: None,
                name: None,
                flags: 0x0001, // public
            },
            InnerSpec {
                inner: "Outer$Point",
                outer: Some("Outer"),
                name: Some("Point"),
                flags: 0x0011, // public final
            },
        ],
        ..Default::default()
    };
    let db = load(&build_class(&spec), None).expect("synthetic nest host should load");
    let messages = messages(&db);
    for needle in [
        "[java] NestHost: Outer members=[Outer$Point, Outer$Inner]",
        "[java] Outer: InnerClasses inner=Outer name=<anonymous> outer=<none> \
         flags=public (0x0001)",
        "[java] Outer: InnerClasses entries=[Outer$Point (public final)]",
    ] {
        assert!(
            messages.contains(needle),
            "load messages missing {needle:?}:\n{messages}"
        );
    }
}

#[test]
fn malformed_record_and_nest_host_are_skipped_with_message() {
    let spec = ClassSpec {
        record: Some(vec![("x", "D"), ("y", "D")]),
        malformed_record: true,
        nest_host: Some("Outer"),
        malformed_nest_host: true,
        inner: vec![InnerSpec {
            inner: "Point$Inner",
            outer: Some("Point"),
            name: Some("Inner"),
            flags: 0x0009,
        }],
        ..Default::default()
    };
    let db = load(&build_class(&spec), None)
        .expect("class with malformed Record/NestHost should still load");
    assert_eq!(db.format, "java", "load messages: {:?}", db.load_messages);

    let messages = messages(&db);
    for needle in ["skipped malformed Record", "skipped malformed NestHost"] {
        assert!(
            messages.contains(needle),
            "load messages missing {needle:?}:\n{messages}"
        );
    }
    assert!(
        !messages.contains("[java] Record Point:"),
        "malformed Record must not produce a Record line:\n{messages}"
    );
    assert!(
        db.local_types.iter().all(|t| t.name != "Point"),
        "malformed Record must not produce a LocalType: {:?}",
        db.local_types
    );
    // Sibling attribute detail survives.
    assert!(
        messages.contains("[java] Point: InnerClasses entries=[Point$Inner (public static)]"),
        "InnerClasses detail lost alongside malformed siblings:\n{messages}"
    );
}

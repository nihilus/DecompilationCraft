//! Library tests for the C/C++ header loader in
//! `src/symbols/cheader.rs`, exercised through the public
//! `decompilation_craft::symbols::cheader::apply_cheader` API on
//! synthetic header fixtures written to a temp dir (no binary needed:
//! the database is hand-built stubs).

mod common;

use std::path::{Path, PathBuf};

use decompilation_craft::model::{Database, Function};
use decompilation_craft::symbols::cheader::apply_cheader;

fn stub_function(name: &str) -> Function {
    Function {
        addr: 0x401000,
        end: 0x401010,
        name: name.to_string(),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, text).expect("write fixture");
    p
}

const SECOND_H: &str = r#"
struct Shared { short s; long l; };
typedef struct Shared Shared_t;
extern int shared_counter;
int shared_helper(char *name, int flags);
"#;

const MAIN_H: &str = r#"
#pragma once
#include "second.h"
#define MAX_COUNT 0x100
#define GREETING "hi there"
#define FNLIKE(x) ((x) + 1)
#if 0
typedef int DisabledBranch;
#endif
#ifdef MAX_COUNT
typedef int HasMax;
#endif
#ifndef MAX_COUNT
typedef int NoMax;
#else
typedef int HasMaxElse;
#endif
#if defined(GREETING) && !defined(MISSING)
typedef int Guarded;
#endif
#define WINAPI __stdcall
#define EMPTY_API
typedef unsigned long my_size_t;
typedef int (*cmp_fn)(const void *, const void *);
enum Color { RED, GREEN = 5, BLUE };
struct Point { int x; int y; };
struct Flags { unsigned int a : 3; unsigned int b : 5; char c; int arr[4]; };
struct Sized { char buf[MAX_COUNT]; };
union Value { int i; double d; };
struct Widget;
namespace Ns {
  class Widget : public Base {
  public:
    Widget();
    virtual int draw(int scale) const noexcept;
    static Widget *create(void);
  private:
    int count_;
    char *label_;
  protected:
    double ratio_;
  };
  int __stdcall compute(int value);
}
WINAPI int winapi_fn(int x);
EMPTY_API int empty_macro_fn(void);
"#;

#[test]
fn header_types_prototypes_constants_and_include() {
    let dir = common::unique_temp_dir("main");
    write(&dir, "second.h", SECOND_H);
    let main_h = write(&dir, "main.h", MAIN_H);

    let mut db = Database::new("test", "x86_64");
    db.functions = vec![
        stub_function("Ns::Widget::draw"),
        stub_function("Ns::Widget::create"),
        // Unqualified db name vs qualified prototype name.
        stub_function("compute"),
        stub_function("shared_helper"),
        stub_function("winapi_fn"),
        stub_function("empty_macro_fn"),
        stub_function("sub_401000"),
    ];

    let msgs = apply_cheader(&mut db, &main_h).expect("apply");
    let summary = &msgs[0];
    assert!(summary.starts_with("[CHEADER] "), "summary: {summary}");
    assert!(summary.contains("prototype(s) matched, "), "{summary}");
    assert!(summary.contains("constant(s)"), "{summary}");

    let ty = |name: &str| {
        db.local_types
            .iter()
            .find(|t| t.name == name)
            .unwrap_or_else(|| {
                panic!(
                    "type {name} present; have {:?}",
                    db.local_types.iter().map(|t| &t.name).collect::<Vec<_>>()
                )
            })
            .clone()
    };

    // Struct layout: natural alignment, LP64 sizes.
    let point = ty("Point");
    assert_eq!(point.size, 8);
    assert_eq!(
        point.fields,
        vec![
            ("int".to_string(), "x".to_string(), 0),
            ("int".to_string(), "y".to_string(), 4),
        ]
    );

    // Bitfields share a container; array bounds ride on the name.
    let flags = ty("Flags");
    assert_eq!(
        flags.fields,
        vec![
            ("unsigned int".to_string(), "a:3".to_string(), 0),
            ("unsigned int".to_string(), "b:5".to_string(), 0),
            ("char".to_string(), "c".to_string(), 4),
            ("int".to_string(), "arr[4]".to_string(), 8),
        ],
        "{flags:?}"
    );
    assert_eq!(flags.size, 24);

    // Union: every field at 0, size = largest member.
    let value = ty("Value");
    assert_eq!(value.size, 8);
    assert!(value.fields.iter().all(|f| f.2 == 0), "{value:?}");

    // Function-pointer typedef: alias + one pseudo-field with the
    // normalized pointer type.
    let cmp = ty("cmp_fn");
    assert!(
        cmp.fields[0].0.contains("(*)(const void *, const void *)"),
        "{cmp:?}"
    );

    // Plain typedef with a computable primitive size (LP64 long = 8).
    assert_eq!(ty("my_size_t").size, 8);

    // Conditional inclusion is evaluated against the defined-set:
    // `#if 0` and `#ifndef MAX_COUNT` (defined above) branches drop
    // out, `#ifdef`/`#else`/`#if defined(...)` branches survive.
    assert!(!db.local_types.iter().any(|t| t.name == "DisabledBranch"));
    assert!(!db.local_types.iter().any(|t| t.name == "NoMax"));
    for name in ["HasMax", "HasMaxElse", "Guarded"] {
        assert!(
            db.local_types.iter().any(|t| t.name == name),
            "conditional typedef {name} present"
        );
    }
    // Object-like macro expansion inside a declaration: the array
    // bound MAX_COUNT expands to 0x100 before layout computation.
    assert_eq!(ty("Sized").size, 256);

    // Enum type + enumerators as fields; constants (auto values
    // incremented after a numeric predecessor) on the message channel.
    let color = ty("Color");
    assert_eq!(color.size, 4);
    assert_eq!(
        color
            .fields
            .iter()
            .map(|f| f.1.as_str())
            .collect::<Vec<_>>(),
        vec!["RED", "GREEN", "BLUE"]
    );
    for line in [
        "[CHEADER] constant MAX_COUNT=0x100",
        "[CHEADER] constant GREETING=\"hi there\"",
        "[CHEADER] constant RED=0",
        "[CHEADER] constant GREEN=5",
        "[CHEADER] constant BLUE=6",
    ] {
        assert!(db.load_messages.iter().any(|m| m == line), "missing {line}");
    }
    // Function-like macros are not constants.
    assert!(!db.load_messages.iter().any(|m| m.contains("FNLIKE")));

    // Included file: type, alias typedef, extern, prototype.
    let shared = ty("Shared");
    assert_eq!(
        shared.fields,
        vec![
            ("short".to_string(), "s".to_string(), 0),
            ("long".to_string(), "l".to_string(), 8),
        ]
    );
    assert_eq!(shared.size, 16);
    assert!(db.local_types.iter().any(|t| t.name == "Shared_t"));
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[CHEADER] extern int shared_counter;"),
        "extern line missing: {:?}",
        db.load_messages
    );
    // Address-less declarations never enter the address-keyed table.
    assert!(
        db.data_symbols.iter().all(|(a, _)| *a != 0),
        "bogus addr-0 data symbol"
    );

    // Class: base pseudo-field first, access prefixed only where it
    // differs from the class default (private); methods are not fields.
    let widget = ty("Ns::Widget");
    assert_eq!(widget.fields[0].1, "base:Base");
    assert_eq!(widget.fields[0].0, "Base");
    assert!(
        widget
            .fields
            .iter()
            .any(|f| f.1 == "count_" && f.0 == "int"),
        "{widget:?}"
    );
    assert!(
        widget
            .fields
            .iter()
            .any(|f| f.1 == "label_" && f.0 == "char *"),
        "{widget:?}"
    );
    assert!(
        widget
            .fields
            .iter()
            .any(|f| f.1 == "ratio_" && f.0 == "protected double"),
        "{widget:?}"
    );
    assert!(!widget.fields.iter().any(|f| f.1.contains("draw")));

    // Prototypes matched onto empty-prototype stubs, by qualified and
    // by unqualified name.
    let proto = |name: &str| {
        db.functions
            .iter()
            .find(|f| f.name == name)
            .unwrap()
            .prototype
            .clone()
    };
    assert_eq!(
        proto("Ns::Widget::draw"),
        "virtual int Ns::Widget::draw(int scale) const noexcept"
    );
    assert_eq!(
        proto("Ns::Widget::create"),
        "static Widget *Ns::Widget::create(void)"
    );
    assert_eq!(proto("compute"), "__stdcall int Ns::compute(int value)");
    assert_eq!(
        proto("shared_helper"),
        "int shared_helper(char *name, int flags)"
    );
    // Object-like macro expansion: WINAPI -> __stdcall (recorded as
    // the calling-convention prefix), EMPTY_API (empty) vanishes.
    assert_eq!(proto("winapi_fn"), "__stdcall int winapi_fn(int x)");
    assert_eq!(proto("empty_macro_fn"), "int empty_macro_fn(void)");
    assert_eq!(proto("sub_401000"), "");
    assert!(summary.contains("6 prototype(s) matched"), "{summary}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn include_guard_double_include_counts_once() {
    let dir = common::unique_temp_dir("guard");
    write(
        &dir,
        "guarded.h",
        "#ifndef GUARDED_H\n#define GUARDED_H\nstruct Guarded { int g; };\nextern int guarded_counter;\n#endif\n",
    );
    let root = write(
        &dir,
        "root.h",
        "#include \"guarded.h\"\n#include \"guarded.h\"\n",
    );
    let mut db = Database::new("test", "x86_64");
    let msgs = apply_cheader(&mut db, &root).expect("apply guarded root");
    assert!(msgs[0].contains("1 extern var(s)"), "{:?}", msgs[0]);
    assert_eq!(
        db.local_types
            .iter()
            .filter(|t| t.name == "Guarded")
            .count(),
        1
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn garbage_header_errors_without_mutating() {
    let dir = common::unique_temp_dir("garbage");
    let bad = dir.join("bad.h");
    std::fs::write(&bad, b"\x00\x01\x02 {{{ ))) ;;; \xff\xfe").expect("write garbage");

    let mut db = Database::new("test", "x86_64");
    db.functions = vec![stub_function("anything")];
    let before_types = db.local_types.len();
    let err = apply_cheader(&mut db, &bad).expect_err("garbage must error");
    assert!(err.contains("no declarations"), "{err}");
    assert_eq!(db.local_types.len(), before_types);
    assert_eq!(db.functions[0].prototype, "");
    assert!(db.load_messages.is_empty());

    // Missing top-level file is an error, also without mutation.
    assert!(apply_cheader(&mut db, &dir.join("missing.h")).is_err());
    assert_eq!(db.local_types.len(), before_types);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn empty_header_is_ok_with_zero_counts() {
    let dir = common::unique_temp_dir("empty");
    let p = write(&dir, "empty.h", "#pragma once\n// nothing here\n");
    let mut db = Database::new("test", "x86_64");
    let msgs = apply_cheader(&mut db, &p).expect("empty header applies");
    assert!(
        msgs[0].contains("0 type(s) parsed (0 added)"),
        "{:?}",
        msgs[0]
    );
    assert!(db.local_types.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

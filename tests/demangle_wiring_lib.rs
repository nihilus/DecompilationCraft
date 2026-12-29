//! Demangler wiring: shared prefilter, public dispatch and the load-time
//! pass over function/import names.

use decompilation_craft::formats::finalize;
use decompilation_craft::model::{Database, Function, Import};
use decompilation_craft::symbols::demangle::{ada, demangle, go_symbol, looks_mangled};

fn func(addr: u64, name: &str) -> Function {
    Function {
        addr,
        end: addr + 1,
        name: name.to_string(),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }
}

#[test]
fn looks_mangled_truth_table() {
    for mangled in [
        "_Z3foov",
        "?foo@@YAXH@Z",
        "_RNvC6mycrate4main",
        "$s6Module7MyClassC3fooyyF",
        "_$s6Module7MyClassC3fooyyF",
        "main.main",
        "runtime.mallocgc",
        "type..eq.foo",
        "go.shape.int",
        "internal/abi.FuncType",
        "github.com/pkg.Name",
        "golang.org/x/sys.Call",
        "pkg..eq.foo",
        "ada__text_io__put__2",
        "_ada__text_io__put__2",
        "system__os_constants__path_max__0",
        "my_pkg__sub__proc__2",
    ] {
        assert!(looks_mangled(mangled), "{mangled}");
    }
    for plain in [
        "plain_name",
        "printf",
        "__libc_start_main",
        "foo__bar",
        "main",
        "internal/foo",
        "puts@plt",
    ] {
        assert!(!looks_mangled(plain), "{plain}");
    }
}

#[test]
fn dispatch_covers_swift_go_ada_and_keeps_c() {
    assert_eq!(demangle("$s6Module7MyClassC3fooyyF"), "Module.MyClass.foo");
    assert_eq!(demangle("_$s6Module7MyClassC3fooyyF"), "Module.MyClass.foo");
    assert_eq!(demangle("main.main"), "main.main");
    assert_eq!(demangle("runtime.mallocgc"), "runtime.mallocgc");
    assert_eq!(demangle("type..eq.foo"), "type.eq.foo");
    assert_eq!(go_symbol("type..eq.foo").as_deref(), Some("type.eq.foo"));
    assert_eq!(
        ada("ada__text_io__put__2").as_deref(),
        Some("Ada.Text_IO.Put")
    );
    assert_eq!(demangle("ada__text_io__put__2"), "Ada.Text_IO.Put");
    assert_eq!(demangle("_ada__text_io__put__2"), "Ada.Text_IO.Put");
    assert_eq!(demangle("my_pkg__sub__proc__2"), "My_Pkg.Sub.Proc");
    assert_eq!(demangle("ada__2"), "ada__2");
    for plain in ["plain_name", "printf", "__libc_start_main", "foo__bar"] {
        assert_eq!(demangle(plain), plain);
    }
}

#[test]
fn load_time_demangles_functions_and_imports() {
    let mut db = Database::new("demangle-wiring", "x86-64");
    db.functions = vec![
        func(0x1000, "$s6Module7MyClassC3fooyyF"),
        func(0x1010, "_$s6Module7MyClassC3fooyyF"),
        func(0x1020, "type..eq.foo"),
        func(0x1030, "main.main"),
        func(0x1040, "ada__text_io__put__2"),
        func(0x1050, "plain_c_func"),
    ];
    db.imports = vec![
        Import {
            name: "$s6Module7MyClassC3fooyyF".to_string(),
            addr: None,
        },
        Import {
            name: "type..eq.foo".to_string(),
            addr: None,
        },
        Import {
            name: "ada__text_io__put__2".to_string(),
            addr: None,
        },
        Import {
            name: "puts".to_string(),
            addr: None,
        },
    ];
    finalize(&mut db);

    let names: Vec<&str> = db.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names[0], "Module.MyClass.foo");
    assert_eq!(names[1], "Module.MyClass.foo");
    assert_eq!(names[2], "type.eq.foo");
    assert_eq!(names[3], "main.main");
    assert_eq!(names[4], "Ada.Text_IO.Put");
    assert_eq!(names[5], "plain_c_func");

    let imports: Vec<&str> = db.imports.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(imports[0], "Module.MyClass.foo");
    assert_eq!(imports[1], "type.eq.foo");
    assert_eq!(imports[2], "Ada.Text_IO.Put");
    assert_eq!(imports[3], "puts");
}

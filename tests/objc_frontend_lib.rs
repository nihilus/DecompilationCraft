//! Objective-C frontend: parser/renderer unit tests, structured restyling
//! over canonical lines, backend registration, and a CLI smoke test.

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use decompilation_craft::decompilers::frontends::objc::{
    ObjCMethodSpec, ObjCMsgSend, SelectorForm, decompile, parse_msg_send, parse_objc_method_name,
    render_msg_send, render_objc_header,
};
use decompilation_craft::decompilers::{DecompilerBackend, all, by_id};
use decompilation_craft::model::{Database, Function, LocalType, PseudoLine};

fn func(name: &str, lines: &[&str]) -> Function {
    Function {
        addr: 0x401000,
        end: 0x401100,
        name: name.to_string(),
        instructions: Vec::new(),
        pseudo: lines
            .iter()
            .map(|s| PseudoLine::new(0, s.to_string(), None))
            .collect(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }
}

fn demo_db(func: Function) -> Database {
    let mut db = Database::new("objc-test", "x86_64");
    db.functions.push(func);
    db
}

fn joined(lines: &[PseudoLine]) -> String {
    lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn parse_method_names() {
    let inst = parse_objc_method_name("-[Widget draw:]").unwrap();
    assert_eq!(
        inst,
        ObjCMethodSpec {
            is_class: false,
            class: "Widget".into(),
            selector: "draw:".into(),
            keywords: vec!["draw:".into()],
            msg_send_stub: false,
        }
    );
    let cls = parse_objc_method_name("+[Widget shared]").unwrap();
    assert!(cls.is_class);
    assert_eq!(cls.class, "Widget");
    assert_eq!(cls.selector, "shared");
    assert!(cls.keywords.is_empty());
    let multi = parse_objc_method_name("-[Foo initWithFrame:style:]").unwrap();
    assert_eq!(multi.keywords, ["initWithFrame:", "style:"]);
    let stub = parse_objc_method_name("_objc_msgSend$setObject:forKey:").unwrap();
    assert!(!stub.is_class);
    assert!(stub.class.is_empty());
    assert!(stub.msg_send_stub);
    assert_eq!(stub.keywords, ["setObject:", "forKey:"]);
    for bad in [
        "-[Widget ]",
        "+[Widget]",
        "-[Widget a:b]",
        "-[Widget :]",
        "-[Widget draw: extra]",
        "_objc_msgSend",
        "objc_msgSendSuper2",
        "plain_c_func",
        "",
    ] {
        assert!(
            parse_objc_method_name(bad).is_none(),
            "expected rejection for {bad:?}"
        );
    }
}

#[test]
fn render_headers_with_types_and_c_fallback() {
    let inst = parse_objc_method_name("-[Widget draw:]").unwrap();
    assert_eq!(
        render_objc_header(
            Some(&inst),
            "__int64 __fastcall -[Widget draw:](__int64 a1, __int64 a2, int a3) {",
            "-[Widget draw:]"
        ),
        "- (id)draw:(int)arg1 {"
    );
    let cls = parse_objc_method_name("+[Widget shared]").unwrap();
    assert_eq!(
        render_objc_header(
            Some(&cls),
            "void __fastcall +[Widget shared]()",
            "+[Widget shared]"
        ),
        "+ (void)shared"
    );
    let multi = parse_objc_method_name("-[Foo initWithFrame:style:]").unwrap();
    assert_eq!(
        render_objc_header(
            Some(&multi),
            "int __fastcall -[Foo initWithFrame:style:](__int64 a1, __int64 a2, __int64 a3, char *a4)",
            "-[Foo initWithFrame:style:]"
        ),
        "- (int)initWithFrame:(id)arg1 style:(char *)arg2"
    );
    let c_proto = "int __fastcall sum(int a1, int a2)";
    assert_eq!(render_objc_header(None, c_proto, "sum"), c_proto);
}

#[test]
fn parse_and_render_msg_send() {
    let msg = parse_msg_send("v1 = objc_msgSend(v2, \"draw:\", v3); // note").unwrap();
    assert_eq!(msg.receiver, "v2");
    assert_eq!(msg.selector, "draw:");
    assert_eq!(msg.selector_form, SelectorForm::StringLit);
    assert_eq!(msg.args, ["v3"]);
    assert!(!msg.super_send);
    assert_eq!(render_msg_send(&msg).unwrap(), "[v2 draw:v3]");

    let at = parse_msg_send("objc_msgSend(v2, @selector(setX:y:), a, b)").unwrap();
    assert_eq!(at.selector_form, SelectorForm::AtSelector);
    assert_eq!(render_msg_send(&at).unwrap(), "[v2 setX:a y:b]");

    let sup = parse_msg_send("_objc_msgSendSuper2(&v4, \"init\")").unwrap();
    assert!(sup.super_send);
    assert_eq!(render_msg_send(&sup).unwrap(), "[super init]");

    let zero = parse_msgSend_line("objc_msgSend(v2, \"description\")");
    assert_eq!(zero, Some("[v2 description]".to_string()));

    // Not enough arguments for the selector's keywords: pass through.
    let bad = parse_msg_send("objc_msgSend(v2, \"a:b:\", v3)").unwrap();
    assert_eq!(render_msg_send(&bad), None);
    assert_eq!(parse_msgSend_line("objc_msgSend(v2, \"a:b:\", v3)"), None);
    assert_eq!(parse_msgSend_line("objc_msgSend(v2, sel, v3)"), None);
}

fn parse_msgSend_line(line: &str) -> Option<String> {
    let msg = parse_msg_send(line)?;
    render_msg_send(&msg)
}

#[test]
fn frontend_restyles_message_sends_and_method_header() {
    let mut db = demo_db(func(
        "-[Widget draw:]",
        &[
            "__int64 __fastcall -[Widget draw:](__int64 a1, __int64 a2, __int64 a3) {",
            "{",
            "objc_msgSend(a1, \"setNeedsDisplay\");",
            "v1 = objc_msgSend(a3, \"frame\");",
            "return objc_msgSend(objc_msgSend(a1, \"init\"), \"draw:\", v1); // tail",
            "}",
        ],
    ));
    db.format = "demo".into();
    db.local_types.push(LocalType {
        name: "Widget".into(),
        size: 16,
        fields: vec![("int".into(), "_x".into(), 8)],
    });
    db.data_symbols.push((0x1000, "Widget".into()));
    db.load_messages
        .push("[ObjC] 1 protocol(s) referenced: NSDrawing".into());
    let f = db.functions[0].clone();
    let text = joined(&decompile(&db, &f));
    assert!(text.contains("// @interface Widget <NSDrawing>"), "{text}");
    assert!(text.contains("int _x; // +0x8"), "{text}");
    assert!(text.contains("- (id)draw:(id)arg1 {"), "{text}");
    assert!(text.contains("[a1 setNeedsDisplay];"), "{text}");
    assert!(text.contains("v1 = [a3 frame];"), "{text}");
    assert!(
        text.contains("return [[a1 init] draw:v1]; // tail"),
        "{text}"
    );
    assert!(!text.contains("objc_msgSend("), "{text}");
}

#[test]
fn plain_c_function_and_unsuitable_input_are_preserved() {
    let mut db = demo_db(func(
        "sum",
        &[
            "int __fastcall sum(int a1, int a2)",
            "{",
            "int v1;",
            "v1 = a1 + a2;",
            "if ( v1 > 0 )",
            "return v1;",
            "return 0;",
            "}",
        ],
    ));
    db.format = "demo".into();
    let f = db.functions[0].clone();
    let lines = decompile(&db, &f);
    assert_eq!(
        joined(&lines),
        joined(&f.pseudo),
        "non-ObjC input must fall back to canonical lines"
    );

    // Literal text mentioning objc_msgSend is not rewritten.
    let mut db2 = demo_db(func(
        "log",
        &[
            "void __fastcall log()",
            "{",
            "puts(\"objc_msgSend(x, \\\"init\\\")\");",
            "@selector(foo:);",
            "}",
        ],
    ));
    db2.format = "demo".into();
    let f2 = db2.functions[0].clone();
    assert_eq!(joined(&decompile(&db2, &f2)), joined(&f2.pseudo));

    // Empty body must still yield non-empty, panic-free output.
    let mut db3 = demo_db(func("empty", &[]));
    db3.format = "raw".into();
    let f3 = db3.functions[0].clone();
    assert!(!decompile(&db3, &f3).is_empty());
}

#[test]
fn backend_is_registered() {
    let backend = by_id("objc");
    assert_eq!(backend.id(), "objc");
    assert_eq!(backend.name(), "Objective-C style");
    assert!(all().iter().any(|b| b.id() == "objc"));
    let f = func(
        "-[Tiny init]",
        &["__int64 __fastcall -[Tiny init]()", "{", "return 0;", "}"],
    );
    let mut db = demo_db(f.clone());
    db.format = "demo".into();
    assert_eq!(backend.decompile(&db, &f).len(), 4);
}

fn bin_path() -> PathBuf {
    option_env!("CARGO_BIN_EXE_decompilation-craft")
        .or_else(|| option_env!("CARGO_BIN_EXE_decompilation_craft"))
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let exe = std::env::current_exe().expect("test exe path");
            let deps = exe.parent().expect("deps dir");
            deps.parent()
                .expect("profile dir")
                .join("decompilation-craft")
        })
}

#[test]
fn cli_smoke_objc_backend() {
    let dir = std::env::temp_dir().join(format!("dc-objc-fe-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("temp dir");
    let src = dir.join("tiny.c");
    let obj = dir.join("tiny.o");
    let renamed = dir.join("tiny-objc.o");
    let elf = dir.join("tiny.elf");
    // GAS rejects `[`/`]` in symbol names, so rename the defined function
    // in the .o with objcopy to get an ObjC method symbol in the ELF.
    fs::write(
        &src,
        "void objc_tiny_greet(void) {}\n\
         int main(void) { objc_tiny_greet(); return 0; }\n",
    )
    .expect("write source");
    assert!(
        Command::new("cc")
            .args(["-O0", "-c"])
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .status()
            .expect("run cc -c")
            .success(),
        "tiny ELF compile failed"
    );
    assert!(
        Command::new("objcopy")
            .arg("--redefine-sym")
            .arg("objc_tiny_greet=-[Tiny greet:]")
            .arg(&obj)
            .arg(&renamed)
            .status()
            .expect("run objcopy")
            .success(),
        "objcopy symbol rename failed"
    );
    assert!(
        Command::new("cc")
            .arg(&renamed)
            .arg("-o")
            .arg(&elf)
            .status()
            .expect("run cc link")
            .success(),
        "tiny ELF link failed"
    );
    let out = Command::new(bin_path())
        .args(["--dump-pseudocode"])
        .arg(&elf)
        .args(["--backend", "objc"])
        .output()
        .expect("run CLI");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "rc={:?} stderr={stdout}{stderr}",
        out.status.code()
    );
    assert!(stdout.contains("backend=objc"), "{stdout}");
    assert!(
        stdout.contains("- (") && stdout.contains(")greet:"),
        "{stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}

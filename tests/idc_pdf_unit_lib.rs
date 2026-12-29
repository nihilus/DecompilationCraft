//! Unit tests formerly in the `#[cfg(test)]` modules of
//! `src/scripting/idc.rs`, `src/scripting/idc_host.rs`, `src/pdf.rs`,
//! `src/print.rs` and `src/gui/desktop.rs`, rewritten against the public API
//! (`decompilation_craft::{idc, idc_host, pdf, print, desktop}`).
//! `src/scripting/idc_host.rs` had no `#[cfg(test)]` tests.

use decompilation_craft::desktop::{parse_theme, theme_setting};
use decompilation_craft::idc::{
    IdcHost, IdcValue, run_script, run_script_capturing, run_script_fuel,
};
use decompilation_craft::pdf::{MAX_CHARS_PER_LINE, pdf_bytes, write_pdf};
use decompilation_craft::print::render_print_text;
use eframe::egui::Theme;

// --- formerly in src/scripting/idc.rs ---
#[derive(Default)]
struct StubHost;

impl IdcHost for StubHost {
    fn call(&mut self, name: &str, args: &[IdcValue]) -> Result<IdcValue, String> {
        match name {
            "GetFunctionName" => Ok(IdcValue::Int(42)),
            "HostDouble" => Ok(IdcValue::Int(
                args.first().map(|v| v.as_int()).unwrap_or(0) * 2,
            )),
            other => Err(format!("unimplemented {other}")),
        }
    }
}

fn run_ok(src: &str) -> IdcValue {
    let mut host = StubHost;
    run_script(src, &mut host).unwrap_or_else(|e| panic!("script failed: {e}\n{src}"))
}

fn run_err(src: &str) -> String {
    let mut host = StubHost;
    run_script(src, &mut host).expect_err("expected script error")
}

#[test]
fn arithmetic_and_precedence() {
    assert_eq!(run_ok("return 1 + 2 * 3;"), IdcValue::Int(7));
    assert_eq!(run_ok("return (1 + 2) * 3;"), IdcValue::Int(9));
    assert_eq!(
        run_ok("return 1 + 2 * 3 == 7 && (1 + 2) * 3 == 9;"),
        IdcValue::Int(1)
    );
    assert_eq!(
        run_ok("auto x = 1; x <<= 3; x += 2; return x == 10 ? x : -1;"),
        IdcValue::Int(10)
    );
    assert_eq!(
        run_ok("return (8 >> 1) % 3 + (5 & 3) + (5 | 2) + (5 ^ 1) + ~0;"),
        IdcValue::Int(1 + 1 + 7 + 4 - 1)
    );
    assert_eq!(run_ok("return !0 + - -5;"), IdcValue::Int(6));
    assert_eq!(
        run_ok("/* block */ // line\nreturn 1.5 * 2;"),
        IdcValue::Float(3.0)
    );
}

#[test]
fn int_and_char_literals() {
    assert_eq!(
        run_ok("return 010 + 0x10 + 'a';"),
        IdcValue::Int(8 + 16 + 97)
    );
    assert_eq!(run_ok("return 0b101 + 0b11;"), IdcValue::Int(8));
    assert_eq!(run_ok("return 'ab';"), IdcValue::Int(0x6162));
    assert_eq!(run_ok(r"return '\n';"), IdcValue::Int(10));
}

#[test]
fn loops_and_branches() {
    let src = "
        static main() {
            auto s = 0;
            auto i;
            for (i = 0; i < 5; i++) s += i;
            i = 0;
            while (i < 3) { i++; s += 10; }
            if (s > 0) return s; else return -1;
        }
        return main();";
    assert_eq!(run_ok(src), IdcValue::Int(40));
    assert_eq!(
        run_ok("auto i = 0; do { i++; } while (i < 0); return i;"),
        IdcValue::Int(1)
    );
    let src = "
        auto s = 0;
        for (auto i = 0; i < 6; i++) {
            if (i == 2) continue;
            if (i == 5) break;
            s += i;
        }
        return s;";
    assert_eq!(run_ok(src), IdcValue::Int(0 + 1 + 3 + 4));
}

#[test]
fn recursion_and_implicit_locals() {
    let src = "
        static fib(n) { if (n < 2) return n; return fib(n - 1) + fib(n - 2); }
        return fib(10);";
    assert_eq!(run_ok(src), IdcValue::Int(55));
    // `save` is an implicit local: it must survive the recursive call.
    let src = "
        static f(n) { if (n <= 0) return 0; save = n; r = f(n - 1); return save * 10 + r; }
        return f(3);";
    assert_eq!(run_ok(src), IdcValue::Int(60));
}

#[test]
fn plain_function_definition() {
    assert_eq!(
        run_ok("f(x) { return x * 2; } return f(21);"),
        IdcValue::Int(42)
    );
}

#[test]
fn globals_are_writable_from_functions() {
    let src = "g = 1; static inc() { g = g + 1; } inc(); inc(); return g;";
    assert_eq!(run_ok(src), IdcValue::Int(3));
}

#[test]
fn string_operations() {
    let src = r#"
        auto s = "ab" + "cd";
        if (s == "abcd" && s[1] == 'b' && s[0] == 97 && "abc" < "abd") return s;
        return "bad";"#;
    assert_eq!(run_ok(src), IdcValue::Str("abcd".to_string()));
    assert_eq!(run_ok(r#"auto s = "a\tb"; return s[1];"#), IdcValue::Int(9));
    assert_eq!(
        run_ok(r#"auto s = "abc"; s[0] = 'X'; return s;"#),
        IdcValue::Str("Xbc".to_string())
    );
}

#[test]
fn arrays() {
    let src = "auto a; a[1] = 10; a[2] = 20; a[10] = 5; return a[1] + a[2] + a[10] + a[99];";
    assert_eq!(run_ok(src), IdcValue::Int(35));
    let src = "
        static sum(a) { return a[1] + a[2]; }
        auto arr; arr[1] = 3; arr[2] = 4;
        return sum(arr);";
    assert_eq!(run_ok(src), IdcValue::Int(7));
}

#[test]
fn host_delegation() {
    assert_eq!(
        run_ok("return GetFunctionName(0x401000);"),
        IdcValue::Int(42)
    );
    assert_eq!(run_ok("return HostDouble(21);"), IdcValue::Int(42));
    // `sprintf` is core-formatted (`format_sprintf` in the IDC
    // interpreter), never delegated to the host.
    assert_eq!(
        run_ok(r#"return sprintf("x=%d", 1);"#),
        IdcValue::Str("x=1".to_string())
    );
    let err = run_err("return NoSuchFunction(1);");
    assert!(err.contains("line 1"), "error lacks line info: {err}");
    assert!(err.contains("NoSuchFunction"), "error lacks name: {err}");
}

#[test]
fn msg_capture_and_exit() {
    let mut host = StubHost;
    let (result, lines) = run_script_capturing(
        r#"msg("hello %d", 42); print("x"); Message("y"); return 7;"#,
        &mut host,
    );
    assert_eq!(result, Ok(IdcValue::Int(7)));
    assert_eq!(
        lines,
        vec!["hello 42".to_string(), "x".to_string(), "y".to_string()]
    );

    let mut host = StubHost;
    let (result, lines) =
        run_script_capturing(r#"msg("before"); exit(3); msg("after");"#, &mut host);
    assert_eq!(result, Ok(IdcValue::Int(3)));
    assert_eq!(lines, vec!["before".to_string()]);
}

#[test]
fn step_limit_and_division_by_zero() {
    let mut host = StubHost;
    let err = run_script_fuel("while (1) { }", &mut host, 1000).expect_err("expected fuel error");
    assert!(err.contains("script step limit exceeded"), "{err}");
    assert!(run_err("return 1 / 0;").contains("division by zero"));
    assert!(run_err("return 1 % 0;").contains("modulo by zero"));
}

#[test]
fn depth_cap_and_case_outside_switch() {
    let err = run_err("static f(n) { return f(n + 1); } return f(0);");
    assert!(err.contains("call depth"), "{err}");
    let err = run_err("case 1: return 1;");
    assert!(err.contains("outside switch"), "{err}");
}

#[test]
fn switch_statement() {
    // Matching case, `break` exits the switch.
    let src = "
        auto x = 0;
        switch (2) {
            case 1: x += 1; break;
            case 2: x += 10; break;
            case 3: x += 100; break;
            default: x = -1;
        }
        return x;";
    assert_eq!(run_ok(src), IdcValue::Int(10));
    // No match takes `default`; its `break` does not fall into case 2.
    let src = "
        auto x = 0;
        switch (9) {
            case 1: x = 1; break;
            default: x = 42; break;
            case 2: x = 2;
        }
        return x;";
    assert_eq!(run_ok(src), IdcValue::Int(42));
    // Fallthrough: no `break` runs on into the following cases.
    let src = "
        auto x = 0;
        switch (1) {
            case 1: x += 1;
            case 2: x += 10;
            case 3: x += 100; break;
            case 4: x = 999;
        }
        return x;";
    assert_eq!(run_ok(src), IdcValue::Int(111));
    // Entering at `default` falls through into the next case.
    let src = "
        auto x = 0;
        switch (5) {
            case 1: x = 1; break;
            default: x += 2;
            case 2: x += 3;
        }
        return x;";
    assert_eq!(run_ok(src), IdcValue::Int(5));
    // A matching case before `default` falls through it too.
    let src = "
        auto x = 0;
        switch (1) {
            case 1: x += 1;
            default: x += 10;
            case 2: x += 100;
        }
        return x;";
    assert_eq!(run_ok(src), IdcValue::Int(111));
    // No match and no default is a no-op; an empty switch likewise.
    assert_eq!(
        run_ok("auto x = 7; switch (9) { case 1: x = 1; } switch (1) { } return x;"),
        IdcValue::Int(7)
    );
    // Stacked labels share one body by falling through the empty case.
    let src = "
        auto x = 0;
        switch (1) { case 1: case 2: x = 5; break; default: x = 9; }
        return x;";
    assert_eq!(run_ok(src), IdcValue::Int(5));
    // Char, negative and hex constants; the discriminant is not a
    // constant and is evaluated once.
    assert_eq!(
        run_ok("auto x = 0; switch ('a') { case 'a': x = 1; break; default: x = 2; } return x;"),
        IdcValue::Int(1)
    );
    assert_eq!(
        run_ok("auto x = 0; switch (-1) { case -1: x = 3; break; default: x = 2; } return x;"),
        IdcValue::Int(3)
    );
    assert_eq!(
        run_ok("auto x = 0; switch (0x10) { case 16: x = 4; break; default: x = 2; } return x;"),
        IdcValue::Int(4)
    );
    assert_eq!(
        run_ok(
            "auto i = 0; auto x = 0; switch (i++) { case 0: x = 1; break; case 1: x = 2; break; default: x = 3; } return x * 10 + i;"
        ),
        IdcValue::Int(11)
    );
    // `return` inside a case leaves the function.
    let src = "
        static f(n) { switch (n) { case 1: return 10; default: return 20; } }
        return f(1) * 100 + f(9);";
    assert_eq!(run_ok(src), IdcValue::Int(1020));
    // `continue` inside a switch continues the enclosing loop.
    let src = "
        auto s = 0;
        for (auto i = 0; i < 5; i++) {
            switch (i) { case 2: continue; default: s += i; }
            s += 100;
        }
        return s;";
    assert_eq!(run_ok(src), IdcValue::Int(408));
    // A `break` in a loop nested in a case breaks only that loop.
    let src = "
        auto x = 0;
        switch (1) {
            case 1: while (1) { x += 1; break; } x += 10; break;
            default: x = 99;
        }
        return x;";
    assert_eq!(run_ok(src), IdcValue::Int(11));
    // Nested switches keep their labels separate.
    let src = "
        auto x = 0;
        switch (1) {
            case 1:
                switch (2) { case 2: x += 5; break; default: x = 99; }
                x += 1; break;
            default: x = 99;
        }
        return x;";
    assert_eq!(run_ok(src), IdcValue::Int(6));
    // Malformed switches are parse errors.
    let err = run_err("switch (1) { default: break; default: break; }");
    assert!(err.contains("duplicate 'default'"), "{err}");
    let err = run_err("switch (1) { case 1: x = 1;");
    assert!(err.contains("unterminated switch"), "{err}");
    let err = run_err("switch (1) { case 1 x = 1; }");
    assert!(err.contains("expected ':'"), "{err}");
    let err = run_err("switch (1) { x = 1; case 1: break; }");
    assert!(err.contains("expected 'case' or 'default'"), "{err}");
}

#[test]
fn value_helpers() {
    assert_eq!(IdcValue::Str("0x10".to_string()).as_int(), 16);
    assert_eq!(IdcValue::Str("2.9".to_string()).as_int(), 2);
    assert_eq!(IdcValue::Float(2.9).as_int(), 2);
    assert!(!IdcValue::Int(0).truthy());
    assert!(IdcValue::Str("x".to_string()).truthy());
    assert_eq!(IdcValue::Int(-3).to_string(), "-3");
    assert_eq!(format!("{}", IdcValue::Str("hi".to_string())), "hi");
}

// --- formerly in src/pdf.rs ---
fn page_count(bytes: &[u8]) -> usize {
    // "/Type /Pages" contains "/Type /Page", so subtract the Pages object.
    String::from_utf8_lossy(bytes)
        .matches("/Type /Page")
        .count()
        .saturating_sub(1)
}

#[test]
fn header_and_trailer() {
    let bytes = pdf_bytes("Title", &["hello".to_string()]);
    assert!(bytes.starts_with(b"%PDF-1.4\n"));
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("trailer\n<< /Size 6 /Root 1 0 R >>"));
    assert!(text.ends_with("%%EOF\n"));
}

#[test]
fn xref_offsets_point_at_object_headers() {
    let bytes = pdf_bytes("Title", &["one".to_string(), "two".to_string()]);
    let text = std::str::from_utf8(&bytes).expect("PDF output is ASCII");
    let xref_offset = text.find("\nxref\n").expect("xref table") + 1;

    let mut iter = text[xref_offset..].lines();
    assert_eq!(iter.next(), Some("xref"));
    let mut header = iter.next().expect("xref header").split_whitespace();
    assert_eq!(header.next(), Some("0"));
    let count: usize = header.next().expect("object count").parse().unwrap();
    assert_eq!(count, 6); // free entry + 5 objects for one page
    assert!(iter.next().expect("free entry").contains('f'));

    for object in 1..count {
        let entry = iter.next().expect("xref entry");
        let offset: usize = entry[..10].parse().expect("xref offset");
        let expected = format!("{object} 0 obj");
        assert!(
            bytes[offset..].starts_with(expected.as_bytes()),
            "xref entry for object {object} points at {:?}",
            String::from_utf8_lossy(&bytes[offset..offset + 12])
        );
    }

    // startxref must point at the xref table itself.
    let startxref: usize = text
        .rsplit("startxref\n")
        .next()
        .expect("startxref")
        .lines()
        .next()
        .expect("startxref value line")
        .trim()
        .parse()
        .expect("startxref value");
    assert_eq!(startxref, xref_offset);
}

#[test]
fn escapes_parens_backslash_and_non_ascii() {
    let bytes = pdf_bytes(
        "T (x)",
        &["a (b) \\ c".to_string(), "caf\u{e9}".to_string()],
    );
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains(r"(a \(b\) \\ c)"), "{text}");
    assert!(text.contains("(caf?)"), "{text}");
    assert!(text.contains(r"(T \(x\))"), "{text}");
}

#[test]
fn paginates_200_lines_into_4_pages() {
    let lines: Vec<String> = (1..=200).map(|i| format!("line {i}")).collect();
    let bytes = pdf_bytes("Title", &lines);
    assert_eq!(page_count(&bytes), 4);
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("/Count 4"));
    assert!(text.contains("(Page 4 of 4)"));
    assert!(text.contains("(line 1) Tj T*"));
    assert!(text.contains("(line 200) Tj T*"));
}

#[test]
fn empty_input_is_one_blank_page() {
    let bytes = pdf_bytes("Title", &[]);
    assert!(bytes.starts_with(b"%PDF-1.4\n"));
    assert_eq!(page_count(&bytes), 1);
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("(Title) Tj"));
    assert!(text.contains("(Page 1 of 1)"));

    let blank_lines = pdf_bytes("", &["".to_string(), "".to_string()]);
    assert_eq!(page_count(&blank_lines), 1);
    assert!(String::from_utf8_lossy(&blank_lines).contains("() Tj T*"));
}

#[test]
fn long_lines_are_truncated_to_fit_the_page() {
    let bytes = pdf_bytes(&"t".repeat(200), &["b".repeat(200)]);
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains(&format!("({})", "b".repeat(MAX_CHARS_PER_LINE))));
    assert!(!text.contains(&"b".repeat(MAX_CHARS_PER_LINE + 1)));
    assert!(text.contains(&format!("({}) Tj ET", "t".repeat(MAX_CHARS_PER_LINE))));
}

#[test]
fn write_pdf_writes_the_generated_bytes() {
    let path = std::env::temp_dir().join(format!(
        "decompilationcraft-pdf-test-{}.pdf",
        std::process::id()
    ));
    let lines = vec!["hello".to_string()];
    write_pdf(&path, "Title", &lines).expect("write_pdf");
    let written = std::fs::read(&path).expect("read back written PDF");
    let _ = std::fs::remove_file(&path);
    assert_eq!(written, pdf_bytes("Title", &lines));
}

// --- formerly in src/print.rs ---
#[test]
fn renders_title_blank_line_and_lines() {
    assert_eq!(
        render_print_text("My Title", &["a".to_string(), "b".to_string()]),
        "My Title\n\na\nb\n"
    );
}

#[test]
fn empty_title_adds_no_header() {
    assert_eq!(
        render_print_text("", &["a".to_string(), "b".to_string()]),
        "a\nb\n"
    );
}

#[test]
fn title_without_lines_is_just_the_title_block() {
    assert_eq!(render_print_text("My Title", &[]), "My Title\n\n");
}

#[test]
fn empty_title_and_lines_render_empty() {
    assert_eq!(render_print_text("", &[]), "");
}

// --- formerly in src/gui/desktop.rs ---
#[test]
fn parses_gsettings_output() {
    assert_eq!(parse_theme("'prefer-dark'\n"), Some(Theme::Dark));
    assert_eq!(parse_theme("'Yaru-light'"), Some(Theme::Light));
    assert_eq!(parse_theme("'BlackMATE'"), Some(Theme::Dark));
    assert_eq!(parse_theme("''"), None);
    assert_eq!(
        theme_setting("GNOME"),
        ("org.gnome.desktop.interface", "color-scheme")
    );
    assert_eq!(theme_setting("MATE"), ("org.mate.interface", "gtk-theme"));
}

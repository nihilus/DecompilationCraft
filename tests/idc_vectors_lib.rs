//! Library tests for the IDC interpreter through
//! `decompilation_craft::idc::run_script_capturing`, run against a
//! recording stub host so no database is needed.

use decompilation_craft::idc::{IdcHost, IdcValue, run_script_capturing};

/// Stub host: `GetFunctionName` returns a fixed string, every other
/// delegated call returns `Int(42)`, and every call name is recorded.
#[derive(Default)]
struct StubHost {
    calls: Vec<String>,
}

impl IdcHost for StubHost {
    fn call(&mut self, name: &str, _args: &[IdcValue]) -> Result<IdcValue, String> {
        self.calls.push(name.to_string());
        match name {
            "GetFunctionName" => Ok(IdcValue::Str("stub_function".to_string())),
            _ => Ok(IdcValue::Int(42)),
        }
    }
}

fn run_ok(source: &str) -> (IdcValue, Vec<String>, StubHost) {
    let mut host = StubHost::default();
    let (result, lines) = run_script_capturing(source, &mut host);
    let value = result.unwrap_or_else(|e| panic!("script failed: {e}\n{source}"));
    (value, lines, host)
}

#[test]
fn arithmetic_precedence() {
    let cases: [(&str, i64); 7] = [
        ("return 1 + 2 * 3;", 7),
        ("return (1 + 2) * 3;", 9),
        ("return 2 + 3 * 4 - 6 / 2;", 11),
        ("return 10 - 4 - 3;", 3),
        ("return 20 / 5 * 2;", 8),
        ("return 1 << 2 + 1;", 8),
        ("return 1 + 2 * 3 == 7 && (1 + 2) * 3 == 9;", 1),
    ];
    for (source, want) in cases {
        let (value, _, _) = run_ok(source);
        assert_eq!(value, IdcValue::Int(want), "script: {source}");
    }

    let (value, _, _) = run_ok("auto x = 1; x <<= 3; x += 2; return x == 10 ? x : -1;");
    assert_eq!(value, IdcValue::Int(10));
}

#[test]
fn fib_loop_computed_inline() {
    let src = r"
        auto a = 0;
        auto b = 1;
        auto i = 0;
        auto t = 0;
        while (i < 10) {
            t = a + b;
            a = b;
            b = t;
            i++;
        }
        return a;";
    let (value, _, _) = run_ok(src);
    assert_eq!(value, IdcValue::Int(55));
}

#[test]
fn array_accumulation() {
    let src = r"
        auto a;
        auto total = 0;
        for (auto i = 0; i < 5; i++) {
            a[i] = i * i;
        }
        for (auto i = 0; i < 5; i++) {
            total += a[i];
        }
        return total + a[99];";
    let (value, _, _) = run_ok(src);
    // 0*0 + 1*1 + 2*2 + 3*3 + 4*4 = 30, and the unset a[99] reads as 0.
    assert_eq!(value, IdcValue::Int(30));
}

#[test]
fn string_index_yields_byte_values() {
    let cases: [(&str, i64); 4] = [
        (r#"auto s = "hello"; return s[0];"#, 104),
        (r#"auto s = "hello"; return s[1];"#, 101),
        (r#"auto s = "hello"; return s[4];"#, 111),
        (r#"auto s = "hello"; return s[5];"#, 0),
    ];
    for (source, want) in cases {
        let (value, _, _) = run_ok(source);
        assert_eq!(value, IdcValue::Int(want), "script: {source}");
    }

    let (value, _, _) = run_ok(r#"auto s = "abc"; s[0] = 'X'; return s;"#);
    assert_eq!(value, IdcValue::Str("Xbc".to_string()));
}

#[test]
fn switch_match_with_break() {
    let src = r"
        auto x = 2;
        auto r = 0;
        switch (x) {
            case 1: r = 10; break;
            case 2: r = 20; break;
            default: r = 30;
        }
        return r;";
    let (value, _, _) = run_ok(src);
    assert_eq!(value, IdcValue::Int(20));
}

#[test]
fn switch_fallthrough_without_break() {
    let src = r"
        auto x = 1;
        auto r = 0;
        switch (x) {
            case 1: r += 1;
            case 2: r += 10;
            case 3: r += 100; break;
            default: r += 1000;
        }
        return r;";
    let (value, _, _) = run_ok(src);
    assert_eq!(value, IdcValue::Int(111));
}

#[test]
fn host_delegation_records_calls() {
    let (value, lines, host) = run_ok("return GetFunctionName(0x401180);");
    assert_eq!(value, IdcValue::Str("stub_function".to_string()));
    assert_eq!(host.calls, vec!["GetFunctionName".to_string()]);
    assert!(lines.is_empty());

    let (value, _, host) = run_ok("return AnyOtherHostCall(1, 2);");
    assert_eq!(value, IdcValue::Int(42));
    assert_eq!(host.calls, vec!["AnyOtherHostCall".to_string()]);
}

#[test]
fn msg_capture_contains_output() {
    let (value, lines, host) = run_ok(r#"msg("fib(10) = %d", 55); print("done"); return 55;"#);
    assert_eq!(value, IdcValue::Int(55));
    assert_eq!(lines, vec!["fib(10) = 55".to_string(), "done".to_string()]);
    assert!(lines.iter().any(|line| line.contains("55")));
    assert!(host.calls.is_empty());
}

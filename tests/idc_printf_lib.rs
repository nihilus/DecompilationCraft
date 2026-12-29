//! Library tests for core IDC `printf`/`sprintf` formatting through
//! `decompilation_craft::idc::run_script_capturing`, run against a
//! recording stub host so no database is needed. `sprintf`/`printf`/`msg`
//! are core builtins: the stub must never be called for them (it returns
//! `Int(42)` for delegated calls, which would fail these assertions).

use decompilation_craft::idc::{IdcHost, IdcValue, run_script_capturing};

#[derive(Default)]
struct StubHost {
    calls: Vec<String>,
}

impl IdcHost for StubHost {
    fn call(&mut self, name: &str, _args: &[IdcValue]) -> Result<IdcValue, String> {
        self.calls.push(name.to_string());
        Ok(IdcValue::Int(42))
    }
}

fn run_ok(source: &str) -> (IdcValue, Vec<String>, StubHost) {
    let mut host = StubHost::default();
    let (result, lines) = run_script_capturing(source, &mut host);
    let value = result.unwrap_or_else(|e| panic!("script failed: {e}\n{source}"));
    (value, lines, host)
}

fn sprintf_ok(source: &str) -> String {
    let (value, lines, host) = run_ok(source);
    assert!(host.calls.is_empty(), "sprintf delegated to host: {source}");
    assert!(lines.is_empty(), "sprintf wrote output lines: {source}");
    match value {
        IdcValue::Str(s) => s,
        other => panic!("expected string result, got {other:?}\n{source}"),
    }
}

#[test]
fn sprintf_basic_conversions() {
    assert_eq!(
        sprintf_ok(r#"return sprintf("%d-%05x-%s", 42, 255, "hi");"#),
        "42-000ff-hi"
    );
    assert_eq!(
        sprintf_ok(r#"return sprintf("%i %u %X %o %c", -7, 7, 255, 8, 'A');"#),
        "-7 7 FF 10 A"
    );
    assert_eq!(
        sprintf_ok(r#"return sprintf("100%% %d%%", 50);"#),
        "100% 50%"
    );
}

#[test]
fn sprintf_alt_and_sign_flags() {
    assert_eq!(
        sprintf_ok(r#"return sprintf("%#x %#X %#x", 255, 255, 0);"#),
        "0xff 0XFF 0"
    );
    assert_eq!(sprintf_ok(r#"return sprintf("%#o", 8);"#), "010");
    assert_eq!(sprintf_ok(r#"return sprintf("%+d % d", 5, 5);"#), "+5  5");
    assert_eq!(sprintf_ok(r#"return sprintf("%#08x", 255);"#), "0x0000ff");
}

#[test]
fn sprintf_width_align_and_precision() {
    assert_eq!(sprintf_ok(r#"return sprintf("%-8d|", 42);"#), "42      |");
    assert_eq!(sprintf_ok(r#"return sprintf("%05d", -42);"#), "-0042");
    assert_eq!(
        sprintf_ok(r#"return sprintf("%.3s|%.5d|%.0d|", "hello", 42, 0);"#),
        "hel|00042||"
    );
    assert_eq!(sprintf_ok(r#"return sprintf("%8s|", "hi");"#), "      hi|");
}

#[test]
fn sprintf_float_conversions() {
    assert_eq!(
        sprintf_ok(r#"return sprintf("%.2f|%e|%g", 3.14159, 12345.678, 1.5);"#),
        "3.14|1.234568e+04|1.5"
    );
    assert_eq!(sprintf_ok(r#"return sprintf("%g", 0.00001);"#), "1e-05");
    assert_eq!(sprintf_ok(r#"return sprintf("%f", 1.5);"#), "1.500000");
}

#[test]
fn sprintf_missing_and_extra_args_are_lenient() {
    // Missing: numeric pads with 0, %s with "".
    assert_eq!(sprintf_ok(r#"return sprintf("%d-%s-%x", 7);"#), "7--0");
    // Extra arguments are ignored, as in C.
    assert_eq!(sprintf_ok(r#"return sprintf("%d", 1, 999);"#), "1");
    // No format argument at all.
    assert_eq!(sprintf_ok("return sprintf();"), "");
}

#[test]
fn sprintf_int_overflow_reads_as_i64_and_unsigned() {
    // 0xFFFFFFFFFFFFFFFF wraps to Int(-1): %d is signed, %u/%x unsigned.
    assert_eq!(
        sprintf_ok(
            r#"return sprintf("%d/%u/%x", 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF);"#
        ),
        "-1/18446744073709551615/ffffffffffffffff"
    );
    assert_eq!(
        sprintf_ok(r#"return sprintf("%u", -1);"#),
        "18446744073709551615"
    );
}

#[test]
fn sprintf_string_conversion_of_int_is_decimal() {
    // Documented choice: a non-string %s argument renders via as_str.
    assert_eq!(sprintf_ok(r#"return sprintf("%s", 42);"#), "42");
}

#[test]
fn msg_and_printf_capture_formatted_output() {
    let (value, lines, host) = run_ok(r#"msg("x=%d %#x", 255, 255); return 1;"#);
    assert_eq!(value, IdcValue::Int(1));
    assert_eq!(lines, vec!["x=255 0xff".to_string()]);
    assert!(host.calls.is_empty());

    let (_value, lines, host) = run_ok(r#"printf("%s=%03d", "n", 7); return 2;"#);
    assert_eq!(lines, vec!["n=007".to_string()]);
    assert!(host.calls.is_empty());
}

//! Library tests for the core IDC string and array builtins through
//! `decompilation_craft::idc::run_script_capturing`, run against a
//! recording stub host so no database is needed.  These are all core
//! builtins: the stub must never be called for them (it returns
//! `Int(42)` for delegated calls, which would fail these assertions).
//!
//! Semantics follow the IDA IDC documentation: `substr(s, x1, x2)` is
//! the half-open range `[x1, x2)` with `x2 == -1` to the end of the
//! string; `strstr` returns the byte index or -1, with an optional
//! case-insensitive third argument (`stristr`); `trim` removes only
//! trailing zero bytes.  `chr` and the `array_*` variable helpers are
//! this interpreter's extensions (IDA has no `chr` builtin and no
//! `array_*` functions; its array API is the `create_array` netnode
//! family, also tested here).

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

/// Run a script expected to use only core builtins.
fn core_ok(source: &str) -> IdcValue {
    let (value, _lines, host) = run_ok(source);
    assert!(host.calls.is_empty(), "delegated to host: {source}");
    value
}

fn int_ok(source: &str) -> i64 {
    match core_ok(source) {
        IdcValue::Int(i) => i,
        other => panic!("expected int, got {other:?}\n{source}"),
    }
}

fn str_ok(source: &str) -> String {
    match core_ok(source) {
        IdcValue::Str(s) => s,
        other => panic!("expected string, got {other:?}\n{source}"),
    }
}

#[test]
fn strlen_is_byte_length() {
    assert_eq!(int_ok(r#"return strlen("hello");"#), 5);
    assert_eq!(int_ok(r#"return strlen("");"#), 0);
    assert_eq!(int_ok(r#"return strlen("a");"#), 1);
    // Lenient documented choice: non-strings go through as_str.
    assert_eq!(int_ok("return strlen(12345);"), 5);
    assert_eq!(int_ok("return strlen();"), 0);
}

#[test]
fn substr_is_half_open_with_minus_one_to_end() {
    // IDA: substr(s, x1, x2) returns bytes [x1, x2); x2 == -1 is the end.
    let cases: [(&str, &str); 11] = [
        (r#"return substr("hello", 1, 3);"#, "el"),
        (r#"return substr("hello", 0, 5);"#, "hello"),
        (r#"return substr("hello", 4, 5);"#, "o"),
        (r#"return substr("hello", 2, -1);"#, "llo"),
        (r#"return substr("hello", 0, -1);"#, "hello"),
        (r#"return substr("hello", 3, 3);"#, ""),
        (r#"return substr("hello", 4, 2);"#, ""),
        (r#"return substr("hello", 0, 99);"#, "hello"),
        (r#"return substr("hello", 99, -1);"#, ""),
        (r#"return substr("hello", -5, 2);"#, "he"),
        // One-character idiom used throughout IDA's own examples.
        (r#"return substr("hello", 1, 2);"#, "e"),
    ];
    for (source, want) in cases {
        assert_eq!(str_ok(source), want, "script: {source}");
    }
    // Undocumented extension of the -1 rule: -2 drops the last byte.
    assert_eq!(str_ok(r#"return substr("hello", 0, -2);"#), "hell");
}

#[test]
fn strstr_finds_index_or_minus_one() {
    let cases: [(&str, i64); 7] = [
        (r#"return strstr("hello world", "world");"#, 6),
        (r#"return strstr("hello", "z");"#, -1),
        (r#"return strstr("hello", "");"#, 0),
        (r#"return strstr("aaa", "aa");"#, 0),
        (r#"return strstr("hello", "lle");"#, 2),
        // Case-sensitive by default; third argument / stristr folds case.
        (r#"return strstr("Hello", "HELLO");"#, -1),
        (r#"return strstr("Hello", "HELLO", 1);"#, 0),
    ];
    for (source, want) in cases {
        assert_eq!(int_ok(source), want, "script: {source}");
    }
    assert_eq!(int_ok(r#"return stristr("Hello", "hELLo");"#), 0);
}

#[test]
fn case_conversion_toupper_tolower_and_aliases() {
    assert_eq!(str_ok(r#"return toupper("aBc_1");"#), "ABC_1");
    assert_eq!(str_ok(r#"return tolower("AbC_1");"#), "abc_1");
    // C-style spellings accepted as aliases (IDA itself uses toupper).
    assert_eq!(str_ok(r#"return strupr("hi");"#), "HI");
    assert_eq!(str_ok(r#"return strlwr("HI");"#), "hi");
}

#[test]
fn ord_and_chr_are_inverse_bytes() {
    assert_eq!(int_ok(r#"return ord("A");"#), 65);
    assert_eq!(int_ok(r#"return ord("hello");"#), 104);
    assert_eq!(int_ok(r#"return ord("");"#), 0);
    // chr is an extension: IDA reaches the same result via sprintf("%c", n).
    assert_eq!(str_ok("return chr(65);"), "A");
    assert_eq!(str_ok("return chr(97);"), "a");
    assert_eq!(int_ok("return strlen(chr(0));"), 1);
    assert_eq!(int_ok(r#"return ord(chr(65));"#), 65);
    // Note: chr(>=128) yields the corresponding Latin-1 character, whose
    // UTF-8 encoding is two bytes in this interpreter's String model.
}

#[test]
fn atol_xtol_ltoa_conversions() {
    assert_eq!(int_ok(r#"return atol("123");"#), 123);
    assert_eq!(int_ok(r#"return atol("-45");"#), -45);
    assert_eq!(int_ok(r#"return atol("12x3");"#), 12);
    assert_eq!(int_ok(r#"return atol("x");"#), 0);
    assert_eq!(int_ok(r#"return atol("  7");"#), 7);
    assert_eq!(int_ok(r#"return atol("0x10");"#), 0);

    assert_eq!(int_ok(r#"return xtol("ff");"#), 255);
    assert_eq!(int_ok(r#"return xtol("FF");"#), 255);
    assert_eq!(int_ok(r#"return xtol("0x10");"#), 16);
    assert_eq!(int_ok(r#"return xtol("-1");"#), -1);
    assert_eq!(int_ok(r#"return xtol("10g");"#), 16);
    assert_eq!(int_ok(r#"return xtol("zz");"#), 0);

    assert_eq!(str_ok("return ltoa(255, 16);"), "ff");
    assert_eq!(str_ok("return ltoa(255, 10);"), "255");
    assert_eq!(str_ok("return ltoa(8, 2);"), "1000");
    assert_eq!(str_ok("return ltoa(9, 8);"), "11");
    // Documented choice: magnitude digits with a '-' prefix.
    assert_eq!(str_ok("return ltoa(-255, 16);"), "-ff");
}

#[test]
fn trim_only_removes_trailing_zero_bytes() {
    assert_eq!(str_ok(r#"return trim("ab\0\0");"#), "ab");
    // IDA's trim is not whitespace trimming.
    assert_eq!(str_ok(r#"return trim("ab-body");"#), "ab-body");
    assert_eq!(str_ok("return trim(\"ab \");"), "ab ");
    assert_eq!(str_ok("return trim(\"\");"), "");
}

#[test]
fn strfill_repeats_character() {
    assert_eq!(str_ok("return strfill('x', 3);"), "xxx");
    assert_eq!(str_ok(r#"return strfill("y", 2);"#), "yy");
    assert_eq!(str_ok("return strfill('x', 0);"), "");
    assert_eq!(str_ok("return strfill('x', -1);"), "");
}

#[test]
fn string_builtins_compose_like_ida_examples() {
    let src = r#"
        auto line = "answer=42";
        auto p = strstr(line, "=");
        return atol(substr(line, p + 1, -1)) + strlen(substr(line, 0, p));"#;
    // 42 + strlen("answer") = 48
    assert_eq!(int_ok(src), 48);
}

#[test]
fn array_create_push_back_len_and_get() {
    let src = r"
        auto a;
        array_create(a);
        array_push_back(a, 10);
        array_push_back(a, 20);
        return array_len(a) * 100 + array_get(a, 0) * 10 + array_get(a, 1);";
    assert_eq!(int_ok(src), 320);

    // The helpers share storage with plain a[i] subscripting.
    let src = r"
        auto b;
        array_push_back(b, 7);
        array_push_back(b, 8);
        b[2] = 9;
        return b[0] + b[1] * 10 + b[2] * 100 + array_len(b);";
    assert_eq!(int_ok(src), 990);
}

#[test]
fn array_len_is_sparse_max_index_plus_one() {
    let src = r"
        auto a;
        a[5] = 1;
        return array_len(a);";
    assert_eq!(int_ok(src), 6);

    // Unset elements read as 0, like a[i] itself.
    let src = r"
        auto a;
        a[0] = 3;
        return array_get(a, 99) * 10 + array_extract(a, 0);";
    assert_eq!(int_ok(src), 3);
}

#[test]
fn array_find_insert_and_delete() {
    let src = r"
        auto a;
        a[2] = 42;
        a[5] = 42;
        return array_find(a, 42) * 10 + (array_find(a, 7) + 1);";
    // Lowest matching index 2; missing value is -1, so +1 makes 0.
    assert_eq!(int_ok(src), 20);

    let src = r"
        auto a;
        array_push_back(a, 1);
        array_push_back(a, 2);
        array_push_back(a, 3);
        auto ok = array_insert(a, 1, 99);
        return ok * 10000 + array_len(a) * 1000 + array_get(a, 0) * 100
             + array_get(a, 1) * 10 + array_get(a, 2) + array_get(a, 3);";
    // [1, 99, 2, 3], length 4: 10000 + 4000 + 100 + 990 + 2 + 3.
    assert_eq!(int_ok(src), 15095);

    let src = r"
        auto a;
        array_push_back(a, 5);
        array_push_back(a, 6);
        auto d1 = array_delete(a, 0);
        auto d0 = array_delete(a, 9);
        auto bad = array_insert(a, -1, 1);
        return d1 * 1000 + d0 * 100 + bad * 10 + array_get(a, 0) + array_get(a, 1);";
    // Delete reports 1/0, does not shift, negative insert is refused.
    assert_eq!(int_ok(src), 1006);
}

#[test]
fn array_helpers_read_strings_by_byte() {
    let src = r#"
        auto s = "hello";
        return array_len(s) * 1000 + array_get(s, 1); "#;
    assert_eq!(int_ok(src), 5101);
}

#[test]
fn array_helpers_mutate_the_variable_not_a_callee_copy() {
    // array_* binds to the named variable in its scope, so the caller's
    // array grows; passing the array to a user function still copies it.
    let src = r"
        static grow(v) { array_push_back(v, 99); return array_len(v); }
        auto a;
        a[0] = 1;
        auto inside = grow(a);
        return inside * 10 + array_len(a);";
    assert_eq!(int_ok(src), 21);
}

#[test]
fn netnode_array_family_round_trip() {
    let src = r#"
        auto id = create_array("my array");
        auto again = create_array("my array");
        auto missing = get_array_id("nope");
        set_array_long(id, 10, 42);
        set_array_long(id, 30, 43);
        set_array_string(id, 10, "ten");
        auto v = get_array_element('A', id, 10);
        auto s = get_array_element('S', id, 10);
        auto z = get_array_element('A', id, 99);
        auto first = get_first_index('A', id);
        auto last = get_last_index('A', id);
        auto nxt = get_next_index('A', id, 10);
        auto nxt_end = get_next_index('A', id, 30);
        auto prv = get_prev_index('A', id, 30);
        auto prv_start = get_prev_index('A', id, 10);
        auto del = del_array_element('A', id, 10);
        auto after_del = get_array_element('A', id, 10);
        auto first_str = get_first_index('S', id);
        auto ren = rename_array(id, "renamed");
        auto by_new = get_array_id("renamed");
        auto by_old = get_array_id("my array");
        auto gone = delete_array(id);
        auto by_gone = get_array_id("renamed");
        auto set_gone = set_array_long(id, 0, 1);
        return sprintf("%d,%d,%d,%d,%s,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d",
            id, again, missing, v, s, z, first, last, nxt, nxt_end, prv,
            prv_start, del, after_del, first_str, ren, by_new, by_old, gone, by_gone)
            + "/" + ltoa(set_gone, 10);"#;
    assert_eq!(
        str_ok(src),
        "1,-1,-1,42,ten,0,10,30,30,-1,10,-1,1,0,10,1,1,-1,1,-1/0"
    );
}

#[test]
fn netnode_arrays_are_independent() {
    let src = r#"
        auto a = create_array("a");
        auto b = create_array("b");
        set_array_long(a, 0, 1);
        set_array_long(b, 0, 2);
        return b * 1000 + a * 100 + get_array_element('A', b, 0) * 10
             + get_array_element('A', a, 0);"#;
    // ids 1 and 2 (assigned sequentially), values kept apart: 2000+100+20+1.
    assert_eq!(int_ok(src), 2121);
}

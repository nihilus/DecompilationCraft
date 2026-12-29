//! Library tests for the `FindBinary`/`FindText` host functions on
//! `DatabaseIdcHost`, driven through `run_script_capturing`.

use decompilation_craft::idc::{IdcValue, run_script_capturing};
use decompilation_craft::idc_host::DatabaseIdcHost;
use decompilation_craft::model::{Database, Function, Instruction, Segment};

/// One segment at 0x1000 holding a five-instruction function:
///
/// ```text
/// 0x1000  90                nop
/// 0x1001  48 8B C7          mov rax, rdi
/// 0x1004  48 83 C0 01       add rax, 1
/// 0x1008  31 C0             xor eax, eax
/// 0x100A  C3                ret
/// ```
fn fixture_db() -> Database {
    let mut db = Database::new("find-test", "x86-64");
    db.entry = 0x1000;
    db.segments.push(Segment {
        name: ".text".to_string(),
        addr: 0x1000,
        data: vec![
            0x90, 0x48, 0x8B, 0xC7, 0x48, 0x83, 0xC0, 0x01, 0x31, 0xC0, 0xC3,
        ],
        file_offset: 0,
        executable: true,
        writable: false,
    });
    db.functions.push(Function {
        addr: 0x1000,
        end: 0x100B,
        name: "find_fixture".to_string(),
        instructions: vec![
            Instruction::new(0x1000, vec![0x90], "nop", ""),
            Instruction::new(0x1001, vec![0x48, 0x8B, 0xC7], "mov", "rax, rdi"),
            Instruction::new(0x1004, vec![0x48, 0x83, 0xC0, 0x01], "add", "rax, 1"),
            Instruction::new(0x1008, vec![0x31, 0xC0], "xor", "eax, eax"),
            Instruction::new(0x100A, vec![0xC3], "ret", ""),
        ],
        pseudo: Vec::new(),
        prototype: "void find_fixture(void)".to_string(),
        debug_locals: Vec::new(),
        library: None,
    });
    db
}

fn run_ok(script: &str) -> (IdcValue, Vec<String>) {
    let mut db = fixture_db();
    let mut host = DatabaseIdcHost::new(&mut db);
    let (result, lines) = run_script_capturing(script, &mut host);
    let value = result.unwrap_or_else(|e| panic!("script failed: {e}\n{script}"));
    (value, lines)
}

fn run_int(script: &str) -> i64 {
    let (value, _) = run_ok(script);
    assert!(matches!(value, IdcValue::Int(_)), "script: {script}");
    value.as_int()
}

#[test]
fn find_binary_exact_match_and_msg_capture() {
    let (value, lines) =
        run_ok(r#"auto ea = FindBinary(0x1000, 0x2000, "48 8B", 16, 0); msg(ea); return ea;"#);
    assert_eq!(value, IdcValue::Int(0x1001));
    assert_eq!(lines, vec!["4097".to_string()]);
}

#[test]
fn find_binary_wildcards_and_radixes() {
    // Whole-byte wildcard: 48 ?? C0 is the `add` at 0x1004.
    assert_eq!(
        run_int(r#"return FindBinary(0x1000, 0x2000, "48 ?? C0", 16, 0);"#),
        0x1004
    );
    // Nibble wildcard: ?F matches the low nibble of 0x83.
    assert_eq!(
        run_int(r#"return FindBinary(0x1000, 0x2000, "?8 83 C0", 16, 0);"#),
        0x1004
    );
    // Radix 2: 01001000 10000011 11000000 is 48 83 C0.
    assert_eq!(
        run_int(r#"return FindBinary(0x1000, 0x2000, "01001000 10000011 11000000", 2, 0);"#),
        0x1004
    );
    // Radix 2 with a wild bit: 0100100? still matches 0x48.
    assert_eq!(
        run_int(r#"return FindBinary(0x1000, 0x2000, "0100100? 10001011", 2, 0);"#),
        0x1001
    );
}

#[test]
fn find_binary_not_found_and_range_clamps() {
    // No such bytes anywhere in range.
    assert_eq!(
        run_int(r#"return FindBinary(0x1000, 0x2000, "DE AD", 16, 0);"#),
        -1
    );
    // Starting past the first match (0x1001) finds nothing later.
    assert_eq!(
        run_int(r#"return FindBinary(0x1002, 0x2000, "48 8B", 16, 0);"#),
        -1
    );
    // Ending at 0x1002 leaves only 90 48 in range: no complete match.
    assert_eq!(
        run_int(r#"return FindBinary(0x1000, 0x1002, "48 8B", 16, 0);"#),
        -1
    );
    // An invalid pattern digit is a miss, not an error.
    assert_eq!(
        run_int(r#"return FindBinary(0x1000, 0x2000, "ZZ", 16, 0);"#),
        -1
    );
}

#[test]
fn find_text_finds_mnemonic_substring() {
    assert_eq!(
        run_int(r#"return FindText(0x1000, 0, 0, "mov rax");"#),
        0x1001
    );
    assert_eq!(run_int(r#"return FindText(0x1000, 0, 0, "ret");"#), 0x100A);
    // Starting after the `mov` instruction does not match it.
    assert_eq!(run_int(r#"return FindText(0x1002, 0, 0, "mov rax");"#), -1);
    // No instruction text contains the needle.
    assert_eq!(run_int(r#"return FindText(0x1000, 0, 0, "jmp");"#), -1);
}

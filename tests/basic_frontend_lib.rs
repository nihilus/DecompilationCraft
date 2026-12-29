//! BASIC frontend (`by_id("basic")` / `frontends::basic::basic_style`):
//! structured canonical lines, a PIC16 function built through
//! `isa::pic::sweep`, and the x86 demo database through the public API.

use decompilation_craft::decompilers::frontends::basic::basic_style;
use decompilation_craft::decompilers::{DecompilerBackend, all, by_id};
use decompilation_craft::isa::pic;
use decompilation_craft::model::{Database, Function, PseudoLine};
use decompilation_craft::sample::demo_database;

fn stub_func(name: &str) -> Function {
    Function {
        addr: 0x401000,
        end: 0x401100,
        name: name.to_string(),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }
}

fn pl(indent: u8, text: &str, addr: Option<u64>) -> PseudoLine {
    PseudoLine::new(indent, text, addr)
}

fn joined(lines: &[PseudoLine]) -> String {
    lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

fn count_if_block(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            let t = l.trim();
            t.starts_with("If ") && t.contains(" Then")
        })
        .count()
}

fn count_word_line(text: &str, prefix: &str) -> usize {
    text.lines()
        .filter(|l| {
            let t = l.trim();
            t == prefix || t.starts_with(&format!("{prefix} "))
        })
        .count()
}

#[test]
fn basic_restyles_structured_canonical_lines() {
    let func = stub_func("check_port");
    let lines = vec![
        pl(
            0,
            "unsigned __int8 __fastcall check_port(const char *input, unsigned __int64 len)",
            Some(0x401000),
        ),
        pl(0, "{", Some(0x401000)),
        pl(1, "unsigned int i; // counter", Some(0x401002)),
        pl(1, "char expected[16]; // table", Some(0x401004)),
        pl(1, "unsigned __int8 key;", Some(0x401006)),
        pl(1, "char *ptr;", Some(0x401008)),
        pl(1, "__int64 total;", Some(0x40100A)),
        pl(1, "if ( !input )", Some(0x40100C)),
        pl(2, "return 0;", Some(0x40100E)),
        pl(1, "if ( len != 31 )", Some(0x401010)),
        pl(1, "{", Some(0x401012)),
        pl(2, "return 0;", Some(0x401014)),
        pl(1, "}", Some(0x401016)),
        pl(1, "for ( i = 0; i < 0xF; ++i )", Some(0x401018)),
        pl(1, "{", Some(0x40101A)),
        pl(2, "if ( input[2 * i] != expected[i] )", Some(0x40101C)),
        pl(3, "goto LABEL_4;", Some(0x40101E)),
        pl(1, "}", Some(0x401020)),
        pl(1, "memcpy(expected, &unk_403090, 0xF);", Some(0x401022)),
        pl(1, "while ( i < len && key != 0 )", Some(0x401024)),
        pl(1, "{", Some(0x401026)),
        pl(
            2,
            "key = (key * 33) ^ (i + 0x5A); /* mix */",
            Some(0x401028),
        ),
        pl(2, "++i;", Some(0x40102A)),
        pl(2, "key = 'A';", Some(0x40102C)),
        pl(2, "if ( key == 0x5A ) goto LABEL_4;", Some(0x40102E)),
        pl(1, "}", Some(0x401030)),
        pl(1, "do", Some(0x401032)),
        pl(1, "{", Some(0x401034)),
        pl(2, "PORTB = PORTB + 1;", Some(0x401036)),
        pl(2, "i = i + 1;", Some(0x401038)),
        pl(1, "}", Some(0x40103A)),
        pl(1, "while ( i < len );", Some(0x40103C)),
        pl(0, "LABEL_4:", Some(0x40103E)),
        pl(1, "return total;", Some(0x401040)),
        pl(0, "}", Some(0x401042)),
    ];
    let out = basic_style(lines, &func);
    let text = joined(&out);

    assert!(
        text.contains("Function check_port(input As Long, len As LongLong) As Byte"),
        "{text}"
    );
    assert!(text.contains("' ptr: input"), "{text}");
    assert!(text.contains("Dim i As Long"), "{text}");
    assert!(text.contains("Dim expected(15) As Byte"), "{text}");
    assert!(text.contains("Dim key As Byte"), "{text}");
    assert!(text.contains("Dim total As LongLong"), "{text}");
    let ptr_line = text
        .lines()
        .find(|l| l.contains("Dim ptr"))
        .expect("Dim ptr line");
    assert!(ptr_line.contains("As Long"), "{ptr_line}");
    assert!(ptr_line.contains("' ptr"), "{ptr_line}");

    assert!(text.contains("If Not input Then"), "{text}");
    assert!(text.contains("If len <> 31 Then"), "{text}");
    assert_eq!(
        count_if_block(&text),
        count_word_line(&text, "End If"),
        "If/End If pairing:\n{text}"
    );

    assert!(text.contains("For i = 0 To 0xF - 1"), "{text}");
    assert!(text.contains("Next"), "{text}");
    assert!(text.contains("While i < len And key <> 0"), "{text}");
    assert!(text.contains("Wend"), "{text}");
    assert!(text.contains("Xor"), "{text}");
    assert!(text.contains("' mix"), "{text}");
    assert!(text.contains("key = 65"), "{text}");

    assert!(text.contains("Do"), "{text}");
    assert!(text.contains("Loop While i < len"), "{text}");
    assert!(text.contains("PORTB = PORTB + 1"), "{text}");
    assert!(
        text.contains("Call memcpy(expected, unk_403090, 0xF)"),
        "{text}"
    );

    assert!(text.contains("Goto LABEL_4"), "{text}");
    assert!(text.contains("LABEL_4:"), "{text}");
    assert!(!text.contains("goto "), "{text}");

    assert!(text.contains("check_port = 0"), "{text}");
    assert!(text.contains("check_port = total"), "{text}");
    assert!(text.contains("Exit Function"), "{text}");
    assert_eq!(count_word_line(&text, "End Function"), 1, "{text}");

    assert!(!text.contains("/*"), "{text}");
    assert!(!text.contains("&&"), "{text}");
    assert!(!text.contains("=="), "{text}");

    // Address attribution survives for UI sync.
    let portb = out
        .iter()
        .find(|l| l.text.contains("PORTB"))
        .expect("PORTB line");
    assert_eq!(portb.addr, Some(0x401036), "{text}");
    let goto = out
        .iter()
        .find(|l| l.text.contains("Goto LABEL_4"))
        .expect("goto line");
    assert_eq!(goto.addr, Some(0x40101E), "{text}");
}

#[test]
fn basic_sub_for_void_and_bare_return() {
    let func = stub_func("do_it");
    let lines = vec![
        pl(0, "void __fastcall do_it(int a1)", None),
        pl(0, "{", None),
        pl(1, "if ( a1 )", None),
        pl(2, "goto LABEL_1;", None),
        pl(0, "LABEL_1:", None),
        pl(1, "return;", None),
        pl(0, "}", None),
    ];
    let out = basic_style(lines, &func);
    let text = joined(&out);
    assert!(text.contains("Sub do_it(a1 As Long)"), "{text}");
    assert!(!text.contains("Function do_it"), "{text}");
    assert!(text.contains("Goto LABEL_1"), "{text}");
    assert!(text.contains("LABEL_1:"), "{text}");
    assert!(text.contains("Exit Sub"), "{text}");
    assert!(text.contains("End Sub"), "{text}");
    assert_eq!(
        count_if_block(&text),
        count_word_line(&text, "End If"),
        "{text}"
    );
    assert!(!text.contains("/*"), "{text}");
    assert!(!text.contains("&&"), "{text}");
    assert!(!text.contains("=="), "{text}");
}

#[test]
fn basic_over_pic16_database() {
    // Hand-encoded PIC16 words (little-endian storage units):
    //   movlw 0x55        110000<<8 | 0x55            = 0x3055
    //   btfsc 0x05, 3     0110<<10 | 3<<7 | 5         = 0x1985  (loop:)
    //   goto loop         101<<11 | 1 (word address)  = 0x2801
    //   movlw 0xAA                                  = 0x30AA
    //   return                                      = 0x0008
    let base = 0x1000u64;
    let words: [u16; 5] = [0x3055, 0x1985, 0x2801, 0x30AA, 0x0008];
    let mut bytes = Vec::new();
    for w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    let ins = pic::sweep(&bytes, base, true);
    assert_eq!(ins.len(), 5, "{ins:?}");
    assert_eq!(ins[0].mnemonic, "movlw", "{ins:?}");
    assert_eq!(ins[1].mnemonic, "btfsc", "{ins:?}");
    assert_eq!(ins[2].mnemonic, "goto", "{ins:?}");
    assert_eq!(ins[2].target, Some(base + 2), "{ins:?}");
    assert_eq!(ins[4].mnemonic, "return", "{ins:?}");

    let mut db = Database::new("pic test", "pic");
    db.isa = "pic".to_string();
    db.format = "raw".to_string();
    db.functions = vec![Function {
        addr: base,
        end: base + 10,
        name: "pic_loop".to_string(),
        instructions: ins,
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }];
    let func = db.functions[0].clone();
    let backend = by_id("basic");
    assert_eq!(backend.id(), "basic");
    let lines = backend.decompile(&db, &func);
    let text = joined(&lines);
    assert!(
        !lines.is_empty(),
        "basic decompile of PIC function is empty"
    );
    let first = lines[0].text.trim();
    assert!(
        first.starts_with("Function") || first.starts_with("Sub"),
        "{text}"
    );
    assert!(first.contains("pic_loop"), "{text}");
    assert_eq!(
        count_word_line(&text, "End Function") + count_word_line(&text, "End Sub"),
        1,
        "{text}"
    );
    assert_eq!(
        count_if_block(&text),
        count_word_line(&text, "End If"),
        "{text}"
    );
    assert!(!text.contains("/*"), "{text}");
    assert!(!text.contains("&&"), "{text}");
    assert!(!text.contains("=="), "{text}");
}

#[test]
fn basic_over_x86_demo_database() {
    let db = demo_database();
    let idx = db
        .function_by_name("check_license")
        .expect("demo database has check_license");
    let func = db.functions[idx].clone();
    let lines = by_id("basic").decompile(&db, &func);
    let text = joined(&lines);

    assert!(
        text.contains("Function check_license(input As Long, len As LongLong) As Byte"),
        "{text}"
    );
    assert!(text.contains("Dim i As Long"), "{text}");
    assert!(text.contains("Dim expected(15) As Byte"), "{text}");
    assert!(text.contains("If Not input Then"), "{text}");
    assert!(text.contains("For i = 0 To 0xF - 1"), "{text}");
    assert!(text.contains("Next"), "{text}");
    assert!(text.contains("Goto LABEL_4"), "{text}");
    assert!(text.contains("LABEL_4:"), "{text}");
    assert!(
        text.contains("Call memcpy(expected, unk_403090, 0xF)"),
        "{text}"
    );
    assert!(text.contains("Xor"), "{text}");
    assert!(text.contains("check_license = 0"), "{text}");
    assert!(text.contains("Exit Function"), "{text}");
    assert_eq!(count_word_line(&text, "End Function"), 1, "{text}");
    assert_eq!(
        count_if_block(&text),
        count_word_line(&text, "End If"),
        "{text}"
    );
    assert!(!text.contains("/*"), "{text}");
    assert!(!text.contains("&&"), "{text}");
    assert!(!text.contains("=="), "{text}");

    // Registration: `all()` advertises the same backend id.
    let ids: Vec<&str> = all().iter().map(|b| b.id()).collect();
    assert!(ids.contains(&"basic"), "all() ids: {ids:?}");
}

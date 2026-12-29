//! COBOL frontend / backend (`src/decompiler/frontends/cobol.rs`,
//! `CobolBackend` in `src/decompiler/mod.rs`):
//!
//! - synthetic canonical lines through `by_id("cobol").decompile` (demo
//!   format preserves curated pseudo lines) assert the fixed flavour;
//! - a raw x86-64 function lifted through `isa::x86_64::linear_sweep`
//!   exercises the real `canonical_lines` path;
//! - backend registration in `all()` / `by_id()`.

use decompilation_craft::decompilers::{DecompilerBackend, all, by_id};
use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::model::{Database, Function, Instruction, PseudoLine};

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

fn line_text(lines: &[PseudoLine], needle: &str) -> String {
    lines
        .iter()
        .find(|l| l.text.contains(needle))
        .unwrap_or_else(|| panic!("missing line containing {needle:?} in:\n{}", joined(lines)))
        .text
        .trim()
        .to_string()
}

fn count(lines: &[PseudoLine], exact: &str) -> usize {
    lines.iter().filter(|l| l.text.trim() == exact).count()
}

fn count_after(lines: &[PseudoLine], prefix: &str) -> usize {
    lines
        .iter()
        .filter(|l| l.text.trim().starts_with(prefix))
        .count()
}

/// Demo format leaves `func.pseudo` as canonical lines, so synthetic
/// inputs exercise the exact path real functions take.
fn demo_db(name: &str, lines: Vec<PseudoLine>) -> (Database, Function) {
    let func = Function {
        addr: 0x401000,
        end: 0x401100,
        name: name.to_string(),
        instructions: Vec::new(),
        pseudo: lines,
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    };
    let mut db = Database::new("cobol test", "demo");
    db.isa = "x86_64".to_string();
    db.functions = vec![func.clone()];
    (db, func)
}

#[test]
fn cobol_restyles_structured_canonical_lines() {
    let (db, func) = demo_db(
        "check_port",
        vec![
            pl(
                0,
                "unsigned __int8 __fastcall check_port(const char *input, unsigned __int64 len)",
                Some(0x401000),
            ),
            pl(0, "{", Some(0x401000)),
            pl(1, "unsigned int i; // counter", Some(0x401002)),
            pl(1, "short s;", Some(0x401004)),
            pl(1, "char c;", Some(0x401006)),
            pl(1, "bool flag;", Some(0x401008)),
            pl(1, "__int64 total;", Some(0x40100A)),
            pl(1, "unsigned char key;", Some(0x40100C)),
            pl(1, "if ( !input )", Some(0x40100E)),
            pl(2, "return 0;", Some(0x401010)),
            pl(1, "if ( len != 31 )", Some(0x401012)),
            pl(1, "{", Some(0x401014)),
            pl(2, "return 0;", Some(0x401016)),
            pl(1, "}", Some(0x401018)),
            pl(1, "else if ( len == 0 )", Some(0x40101A)),
            pl(1, "{", Some(0x40101C)),
            pl(2, "key = 65;", Some(0x40101E)),
            pl(1, "}", Some(0x401020)),
            pl(1, "for ( i = 0; i < 10; ++i )", Some(0x401022)),
            pl(1, "{", Some(0x401024)),
            pl(
                2,
                "key = (key * 33) ^ (i + 0x5A); /* mix */",
                Some(0x401026),
            ),
            pl(2, "total += i;", Some(0x401028)),
            pl(1, "}", Some(0x40102A)),
            pl(1, "while ( i < len )", Some(0x40102C)),
            pl(1, "{", Some(0x40102E)),
            pl(2, "if ( key == 0x5A ) goto LABEL_4;", Some(0x401030)),
            pl(2, "v3 = helper(a1, a2);", Some(0x401032)),
            pl(1, "}", Some(0x401034)),
            pl(1, "memcpy(expected, &unk_403090, 0xF);", Some(0x401036)),
            pl(1, "weird opaque op", Some(0x401038)),
            pl(0, "LABEL_4:", Some(0x40103A)),
            pl(1, "return total; // done", Some(0x40103C)),
            pl(0, "}", Some(0x40103E)),
        ],
    );
    let out = by_id("cobol").decompile(&db, &func);
    let text = joined(&out);
    let lines: Vec<&str> = out.iter().map(|l| l.text.as_str()).collect();

    // Fixed-flavour header with no fabricated columns.
    assert_eq!(lines[0], "IDENTIFICATION DIVISION.", "{text}");
    assert_eq!(lines[1], "PROGRAM-ID. CHECK-PORT.", "{text}");
    assert_eq!(lines[2], "DATA DIVISION.", "{text}");
    assert_eq!(lines[3], "WORKING-STORAGE SECTION.", "{text}");
    assert!(lines.contains(&"01  input PIC S9(9) COMP."), "{text}");
    assert!(lines.contains(&"01  len PIC 9(9) COMP."), "{text}");
    assert!(lines.contains(&"01  i PIC S9(9) COMP."), "{text}");
    assert!(lines.contains(&"01  s PIC S9(4) COMP."), "{text}");
    assert!(lines.contains(&"01  c PIC 9(1)."), "{text}");
    assert!(lines.contains(&"01  flag PIC 9(1)."), "{text}");
    assert!(lines.contains(&"01  total PIC S9(9) COMP."), "{text}");
    assert!(lines.contains(&"01  key PIC 9(1)."), "{text}");
    assert!(lines.contains(&"PROCEDURE DIVISION."), "{text}");
    assert_eq!(
        lines.last().copied(),
        Some("END PROGRAM CHECK-PORT."),
        "{text}"
    );

    // Conditions with COBOL relational phrases and IF/ELSE/END-IF.
    assert!(text.contains("IF NOT input THEN"), "{text}");
    assert!(text.contains("IF len NOT EQUAL TO 31 THEN"), "{text}");
    assert!(text.contains("ELSE IF len EQUAL TO 0 THEN"), "{text}");
    assert!(text.contains("IF key EQUAL TO 0x5A THEN"), "{text}");
    assert_eq!(
        count_after(&out, "IF ") + count_after(&out, "ELSE IF "),
        count(&out, "END-IF."),
        "{text}"
    );
    assert!(
        count(&out, "ELSE") + count_after(&out, "ELSE IF ") >= 1,
        "{text}"
    );

    // Loops: for -> PERFORM VARYING, while -> PERFORM UNTIL.
    assert!(
        text.contains("PERFORM VARYING i FROM 0 BY 1 UNTIL i GREATER THAN OR EQUAL TO 10"),
        "{text}"
    );
    assert!(
        text.contains("PERFORM UNTIL i GREATER THAN OR EQUAL TO len"),
        "{text}"
    );
    assert_eq!(
        count_after(&out, "PERFORM "),
        count(&out, "END-PERFORM."),
        "{text}"
    );

    // Assignments: MOVE, COMPUTE, compound expansion, CALL ... RETURNING.
    assert!(text.contains("MOVE 0 TO RETURN-CODE."), "{text}");
    assert!(text.contains("MOVE 65 TO key."), "{text}");
    assert!(
        text.contains("COMPUTE key = (key * 33) XOR (i + 0x5A)."),
        "{text}"
    );
    assert!(text.contains("COMPUTE total = total + i."), "{text}");
    assert!(
        text.contains("CALL 'helper' USING a1, a2 RETURNING v3."),
        "{text}"
    );
    assert!(
        text.contains("CALL 'memcpy' USING expected, unk_403090, 0xF."),
        "{text}"
    );

    // Goto/labels, returns, comments, unknown lines.
    assert!(text.contains("GO TO LABEL_4."), "{text}");
    assert!(text.contains("LABEL_4."), "{text}");
    assert!(text.contains("MOVE total TO RETURN-CODE."), "{text}");
    assert!(text.contains("GOBACK."), "{text}");
    assert!(text.contains("* counter"), "{text}");
    assert!(text.contains("* mix"), "{text}");
    assert!(text.contains("* done"), "{text}");
    assert!(text.contains("* weird opaque op"), "{text}");
    assert!(!text.contains("//"), "{text}");
    assert!(!text.contains("/*"), "{text}");
    assert!(!text.contains("goto "), "{text}");
    assert!(!text.contains("{"), "{text}");
    assert!(!text.contains("}"), "{text}");
    for line in &out {
        if !line.text.starts_with('*') {
            assert!(
                line.text.ends_with('.'),
                "statement without period: {:?}",
                line.text
            );
        }
    }

    // Address attribution survives for UI cursor sync.
    let memcpy_line = out
        .iter()
        .find(|l| l.text.contains("CALL 'memcpy'"))
        .expect("memcpy line");
    assert_eq!(memcpy_line.addr, Some(0x401036), "{text}");
    let goto_line = out
        .iter()
        .find(|l| l.text.contains("GO TO LABEL_4."))
        .expect("goto line");
    assert_eq!(goto_line.addr, Some(0x401030), "{text}");
}

#[test]
fn cobol_exit_program_for_void_return_and_goback_without_return() {
    let (db, func) = demo_db(
        "do_it",
        vec![
            pl(0, "void __fastcall do_it(int a1)", None),
            pl(0, "{", None),
            pl(1, "; a semicolon comment", None),
            pl(1, "if ( a1 )", None),
            pl(2, "; trailing note", None),
            pl(2, "return;", None),
            pl(0, "}", None),
        ],
    );
    let out = by_id("cobol").decompile(&db, &func);
    let text = joined(&out);
    assert!(text.contains("PROGRAM-ID. DO-IT."), "{text}");
    assert!(text.contains("01  a1 PIC S9(9) COMP."), "{text}");
    assert!(text.contains("* a semicolon comment"), "{text}");
    assert!(text.contains("* trailing note"), "{text}");
    assert!(text.contains("EXIT PROGRAM."), "{text}");
    assert!(!text.contains("GOBACK."), "{text}");
    assert!(text.contains("END PROGRAM DO-IT."), "{text}");
    assert_eq!(count(&out, "END-IF."), count_after(&out, "IF "), "{text}");

    let (db2, func2) = demo_db(
        "no_return",
        vec![
            pl(0, "int no_return(void)", None),
            pl(0, "{", None),
            pl(1, "int v3;", None),
            pl(1, "v3 = 7;", None),
            pl(0, "}", None),
        ],
    );
    let out2 = by_id("cobol").decompile(&db2, &func2);
    let text2 = joined(&out2);
    assert!(text2.contains("MOVE 7 TO v3."), "{text2}");
    assert!(text2.contains("GOBACK."), "{text2}");
    assert!(text2.contains("END PROGRAM NO-RETURN."), "{text2}");
}

#[test]
fn cobol_over_raw_x86_64_instructions() {
    // push rbp; mov rbp, rsp; mov eax, 42; pop rbp; ret
    let bytes: Vec<u8> = vec![
        0x55, 0x48, 0x89, 0xe5, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0x5d, 0xc3,
    ];
    let ins = linear_sweep(&bytes, 0x1000);
    assert!(!ins.is_empty());
    let mut db = Database::new("cobol raw test", "elf");
    db.isa = "x86_64".to_string();
    db.functions = vec![Function {
        addr: 0x1000,
        end: 0x100b,
        name: "cobol_raw".to_string(),
        instructions: ins,
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }];
    let func = db.functions[0].clone();
    let out = by_id("cobol").decompile(&db, &func);
    let text = joined(&out);
    assert!(out.len() > 5, "{text}");
    assert_eq!(out[0].text, "IDENTIFICATION DIVISION.", "{text}");
    assert!(text.contains("DATA DIVISION."), "{text}");
    assert!(text.contains("WORKING-STORAGE SECTION."), "{text}");
    assert!(text.contains("PROCEDURE DIVISION."), "{text}");
    assert!(text.contains("END PROGRAM COBOL-RAW."), "{text}");
    assert_eq!(count(&out, "END-IF."), count_after(&out, "IF "), "{text}");
    assert_eq!(
        count_after(&out, "PERFORM "),
        count(&out, "END-PERFORM."),
        "{text}"
    );
    assert!(!text.contains("{"), "{text}");
    assert!(!text.contains("}"), "{text}");
    let _ = Instruction::new(0, vec![0], "nop", "");
}

#[test]
fn cobol_backend_registered() {
    let backend = by_id("cobol");
    assert_eq!(backend.id(), "cobol");
    assert_eq!(backend.name(), "COBOL style");
    let ids: Vec<&str> = all().iter().map(|b| b.id()).collect();
    assert!(ids.contains(&"cobol"), "all() ids: {ids:?}");
}

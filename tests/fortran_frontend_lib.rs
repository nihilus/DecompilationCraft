//! Fortran 90/95 frontend (`by_id("fortran")` /
//! `frontends::fortran::fortran_style`): synthetic canonical lines and a
//! raw x86-64 database built through `isa::x86_64::linear_sweep`.

use decompilation_craft::decompilers::by_id;
use decompilation_craft::decompilers::frontends::fortran::fortran_style;
use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::model::{Database, Function, PseudoLine};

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

fn synthetic_lines() -> Vec<PseudoLine> {
    vec![
        pl(
            0,
            "int __fastcall check_port(const char *input, unsigned __int64 len)",
            Some(0x401000),
        ),
        pl(0, "{", Some(0x401000)),
        pl(1, "unsigned int i; // counter", Some(0x401002)),
        pl(1, "double total;", Some(0x401004)),
        pl(1, "bool ready;", Some(0x401006)),
        pl(1, "char expected[16]; /* table */", Some(0x401008)),
        pl(1, "if ( !input || len == 0 )", Some(0x40100A)),
        pl(2, "return 0;", Some(0x40100C)),
        pl(1, "if ( len >= 31 && input[0] == 'A' )", Some(0x401010)),
        pl(1, "{", Some(0x401012)),
        pl(2, "helper(input, len); // check", Some(0x401014)),
        pl(2, "return -1;", Some(0x401016)),
        pl(1, "}", Some(0x401018)),
        pl(1, "else if ( len < 16 )", Some(0x40101A)),
        pl(1, "{", Some(0x40101C)),
        pl(2, "i = 0;", Some(0x40101E)),
        pl(1, "}", Some(0x401020)),
        pl(1, "else", Some(0x401022)),
        pl(1, "{", Some(0x401024)),
        pl(2, "i = 1;", Some(0x401026)),
        pl(1, "}", Some(0x401028)),
        pl(1, "while ( i < len && !ready )", Some(0x40102A)),
        pl(1, "{", Some(0x40102C)),
        pl(2, "total = total + 0.5;", Some(0x40102E)),
        pl(2, "++i;", Some(0x401030)),
        pl(1, "}", Some(0x401032)),
        pl(1, "for ( i = 0; i <= 10; ++i )", Some(0x401034)),
        pl(1, "{", Some(0x401036)),
        pl(2, "expected[i] = input[i];", Some(0x401038)),
        pl(1, "}", Some(0x40103A)),
        pl(1, "if ( input->tag != 7 )", Some(0x40103C)),
        pl(2, "goto LABEL_4;", Some(0x40103D)),
        pl(1, "return (int)total;", Some(0x40103E)),
        pl(0, "LABEL_4:", Some(0x401040)),
        pl(1, "return 0;", Some(0x401042)),
        pl(0, "}", Some(0x401044)),
    ]
}

#[test]
fn integer_function_header_declarations_and_end_function() {
    let func = stub_func("check_port");
    let out = fortran_style(synthetic_lines(), &func);
    let text = joined(&out);
    assert!(
        text.contains("integer function check_port(input, len)"),
        "{text}"
    );
    assert!(text.contains("end function check_port"), "{text}");
    assert!(text.contains("integer :: input"), "{text}");
    assert!(text.contains("integer :: i"), "{text}");
    assert!(text.contains("double precision :: total"), "{text}");
    assert!(text.contains("logical :: ready"), "{text}");
    assert!(text.contains("character(len=*) :: input"), "{text}");
    assert!(text.contains("character :: expected(16)"), "{text}");
    assert!(text.contains("! counter"), "{text}");
    assert!(text.contains("! table"), "{text}");
    assert!(text.contains("! check"), "{text}");
    assert!(
        text.contains("check_port = total") && text.contains("check_port = 0"),
        "{text}"
    );
    assert!(!text.contains(';'), "{text}");
    assert!(!text.contains('{') && !text.contains('}'), "{text}");
    assert!(!text.contains("->"), "{text}");
    assert!(!text.contains("//"), "{text}");

    let addr = out
        .iter()
        .find(|l| l.text.contains("helper"))
        .expect("helper line");
    assert_eq!(addr.addr, Some(0x401014));
}

#[test]
fn control_flow_comparisons_logical_operators_and_calls() {
    let text = joined(&fortran_style(synthetic_lines(), &stub_func("check_port")));
    assert!(
        text.contains("if (.not. input .or. len .eq. 0) then"),
        "{text}"
    );
    assert!(
        text.contains("if (len .ge. 31 .and. input[0] .eq. 'A') then"),
        "{text}"
    );
    assert!(text.contains("else if (len .lt. 16) then"), "{text}");
    assert!(text.contains("else"), "{text}");
    assert!(
        text.contains("do while (i .lt. len .and. .not. ready)"),
        "{text}"
    );
    assert!(text.contains("do i = 0, 10"), "{text}");
    assert!(text.contains("call helper(input, len) ! check"), "{text}");
    assert!(text.contains("input%tag .ne. 7"), "{text}");
    assert!(text.contains("go to LABEL_4"), "{text}");
    assert!(text.contains("i = i + 1"), "{text}");
    let then_count = text.matches(" then").count();
    let end_if_count = text.lines().filter(|l| l.trim() == "end if").count();
    assert_eq!(then_count, end_if_count, "if/end if pairing:\n{text}");
    let do_count = text
        .lines()
        .filter(|l| l.trim().starts_with("do ") || l.trim() == "do")
        .count();
    let end_do_count = text.lines().filter(|l| l.trim() == "end do").count();
    assert_eq!(do_count, end_do_count, "do/end do pairing:\n{text}");
}

#[test]
fn subroutine_header_and_do_while_latch() {
    let func = stub_func("scan");
    let lines = vec![
        pl(0, "void __fastcall scan(int a1)", Some(0x402000)),
        pl(0, "{", Some(0x402000)),
        pl(1, "int v1;", Some(0x402002)),
        pl(1, "do", Some(0x402004)),
        pl(1, "{", Some(0x402006)),
        pl(2, "v1 = v1 + 1;", Some(0x402008)),
        pl(1, "} while ( v1 < a1 );", Some(0x40200A)),
        pl(1, "return;", Some(0x40200C)),
        pl(0, "}", Some(0x40200E)),
    ];
    let text = joined(&fortran_style(lines, &func));
    assert!(text.contains("subroutine scan(a1)"), "{text}");
    assert!(text.contains("end subroutine scan"), "{text}");
    assert!(text.contains("if (.not. (v1 .lt. a1)) exit"), "{text}");
    assert!(text.contains("end do"), "{text}");
    assert!(text.contains("return"), "{text}");
    assert!(!text.contains(';'), "{text}");
}

#[test]
fn return_types_map_to_fortran_kinds() {
    for (c_type, fortran_head) in [
        ("__int64", "integer function"),
        ("float", "real function"),
        ("double", "double precision function"),
        ("_Bool", "logical function"),
        ("char", "character function"),
    ] {
        let func = stub_func("compute");
        let lines = vec![
            pl(0, &format!("{c_type} __fastcall compute(int a1)"), None),
            pl(0, "{", None),
            pl(1, "return 0;", None),
            pl(0, "}", None),
        ];
        let text = joined(&fortran_style(lines, &func));
        assert!(
            text.contains(&format!("{fortran_head} compute(a1)")),
            "{text}"
        );
        assert!(text.contains("end function compute"), "{text}");
    }
}

#[test]
fn unknown_lines_are_kept_and_backend_is_registered() {
    let backend = by_id("fortran");
    assert_eq!(backend.id(), "fortran");
    assert_eq!(backend.name(), "Fortran style");
    assert!(super_declared_backend());

    let func = stub_func("odd");
    let lines = vec![
        pl(0, "void __fastcall odd(void)", None),
        pl(0, "{", None),
        pl(1, "#pragma unrecognised thing", None),
        pl(1, "LABEL_9:", None),
        pl(1, "mov eax, ebx;", None),
        pl(0, "}", None),
    ];
    let text = joined(&fortran_style(lines, &func));
    assert!(text.contains("#pragma unrecognised thing"), "{text}");
    assert!(text.contains("LABEL_9:"), "{text}");
    assert!(text.contains("mov eax, ebx"), "{text}");
    assert!(text.contains("end subroutine odd"), "{text}");
}

fn super_declared_backend() -> bool {
    decompilation_craft::decompilers::all()
        .iter()
        .any(|b| b.id() == "fortran")
}

#[test]
fn raw_x86_database_goes_through_canonical_lines() {
    let bytes = [
        0x31, 0xC0, // xor eax, eax
        0x83, 0xC0, 0x2A, // add eax, 42
        0xC3, // ret
    ];
    let func = Function {
        addr: 0x1000,
        end: 0x1000 + bytes.len() as u64,
        name: "return_value".to_string(),
        instructions: linear_sweep(&bytes, 0x1000),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    };
    let mut db = Database::new("fortran_synthetic", "x86-64");
    db.format = "raw".into();
    db.isa = "x86_64".into();
    db.functions = vec![func];
    let text = joined(&by_id("fortran").decompile(&db, &db.functions[0]));
    assert!(text.contains("integer function return_value("), "{text}");
    assert!(text.contains("end function return_value"), "{text}");
    assert!(text.contains("0x2A"), "{text}");
    assert!(text.contains("return"), "{text}");
    assert!(!text.contains(';') && !text.contains('{'), "{text}");
}

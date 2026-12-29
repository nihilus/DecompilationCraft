//! DWARF-origin names/types in decompiled output: `Function.debug_locals`
//! entries as `symbols::apply` stores them (plain names plus
//! `name@fbreg-24` / `name@reg5` location entries) seed the pattern
//! lifter's variable naming, a typed base renders exact-offset field
//! accesses with the real field name, and numeric literals in
//! assignments/comparisons take DWARF macro names when a constants
//! source (`.debug_macro` section or the `[DWARF] macro` load
//! messages) defines them unambiguously.
//!
//! Synthetic cases use hand-encoded x86-64 (`format = "raw"`, so the
//! lifter runs). The live case is env-gated (`DC_LIVE_EXE`, e.g. a
//! `gcc -O0 -g3` build of a struct/enum/macro sample) so a plain
//! `cargo test` stays hermetic.

use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::model::{Database, Function, LocalType};
use decompilation_craft::symbols::dwarf::{DwarfFrameInfo, resolve_frame_base};

fn point() -> LocalType {
    LocalType {
        name: "Point".to_string(),
        size: 16,
        fields: vec![
            ("int".to_string(), "x".to_string(), 0),
            ("int".to_string(), "y".to_string(), 4),
            ("long".to_string(), "z".to_string(), 8),
        ],
    }
}

fn make_func(
    name: &str,
    addr: u64,
    bytes: &[u8],
    prototype: &str,
    debug_locals: &[&str],
) -> Function {
    Function {
        addr,
        end: addr + bytes.len() as u64,
        name: name.to_string(),
        instructions: linear_sweep(bytes, addr),
        pseudo: Vec::new(),
        prototype: prototype.to_string(),
        debug_locals: debug_locals.iter().map(|s| s.to_string()).collect(),
        library: None,
    }
}

fn db_with(func: Function, types: Vec<LocalType>) -> Database {
    let mut db = Database::new("dwarf-fidelity", "x86-64");
    db.format = "raw".to_string();
    db.isa = "x86_64".to_string();
    db.local_types = types;
    db.functions = vec![func];
    db
}

fn hexrays_text(db: &Database) -> String {
    let f = &db.functions[0];
    decompilation_craft::decompilers::by_id("hexrays")
        .decompile(db, f)
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

/// push rbp; mov rbp,rsp; sub rsp,0x20; mov [rbp-8],rdi;
/// mov [rbp-16],rsi; mov eax,[rbp-8]; add eax,[rbp-16];
/// mov [rbp-24],eax; mov eax,[rbp-24]; pop rbp; ret
fn spill_params_bytes() -> Vec<u8> {
    vec![
        0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, // prologue
        0x48, 0x89, 0x7D, 0xF8, // mov [rbp-8], rdi     (p)
        0x48, 0x89, 0x75, 0xF0, // mov [rbp-16], rsi    (delta)
        0x8B, 0x45, 0xF8, //       mov eax, [rbp-8]
        0x03, 0x45, 0xF0, //       add eax, [rbp-16]
        0x89, 0x45, 0xE8, //       mov [rbp-24], eax    (total)
        0x8B, 0x45, 0xE8, //       mov eax, [rbp-24]
        0x5D, 0xC3, //             pop rbp; ret
    ]
}

#[test]
fn dwarf_locations_name_params_and_locals() {
    // DWARF reg5 = rdi, reg4 = rsi (x86-64); fbreg-24 = [rbp-24].
    let f = make_func(
        "f",
        0x1000,
        &spill_params_bytes(),
        "",
        &[
            "p",
            "delta",
            "total",
            "p@reg5",
            "delta@reg4",
            "total@fbreg-24",
        ],
    );
    let mut db = db_with(f, vec![]);
    // Exact DWARF frame facts: formal params are separate from locals.
    db.dwarf_frame.insert(
        0x1000,
        DwarfFrameInfo {
            params: vec![
                ("p".to_string(), "reg5".to_string()),
                ("delta".to_string(), "reg4".to_string()),
            ],
            locals: vec![("total".to_string(), "fbreg-24".to_string())],
            var_types: Vec::new(),
            frame_base: Some("reg6".to_string()),
        },
    );
    let text = hexrays_text(&db);
    assert!(text.contains("total"), "fbreg local name:\n{text}");
    assert!(text.contains("delta"), "register param name:\n{text}");
    assert!(text.contains(" p"), "first param name (p):\n{text}");
    assert!(!text.contains("a1"), "lifter arg name remains:\n{text}");
    assert!(!text.contains("a2"), "lifter arg name remains:\n{text}");
}

#[test]
fn plain_names_without_locations_stay_unrenamed() {
    // Conservative: a name with no fbreg/reg location cannot be tied
    // to a slot or register, so the lifter's own names stay.
    let f = make_func("f", 0x1000, &spill_params_bytes(), "", &["total"]);
    let db = db_with(f, vec![]);
    let text = hexrays_text(&db);
    assert!(
        !text.contains("total"),
        "guessed a slot for a plain name:\n{text}"
    );
    assert!(text.contains("a1"), "lost the lifter name:\n{text}");
}

#[test]
fn dwarf_named_pointer_renders_real_field_names() {
    let bytes = [
        0x8B, 0x47, 0x04, // mov eax, [rdi+4]   (p->y)
        0x03, 0x07, //       add eax, [rdi]     (p->x)
        0xC3,
    ];
    let f = make_func("f", 0x1000, &bytes, "int f(Point *p)", &["p", "p@reg5"]);
    let db = db_with(f, vec![point()]);
    let text = hexrays_text(&db);
    assert!(text.contains("p->y"), "exact-offset field:\n{text}");
    assert!(text.contains("p->x"), "exact-offset field:\n{text}");
    assert!(
        !text.contains("field_4"),
        "placeholder field remains:\n{text}"
    );
    assert!(!text.contains("a1"), "lifter arg name remains:\n{text}");
}

#[test]
fn shared_field_offset_is_never_guessed_from_placeholder() {
    // Two fields share offset 4: `field_4` has no unique real name.
    let u = LocalType {
        name: "U".to_string(),
        size: 8,
        fields: vec![
            ("int".to_string(), "a".to_string(), 4),
            ("long".to_string(), "b".to_string(), 4),
        ],
    };
    let bytes = [0x8B, 0x47, 0x04, 0xC3]; // mov eax, [rdi+4]; ret
    let f = make_func("h", 0x1000, &bytes, "int h(U *p)", &["p", "p@reg5"]);
    let db = db_with(f, vec![u]);
    let text = hexrays_text(&db);
    assert!(!text.contains("p->a"), "picked a union arm:\n{text}");
    assert!(!text.contains("p->b"), "picked a union arm:\n{text}");
    assert!(text.contains("field_4"), "placeholder should stay:\n{text}");
}

/// mov eax,100; cmp eax,42; jne +5; mov eax,1;
/// mov eax,[rbx+rcx+100]; ret
fn const_bytes() -> Vec<u8> {
    vec![
        0xB8, 0x64, 0x00, 0x00, 0x00, // mov eax, 100
        0x83, 0xF8, 0x2A, //             cmp eax, 42
        0x75, 0x05, //                   jne -> indexed load
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0x8B, 0x44, 0x0B, 0x64, //       mov eax, [rbx+rcx+100]
        0xC3,
    ]
}

fn macro_section(defs: &[(&str, &str)]) -> Vec<u8> {
    // DWARF5 unit: version 5, flags 0, then DW_MACRO_define (0x01)
    // entries (ULEB128 line 0 + cstring "NAME value"), end_of_unit 0.
    let mut out = vec![0x05, 0x00, 0x00];
    for (name, value) in defs {
        out.push(0x01);
        out.push(0x00);
        out.extend_from_slice(format!("{name} {value}").as_bytes());
        out.push(0x00);
    }
    out.push(0x00);
    out
}

#[test]
fn macro_names_replace_assignment_and_comparison_literals() {
    let f = make_func("c", 0x1000, &const_bytes(), "", &[]);
    let mut db = db_with(f, vec![]);
    db.load_messages = vec![
        "[DWARF] macro LIMIT=100".to_string(),
        "[DWARF] macro MAGIC=42".to_string(),
        "[DWARF] macro ONE=1".to_string(),
    ];
    let text = hexrays_text(&db);
    assert!(text.contains("LIMIT"), "assignment literal:\n{text}");
    assert!(text.contains("MAGIC"), "comparison literal:\n{text}");
    assert!(
        text.contains("+ 100"),
        "indexed arithmetic stays numeric:\n{text}"
    );
    assert!(
        !text.contains("ONE"),
        "0/1-valued macros are not substituted:\n{text}"
    );
}

#[test]
fn debug_macro_section_is_a_constants_source() {
    let f = make_func("c", 0x1000, &const_bytes(), "", &[]);
    let mut db = db_with(f, vec![]);
    db.debug_sections = vec![
        (
            "debug_macro".to_string(),
            macro_section(&[("LIMIT", "100"), ("MAGIC", "42")]),
        ),
        ("debug_str".to_string(), Vec::new()),
    ];
    let text = hexrays_text(&db);
    assert!(text.contains("LIMIT"), "section macro:\n{text}");
    assert!(text.contains("MAGIC"), "section macro:\n{text}");
}

#[test]
fn ambiguous_macro_values_are_not_substituted() {
    let f = make_func("c", 0x1000, &const_bytes(), "", &[]);
    let mut db = db_with(f, vec![]);
    db.load_messages = vec![
        "[DWARF] macro LIMIT=100".to_string(),
        "[DWARF] macro MAGIC=42".to_string(),
        "[DWARF] macro ANSWER=42".to_string(),
    ];
    let text = hexrays_text(&db);
    assert!(text.contains("LIMIT"), "unambiguous literal:\n{text}");
    assert!(
        !text.contains("MAGIC"),
        "ambiguous value substituted:\n{text}"
    );
    assert!(
        !text.contains("ANSWER"),
        "ambiguous value substituted:\n{text}"
    );
    assert!(
        text.contains("0x2A"),
        "ambiguous literal should stay numeric:\n{text}"
    );
}

#[test]
fn cfa_frame_base_resolves_to_body_rbp_rule() {
    // Hand-encoded `.eh_frame` (no augmentation, absolute FDE
    // pointers): CIE initial instructions DEF_CFA rsp,8; the FDE
    // then advances 1 (push rbp), DEF_CFA_REGISTER rbp, advances 3
    // (mov rbp,rsp), DEF_CFA_OFFSET 16 -- the usual GCC prologue.
    // At the entry PC the CFA rule is still rsp-based, but fbreg
    // locals live in the body, so a `call_frame_cfa` frame base
    // must resolve to the body rule (rbp, 16): fbreg-40 then lands
    // on [rbp-24], matching the operand the lifter sees.
    fn rec(body: &[u8]) -> Vec<u8> {
        let mut v = (body.len() as u32).to_le_bytes().to_vec();
        v.extend_from_slice(body);
        v
    }
    // CIE: id 0, version 1, aug "", code_align 1, data_align -4,
    // return reg 16, DW_CFA_def_cfa rsp, 8.
    let cie = rec(&[0, 0, 0, 0, 1, 0, 1, 0x7c, 16, 0x0c, 7, 8]);
    let mut fde_body = Vec::new();
    fde_body.extend_from_slice(&((cie.len() + 4) as u32).to_le_bytes());
    fde_body.extend_from_slice(&0x1000u64.to_le_bytes()); // initial_location
    fde_body.extend_from_slice(&0x40u64.to_le_bytes()); // range
    // advance_loc1 1; def_cfa_register rbp; advance_loc1 3; def_cfa_offset 16
    fde_body.extend_from_slice(&[0x02, 0x01, 0x0d, 6, 0x02, 0x03, 0x0e, 0x10]);
    let mut eh_frame = cie;
    eh_frame.extend(rec(&fde_body));

    let mut db = Database::new("cfa-fb", "x86-64");
    db.debug_sections = vec![("eh_frame".to_string(), eh_frame)];
    assert_eq!(
        resolve_frame_base(&db, Some("call_frame_cfa"), 0x1000, 8),
        Some(("rbp".to_string(), 16))
    );
    // A plain register frame base is unaffected.
    assert_eq!(
        resolve_frame_base(&db, Some("reg6"), 0x1000, 8),
        Some(("rbp".to_string(), 0))
    );
}

/// Live evidence: `DC_LIVE_EXE=/path/sample` where the sample is built
/// `gcc -O0 -g3` from code with `struct Point`, `clamp_add(Point*, int,
/// int)` (locals `total`, `mode`) and `main` (local `result`). Prints
/// the rendering and asserts DWARF names show up. No env var: passes.
#[test]
fn live_gcc_sample_uses_dwarf_names() {
    let Ok(exe) = std::env::var("DC_LIVE_EXE") else {
        return;
    };
    let bytes = std::fs::read(&exe).expect("live exe readable");
    let db = decompilation_craft::formats::load_with(
        &bytes,
        Some(std::path::PathBuf::from(&exe)),
        None,
        None,
    )
    .expect("live exe loads");
    for want in ["clamp_add", "main"] {
        let idx = db
            .functions
            .iter()
            .position(|f| f.name.contains(want))
            .unwrap_or_else(|| {
                panic!(
                    "{want} present in {:?}",
                    db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
                )
            });
        let text = decompilation_craft::decompilers::by_id("hexrays")
            .decompile(&db, &db.functions[idx])
            .iter()
            .map(|l| l.plain())
            .collect::<Vec<_>>()
            .join("\n");
        eprintln!("--- live {want} ---\n{text}");
        if want == "clamp_add" {
            assert!(text.contains("total"), "DWARF local:\n{text}");
            assert!(text.contains("delta"), "DWARF param:\n{text}");
            assert!(!text.contains("a1"), "lifter arg remains:\n{text}");
        } else {
            assert!(text.contains("result"), "DWARF local in main:\n{text}");
        }
    }
}

const EVIDENCE_C: &str = r#"#include <stdio.h>

struct EvidencePoint {
    int x_coord;
    int y_coord;
};

int evaluate_evidence(int alpha_value, int beta_value, int mode_selector)
{
    struct EvidencePoint origin_point;
    int result_value = 0;
    int step_index;

    origin_point.x_coord = alpha_value;
    origin_point.y_coord = beta_value;

    for (step_index = 0; step_index < 3; step_index++) {
        result_value += origin_point.x_coord + origin_point.y_coord;
        origin_point.x_coord += 1;
    }

    switch (mode_selector) {
    case 1:
        result_value += 100;
        break;
    case 2:
        result_value -= 50;
        break;
    default:
        result_value *= 2;
        break;
    }

    return result_value;
}

int main(void)
{
    int alpha_value = 7;
    int beta_value = 11;
    printf("%d\n", evaluate_evidence(alpha_value, beta_value, 2));
    return 0;
}
"#;

/// Compile `evidence.c` with `gcc -O0 -g -no-pie` in a scratch dir and
/// check that DWARF formal parameters, local variables, `DW_AT_frame_base`
/// (CFA = rbp+16) and struct member offsets survive into both backends.
#[test]
fn gcc_o0_evidence_c_formal_params_locals_and_struct_fields() {
    let dir = std::env::temp_dir().join(format!("dc-dwarf-evidence-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let src = dir.join("evidence.c");
    let exe = dir.join("evidence");
    std::fs::write(&src, EVIDENCE_C).expect("write source");
    let out = std::process::Command::new("gcc")
        .args(["-O0", "-g", "-no-pie"])
        .arg(&src)
        .arg("-o")
        .arg(&exe)
        .output();
    let Ok(out) = out else {
        let _ = std::fs::remove_dir_all(&dir);
        return; // gcc absent: hand-built fixtures above still cover the path
    };
    assert!(
        out.status.success(),
        "gcc -O0 -g failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(&exe).expect("read gcc output");
    let db = decompilation_craft::formats::load_with(&bytes, Some(exe.clone()), None, None)
        .expect("load gcc binary");
    let idx = db
        .functions
        .iter()
        .position(|f| f.name == "evaluate_evidence")
        .expect("evaluate_evidence in database");
    let func = &db.functions[idx];
    let frame = db
        .dwarf_frame
        .get(&func.addr)
        .expect("exact DWARF frame facts for evaluate_evidence");
    let param_names: Vec<&str> = frame.params.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        param_names,
        vec!["alpha_value", "beta_value", "mode_selector"],
        "DWARF formal parameters in order"
    );
    let local_names: Vec<&str> = frame.locals.iter().map(|(n, _)| n.as_str()).collect();
    assert!(
        local_names.contains(&"origin_point")
            && local_names.contains(&"result_value")
            && local_names.contains(&"step_index"),
        "DWARF locals: {local_names:?}"
    );
    assert!(
        frame
            .var_types
            .iter()
            .any(|(n, t)| n == "origin_point" && t == "EvidencePoint"),
        "origin_point type: {:?}",
        frame.var_types
    );
    assert_eq!(
        frame.frame_base.as_deref(),
        Some("call_frame_cfa"),
        "DW_AT_frame_base expression"
    );
    assert_eq!(
        resolve_frame_base(&db, frame.frame_base.as_deref(), func.addr, 8),
        Some(("rbp".to_string(), 16)),
        "resolved CFA frame base"
    );
    assert!(
        db.local_types.iter().any(|t| t.name == "EvidencePoint"
            && t.fields.len() == 2
            && t.fields[0] == ("int".to_string(), "x_coord".to_string(), 0)
            && t.fields[1] == ("int".to_string(), "y_coord".to_string(), 4)),
        "EvidencePoint fields from DWARF"
    );
    for backend in ["hexrays", "cpp"] {
        let text = decompilation_craft::decompilers::by_id(backend)
            .decompile(&db, func)
            .iter()
            .map(|l| l.plain())
            .collect::<Vec<_>>()
            .join("\n");
        let header = text.lines().next().unwrap_or("");
        let (pa, pb, pm) = (
            header.find("alpha_value"),
            header.find("beta_value"),
            header.find("mode_selector"),
        );
        assert!(
            matches!((pa, pb, pm), (Some(a), Some(b), Some(m)) if a < b && b < m),
            "{backend}: formal parameters in ABI slots:\n{text}"
        );
        assert!(
            !header.contains("a1") && !header.contains("a2") && !header.contains("a3"),
            "{backend}: lifter arg placeholder remains:\n{text}"
        );
        for want in [
            "origin_point->x_coord",
            "origin_point->y_coord",
            "result_value",
            "step_index",
        ] {
            assert!(text.contains(want), "{backend}: missing {want}:\n{text}");
        }
        assert!(
            !text.contains("field_0") && !text.contains("field_4"),
            "{backend}: placeholder field remains:\n{text}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

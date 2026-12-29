//! Behavioural parity across decompiler backends (`decompilers::all()`).
//!
//! One synthetic x86-64 database (`format = "raw"`, so every backend
//! goes through the lifter - the demo database would give Hex-Rays its
//! curated lines instead) with three hand-encoded functions:
//!
//! - `count_loop` @0x1000: `xor ebx,ebx; add ebx,1; cmp ebx,10; jl add;
//!   mov eax,ebx; ret` - a bottom-tested counting loop that canonical
//!   lines fold to `do { ... } while (...)` (`structure_loops`).
//! - `call_branch` @0x1100: `xor eax,eax; mov ebx,edi; test ebx,ebx;
//!   je ret; mov eax,ebx; call count_loop; add eax,1; ret` - a branch
//!   guarding a call to `count_loop` (rel32 -0x10F from 0x110F).
//! - `return_value` @0x1200: `mov ebx,edi; add ebx,42; mov eax,ebx; ret`.
//!
//! Universals asserted for every backend in `all()` (unknown future
//! backends get these only, then are skipped gracefully): non-empty
//! output, balanced parens, the function name (case-insensitive - Ada
//! capitalises), no `STUB` / "not implemented" markers, the `0x2A`
//! immediate preserved in `return_value`, and the callee name
//! `count_loop(` present in `call_branch`.
//!
//! Everything else is pinned per backend in `expect_for`, filled from
//! actual runs. Divergences found (documented, not failures):
//!
//! - `hexrays`/`ghidra` bypass `canonical_lines`, so the loop stays
//!   `goto LABEL_1`/`goto LAB_1` there while every frontend backend
//!   receives the folded do-while.
//! - `rust`, `go`, `ada` leak the C `do { } while` into languages
//!   that have no such loop; `basic`/`vb6` render it properly as
//!   `Do ... Loop While` and pascal as `repeat ... until not (...)`.
//! - Fixed: `rust`/`go` doubled the open brace (synthesized header
//!   `{` plus the canonical `{` line); they now skip the canonical
//!   line after their prototype and raw-balance on every function.
//! - Fixed: pascal matched only a lone `}` + separate `while` latch,
//!   so the canonical single-line `} while (...);` leaked verbatim
//!   (stray `}`, no `until`); it now folds to `until not (...)`.
//! - Returns: C-family + rust/go/ada use `return ...;`, pascal uses
//!   `Result :=`, vb6/basic assign to the function name.
//! - Ada capitalises identifiers (`Count_loop`, `V1`); go prepends
//!   `package main`; java/csharp/rust rename locals to `var1`.

use std::collections::HashSet;

use decompilation_craft::decompilers::all;
use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::model::{Database, Function, InstrKind};

fn make_func(name: &str, addr: u64, bytes: &[u8]) -> Function {
    let instructions = linear_sweep(bytes, addr);
    Function {
        addr,
        end: addr + bytes.len() as u64,
        name: name.to_string(),
        instructions,
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }
}

fn synthetic_db() -> Database {
    let count_loop = make_func(
        "count_loop",
        0x1000,
        &[
            0x31, 0xDB, // xor ebx, ebx
            0x83, 0xC3, 0x01, // add: add ebx, 1
            0x83, 0xFB, 0x0A, // cmp ebx, 10
            0x7C, 0xF8, // jl add (-8 from offset 10 -> 2)
            0x89, 0xD8, // mov eax, ebx
            0xC3, // ret
        ],
    );
    let call_branch = make_func(
        "call_branch",
        0x1100,
        &[
            0x31, 0xC0, // xor eax, eax
            0x89, 0xFB, // mov ebx, edi
            0x85, 0xDB, // test ebx, ebx
            0x74, 0x0A, // je ret (+10 from offset 8 -> 18)
            0x89, 0xD8, // mov eax, ebx
            0xE8, 0xF1, 0xFE, 0xFF, 0xFF, // call count_loop (-0x10F -> 0x1000)
            0x83, 0xC0, 0x01, // add eax, 1
            0xC3, // ret
        ],
    );
    let return_value = make_func(
        "return_value",
        0x1200,
        &[
            0x89, 0xFB, // mov ebx, edi
            0x83, 0xC3, 0x2A, // add ebx, 42
            0x89, 0xD8, // mov eax, ebx
            0xC3, // ret
        ],
    );
    let mut db = Database::new("backend_parity_synthetic", "x86-64");
    db.format = "raw".to_string();
    db.isa = "x86_64".to_string();
    db.functions = vec![count_loop, call_branch, return_value];
    db
}

fn joined(lines: &[decompilation_craft::model::PseudoLine]) -> String {
    lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

fn count(text: &str, c: char) -> usize {
    text.chars().filter(|&x| x == c).count()
}

/// How raw `{`/`}` counts behave for a backend (empirical).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Braces {
    /// Counts match on every function.
    Balanced,
}

/// How a backend returns the computed value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Returns {
    Keyword,
    PascalResult,
    FunctionAssign,
}

struct Expect {
    /// Substrings the `count_loop` output must contain.
    loop_needles: &'static [&'static str],
    /// Substrings the `count_loop` output must not contain.
    loop_forbidden: &'static [&'static str],
    braces: Braces,
    returns: Returns,
    /// Ada-style first-letter capitalisation of identifiers.
    capitalize_name: bool,
}

/// Empirical per-backend expectations. `None` for an id not in the
/// table: the caller applies universal assertions only.
fn expect_for(id: &str) -> Option<Expect> {
    Some(match id {
        // Bypasses canonical_lines: no loop folding, plain goto.
        "hexrays" => Expect {
            loop_needles: &["goto LABEL_1", "0xA"],
            loop_forbidden: &["while", "do {"],
            braces: Braces::Balanced,
            returns: Returns::Keyword,
            capitalize_name: false,
        },
        "ghidra" => Expect {
            loop_needles: &["goto LAB_1", "0xA"],
            loop_forbidden: &["while", "do {"],
            braces: Braces::Balanced,
            returns: Returns::Keyword,
            capitalize_name: false,
        },
        "cpp" => Expect {
            loop_needles: &["do {", "while (v1 < 0xA)"],
            loop_forbidden: &["goto LABEL", "LABEL_"],
            braces: Braces::Balanced,
            returns: Returns::Keyword,
            capitalize_name: false,
        },
        "java" => Expect {
            loop_needles: &["do{", "while (var1<0xA)"],
            loop_forbidden: &["goto LABEL"],
            braces: Braces::Balanced,
            returns: Returns::Keyword,
            capitalize_name: false,
        },
        "csharp" => Expect {
            loop_needles: &["do{", "while (var1<0xA)"],
            loop_forbidden: &["goto LABEL", "LABEL_"],
            braces: Braces::Balanced,
            returns: Returns::Keyword,
            capitalize_name: false,
        },
        // Fixed: `Do ... Loop While` (was leaked C `do { } while`);
        // the value comes back by assignment to the function name.
        "vb6" => Expect {
            loop_needles: &["Do", "Loop While v1 < 0xA"],
            loop_forbidden: &["do {", "} while", "while ("],
            braces: Braces::Balanced,
            returns: Returns::FunctionAssign,
            capitalize_name: false,
        },
        // Fixed braces: the canonical lone `{` after the synthesized
        // header is skipped. The C do-while form still leaks (no
        // Rust idiom conversion), but the braces now balance.
        "rust" => Expect {
            loop_needles: &["do{", "while (var1<0xA)"],
            loop_forbidden: &[],
            braces: Braces::Balanced,
            returns: Returns::Keyword,
            capitalize_name: false,
        },
        // Fixed braces (see rust); `package main`, C do-while remains.
        "go" => Expect {
            loop_needles: &["do{", "while (v1<0xA)"],
            loop_forbidden: &[],
            braces: Braces::Balanced,
            returns: Returns::Keyword,
            capitalize_name: false,
        },
        // Fixed: canonical `do { } while` folds whole to
        // `repeat ... until not (...)`; value via `Result :=`.
        "pascal" => Expect {
            loop_needles: &["repeat", "until not (v1 < 0xA);"],
            loop_forbidden: &["} while"],
            braces: Braces::Balanced,
            returns: Returns::PascalResult,
            capitalize_name: false,
        },
        // Divergence: leaked C do-while and capitalised identifiers.
        "ada" => Expect {
            loop_needles: &["do{", "while (V1<0xA)"],
            loop_forbidden: &[],
            braces: Braces::Balanced,
            returns: Returns::Keyword,
            capitalize_name: true,
        },
        // Renders the folded loop idiomatically (like vb6 above).
        "basic" => Expect {
            loop_needles: &["Do", "Loop While v1 < 0xA"],
            loop_forbidden: &["while ("],
            braces: Braces::Balanced,
            returns: Returns::FunctionAssign,
            capitalize_name: false,
        },
        _ => return None,
    })
}

const KNOWN_IDS: &[&str] = &[
    "hexrays", "ghidra", "cpp", "java", "csharp", "vb6", "rust", "go", "pascal", "ada", "basic",
];

fn capitalize_first(name: &str) -> String {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

/// Assertions every backend must satisfy, known table or not.
fn assert_universal(backend_id: &str, func_name: &str, text: &str) {
    assert!(
        !text.trim().is_empty(),
        "{backend_id}/{func_name}: empty output"
    );
    assert_eq!(
        count(text, '('),
        count(text, ')'),
        "{backend_id}/{func_name}: unbalanced parens:\n{text}"
    );
    assert!(
        text.to_lowercase().contains(&func_name.to_lowercase()),
        "{backend_id}/{func_name}: function name missing:\n{text}"
    );
    assert!(
        !text.contains("STUB"),
        "{backend_id}/{func_name}: STUB marker:\n{text}"
    );
    let lower = text.to_lowercase();
    assert!(
        !lower.contains("not implemented") && !lower.contains("unimplemented"),
        "{backend_id}/{func_name}: not-implemented marker:\n{text}"
    );
    if func_name == "return_value" {
        assert!(
            text.contains("0x2A"),
            "{backend_id}/{func_name}: 0x2A immediate lost:\n{text}"
        );
    }
    if func_name == "call_branch" {
        assert!(
            lower.contains("count_loop("),
            "{backend_id}/{func_name}: callee count_loop( missing:\n{text}"
        );
    }
}

fn assert_braces(id: &str, func_name: &str, text: &str, braces: Braces) {
    let (open, close) = (count(text, '{'), count(text, '}'));
    match braces {
        Braces::Balanced => assert_eq!(
            open, close,
            "{id}/{func_name}: unbalanced braces ({open}/{close}):\n{text}"
        ),
    }
}

fn assert_return_style(id: &str, func_name: &str, text: &str, returns: Returns) {
    match returns {
        Returns::Keyword => assert!(
            text.contains("return "),
            "{id}/{func_name}: expected `return ...;`:\n{text}"
        ),
        Returns::PascalResult => {
            assert!(
                text.contains("Result :="),
                "{id}/{func_name}: expected `Result :=`:\n{text}"
            );
            assert!(
                !text.contains("return v1"),
                "{id}/{func_name}: unexpected C return:\n{text}"
            );
        }
        Returns::FunctionAssign => {
            assert!(
                text.contains("return_value = v1"),
                "{id}/{func_name}: expected assignment to function name:\n{text}"
            );
            assert!(
                !text.contains("return v1"),
                "{id}/{func_name}: unexpected C return:\n{text}"
            );
        }
    }
}

#[test]
fn synthetic_fixture_decodes_as_intended() {
    let db = synthetic_db();
    assert_eq!(db.functions.len(), 3);

    let count_loop = &db.functions[0];
    assert_eq!(count_loop.name, "count_loop");
    assert_eq!(
        count_loop.instructions.len(),
        6,
        "{:?}",
        count_loop.instructions
    );
    assert_eq!(
        count_loop.instructions[3].target,
        Some(0x1000 + 2),
        "jl must land on the add at offset 2: {:?}",
        count_loop.instructions
    );
    assert_eq!(count_loop.instructions[3].kind, InstrKind::CondJump);
    assert_eq!(count_loop.instructions[5].kind, InstrKind::Ret);

    let call_branch = &db.functions[1];
    assert_eq!(call_branch.name, "call_branch");
    assert_eq!(
        call_branch.instructions.len(),
        8,
        "{:?}",
        call_branch.instructions
    );
    assert_eq!(
        call_branch.instructions[3].target,
        Some(0x1100 + 18),
        "je must land on the ret at offset 18: {:?}",
        call_branch.instructions
    );
    assert_eq!(call_branch.instructions[5].kind, InstrKind::Call);
    assert_eq!(
        call_branch.instructions[5].target,
        Some(0x1000),
        "call must land on count_loop: {:?}",
        call_branch.instructions
    );

    let return_value = &db.functions[2];
    assert_eq!(return_value.name, "return_value");
    assert_eq!(
        return_value.instructions.len(),
        4,
        "{:?}",
        return_value.instructions
    );
    assert_eq!(return_value.instructions[3].kind, InstrKind::Ret);
}

#[test]
fn all_backends_parity() {
    let db = synthetic_db();
    let backends = all();
    assert!(!backends.is_empty(), "all() returned no backends");

    let mut seen_ids: HashSet<&str> = HashSet::new();
    let (mut known, mut unknown_only) = (0usize, 0usize);

    for backend in &backends {
        let id = backend.id();
        assert!(seen_ids.insert(id), "duplicate backend id {id} in all()");

        let outputs: Vec<(String, String)> = db
            .functions
            .iter()
            .map(|f| (f.name.clone(), joined(&backend.decompile(&db, f))))
            .collect();

        // Universals run for every backend, tabled or not.
        for (func_name, text) in &outputs {
            assert_universal(id, func_name, text);
        }

        let Some(expect) = expect_for(id) else {
            unknown_only += 1;
            eprintln!(
                "backend_parity: no expectations tabled for backend {id} \
                 ({}); universal assertions only",
                backend.name()
            );
            continue;
        };
        known += 1;

        for (func_name, text) in &outputs {
            // Exact-case name form (Ada capitalises; go/rust/etc. keep it).
            let rendered = if expect.capitalize_name {
                capitalize_first(func_name)
            } else {
                func_name.clone()
            };
            assert!(
                text.contains(&rendered),
                "{id}/{func_name}: rendered name {rendered:?} missing:\n{text}"
            );
            assert_braces(id, func_name, text, expect.braces);
            if func_name == "count_loop" {
                for needle in expect.loop_needles {
                    assert!(
                        text.contains(needle),
                        "{id}/count_loop: expected {needle:?}:\n{text}"
                    );
                }
                for needle in expect.loop_forbidden {
                    assert!(
                        !text.contains(needle),
                        "{id}/count_loop: unexpected {needle:?}:\n{text}"
                    );
                }
            }
            if func_name == "return_value" {
                assert_return_style(id, func_name, text, expect.returns);
            }
        }
        if id == "go" {
            for (_, text) in &outputs {
                assert!(
                    text.contains("package main"),
                    "go output missing `package main` preamble:\n{text}"
                );
            }
        }
        if id == "basic" {
            let (_, text) = outputs
                .iter()
                .find(|(n, _)| n == "return_value")
                .expect("return_value output");
            assert!(
                text.contains("Exit Function"),
                "basic/return_value: expected `Exit Function`:\n{text}"
            );
        }
    }

    for id in KNOWN_IDS {
        if !seen_ids.contains(id) {
            eprintln!(
                "backend_parity: tabled backend {id} not present in all(); \
                 expectations skipped (update the table if it was removed)"
            );
        }
    }
    eprintln!(
        "backend_parity: {} backend(s) from all(), {} tabled, {} universal-only",
        backends.len(),
        known,
        unknown_only
    );
}

#[test]
fn hexrays_and_ghidra_differ_in_style_but_both_return() {
    let db = synthetic_db();
    let backends = all();
    let hexrays = backends
        .iter()
        .find(|b| b.id() == "hexrays")
        .expect("all() includes hexrays");
    let ghidra = backends
        .iter()
        .find(|b| b.id() == "ghidra")
        .expect("all() includes ghidra");

    for func in &db.functions {
        let hex = joined(&hexrays.decompile(&db, func));
        let ghi = joined(&ghidra.decompile(&db, func));
        assert_ne!(
            hex, ghi,
            "hexrays and ghidra must restyle, not copy ({})",
            func.name
        );
        assert!(
            hex.contains("return ") && ghi.contains("return "),
            "{}: both backends must emit a return:\nhexrays:\n{hex}\nghidra:\n{ghi}",
            func.name
        );
    }

    let count_loop = &db.functions[0];
    let hex = joined(&hexrays.decompile(&db, count_loop));
    let ghi = joined(&ghidra.decompile(&db, count_loop));
    // Hex-Rays vocabulary: __fastcall, unsigned int v1, LABEL_1.
    assert!(hex.contains("__fastcall"), "hexrays:\n{hex}");
    assert!(hex.contains("unsigned int v1"), "hexrays:\n{hex}");
    assert!(hex.contains("LABEL_1"), "hexrays:\n{hex}");
    // Ghidra restyle: bare prototype, uint iVar1, LAB_1, /* */ comments.
    assert!(!ghi.contains("__fastcall"), "ghidra:\n{ghi}");
    assert!(ghi.contains("uint iVar1"), "ghidra:\n{ghi}");
    assert!(ghi.contains("LAB_1"), "ghidra:\n{ghi}");
    assert!(!ghi.contains("LABEL_"), "ghidra:\n{ghi}");
    assert!(ghi.contains("/* rbx */"), "ghidra:\n{ghi}");
}

//! Library tests for IDC `for` loops (and the adjacent `do`/`while`
//! form) through `decompilation_craft::idc::run_script_capturing`, run
//! against a recording stub host so no database is needed.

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
fn for_sum_0_to_10_is_45() {
    // 0 + 1 + ... + 9 = 45, with an expression init.
    let (value, _, _) = run_ok("auto s = 0; auto i; for (i = 0; i < 10; i++) s += i; return s;");
    assert_eq!(value, IdcValue::Int(45));
}

#[test]
fn for_decl_init_auto_and_static() {
    // Declaration init, `auto` form.
    let (value, _, _) = run_ok("auto s = 0; for (auto i = 0; i < 10; i++) s += i; return s;");
    assert_eq!(value, IdcValue::Int(45));

    // Declaration init, `static` form (the other declaration keyword).
    let (value, _, _) = run_ok("auto s = 0; for (static i = 0; i < 4; i++) s += i; return s;");
    assert_eq!(value, IdcValue::Int(6));

    // Multiple `auto` declarators in the init clause.
    let (value, _, _) =
        run_ok("auto s = 0; for (auto i = 0, j = 10; i < 3; i++) { s += j; } return s;");
    assert_eq!(value, IdcValue::Int(30));
}

#[test]
fn for_infinite_with_break_counter() {
    // All clauses empty: `for (;;)` loops until the `break`.
    let src = "auto n = 0; for (;;) { n++; if (n >= 7) break; } return n;";
    let (value, _, _) = run_ok(src);
    assert_eq!(value, IdcValue::Int(7));

    // Empty condition with a step: likewise terminated by `break`.
    let src = "auto n = 0; for (auto i = 0;; i++) { n++; if (i >= 4) break; } return n;";
    let (value, _, _) = run_ok(src);
    assert_eq!(value, IdcValue::Int(5));
}

#[test]
fn for_empty_step_with_mutation_in_body() {
    // No step clause: the body advances the loop variable itself.
    let (value, _, _) = run_ok("auto s = 0; for (auto i = 0; i < 5;) { s += i; i++; } return s;");
    assert_eq!(value, IdcValue::Int(10));

    // Empty init and step clauses, both mutations in the body.
    let src = "auto i = 0; auto s = 0; for (;;) { if (i >= 4) break; s += i; i++; } return s;";
    let (value, _, _) = run_ok(src);
    assert_eq!(value, IdcValue::Int(6));
}

#[test]
fn for_nested_matrix_count() {
    // 3 rows x 4 columns = 12 iterations.
    let src =
        "auto c = 0; for (auto i = 0; i < 3; i++) for (auto j = 0; j < 4; j++) c++; return c;";
    let (value, _, _) = run_ok(src);
    assert_eq!(value, IdcValue::Int(12));

    // Weighted sum over a 3x3 matrix: rows contribute 3, 12, 21.
    let src = "auto s = 0; for (auto i = 0; i < 3; i++) { for (auto j = 0; j < 3; j++) s += i * 3 + j; } return s;";
    let (value, _, _) = run_ok(src);
    assert_eq!(value, IdcValue::Int(36));
}

#[test]
fn for_break_and_continue_inside() {
    // `continue` skips i == 2, `break` stops at i == 5: 0 + 1 + 3 + 4.
    let src = "
        auto s = 0;
        for (auto i = 0; i < 10; i++) {
            if (i == 2) continue;
            if (i == 5) break;
            s += i;
        }
        return s;";
    let (value, _, _) = run_ok(src);
    assert_eq!(value, IdcValue::Int(8));

    // `continue` must still run the step clause: if it did not, this
    // loop would spin until the fuel limit instead of returning 3 + 4.
    let src = "
        auto s = 0;
        for (auto i = 0; i < 5; i++) {
            if (i < 3) continue;
            s += i;
        }
        return s;";
    let (value, _, _) = run_ok(src);
    assert_eq!(value, IdcValue::Int(7));
}

#[test]
fn do_while_runs_once_and_continues() {
    // The body runs once even when the condition is already false.
    let (value, _, _) = run_ok("auto i = 0; do { i++; } while (i < 0); return i;");
    assert_eq!(value, IdcValue::Int(1));

    // `continue` in a do-while body goes to the condition check.
    let src = "
        auto s = 0;
        auto i = 0;
        do {
            i++;
            if (i == 2) continue;
            s += i;
        } while (i < 4);
        return s;";
    let (value, _, _) = run_ok(src);
    // i = 1, 3, 4 contribute; i = 2 is skipped by `continue`.
    assert_eq!(value, IdcValue::Int(8));
}

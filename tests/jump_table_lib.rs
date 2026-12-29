//! Jump-table / switch verification corpus, driven through the public
//! library surface (`formats::load` + `decompilers::by_id("hexrays")`).
//!
//! A small C corpus (below) is compiled at test time with whatever
//! compilers are present (`gcc`/`clang` on x86-64 at -O0/-O2/-Os,
//! `aarch64-linux-gnu-gcc` or `clang --target=aarch64-linux-gnu` when
//! available, `arm-none-eabi-gcc -c` when available) and each function
//! is decompiled and checked for how its dispatch rendered:
//!
//! 1. `jt_dense`      -- dense 8-case switch, distinct returns.
//! 2. `jt_sparse`     -- sparse switch (0, 10, 100, 1000) + default.
//! 3. `jt_fallthrough`-- fallthrough (1->2, stacked 4/5) via calls, so
//!    -O2 cannot collapse the bodies into arithmetic.
//! 4. `jt_nested`     -- switch inside a switch case.
//! 5. `jt_enum_range` -- enum-like range behind an early bounds check.
//! 6. `jt_string`     -- strcmp chain; must NOT become a switch on int.
//! 7. `jt_fnptr` /
//!    `jt_fnptr_param`-- function-pointer tables; must NOT become a
//!    switch (an indirect call must survive).
//! 8. `jt_expect` /
//!    `jt_assume`     -- __builtin_expect / __builtin_assume hints on a
//!    dense switch; the hint must not lose the switch.
//!
//! Missing compilers (or a missing cross linker) skip that variant
//! with an `eprintln!`, never a failure. Assertions are the intended
//! behaviour; a red test here is a decompiler finding to report, not
//! a corpus bug -- keep the rendered snippet in the failure message.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

const C_SRC: &str = r#"
#include <string.h>
int op_inc(int x){return x+1;}
int op_double(int x){return x*2;}
int op_ten(int x){return x+10;}
int op_hundred(int x){return x+100;}

int jt_dense(int x){
 switch(x){
  case 0: return 10; case 1: return 20; case 2: return 30; case 3: return 40;
  case 4: return 50; case 5: return 60; case 6: return 70; case 7: return 80;
  default: return -1;
 }
}
int jt_sparse(int x){
 switch(x){
  case 0: return 11; case 10: return 22; case 100: return 33; case 1000: return 44;
  default: return -1;
 }
}
int jt_fallthrough(int x){
 int r=0;
 switch(x){
  case 1: r+=op_inc(x);
  case 2: r+=op_double(x); break;
  case 3: r+=op_ten(x); break;
  case 4:
  case 5: r+=op_hundred(x); break;
  default: r=-1;
 }
 return r;
}
int jt_nested(int x,int y){
 int r=0;
 switch(x){
  case 1:
   switch(y){ case 0: r=101; break; case 1: r=102; break; default: r=103; }
   break;
  case 2: r=200; break;
  default: r=-1;
 }
 return r;
}
enum jt_kind { JK_A=0, JK_B=1, JK_C=2, JK_D=3, JK_E=4, JK_F=5 };
int jt_enum_range(int x){
 if((unsigned)x>5) return -1;
 switch((enum jt_kind)x){
  case JK_A: return 10; case JK_B: return 20; case JK_C: return 30;
  case JK_D: return 40; case JK_E: return 50; case JK_F: return 60;
 }
 return -2;
}
int jt_string(const char *s){
 if(!strcmp(s,"alpha")) return 1;
 if(!strcmp(s,"alpine")) return 2;
 if(!strcmp(s,"beta")) return 3;
 if(!strcmp(s,"gamma")) return 4;
 return -1;
}
typedef int (*op_fn)(int);
static op_fn jt_ops[4] = {op_inc, op_double, op_ten, op_hundred};
int jt_fnptr(int x){
 if((unsigned)x>3) return -1;
 return jt_ops[x](x);
}
int jt_fnptr_param(int (*ops[4])(int), int x){
 if((unsigned)x>3) return -1;
 return ops[x](x);
}
int jt_expect(int x){
 if(__builtin_expect((unsigned)x<8,1)){
  switch(x){
   case 0: return 10; case 1: return 20; case 2: return 30; case 3: return 40;
   case 4: return 50; case 5: return 60; case 6: return 70; case 7: return 80;
   default: return -1;
  }
 }
 return -2;
}
#ifdef __clang__
int jt_assume(int x){
 __builtin_assume((unsigned)x < 8);
 switch(x){
  case 0: return 10; case 1: return 20; case 2: return 30; case 3: return 40;
  case 4: return 50; case 5: return 60; case 6: return 70; case 7: return 80;
  default: return -1;
 }
}
#endif
int main(int argc,char**argv){
 int x=argc;
 return jt_dense(x)+jt_sparse(x)+jt_fallthrough(x)+jt_nested(x,x)
      + jt_enum_range(x)+jt_string(argv[0])+jt_fnptr(x)+jt_expect(x)
      + jt_fnptr_param(jt_ops,x) + op_inc(x)+op_double(x)+op_ten(x)+op_hundred(x);
}
"#;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Arch {
    X86_64,
    Aarch64,
    Arm,
}

#[derive(Clone)]
struct Variant {
    label: &'static str,
    arch: Arch,
    program: &'static str,
    /// Extra compiler flags before the source (target selection etc.).
    prefix: &'static [&'static str],
    opt: &'static str,
    /// Compile to a relocatable object instead of linking an executable
    /// (cross toolchains without a usable hosted link).
    object_only: bool,
}

fn x86_variants() -> Vec<Variant> {
    let mut v = Vec::new();
    for program in ["gcc", "clang"] {
        for opt in ["-O0", "-O2", "-Os"] {
            v.push(Variant {
                label: if program == "gcc" {
                    match opt {
                        "-O0" => "x86_64-gcc-O0",
                        "-O2" => "x86_64-gcc-O2",
                        _ => "x86_64-gcc-Os",
                    }
                } else {
                    match opt {
                        "-O0" => "x86_64-clang-O0",
                        "-O2" => "x86_64-clang-O2",
                        _ => "x86_64-clang-Os",
                    }
                },
                arch: Arch::X86_64,
                program,
                prefix: &[],
                opt,
                object_only: false,
            });
        }
    }
    v
}

fn aarch64_variants() -> Vec<Variant> {
    vec![
        Variant {
            label: "aarch64-gcc-O0",
            arch: Arch::Aarch64,
            program: "aarch64-linux-gnu-gcc",
            prefix: &[],
            opt: "-O0",
            object_only: false,
        },
        Variant {
            label: "aarch64-gcc-O2",
            arch: Arch::Aarch64,
            program: "aarch64-linux-gnu-gcc",
            prefix: &[],
            opt: "-O2",
            object_only: false,
        },
        Variant {
            label: "aarch64-clang-O0",
            arch: Arch::Aarch64,
            program: "clang",
            prefix: &["--target=aarch64-linux-gnu"],
            opt: "-O0",
            object_only: false,
        },
        Variant {
            label: "aarch64-clang-O2",
            arch: Arch::Aarch64,
            program: "clang",
            prefix: &["--target=aarch64-linux-gnu"],
            opt: "-O2",
            object_only: false,
        },
    ]
}

fn arm_variants() -> Vec<Variant> {
    // No hosted link is expected from arm-none-eabi-gcc here; load the
    // ET_REL objects (the ELF relocatable loader handles them).
    vec![
        Variant {
            label: "arm-gcc-O0-obj",
            arch: Arch::Arm,
            program: "arm-none-eabi-gcc",
            prefix: &["-marm"],
            opt: "-O0",
            object_only: true,
        },
        Variant {
            label: "arm-gcc-O2-obj",
            arch: Arch::Arm,
            program: "arm-none-eabi-gcc",
            prefix: &["-marm"],
            opt: "-O2",
            object_only: true,
        },
    ]
}

fn workdir(label: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "decompilation-craft-jump-table-{}-{label}",
        std::process::id()
    ));
    p
}

fn compiler_present(v: &Variant) -> bool {
    // For clang --target=... the bare `clang --version` probe is enough;
    // a missing cross *linker* surfaces as a failed build below and the
    // variant is then retried as an object (see build_variant).
    Command::new(v.program)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn try_compile(out: &Path, src: &Path, v: &Variant, object_only: bool) -> bool {
    let mut cmd = Command::new(v.program);
    cmd.args(v.prefix).arg(v.opt);
    if object_only {
        cmd.arg("-c");
    }
    cmd.arg("-o").arg(out).arg(src);
    match cmd.output() {
        Ok(o) if o.status.success() && out.exists() => true,
        Ok(o) => {
            eprintln!(
                "jump-table corpus: {} ({}) failed: {}",
                v.label,
                if object_only { "-c object" } else { "link" },
                String::from_utf8_lossy(&o.stderr).trim()
            );
            false
        }
        Err(e) => {
            eprintln!("jump-table corpus: {} spawn failed: {e}", v.label);
            false
        }
    }
}

/// Compile one variant and render every function it defines, keyed by
/// function name. `None` means the variant is unavailable here.
fn build_variant(v: &Variant) -> Option<BTreeMap<String, String>> {
    if !compiler_present(v) {
        eprintln!(
            "jump-table corpus: skipping {} ({} not found)",
            v.label, v.program
        );
        return None;
    }
    let dir = workdir(v.label);
    if std::fs::create_dir_all(&dir).is_err() {
        eprintln!("jump-table corpus: cannot create {}", dir.display());
        return None;
    }
    let src = dir.join("jt.c");
    if std::fs::write(&src, C_SRC).is_err() {
        eprintln!("jump-table corpus: cannot write {}", src.display());
        return None;
    }
    let ext = if v.object_only { "o" } else { "bin" };
    let out = dir.join(format!("jt.{ext}"));
    let mut used_object = v.object_only;
    if !try_compile(&out, &src, v, used_object) && !v.object_only {
        // Cross link unavailable (e.g. clang without an aarch64 sysroot):
        // fall back to the relocatable object and say so.
        eprintln!("jump-table corpus: {} falling back to -c object", v.label);
        used_object = true;
        if !try_compile(&out, &src, v, true) {
            return None;
        }
    }
    if used_object && v.arch == Arch::Aarch64 {
        eprintln!(
            "jump-table corpus: {} is an ET_REL object (no aarch64 link in this environment)",
            v.label
        );
    }
    let bytes = std::fs::read(&out).ok()?;
    let db = decompilation_craft::formats::load(&bytes, Some(out.clone())).ok()?;
    let backend = decompilation_craft::decompilers::by_id("hexrays");
    let mut texts: BTreeMap<String, String> = BTreeMap::new();
    for i in 0..db.functions.len() {
        let f = &db.functions[i];
        let name = f.name.clone();
        let text = backend
            .decompile(&db, f)
            .iter()
            .map(|l| l.plain())
            .collect::<Vec<_>>()
            .join("\n");
        texts.entry(name).or_insert(text);
    }
    if texts.is_empty() {
        eprintln!(
            "jump-table corpus: {} loaded but yields no functions",
            v.label
        );
        return None;
    }
    Some(texts)
}

fn variant_texts(v: &Variant) -> Option<BTreeMap<String, String>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Option<BTreeMap<String, String>>>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().expect("cache lock");
    if let Some(hit) = guard.get(v.label) {
        return hit.clone();
    }
    let built = build_variant(v);
    guard.insert(v.label.to_string(), built.clone());
    built
}

/// Exact-name lookup first, then a compiler-clone suffix (`jt_dense.part.0`,
/// `jt_dense.constprop.0`, ...), mirroring what loaders present.
fn fn_text(v: &Variant, fname: &str) -> Option<String> {
    let texts = variant_texts(v)?;
    if let Some(t) = texts.get(fname) {
        return Some(t.clone());
    }
    for (name, t) in &texts {
        if name.starts_with(&format!("{fname}.")) || name.starts_with(&format!("{fname}_")) {
            eprintln!(
                "jump-table corpus: {} has no exact {fname}, using clone {name}",
                v.label
            );
            return Some(t.clone());
        }
    }
    eprintln!(
        "jump-table corpus: {} has no {fname} (have: {})",
        v.label,
        texts.keys().cloned().collect::<Vec<_>>().join(", ")
    );
    None
}

/// Parse `case <int>:` labels (decimal or 0x-hex, optional minus).
fn case_values(text: &str) -> Vec<i64> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix("case ") else {
            continue;
        };
        let tok = rest.split(':').next().unwrap_or("").trim();
        let (neg, digits) = match tok.strip_prefix('-') {
            Some(d) => (true, d),
            None => (false, tok.strip_prefix('+').unwrap_or(tok)),
        };
        let parsed = if let Some(hex) = digits
            .strip_prefix("0x")
            .or_else(|| digits.strip_prefix("0X"))
        {
            i64::from_str_radix(hex, 16).ok()
        } else {
            digits.parse::<i64>().ok()
        };
        if let Some(mut val) = parsed {
            if neg {
                val = -val;
            }
            out.push(val);
        }
    }
    out
}

fn has_default(text: &str) -> bool {
    text.lines().any(|l| l.trim_start().starts_with("default"))
}

/// Collect (don't abort on) failures across variants so one run shows
/// the whole matrix; the caller asserts the collection is empty.
fn check_switch(
    failures: &mut Vec<String>,
    v: &Variant,
    fname: &str,
    want_cases: &[i64],
    want_default: bool,
) {
    let Some(text) = fn_text(v, fname) else {
        return; // unavailable variant/function already eprintln'd (skip)
    };
    let mut problems: Vec<String> = Vec::new();
    if !text.contains("switch") {
        problems.push("no `switch` rendered".to_string());
    }
    let got = case_values(&text);
    let mut got_sorted = got.clone();
    got_sorted.sort();
    let mut want_sorted = want_cases.to_vec();
    want_sorted.sort();
    if got_sorted != want_sorted {
        problems.push(format!(
            "case values {got_sorted:?} != want {want_sorted:?}"
        ));
    }
    if want_default && !has_default(&text) {
        problems.push("no `default:` rendered".to_string());
    }
    if !problems.is_empty() {
        failures.push(format!(
            "FAIL {} {fname}: {}\n--- rendered ---\n{text}\n---",
            v.label,
            problems.join("; ")
        ));
    } else {
        eprintln!("PASS {} {fname}: cases {got_sorted:?}", v.label);
    }
}

fn all_x86() -> Vec<Variant> {
    x86_variants()
}

#[test]
fn dense_switch_all_x86_variants() {
    let mut failures = Vec::new();
    for v in all_x86() {
        check_switch(
            &mut failures,
            &v,
            "jt_dense",
            &[0, 1, 2, 3, 4, 5, 6, 7],
            true,
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn sparse_switch_all_x86_variants() {
    let mut failures = Vec::new();
    for v in all_x86() {
        check_switch(&mut failures, &v, "jt_sparse", &[0, 10, 100, 1000], true);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn fallthrough_switch_all_x86_variants() {
    let mut failures = Vec::new();
    for v in all_x86() {
        let Some(text) = fn_text(&v, "jt_fallthrough") else {
            continue;
        };
        let mut problems: Vec<String> = Vec::new();
        if !text.contains("switch") {
            problems.push("no `switch` rendered".to_string());
        }
        let mut got = case_values(&text);
        got.sort();
        if got != [1, 2, 3, 4, 5] {
            problems.push(format!("case values {got:?} != [1, 2, 3, 4, 5]"));
        }
        if !has_default(&text) {
            problems.push("no `default:` rendered".to_string());
        }
        // Stacked labels 4/5 share one body: op_hundred called once.
        if text.matches("op_hundred").count() != 1 {
            problems.push(format!(
                "op_hundred mentioned {}x (want 1: cases 4 and 5 share a body)",
                text.matches("op_hundred").count()
            ));
        }
        // Fallthrough 1 -> 2: op_inc flows into op_double, no break between.
        match (text.find("op_inc"), text.find("op_double")) {
            (Some(i), Some(d)) if i < d => {
                if text[i..d].contains("break") {
                    problems.push(
                        "break between op_inc and op_double (case 1 must fall through into case 2)"
                            .to_string(),
                    );
                }
            }
            _ => problems.push("op_inc/op_double call order not rendered".to_string()),
        }
        if problems.is_empty() {
            eprintln!("PASS {} jt_fallthrough", v.label);
        } else {
            failures.push(format!(
                "FAIL {} jt_fallthrough: {}\n--- rendered ---\n{text}\n---",
                v.label,
                problems.join("; ")
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn nested_switch_all_x86_variants() {
    let mut failures = Vec::new();
    for v in all_x86() {
        let Some(text) = fn_text(&v, "jt_nested") else {
            continue;
        };
        let mut problems: Vec<String> = Vec::new();
        let nswitch = text.matches("switch").count();
        if nswitch < 2 {
            problems.push(format!(
                "only {nswitch} `switch` rendered (want >= 2: nested)"
            ));
        }
        let mut got = case_values(&text);
        got.sort();
        got.dedup();
        // Outer cases {1,2} and inner cases {0,1}, plus defaults.
        for want in [0_i64, 1, 2] {
            if !got.contains(&want) {
                problems.push(format!("missing case {want} (got {got:?})"));
            }
        }
        if text.matches("default").count() < 2 {
            problems.push("fewer than 2 `default:` labels (want inner + outer)".to_string());
        }
        if problems.is_empty() {
            eprintln!("PASS {} jt_nested", v.label);
        } else {
            failures.push(format!(
                "FAIL {} jt_nested: {}\n--- rendered ---\n{text}\n---",
                v.label,
                problems.join("; ")
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn enum_range_switch_all_x86_variants() {
    let mut failures = Vec::new();
    for v in all_x86() {
        check_switch(
            &mut failures,
            &v,
            "jt_enum_range",
            &[0, 1, 2, 3, 4, 5],
            false,
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn expect_hint_switch_all_x86_variants() {
    let mut failures = Vec::new();
    for v in all_x86() {
        check_switch(
            &mut failures,
            &v,
            "jt_expect",
            &[0, 1, 2, 3, 4, 5, 6, 7],
            true,
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn assume_hint_switch_clang_x86() {
    // jt_assume only exists in clang builds (#ifdef __clang__ in the
    // corpus); gcc variants skip it via fn_text's eprintln path.
    let mut failures = Vec::new();
    let clang: Vec<Variant> = all_x86()
        .into_iter()
        .filter(|v| v.program == "clang")
        .collect();
    for v in &clang {
        check_switch(
            &mut failures,
            v,
            "jt_assume",
            &[0, 1, 2, 3, 4, 5, 6, 7],
            true,
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn string_switch_o0_renders_strcmp_not_switch() {
    // At -O0 the strcmp ABI calls survive in both gcc and clang, so the
    // rendering must keep them and must not invent an integer switch.
    let mut failures = Vec::new();
    for v in all_x86().into_iter().filter(|v| v.opt == "-O0") {
        let Some(text) = fn_text(&v, "jt_string") else {
            continue;
        };
        let mut problems: Vec<String> = Vec::new();
        if !text.contains("strcmp") {
            problems.push("no `strcmp` call rendered".to_string());
        }
        if text.contains("switch") {
            problems.push("string dispatch rendered as `switch`".to_string());
        }
        if problems.is_empty() {
            eprintln!("PASS {} jt_string", v.label);
        } else {
            failures.push(format!(
                "FAIL {} jt_string: {}\n--- rendered ---\n{text}\n---",
                v.label,
                problems.join("; ")
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn string_switch_optimized_never_becomes_int_jump_table() {
    // At -O2/-Os the compiler itself may turn strcmp into inline byte
    // compares, so `strcmp` is not required here. What must never
    // happen is a jump-table switch carrying the 1..4 return values
    // as if the string had been an integer.
    let mut failures = Vec::new();
    for v in all_x86().into_iter().filter(|v| v.opt != "-O0") {
        let Some(text) = fn_text(&v, "jt_string") else {
            continue;
        };
        eprintln!("--- {} jt_string (optimized) ---\n{text}", v.label);
        let mut problems: Vec<String> = Vec::new();
        if text.contains("jump table") {
            problems.push("rendered as a jump table".to_string());
        }
        let mut got = case_values(&text);
        got.sort();
        if got == [1, 2, 3, 4] && text.contains("switch") {
            problems.push("rendered as switch on the 1..4 results".to_string());
        }
        if !problems.is_empty() {
            failures.push(format!(
                "FAIL {} jt_string: {}\n--- rendered ---\n{text}\n---",
                v.label,
                problems.join("; ")
            ));
        } else {
            eprintln!("PASS {} jt_string (no int jump table)", v.label);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn indirect_call_survives(text: &str) -> bool {
    // Any of the usual indirect-call spellings; a plain named call to
    // one of the op_* targets would mean the compiler devirtualised
    // (fine at -O0 it must not), and a switch means misrendering.
    text.contains("jt_ops")
        || text.contains("ops[")
        || text.contains("*(")
        || text.contains(")(")
        || text.contains("call qword")
        || text.contains("call *")
}

#[test]
fn fnptr_param_table_renders_indirect_call_not_switch() {
    // The table arrives as a parameter, so no compiler in this corpus
    // can devirtualise it at any -O level.
    let mut failures = Vec::new();
    for v in all_x86() {
        let Some(text) = fn_text(&v, "jt_fnptr_param") else {
            continue;
        };
        let mut problems: Vec<String> = Vec::new();
        if text.contains("switch") {
            problems.push("function-pointer dispatch rendered as `switch`".to_string());
        }
        if !indirect_call_survives(&text) {
            problems.push("no indirect call through the table recognised".to_string());
        }
        if problems.is_empty() {
            eprintln!("PASS {} jt_fnptr_param", v.label);
        } else {
            failures.push(format!(
                "FAIL {} jt_fnptr_param: {}\n--- rendered ---\n{text}\n---",
                v.label,
                problems.join("; ")
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn fnptr_static_table_o0_renders_indirect_call_not_switch() {
    // The static-table form is only strictly checkable at -O0: at
    // -O2/-Os the compiler may legitimately inline the four tiny
    // targets behind the indexed call.
    let mut failures = Vec::new();
    for v in all_x86().into_iter().filter(|v| v.opt == "-O0") {
        let Some(text) = fn_text(&v, "jt_fnptr") else {
            continue;
        };
        let mut problems: Vec<String> = Vec::new();
        if text.contains("switch") {
            problems.push("function-pointer table rendered as `switch`".to_string());
        }
        if !indirect_call_survives(&text) {
            problems.push("no indirect call through jt_ops recognised".to_string());
        }
        if problems.is_empty() {
            eprintln!("PASS {} jt_fnptr", v.label);
        } else {
            failures.push(format!(
                "FAIL {} jt_fnptr: {}\n--- rendered ---\n{text}\n---",
                v.label,
                problems.join("; ")
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn aarch64_switches_when_toolchain_present() {
    let variants = aarch64_variants();
    let present: HashSet<&str> = variants
        .iter()
        .filter(|v| compiler_present(v))
        .map(|v| v.program)
        .collect();
    if present.is_empty() {
        eprintln!(
            "jump-table corpus: skipping AArch64 section \
             (no aarch64-linux-gnu-gcc; clang --target=aarch64-linux-gnu \
             also unavailable or unusable here)"
        );
        return;
    }
    let mut failures = Vec::new();
    let mut any_built = false;
    for v in &variants {
        if variant_texts(v).is_some() {
            any_built = true;
            check_switch(
                &mut failures,
                v,
                "jt_dense",
                &[0, 1, 2, 3, 4, 5, 6, 7],
                true,
            );
            check_switch(&mut failures, v, "jt_sparse", &[0, 10, 100, 1000], true);
        }
    }
    if !any_built {
        eprintln!("jump-table corpus: AArch64 compilers present but no variant built; skipping");
        return;
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn arm_switches_when_toolchain_present() {
    let variants = arm_variants();
    if !variants.iter().any(|v| compiler_present(v)) {
        eprintln!("jump-table corpus: skipping ARM section (arm-none-eabi-gcc not found)");
        return;
    }
    let mut failures = Vec::new();
    let mut any_built = false;
    for v in &variants {
        if variant_texts(v).is_some() {
            any_built = true;
            check_switch(
                &mut failures,
                v,
                "jt_dense",
                &[0, 1, 2, 3, 4, 5, 6, 7],
                true,
            );
            check_switch(&mut failures, v, "jt_sparse", &[0, 10, 100, 1000], true);
        }
    }
    if !any_built {
        eprintln!("jump-table corpus: arm-none-eabi-gcc present but no variant built; skipping");
        return;
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// ---------------------------------------------------------------------
// Hand-assembled instruction sequences (spellings mirrored from
// tests/jumptables_lib.rs, where resolve_jump_table proves them)
// rendered through the public hexrays path. Case bodies are
// `mov eax, N; ret` blocks at the table targets.

fn hand_ins(addr: u64, mn: &str, ops: &str) -> decompilation_craft::model::Instruction {
    decompilation_craft::model::Instruction::new(addr, vec![0x90, 0x90], mn, ops)
}

fn hand_ins_t(
    addr: u64,
    mn: &str,
    ops: &str,
    target: u64,
) -> decompilation_craft::model::Instruction {
    let mut i = hand_ins(addr, mn, ops);
    i.target = Some(target);
    i
}

fn hand_ins_rip(
    addr: u64,
    mn: &str,
    ops: &str,
    rip_target: u64,
) -> decompilation_craft::model::Instruction {
    let mut i = hand_ins(addr, mn, ops);
    i.rip_target = Some(rip_target);
    i
}

fn hand_seg(
    name: &str,
    addr: u64,
    data: Vec<u8>,
    executable: bool,
) -> decompilation_craft::model::Segment {
    decompilation_craft::model::Segment {
        name: name.to_string(),
        addr,
        data,
        file_offset: 0,
        executable,
        writable: !executable,
    }
}

fn hand_bodies<F: Fn(u64) -> decompilation_craft::model::Instruction>(
    targets: &[u64],
    default: u64,
    mk: F,
) -> Vec<decompilation_craft::model::Instruction> {
    let mut v = Vec::new();
    for (n, t) in targets.iter().enumerate() {
        v.push(mk(t + 0x0));
        let _ = n;
        v.push(hand_ins(t + 5, "ret", ""));
    }
    v.push(mk(default));
    v.push(hand_ins(default + 5, "ret", ""));
    v
}

fn hand_render(
    db: &mut decompilation_craft::model::Database,
    insns: Vec<decompilation_craft::model::Instruction>,
    text_base: u64,
    text_end: u64,
) -> String {
    let func = decompilation_craft::model::Function {
        addr: text_base,
        end: text_end,
        name: "hand_sw".to_string(),
        instructions: insns,
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    };
    db.functions = vec![func];
    decompilation_craft::decompilers::by_id("hexrays")
        .decompile(db, &db.functions[0])
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

fn hand_rel32_table(table_base: u64, targets: &[u64]) -> Vec<u8> {
    let mut v = Vec::new();
    for &t in targets {
        v.extend_from_slice(&((t as i64 - table_base as i64) as i32).to_le_bytes());
    }
    v
}

#[test]
fn hand_gcc_rel32_switch_renders_cases() {
    const TEXT: u64 = 0x1000;
    const RODATA: u64 = 0x2000;
    const DEFAULT: u64 = 0x1100;
    let targets = [0x1080u64, 0x1090, 0x10a0];
    let mut db = decompilation_craft::model::Database::new("hand", "x86_64");
    db.isa = "x86_64".to_string();
    db.format = "elf".to_string();
    db.segments = vec![
        hand_seg(".text", TEXT, vec![0u8; 0x200], true),
        hand_seg(".rodata", RODATA, hand_rel32_table(RODATA, &targets), false),
    ];
    let mut insns = vec![
        hand_ins(0x1000, "mov", "eax, edi"),
        hand_ins(0x1002, "movslq", "rax, eax"),
        hand_ins(0x1005, "cmp", "rax, 2"),
        hand_ins_t(0x1008, "ja", "0x1100", DEFAULT),
        hand_ins_rip(0x100a, "lea", "rdx, [rip+0x100]", RODATA),
        hand_ins(0x1011, "movsxd", "rax, dword [rdx+rax*4]"),
        hand_ins(0x1016, "add", "rax, rdx"),
        hand_ins(0x1019, "jmp", "rax"),
    ];
    insns.extend(hand_bodies(&targets, DEFAULT, |a| {
        hand_ins(a, "mov", "eax, 10")
    }));
    let text = hand_render(&mut db, insns, TEXT, 0x1200);
    assert!(text.contains("switch ("), "no switch:\n{text}");
    assert!(text.contains("case 0:"), "no case 0:\n{text}");
    assert!(text.contains("case 1:"), "no case 1:\n{text}");
    assert!(text.contains("case 2:"), "no case 2:\n{text}");
    assert!(text.contains("default"), "no default:\n{text}");
}

#[test]
fn hand_clang_sub_min_switch_renders_offset_cases() {
    const TEXT: u64 = 0x1000;
    const RODATA: u64 = 0x2000;
    const DEFAULT: u64 = 0x1100;
    let targets = [0x1080u64, 0x1090, 0x10a0];
    let mut db = decompilation_craft::model::Database::new("hand", "x86_64");
    db.isa = "x86_64".to_string();
    db.format = "elf".to_string();
    db.compiler = Some("clang 17".to_string());
    db.segments = vec![
        hand_seg(".text", TEXT, vec![0u8; 0x200], true),
        hand_seg(".rodata", RODATA, hand_rel32_table(RODATA, &targets), false),
    ];
    let mut insns = vec![
        hand_ins(0x1000, "mov", "eax, edi"),
        hand_ins(0x1002, "sub", "eax, 10"),
        hand_ins(0x1005, "cmp", "eax, 2"),
        hand_ins_t(0x1008, "ja", "0x1100", DEFAULT),
        hand_ins_rip(0x100a, "lea", "rdx, [rip+0x100]", RODATA),
        hand_ins(0x1011, "movsxd", "rax, dword [rdx+rax*4]"),
        hand_ins(0x1016, "add", "rax, rdx"),
        hand_ins(0x1019, "jmp", "rax"),
    ];
    insns.extend(hand_bodies(&targets, DEFAULT, |a| {
        hand_ins(a, "mov", "eax, 10")
    }));
    let text = hand_render(&mut db, insns, TEXT, 0x1200);
    assert!(text.contains("switch ("), "no switch:\n{text}");
    assert!(text.contains("case 10:"), "no case 10:\n{text}");
    assert!(text.contains("case 11:"), "no case 11:\n{text}");
    assert!(text.contains("case 12:"), "no case 12:\n{text}");
    assert!(text.contains("default"), "no default:\n{text}");
}

#[test]
fn hand_msvc_rva32_switch_renders_cases() {
    const BASE: u64 = 0x140001000;
    const RT: u64 = 0x140002000;
    const DEFAULT: u64 = BASE + 0x100;
    let targets = [BASE + 0x80, BASE + 0x90, BASE + 0xa0];
    let mut table = Vec::new();
    for t in targets {
        table.extend_from_slice(&((t - BASE) as u32).to_le_bytes());
    }
    let mut db = decompilation_craft::model::Database::new("handpe", "x86_64");
    db.isa = "x86_64".to_string();
    db.format = "pe".to_string();
    db.compiler = Some("MSVC 19.39".to_string());
    db.segments = vec![
        hand_seg(".text", BASE, vec![0u8; 0x400], true),
        hand_seg(".rdata", RT, table, false),
    ];
    let mut insns = vec![
        hand_ins(BASE, "mov", "eax, ecx"),
        hand_ins(BASE + 2, "movzx", "eax, ax"),
        hand_ins(BASE + 5, "cmp", "eax, 2"),
        hand_ins_t(BASE + 8, "ja", "0x140001100", DEFAULT),
        hand_ins_rip(BASE + 10, "lea", "rdx, [rip+0x100]", RT),
        hand_ins(BASE + 17, "mov", "eax, dword [rdx+rax*4]"),
        hand_ins(BASE + 22, "add", "rax, rdx"),
        hand_ins(BASE + 25, "jmp", "rax"),
    ];
    insns.extend(hand_bodies(&targets, DEFAULT, |a| {
        hand_ins(a, "mov", "eax, 10")
    }));
    let text = hand_render(&mut db, insns, BASE, BASE + 0x200);
    assert!(text.contains("switch ("), "no switch:\n{text}");
    assert!(text.contains("case 0:"), "no case 0:\n{text}");
    assert!(text.contains("case 2:"), "no case 2:\n{text}");
    assert!(text.contains("default"), "no default:\n{text}");
}

#[test]
fn hand_abs64_switch_renders_cases() {
    const TEXT: u64 = 0x400000;
    const RODATA: u64 = 0x402000;
    const DEFAULT: u64 = TEXT + 0x100;
    let targets = [TEXT + 0x80, TEXT + 0x90];
    let mut table = Vec::new();
    for t in targets {
        table.extend_from_slice(&t.to_le_bytes());
    }
    let mut db = decompilation_craft::model::Database::new("hand", "x86_64");
    db.isa = "x86_64".to_string();
    db.format = "elf".to_string();
    db.segments = vec![
        hand_seg(".text", TEXT, vec![0u8; 0x200], true),
        hand_seg(".rodata", RODATA, table, false),
    ];
    let mut insns = vec![
        hand_ins(TEXT, "mov", "eax, edi"),
        hand_ins(TEXT + 2, "cmp", "eax, 1"),
        hand_ins_t(TEXT + 5, "ja", "default", DEFAULT),
        hand_ins_rip(TEXT + 7, "lea", "rdx, [rip+0x100]", RODATA),
        hand_ins(TEXT + 14, "mov", "rax, qword [rdx+rax*8]"),
        hand_ins(TEXT + 21, "jmp", "rax"),
    ];
    insns.extend(hand_bodies(&targets, DEFAULT, |a| {
        hand_ins(a, "mov", "eax, 10")
    }));
    let text = hand_render(&mut db, insns, TEXT, TEXT + 0x200);
    assert!(text.contains("switch ("), "no switch:\n{text}");
    assert!(text.contains("case 0:"), "no case 0:\n{text}");
    assert!(text.contains("case 1:"), "no case 1:\n{text}");
    assert!(text.contains("default"), "no default:\n{text}");
}

#[test]
fn hand_vtable_and_indirect_call_never_become_switches() {
    const TEXT: u64 = 0x1000;
    const RODATA: u64 = 0x2000;
    const OTHER: u64 = 0x5000;
    const DEFAULT: u64 = 0x1100;
    // Entries point into a different executable segment, outside the
    // function: a vtable/function-pointer table, not a switch.
    let targets = [OTHER, OTHER + 0x10];
    let mut table = Vec::new();
    for t in targets {
        table.extend_from_slice(&t.to_le_bytes());
    }
    let mk_db = || {
        let mut db = decompilation_craft::model::Database::new("hand", "x86_64");
        db.isa = "x86_64".to_string();
        db.format = "elf".to_string();
        db.segments = vec![
            hand_seg(".text", TEXT, vec![0u8; 0x200], true),
            hand_seg(".rodata", RODATA, table.clone(), false),
            hand_seg(".text2", OTHER, vec![0u8; 0x100], true),
        ];
        db
    };
    let dispatch = |mn: &str| {
        vec![
            hand_ins(TEXT, "mov", "eax, edi"),
            hand_ins(TEXT + 2, "cmp", "eax, 1"),
            hand_ins_t(TEXT + 5, "ja", "default", DEFAULT),
            hand_ins_rip(TEXT + 7, "lea", "rdx, [rip+0x100]", RODATA),
            hand_ins(TEXT + 14, "mov", "rax, qword [rdx+rax*8]"),
            hand_ins(TEXT + 21, mn, "rax"),
            hand_ins(DEFAULT, "mov", "eax, -1"),
            hand_ins(DEFAULT + 5, "ret", ""),
        ]
    };
    let mut db = mk_db();
    let text = hand_render(&mut db, dispatch("jmp"), TEXT, TEXT + 0x200);
    assert!(
        !text.contains("switch"),
        "vtable jmp became a switch:\n{text}"
    );
    let mut db = mk_db();
    let text = hand_render(&mut db, dispatch("call"), TEXT, TEXT + 0x200);
    assert!(
        !text.contains("switch"),
        "indirect call became a switch:\n{text}"
    );
    assert!(
        text.contains("call") || text.contains("rax"),
        "indirect call lost:\n{text}"
    );
}

//! Regression corpus for C++ frontend rendering (`--backend cpp`).
//!
//! Each case compiles a small inline C++ program to a MinGW COFF
//! object (`-O0 -g -c`) and dumps it with the cpp backend. Objects are
//! used instead of linked PEs because a linked PE names functions
//! `sub_*`, which hides the very transform under test
//! (`src/decompilers/frontends/cpp.rs`); a `.o` keeps the COFF symbol
//! names, so demangling and `this` parameter handling are observable.
//! Trade-off: relocations stay unresolved in `.o` dumps, so literal
//! strings and EH import names (`__cxa_*`) do not appear there.
//!
//! Assertion kinds, all verified against current dumps:
//! - presence: the desired token is already present today;
//! - desired-or-current: the first alternative is the desired
//!   demangled form, the second is the mangled form the current
//!   demangler leaves behind (`src/symbols/demangle.rs` has no
//!   `I...E` templates, operator codes, `C`/`D` ctor/dtor codes, or
//!   `NK...` const-method nesting, so those parses fail whole).
//!   The pair passes today and still passes once demangling is
//!   fixed, but fails if the symbol disappears entirely;
//! - exact line (trimmed): only lines verified to already match the
//!   desired rendering. Known-wrong lines (e.g. the doubled `()`
//!   in `Dog::speak()(__int64 this, ...)`, and `__thiscall` on the
//!   static `Vec::get_count`) are deliberately not exact-asserted.

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const COMPILER: &str = "x86_64-w64-mingw32-g++";

fn bin_path() -> PathBuf {
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation-craft") {
        return PathBuf::from(p);
    }
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation_craft") {
        return PathBuf::from(p);
    }
    let exe = std::env::current_exe().expect("test exe path");
    if let Some(deps) = exe.parent() {
        if let Some(profile) = deps.parent() {
            return profile.join("decompilation-craft");
        }
    }
    exe
}

const CLASSES_SOURCE: &str = r#"
#include <cstdio>

class Animal {
public:
    explicit Animal(int legs) : legs_(legs) {}
    virtual void speak() = 0;
    virtual ~Animal();
    int legs_;
};

class Dog : public Animal {
public:
    Dog() : Animal(4) {}
    void speak() override;
    ~Dog() override;
    int good_boy_ = 1;
};

Animal::~Animal() { std::printf("Animal gone legs=%d\n", legs_); }
Dog::~Dog() { std::printf("Dog gone good=%d\n", good_boy_); }

void Dog::speak() {
    std::printf("Woof legs=%d good=%d\n", legs_, good_boy_);
}

int main() {
    Dog dog;
    Animal *a = &dog;
    a->speak();
    std::printf("legs via base=%d\n", a->legs_);
    Dog *d = dynamic_cast<Dog *>(a);
    if (d != nullptr) {
        std::printf("%d\n", d->legs_);
        d->speak();
    }
    return d != nullptr ? 0 : 1;
}
"#;

// STL-lite is split into two sub-cases: a TU using both std::string
// and std::vector currently makes the lifter time out (>120 s,
// both backends, measured on this host), which would hang the
// suite. Each half alone dumps in well under a second.
const TEMPLATES_STRING_SOURCE: &str = r#"
#include <cstdio>
#include <string>

template <typename T>
T add_tmpl(T a, T b) {
    return a + b;
}

int main() {
    int i = add_tmpl<int>(20, 22);
    double d = add_tmpl<double>(1.5, 2.25);
    std::string greeting = "hi";
    std::printf("%d %f %s %zu\n", i, d, greeting.c_str(), greeting.size());
    return 0;
}
"#;

const VECTOR_SOURCE: &str = r#"
#include <cstdio>
#include <vector>

int main() {
    std::vector<int> scores;
    std::printf("%zu\n", scores.size());
    return 0;
}
"#;

const EXCEPTIONS_SOURCE: &str = r#"
#include <cstdio>

int may_throw_int(int x) {
    if (x != 0) {
        throw 42;
    }
    return x;
}

int main() {
    try {
        int v = may_throw_int(1);
        std::printf("no throw %d\n", v);
    } catch (int e) {
        std::printf("caught int %d\n", e);
    } catch (...) {
        std::printf("caught other\n");
    }
    std::printf("done\n");
    return 0;
}
"#;

const OPERATORS_SOURCE: &str = r#"
#include <cstdio>

struct Vec {
    int x;
    int y;
    static int count;

    Vec(int x_in, int y_in);
    Vec operator+(const Vec &other) const;
    int norm2() const;
    static int get_count();
};

int Vec::count = 0;

Vec::Vec(int x_in, int y_in) : x(x_in), y(y_in) {
    ++count;
}

Vec Vec::operator+(const Vec &other) const {
    return Vec(x + other.x, y + other.y);
}

int Vec::norm2() const {
    return x * x + y * y;
}

int Vec::get_count() {
    return count;
}

int main() {
    Vec a(3, 4);
    Vec b(1, 2);
    Vec c = a + b;
    std::printf("%d %d %d %d\n", c.x, c.y, c.norm2(), Vec::get_count());
    return 0;
}
"#;

fn compiler_present(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn require_compiler() -> bool {
    if compiler_present(COMPILER) {
        return true;
    }
    eprintln!("skipping cpp frontend test: {COMPILER} not found");
    false
}

fn lossy(out: &Output, stdout: bool) -> String {
    let bytes = if stdout { &out.stdout } else { &out.stderr };
    String::from_utf8_lossy(bytes).into_owned()
}

/// Compile `source` to a COFF object and return the cpp-backend
/// `--dump-pseudocode` stdout. Panics with compiler/dump diagnostics
/// on failure (the compiler-presence check is the caller's job).
fn dump_cpp_object(case: &str, source: &str) -> String {
    let dir = common::unique_temp_dir(case);
    let source_path = dir.join(format!("{case}.cpp"));
    fs::write(&source_path, source).expect("write cpp source");
    let obj = dir.join(format!("{case}.o"));

    let compile = Command::new(COMPILER)
        .args(["-O0", "-g", "-c"])
        .arg(&source_path)
        .arg("-o")
        .arg(&obj)
        .output()
        .expect("run compiler");
    let obj_exists = obj.exists();
    let obj_s = obj.to_str().expect("utf8 path").to_owned();

    let out = if compile.status.success() && obj_exists {
        Some(
            Command::new(bin_path())
                .args(["--dump-pseudocode", &obj_s, "--backend", "cpp"])
                .output()
                .expect("run binary"),
        )
    } else {
        None
    };
    let _ = fs::remove_dir_all(&dir);

    assert!(
        compile.status.success(),
        "{COMPILER} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        compile.status,
        lossy(&compile, true),
        lossy(&compile, false)
    );
    assert!(obj_exists, "{COMPILER} did not produce {}", obj.display());

    let out = out.expect("dump output captured");
    assert!(
        out.status.success(),
        "expected success dumping {} with --backend cpp, got {:?}\nstderr:\n{}",
        obj.display(),
        out.status,
        lossy(&out, false)
    );
    lossy(&out, true)
}

fn assert_contains(case: &str, haystack: &str, needle: &str) {
    assert!(
        haystack.contains(needle),
        "{case}: cpp dump missing {needle:?}"
    );
}

/// Desired demangled form, or today's mangled form (see module docs).
fn assert_contains_either(case: &str, haystack: &str, desired: &str, current: &str) {
    assert!(
        haystack.contains(desired) || haystack.contains(current),
        "{case}: cpp dump missing desired {desired:?} and current {current:?}"
    );
}

fn assert_has_exact_line(case: &str, haystack: &str, line: &str) {
    assert!(
        haystack.lines().any(|l| l.trim() == line),
        "{case}: cpp dump missing exact line {line:?}"
    );
}

const MAIN_HEADER: &str = "int  main(int argc, char **argv, char **envp)";

#[test]
fn cpp_classes_virtual_dump() {
    if !require_compiler() {
        return;
    }
    let s = dump_cpp_object("classes", CLASSES_SOURCE);

    assert_contains("classes", &s, "Animal");
    assert_contains("classes", &s, "Dog");
    // Qualified method name is present today (the header currently
    // doubles the parens: `Dog::speak()(__int64 this, ...)`), so
    // this presence check passes now and after that is fixed.
    assert_contains("classes", &s, "Dog::speak");
    assert_contains("classes", &s, "__thiscall");
    // Destructors stay mangled: the demangler has no D1/D2 codes.
    assert_contains_either("classes", &s, "Animal::~Animal", "_ZN6AnimalD");
    assert_contains_either("classes", &s, "Dog::~Dog", "_ZN3DogD");
    // Member store in the Animal ctor: `field_8` today (vptr at 0,
    // legs_ at 8), `legs_` once member names are recovered.
    assert_contains_either("classes", &s, "legs_", "field_8");
    assert_has_exact_line("classes", &s, MAIN_HEADER);
}

#[test]
fn cpp_templates_and_stl_lite_dump() {
    if !require_compiler() {
        return;
    }

    let string_dump = dump_cpp_object("templates_string", TEMPLATES_STRING_SOURCE);
    assert_contains("templates+string", &string_dump, "add_tmpl");
    // No `I...E` handling in the demangler: instantiations stay
    // mangled today, demangled once template support lands.
    assert_contains_either(
        "templates+string",
        &string_dump,
        "add_tmpl<int>",
        "_Z8add_tmplIiE",
    );
    assert_contains_either(
        "templates+string",
        &string_dump,
        "add_tmpl<double>",
        "_Z8add_tmplIdE",
    );
    // std::string shows up through its basic_string instantiations.
    assert_contains("templates+string", &string_dump, "basic_string");
    assert_has_exact_line("templates+string", &string_dump, MAIN_HEADER);
    // Verified current body of add_tmpl<int>: `return a + b;`.
    assert_has_exact_line("templates+string", &string_dump, "return (a3 + a4);");

    let vector_dump = dump_cpp_object("vector", VECTOR_SOURCE);
    assert_contains("vector", &vector_dump, "vector");
    assert_contains("vector", &vector_dump, "size");
    assert_contains_either("vector", &vector_dump, "std::vector", "_ZNSt6vector");
}

#[test]
fn cpp_exceptions_dump() {
    if !require_compiler() {
        return;
    }
    let s = dump_cpp_object("exceptions", EXCEPTIONS_SOURCE);

    assert_contains("exceptions", &s, "may_throw_int");
    // The thrown constant materializes in the thrower (`0x2A`).
    assert_contains("exceptions", &s, "0x2A");
    // Desired EH runtime name, or today's materialized constant.
    // Handler printf strings and `__cxa_*` names stay unresolved
    // in `.o` dumps (soft-warned below, not hard-asserted).
    assert_contains_either("exceptions", &s, "__cxa_throw", "0x2A");
    assert_has_exact_line("exceptions", &s, MAIN_HEADER);
    if !s.contains("__cxa_begin_catch") && !s.contains("caught") {
        eprintln!(
            "WARN: desired EH catch markers (__cxa_begin_catch/caught) absent \
             from exceptions .o dump; handlers are unresolved relocations there"
        );
    }
}

#[test]
fn cpp_operators_const_static_dump() {
    if !require_compiler() {
        return;
    }
    let s = dump_cpp_object("operators", OPERATORS_SOURCE);

    // The demangler handles plain nested names, so the static
    // member is qualified today. Its header currently also carries
    // a wrong `__thiscall` (the frontend treats any `Class::name`
    // as a method); that is not asserted here, and this presence
    // check still passes once static handling is fixed.
    assert_contains("operators", &s, "Vec::get_count");
    // operator+ (`pl`, plus an `S_` substitution) and const
    // methods (`NK...`) fail demangling whole today.
    assert_contains_either("operators", &s, "Vec::operator+", "_ZNK3VecplE");
    assert_contains_either("operators", &s, "Vec::norm2", "_ZNK3Vec5norm2E");
    // Ctor C1/C2 codes are likewise not decoded.
    assert_contains_either("operators", &s, "Vec::Vec", "_ZN3VecC");
    assert_has_exact_line("operators", &s, MAIN_HEADER);
}

// Synthetic canonical-line tests for the frontend transform itself
// (the corpus cases above exercise it through real dumps). These
// pin the known-wrong renderings documented at the top: doubled
// `()` in prototype headers, `__thiscall`/`this` on static members,
// and the demangler gaps (dtor codes, `pl`, free templates).

fn synth_func(name: &str, lines: &[&str], locals: &[&str]) -> decompilation_craft::model::Function {
    decompilation_craft::model::Function {
        addr: 0x1000,
        end: 0x1100,
        name: name.to_string(),
        instructions: Vec::new(),
        pseudo: lines
            .iter()
            .enumerate()
            .map(|(i, t)| {
                decompilation_craft::model::PseudoLine::new(
                    0,
                    t.to_string(),
                    Some(0x1000 + i as u64),
                )
            })
            .collect(),
        prototype: lines.first().copied().unwrap_or("").to_string(),
        debug_locals: locals.iter().map(|s| s.to_string()).collect(),
        library: None,
    }
}

fn synth_render(
    db: &decompilation_craft::model::Database,
    func: &decompilation_craft::model::Function,
) -> Vec<String> {
    decompilation_craft::decompilers::frontends::cpp::decompile(db, func)
        .iter()
        .map(|l| l.text.clone())
        .collect()
}

#[test]
fn cpp_frontend_synthetic_transforms() {
    let mut db = decompilation_craft::model::Database::new("t", "x86_64");
    db.format = "demo".to_string();
    // DWARF line program present (the static-no-params evidence).
    db.line_info.insert(0x1000, "vec.cpp:33".to_string());
    let mut render = |name: &str, lines: &[&str], locals: &[&str]| {
        let f = synth_func(name, lines, locals);
        db.functions = vec![f.clone()];
        synth_render(&db, &f)
    };

    // (1) Doubled parens: pre-demangled name plus canonical arg list.
    let out = render(
        "Dog::speak()",
        &[
            "__int64 __fastcall Dog::speak()(__int64 a1, __int64 a2)",
            "return a1;",
        ],
        &["this"],
    );
    assert_eq!(
        out[0],
        "__int64 __thiscall Dog::speak(__int64 this, __int64 a2)"
    );
    assert_eq!(out[1], "return this;");

    // (2) Static member, no parameters: no __thiscall, no `this`.
    let out = render(
        "Vec::get_count()",
        &["int __fastcall Vec::get_count()()", "return 0;"],
        &[],
    );
    assert_eq!(out[0], "int  Vec::get_count()");
    assert_eq!(out[1], "return 0;");

    // (2) Static member with a DWARF parameter list but no `this`.
    let out = render(
        "_ZN3Vec9set_countEi",
        &[
            "__int64 __fastcall _ZN3Vec9set_countEi(__int64 a1)",
            "return a1;",
        ],
        &["new_count"],
    );
    assert_eq!(out[0], "__int64  Vec::set_count(__int64 a1)");
    assert_eq!(out[1], "return a1;");

    // Non-static const method with DWARF `this` keeps both.
    let out = render(
        "_ZNK3Vec5norm2Ev",
        &[
            "__int64 __fastcall _ZNK3Vec5norm2Ev(__int64 a1)",
            "return a1;",
        ],
        &["this"],
    );
    assert_eq!(out[0], "__int64 __thiscall Vec::norm2(__int64 this) const");
    assert_eq!(out[1], "return this;");

    // (3) operator+ (`pl`) and the ctor callee it constructs.
    let out = render(
        "_ZNK3VecplERKS_",
        &[
            "__int64 __fastcall _ZNK3VecplERKS_(__int64 a1, __int64 a2)",
            "_ZN3VecC2Eii(a1);",
        ],
        &["this", "other"],
    );
    assert_eq!(
        out[0],
        "__int64 __thiscall Vec::operator+(__int64 this, __int64 a2) const"
    );
    assert_eq!(out[1], "Vec::Vec(this);");

    // (3) Destructor code.
    let out = render(
        "_ZN6AnimalD2Ev",
        &[
            "__int64 __fastcall _ZN6AnimalD2Ev(__int64 a1)",
            "return a1;",
        ],
        &["this"],
    );
    assert_eq!(out[0], "__int64 __thiscall Animal::~Animal(__int64 this)");
    assert_eq!(out[1], "return this;");

    // (3) Free-function template instantiation.
    let out = render(
        "_Z8add_tmplIiET_S0_S0_",
        &[
            "int __fastcall _Z8add_tmplIiET_S0_S0_(__int64 a1, __int64 a2)",
            "return a1;",
        ],
        &[],
    );
    assert_eq!(out[0], "int  add_tmpl<int>(__int64 a1, __int64 a2)");
    assert_eq!(out[1], "return a1;");
}

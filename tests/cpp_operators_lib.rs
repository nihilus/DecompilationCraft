//! Synthetic tests for C++ operator-overload infix rendering in
//! `src/decompilers/frontends/cpp.rs`, through the public frontend
//! entry on canonical demo lines (same shape as the synthetic
//! section of `cpp_frontend_lib.rs`).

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
fn cpp_operator_infix_synthetic_transforms() {
    let mut db = decompilation_craft::model::Database::new("t", "x86_64");
    db.format = "demo".to_string();
    let mut render = |name: &str, lines: &[&str], locals: &[&str]| {
        let f = synth_func(name, lines, locals);
        db.functions = vec![f.clone()];
        synth_render(&db, &f)
    };
    let header = "int __fastcall main(__int64 a1)";

    // Method, free and qualified operator calls become infix.
    let out = render(
        "main",
        &[
            header,
            "return a.operator+(b);",
            "return a.operator-(b);",
            "v = a.operator==(b);",
            "a.operator+=(b);",
            "a.operator<<=(b);",
            "return a->operator<(b);",
            "return a.operator-();",
            "return a.operator!();",
            "return a.operator~();",
            "return a.operator++();",
            "a.operator++(0);",
            "return *p.operator+(q);",
            "return (*p).operator+(x);",
            "return a.operator+(b.c->d);",
            "return Vec::operator+(a, b);",
            "return operator==(a, b);",
            "return std::operator<<(cout, x);",
            "return operator!(a);",
            "return Vec<int>::operator+(a, b);",
            "return operator!=<int>(a, b);",
            "if (a.operator==(b)) {",
            "return a.operator+(b); // a.operator+(c)",
            "return operator++(a, 0);",
        ],
        &[],
    );
    assert_eq!(out[1], "return a + b;");
    assert_eq!(out[2], "return a - b;");
    assert_eq!(out[3], "v = a == b;");
    assert_eq!(out[4], "a += b;");
    assert_eq!(out[5], "a <<= b;");
    assert_eq!(out[6], "return a < b;");
    assert_eq!(out[7], "return -a;");
    assert_eq!(out[8], "return !a;");
    assert_eq!(out[9], "return ~a;");
    assert_eq!(out[10], "return ++a;");
    assert_eq!(out[11], "a++;");
    assert_eq!(out[12], "return *p + q;");
    assert_eq!(out[13], "return (*p + x);");
    assert_eq!(out[14], "return a + b.c->d;");
    assert_eq!(out[15], "return a + b;");
    assert_eq!(out[16], "return a == b;");
    assert_eq!(out[17], "return cout << x;");
    assert_eq!(out[18], "return !a;");
    assert_eq!(out[19], "return a + b;");
    assert_eq!(out[20], "return a != b;");
    assert_eq!(out[21], "if (a == b) {");
    assert_eq!(out[22], "return a + b; // a.operator+(c)");
    assert_eq!(out[23], "return a++;");

    // Definition headers keep the `Class::operator<OP>(...)` form.
    let out = render(
        "_ZNK3VecplERKS_",
        &[
            "__int64 __fastcall _ZNK3VecplERKS_(__int64 a1, __int64 a2)",
            "return a.operator+(b);",
        ],
        &["this", "other"],
    );
    assert_eq!(
        out[0],
        "__int64 __thiscall Vec::operator+(__int64 this, __int64 a2) const"
    );
    assert_eq!(out[1], "return a + b;");

    // Negatives: pointer arithmetic and vtable calls carry no
    // operator-call shape; conversion and excluded operators, a
    // non-simple operand and a binary-operator neighbour (where a
    // rewrite could change precedence) all stay as calls.
    let negatives = [
        "v9 = *v9 + 0x18;",
        "*(*v9 + 0x18)(a1);",
        "return a.operator int(b);",
        "return operator int(a);",
        "return a.operator()(b);",
        "return a.operator[](b);",
        "return a.operator=(b);",
        "return a.operatorfoo(b);",
        "return a.operator+(foo(b));",
        "return a.operator+(b + c);",
        "return *v9 + a.operator+(b);",
        "return a.operator+(b).x;",
        "return a.operator+(b) + c;",
    ];
    let mut lines = vec![header];
    lines.extend(negatives.iter().copied());
    let out = render("main", &lines, &[]);
    for (i, line) in negatives.iter().enumerate() {
        assert_eq!(out[i + 1], *line);
    }
}

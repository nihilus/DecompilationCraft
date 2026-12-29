//! Typed memory-operation rendering in the CIL frontend
//! (`src/decompilers/cil.rs`): `ldobj`/`stobj`/`initobj`/`ldelema`
//! type operands, `ldfld`/`stfld` owner+field resolution and the
//! `ldelem.*`/`stelem.*` element-type casts.
//!
//! Operands arrive either pre-resolved by the .NET loader
//! (`Owner::field` MemberRefs, plain TypeRef/TypeDef names, with
//! FieldDef tokens left raw) or as raw tokens resolved through the
//! `#GEN` debug section — the same carrier `cil_generic_lib.rs`
//! uses, extended here to TypeRef/TypeDef/FieldDef/MemberRef
//! records. Unresolvable tokens keep the raw rendering.

use decompilation_craft::decompilers::cil::decompile_cil;
use decompilation_craft::formats::dotnet::{GENERIC_TOKENS_SECTION, encode_generic_record};
use decompilation_craft::model::{Database, Function, Instruction};

const BASE: u64 = 0x1000;
const TYPE_REF: &str = "0x01000003";
const TYPE_SPEC: &str = "0x1B000001";
const FIELD_DEF: &str = "0x04000001";
const WIDGET: &str = "App.Widget";
const LIST_INT: &str = "System.Collections.Generic.List<System.Int32>";

fn db_with_gen(entries: &[(u32, &str)]) -> Database {
    let mut db = Database::new("t", "cil");
    db.isa = "cil".to_string();
    db.format = "dotnet".to_string();
    let mut section = Vec::new();
    for &(token, name) in entries {
        encode_generic_record(&mut section, token, name);
    }
    db.debug_sections
        .push((GENERIC_TOKENS_SECTION.to_string(), section));
    db
}

fn gen_db() -> Database {
    db_with_gen(&[
        (0x0100_0003, WIDGET),
        (0x0400_0001, "App.Widget::count"),
        (0x1B00_0001, LIST_INT),
    ])
}

fn bare_db() -> Database {
    Database::new("t", "cil")
}

fn ins(off: u64, mnemonic: &str, operands: &str) -> Instruction {
    Instruction::new(BASE + off, vec![0], mnemonic, operands)
}

fn decompile_text(db: &Database, instructions: Vec<Instruction>) -> String {
    let end = BASE + instructions.len() as u64 * 5;
    let func = Function {
        addr: BASE,
        end,
        name: "M".to_string(),
        instructions,
        pseudo: Vec::new(),
        prototype: "void M()".to_string(),
        debug_locals: Vec::new(),
        library: None,
    };
    decompile_cil(db, &func)
        .iter()
        .map(|l| l.text.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

fn ret_with(prefix: Vec<Instruction>) -> Vec<Instruction> {
    let mut insns = prefix;
    let off = insns.len() as u64 * 5;
    insns.push(ins(off, "ret", ""));
    insns
}

#[test]
fn ldobj_resolves_type_token_via_gen_carrier() {
    // TypeRef (0x01) carried in #GEN.
    let text = decompile_text(
        &gen_db(),
        ret_with(vec![ins(0, "ldarg.0", ""), ins(5, "ldobj", TYPE_REF)]),
    );
    assert!(
        text.contains("return /* ldobj App.Widget */ *arg_0;"),
        "{text}"
    );

    // TypeSpec (0x1B) carried in #GEN, as before.
    let text = decompile_text(
        &gen_db(),
        ret_with(vec![ins(0, "ldarg.0", ""), ins(5, "ldobj", TYPE_SPEC)]),
    );
    assert!(
        text.contains("return /* ldobj System.Collections.Generic.List<System.Int32> */ *arg_0;"),
        "{text}"
    );

    // Loader pre-resolved name passes through with no carrier.
    let text = decompile_text(
        &bare_db(),
        ret_with(vec![ins(0, "ldarg.0", ""), ins(5, "ldobj", WIDGET)]),
    );
    assert!(
        text.contains("return /* ldobj App.Widget */ *arg_0;"),
        "{text}"
    );
}

#[test]
fn ldobj_falls_back_to_raw_token() {
    let text = decompile_text(
        &bare_db(),
        ret_with(vec![ins(0, "ldarg.0", ""), ins(5, "ldobj", TYPE_REF)]),
    );
    assert!(
        text.contains("return /* ldobj 0x01000003 */ *arg_0;"),
        "{text}"
    );
}

#[test]
fn stobj_and_initobj_render_typed_store() {
    let text = decompile_text(
        &gen_db(),
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldc.i4.1", ""),
            ins(10, "stobj", TYPE_REF),
        ]),
    );
    assert!(
        text.contains("/* stobj App.Widget */ *arg_0 = 1;"),
        "{text}"
    );

    let text = decompile_text(
        &gen_db(),
        ret_with(vec![ins(0, "ldarg.0", ""), ins(5, "initobj", TYPE_REF)]),
    );
    assert!(
        text.contains("/* initobj App.Widget */ *arg_0 = default(App.Widget);"),
        "{text}"
    );

    // Unresolvable token: raw fallback, stack effect still applied.
    let text = decompile_text(
        &bare_db(),
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldc.i4.1", ""),
            ins(10, "stobj", TYPE_REF),
        ]),
    );
    assert!(
        text.contains("/* stobj 0x01000003 */ *arg_0 = 1;"),
        "{text}"
    );
}

#[test]
fn ldfld_shows_owner_and_field_without_doubling() {
    // Loader-resolved MemberRef (`Owner::field`).
    let text = decompile_text(
        &bare_db(),
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldfld", "App.Widget::count"),
        ]),
    );
    assert!(text.contains("return ((App.Widget)arg_0).count;"), "{text}");
    assert!(!text.contains("arg_0.App.Widget"), "{text}");

    // FieldDef (0x04) token resolved through #GEN.
    let text = decompile_text(
        &gen_db(),
        ret_with(vec![ins(0, "ldarg.0", ""), ins(5, "ldfld", FIELD_DEF)]),
    );
    assert!(text.contains("return ((App.Widget)arg_0).count;"), "{text}");

    // Plain field name and ldflda keep the plain access shape.
    for op in ["ldfld", "ldflda"] {
        let text = decompile_text(
            &bare_db(),
            ret_with(vec![ins(0, "ldarg.0", ""), ins(5, op, "count")]),
        );
        assert!(text.contains("return arg_0.count;"), "{op}: {text}");
    }
}

#[test]
fn ldfld_falls_back_to_raw_token() {
    let text = decompile_text(
        &bare_db(),
        ret_with(vec![ins(0, "ldarg.0", ""), ins(5, "ldfld", FIELD_DEF)]),
    );
    assert!(text.contains("return arg_0.0x04000001;"), "{text}");
}

#[test]
fn stfld_and_static_fields_render_owner() {
    let text = decompile_text(
        &bare_db(),
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldc.i4.5", ""),
            ins(10, "stfld", "App.Widget::count"),
        ]),
    );
    assert!(text.contains("((App.Widget)arg_0).count = 5;"), "{text}");

    let text = decompile_text(
        &bare_db(),
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldc.i4.5", ""),
            ins(10, "stfld", FIELD_DEF),
        ]),
    );
    assert!(text.contains("arg_0.0x04000001 = 5;"), "{text}");

    // Static fields have no instance: the qualified name is kept.
    let text = decompile_text(
        &bare_db(),
        ret_with(vec![ins(0, "ldsfld", "App.Widget::count")]),
    );
    assert!(text.contains("return App.Widget.count;"), "{text}");

    let text = decompile_text(
        &gen_db(),
        ret_with(vec![ins(0, "ldc.i4.5", ""), ins(5, "stsfld", FIELD_DEF)]),
    );
    assert!(text.contains("App.Widget.count = 5;"), "{text}");
}

#[test]
fn ldelema_renders_typed_element_address() {
    let text = decompile_text(
        &gen_db(),
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldc.i4.2", ""),
            ins(10, "ldelema", TYPE_REF),
        ]),
    );
    assert!(
        text.contains("return /* ldelema App.Widget */ &arg_0[2];"),
        "{text}"
    );
}

#[test]
fn ldelem_suffix_renders_element_cast() {
    let cases = [
        ("ldelem.i1", "sbyte"),
        ("ldelem.u1", "byte"),
        ("ldelem.i2", "short"),
        ("ldelem.u2", "ushort"),
        ("ldelem.i4", "int"),
        ("ldelem.u4", "uint"),
        ("ldelem.i8", "long"),
        ("ldelem.i", "nint"),
        ("ldelem.r4", "float"),
        ("ldelem.r8", "double"),
        ("ldelem.ref", "object"),
    ];
    for (op, ty) in cases {
        let text = decompile_text(
            &bare_db(),
            ret_with(vec![
                ins(0, "ldarg.0", ""),
                ins(5, "ldc.i4.2", ""),
                ins(10, op, ""),
            ]),
        );
        assert!(
            text.contains(&format!("return ({ty})arg_0[2];")),
            "{op}: {text}"
        );
    }

    // Plain ldelem carries a type token instead of a suffix.
    let text = decompile_text(
        &gen_db(),
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldc.i4.2", ""),
            ins(10, "ldelem", TYPE_SPEC),
        ]),
    );
    assert!(
        text.contains("return (System.Collections.Generic.List<System.Int32>)arg_0[2];"),
        "{text}"
    );
}

#[test]
fn stelem_suffix_renders_element_cast() {
    let cases = [
        ("stelem.i4", "int"),
        ("stelem.i8", "long"),
        ("stelem.r8", "double"),
        ("stelem.ref", "object"),
    ];
    for (op, ty) in cases {
        let text = decompile_text(
            &bare_db(),
            ret_with(vec![
                ins(0, "ldarg.0", ""),
                ins(5, "ldc.i4.2", ""),
                ins(10, "ldc.i4.9", ""),
                ins(15, op, ""),
            ]),
        );
        assert!(
            text.contains(&format!("arg_0[2] = ({ty})9;")),
            "{op}: {text}"
        );
    }

    // Plain stelem carries a type token instead of a suffix.
    let text = decompile_text(
        &gen_db(),
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldc.i4.2", ""),
            ins(10, "ldc.i4.9", ""),
            ins(15, "stelem", TYPE_SPEC),
        ]),
    );
    assert!(
        text.contains("arg_0[2] = (System.Collections.Generic.List<System.Int32>)9;"),
        "{text}"
    );
}

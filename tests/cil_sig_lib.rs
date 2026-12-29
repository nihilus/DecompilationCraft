//! Method-signature argument counts for CIL calls, exercised
//! through the public parsers in `src/decompilers/cil.rs`.
//!
//! Signature blobs are built by hand following ECMA-335 II.23.2.1
//! (`MethodDefSig`): calling-convention byte, compressed parameter
//! count, return type, parameter types. Records reach the frontend
//! through the `#SIG` debug section the frontend defines — the
//! same channel the loader uses for the `#US` heap and `#GEN`
//! records — keyed by MethodDef (`0x06`), MemberRef (`0x0A`),
//! StandAloneSig (`0x11`, `calli`) and MethodSpec (`0x2B`) tokens.
//! Without a stored blob the pre-signature `/* ... */` rendering
//! stands, which these tests pin as the fallback.

use decompilation_craft::decompilers::cil::{
    METHOD_SIG_SECTION, MethodSig, decompile_cil, encode_method_sig_record,
    method_sig_blob_for_token, parse_method_sig,
};
use decompilation_craft::formats::dotnet::encode_generic_record;
use decompilation_craft::model::{Database, Function, Instruction};

const BASE: u64 = 0x1000;

fn sig(
    has_this: bool,
    explicit_this: bool,
    is_vararg: bool,
    generic_arity: u32,
    param_count: u32,
    returns_void: bool,
) -> MethodSig {
    MethodSig {
        has_this,
        explicit_this,
        is_vararg,
        generic_arity,
        param_count,
        returns_void,
    }
}

#[test]
fn parses_static_and_instance_signatures() {
    // static void M(int32, string)
    assert_eq!(
        parse_method_sig(&[0x00, 2, 0x01, 0x08, 0x0E]),
        Some(sig(false, false, false, 0, 2, true))
    );
    // int32 M(double) on an instance: HASTHIS, param count excludes this
    assert_eq!(
        parse_method_sig(&[0x20, 1, 0x08, 0x0D]),
        Some(sig(true, false, false, 0, 1, false))
    );
    // EXPLICITTHIS: the count already includes the explicit this
    assert_eq!(
        parse_method_sig(&[0x40, 2, 0x01, 0x12, 0x01, 0x08]),
        Some(sig(false, true, false, 0, 2, true))
    );
}

#[test]
fn parses_genericinst_header_and_vararg_sentinel() {
    // GENERICINST|HASTHIS: arity 2, one CLASS parameter, void
    assert_eq!(
        parse_method_sig(&[0x30, 2, 1, 0x01, 0x12, 0x05]),
        Some(sig(true, false, false, 2, 1, true))
    );
    // GENERICINST alone: arity 1, no parameters, int32 return
    assert_eq!(
        parse_method_sig(&[0x10, 1, 0, 0x08]),
        Some(sig(false, false, false, 1, 0, false))
    );
    // VARARG: declared 3, SENTINEL after the first parameter
    assert_eq!(
        parse_method_sig(&[0x01, 3, 0x01, 0x08, 0x41, 0x0E, 0x08]),
        Some(sig(false, false, true, 0, 1, true))
    );
}

#[test]
fn parses_complex_parameter_types() {
    // int32 byref M(string[2,3..4?], List<int32>, void*, string[], FNPTR, !1)
    // ARRAY shape: elem STRING, rank 2, 1 bound pair (3, 4), 0 lower bounds
    let blob = [
        0x00, 6, // default, 6 parameters
        0x10, 0x08, // return: byref int32
        0x14, 0x0E, 2, 1, 3, 4, 0, // string[,]
        0x15, 0x12, 0x05, 1, 0x08, // genericinst CLASS List<int32>
        0x0F, 0x01, // void*
        0x1D, 0x0E, // string[]
        0x1B, 0x00, 1, 0x01, 0x08, // fnptr: void(int32)
        0x13, 0x02, // !1
    ];
    assert_eq!(
        parse_method_sig(&blob),
        Some(sig(false, false, false, 0, 6, false))
    );
    // A modifier prefix on a void return still reads as void.
    assert_eq!(
        parse_method_sig(&[0x00, 0, 0x1F, 0x01, 0x01]),
        Some(sig(false, false, false, 0, 0, true))
    );
}

#[test]
fn parses_multibyte_compressed_counts() {
    // 200 parameters: compressed count 0x80 0xC8, void return, int32s
    let mut blob = vec![0x00, 0x80, 0xC8, 0x01];
    blob.extend(std::iter::repeat_n(0x08, 200));
    assert_eq!(
        parse_method_sig(&blob),
        Some(sig(false, false, false, 0, 200, true))
    );
}

#[test]
fn rejects_non_method_and_truncated_blobs() {
    assert_eq!(parse_method_sig(&[]), None);
    assert_eq!(parse_method_sig(&[0x20]), None); // header only
    assert_eq!(parse_method_sig(&[0x07, 1, 0x08]), None); // LOCAL_SIG
    assert_eq!(parse_method_sig(&[0x0A, 2, 0x08, 0x0E]), None); // MethodSpec
    assert_eq!(parse_method_sig(&[0x06, 1, 0x08]), None); // field-ish kind
    assert_eq!(parse_method_sig(&[0x00, 2, 0x01, 0x08]), None); // short a param
    assert_eq!(parse_method_sig(&[0x00, 1, 0x01, 0x12]), None); // CLASS w/o token
    assert_eq!(parse_method_sig(&[0x00, 1, 0x01, 0x00]), None); // END element
    assert_eq!(parse_method_sig(&[0x00, 1, 0x17]), None); // truncated return
}

#[test]
fn sig_section_records_roundtrip() {
    let mut section = Vec::new();
    encode_method_sig_record(&mut section, 0x0A00_0001, &[0x00, 1, 0x01, 0x08]);
    encode_method_sig_record(&mut section, 0x2B00_0001, &[0x10, 1, 0, 0x08]);
    assert_eq!(
        method_sig_blob_for_token(&section, 0x0A00_0001),
        Some(&[0x00, 1, 0x01, 0x08][..])
    );
    assert_eq!(
        method_sig_blob_for_token(&section, 0x2B00_0001),
        Some(&[0x10, 1, 0, 0x08][..])
    );
    assert_eq!(method_sig_blob_for_token(&section, 0x0600_0001), None);
    assert_eq!(method_sig_blob_for_token(&section[..8], 0x0A00_0001), None);
}

fn db_with_sigs(records: &[(u32, &[u8])]) -> Database {
    let mut db = Database::new("t", "cil");
    let mut section = Vec::new();
    for (token, blob) in records {
        encode_method_sig_record(&mut section, *token, blob);
    }
    db.debug_sections
        .push((METHOD_SIG_SECTION.to_string(), section));
    db
}

fn ins(off: u64, mnemonic: &str, operands: &str) -> Instruction {
    Instruction::new(BASE + off, vec![0], mnemonic, operands)
}

fn ins_token(off: u64, mnemonic: &str, operands: &str, token: u32) -> Instruction {
    let mut ins = ins(off, mnemonic, operands);
    ins.comment = Some(format!("; 0x{token:08X}"));
    ins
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
fn static_call_pops_args_in_push_order() {
    // int32 Add(int32, int32), MemberRef 0x0A000001
    let db = db_with_sigs(&[(0x0A00_0001, &[0x00, 2, 0x08, 0x08, 0x08])]);
    let text = decompile_text(
        &db,
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldc.i4.1", ""),
            ins_token(10, "call", "App.Worker.Add", 0x0A00_0001),
            ins(15, "stloc.0", ""),
        ]),
    );
    assert!(text.contains("V_0 = App.Worker.Add(arg_0, 1);"), "{text}");
    assert!(!text.contains("/* ... */"), "{text}");
    assert!(!text.contains("leftover"), "{text}");
}

#[test]
fn void_call_is_statement_and_drains_the_stack() {
    // void Write(string), MemberRef 0x0A000002
    let db = db_with_sigs(&[(0x0A00_0002, &[0x00, 1, 0x01, 0x0E])]);
    let text = decompile_text(
        &db,
        ret_with(vec![
            ins(0, "ldc.i4.9", ""),
            ins_token(5, "call", "App.Console.Write", 0x0A00_0002),
            ins(10, "ldc.i4.1", ""),
            ins(15, "ldc.i4.2", ""),
            ins(20, "add", ""),
        ]),
    );
    assert!(text.contains("App.Console.Write(9);"), "{text}");
    assert!(text.contains("return (1 + 2);"), "{text}");
}

#[test]
fn callvirt_and_instance_call_pop_this_first() {
    // void Draw(int32) with HASTHIS, MemberRef 0x0A000003
    let db = db_with_sigs(&[(0x0A00_0003, &[0x20, 1, 0x01, 0x08])]);
    let text = decompile_text(
        &db,
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldc.i4.5", ""),
            ins_token(10, "callvirt", "App.Widget.Draw", 0x0A00_0003),
        ]),
    );
    assert!(text.contains("App.Widget.Draw(arg_0, 5);"), "{text}");

    // int32 Get(int32) with HASTHIS via plain call, MethodDef 0x06000007
    let db = db_with_sigs(&[(0x0600_0007, &[0x20, 1, 0x08, 0x08])]);
    let text = decompile_text(
        &db,
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldc.i4.6", ""),
            ins_token(10, "call", "App.Widget.Get", 0x0600_0007),
            ins(15, "stloc.0", ""),
        ]),
    );
    assert!(text.contains("V_0 = App.Widget.Get(arg_0, 6);"), "{text}");
}

#[test]
fn ctor_call_statement_includes_this_and_args() {
    // void .ctor(int32) with HASTHIS, MemberRef 0x0A000004
    let db = db_with_sigs(&[(0x0A00_0004, &[0x20, 1, 0x01, 0x08])]);
    let text = decompile_text(
        &db,
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldc.i4.3", ""),
            ins_token(10, "call", "App.Widget..ctor", 0x0A00_0004),
        ]),
    );
    assert!(text.contains("App.Widget..ctor(arg_0, 3);"), "{text}");
}

#[test]
fn newobj_pops_declared_params_only() {
    // void .ctor(int32, int32) with HASTHIS; newobj allocates this
    let db = db_with_sigs(&[(0x0A00_0005, &[0x20, 2, 0x01, 0x08, 0x08])]);
    let text = decompile_text(
        &db,
        ret_with(vec![
            ins(0, "ldc.i4.1", ""),
            ins(5, "ldc.i4.2", ""),
            ins_token(10, "newobj", "App.Widget..ctor", 0x0A00_0005),
        ]),
    );
    assert!(text.contains("return new App.Widget(1, 2);"), "{text}");
    assert!(!text.contains("/* ... */"), "{text}");
}

#[test]
fn newobj_generic_ctor_strips_ctor_segment() {
    // MethodSpec 0x2B000002 -> App.Widget..ctor<int32>; #SIG carries
    // the underlying .ctor(int32) signature under the spec token.
    let mut db = db_with_sigs(&[(0x2B00_0002, &[0x20, 1, 0x01, 0x08])]);
    let mut generic_section = Vec::new();
    encode_generic_record(
        &mut generic_section,
        0x2B00_0002,
        "App.Widget::.ctor<System.Int32>",
    );
    db.debug_sections
        .push(("#GEN".to_string(), generic_section));
    let text = decompile_text(
        &db,
        ret_with(vec![ins(0, "ldc.i4.7", ""), ins(5, "newobj", "0x2B000002")]),
    );
    assert!(
        text.contains("return new App.Widget<System.Int32>(7);"),
        "{text}"
    );
}

#[test]
fn methodspec_call_pops_underlying_sig_args() {
    // GENERICINST static int32 Select(string), MethodSpec 0x2B000001
    let db = db_with_sigs(&[(0x2B00_0001, &[0x10, 2, 1, 0x08, 0x0E])]);
    let text = decompile_text(
        &db,
        ret_with(vec![ins(0, "ldarg.0", ""), ins(5, "call", "0x2B000001")]),
    );
    assert!(text.contains("return 0x2B000001(arg_0);"), "{text}");
    assert!(!text.contains("/* ... */"), "{text}");
}

#[test]
fn calli_pops_function_pointer_above_args() {
    // StandAloneSig 0x11000001: int32 (string) via a function pointer
    let db = db_with_sigs(&[(0x1100_0001, &[0x00, 1, 0x08, 0x0E])]);
    let text = decompile_text(
        &db,
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldnull", ""),
            ins(10, "calli", "0x11000001"),
            ins(15, "stloc.0", ""),
        ]),
    );
    assert!(text.contains("V_0 = 0x11000001(arg_0);"), "{text}");
    assert!(!text.contains("leftover"), "{text}");
}

#[test]
fn token_recovers_from_raw_instruction_bytes() {
    // Resolved name, no comment: the token is bytes[1..5] of the call
    let db = db_with_sigs(&[(0x0A00_0001, &[0x00, 1, 0x01, 0x0E])]);
    let mut call = Instruction::new(
        BASE + 5,
        vec![0x28, 0x01, 0x00, 0x00, 0x0A],
        "call",
        "App.Console.Write",
    );
    call.kind = decompilation_craft::model::InstrKind::Call;
    let text = decompile_text(&db, ret_with(vec![ins(0, "ldarg.0", ""), call]));
    assert!(text.contains("App.Console.Write(arg_0);"), "{text}");
}

#[test]
fn missing_or_malformed_sig_keeps_fallback() {
    let bare = Database::new("t", "cil");
    let text = decompile_text(&bare, ret_with(vec![ins(0, "call", "App.Worker.Add")]));
    assert!(text.contains("return App.Worker.Add(/* ... */);"), "{text}");

    // A truncated blob stored for the token parses to nothing.
    let db = db_with_sigs(&[(0x0A00_0001, &[0x00, 2, 0x01])]);
    let text = decompile_text(
        &db,
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins_token(5, "call", "App.Worker.Add", 0x0A00_0001),
        ]),
    );
    assert!(text.contains("App.Worker.Add(/* ... */)"), "{text}");
}

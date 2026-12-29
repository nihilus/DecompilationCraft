//! The curated demo database: a small crackme-shaped program whose
//! listing instructions and Hex-Rays pseudocode lines are hand-paired,
//! so the app opens on output that looks like the real decompiler's.
//! Bytes are real encodings for the listed instructions; addresses are
//! assigned by walking the byte lengths (never hand-counted).

use crate::model::{
    DataString, Database, Function, Import, InstrKind, Instruction, LocalType, PseudoLine, Segment,
};

#[derive(Clone, Copy)]
enum Target {
    None,
    Named(&'static str),
    Local(usize),
}

struct InsSpec {
    bytes: &'static str,
    asm: &'static str,
    comment: Option<&'static str>,
    target: Target,
    rip: u64,
}

fn i(bytes: &'static str, asm: &'static str) -> InsSpec {
    InsSpec {
        bytes,
        asm,
        comment: None,
        target: Target::None,
        rip: 0,
    }
}
fn c(bytes: &'static str, asm: &'static str, comment: &'static str) -> InsSpec {
    InsSpec {
        bytes,
        asm,
        comment: Some(comment),
        target: Target::None,
        rip: 0,
    }
}
fn t(bytes: &'static str, asm: &'static str, target: Target) -> InsSpec {
    InsSpec {
        bytes,
        asm,
        comment: None,
        target,
        rip: 0,
    }
}
fn ct(bytes: &'static str, asm: &'static str, comment: &'static str, target: Target) -> InsSpec {
    InsSpec {
        bytes,
        asm,
        comment: Some(comment),
        target,
        rip: 0,
    }
}
fn cr(bytes: &'static str, asm: &'static str, comment: &'static str, rip: u64) -> InsSpec {
    InsSpec {
        bytes,
        asm,
        comment: Some(comment),
        target: Target::None,
        rip,
    }
}

struct PseudoSpec {
    indent: u8,
    text: &'static str,
    ins: Option<usize>,
}
fn p(indent: u8, text: &'static str) -> PseudoSpec {
    PseudoSpec {
        indent,
        text,
        ins: None,
    }
}
fn pi(indent: u8, text: &'static str, ins: usize) -> PseudoSpec {
    PseudoSpec {
        indent,
        text,
        ins: Some(ins),
    }
}

struct FnSpec {
    base: u64,
    name: &'static str,
    prototype: &'static str,
    ins: Vec<InsSpec>,
    pseudo: Vec<PseudoSpec>,
}

const PLT_BASE: u64 = 0x401000;
const START_BASE: u64 = 0x401070;
const MAIN_BASE: u64 = 0x4010B0;
const CHECK_BASE: u64 = 0x401180;
const DECODE_BASE: u64 = 0x4020A0;
const COPY_BASE: u64 = 0x402140;
const RODATA_BASE: u64 = 0x403000;

const STR_USAGE: u64 = 0x403000;
const STR_GRANTED: u64 = 0x403030;
const STR_DENIED: u64 = 0x403050;
const STR_HELLO: u64 = 0x403070;
const ENC_KEY: u64 = 0x403090;

fn import_addr(name: &str) -> Option<u64> {
    IMPORTS.iter().find(|(n, _)| *n == name).map(|(_, a)| *a)
}

const IMPORTS: [(&str, u64); 7] = [
    ("printf", PLT_BASE),
    ("puts", PLT_BASE + 0x10),
    ("strlen", PLT_BASE + 0x20),
    ("strcpy", PLT_BASE + 0x30),
    ("strncpy", PLT_BASE + 0x40),
    ("memcpy", PLT_BASE + 0x50),
    ("__libc_start_main", PLT_BASE + 0x60),
];

fn start_spec() -> FnSpec {
    FnSpec {
        base: START_BASE,
        name: "_start",
        prototype: "void __noreturn _start()",
        ins: vec![
            i("31 ED", "xor ebp, ebp"),
            i("49 89 D1", "mov r9, rdx"),
            i("5E", "pop rsi"),
            i("48 89 E2", "mov rdx, rsp"),
            i("48 83 E4 F0", "and rsp, -0x10"),
            i("50", "push rax"),
            i("54", "push rsp"),
            i("45 31 C0", "xor r8d, r8d"),
            i("31 C9", "xor ecx, ecx"),
            c("48 C7 C7 B0 10 40 00", "mov rdi, 0x4010B0", "; main"),
            t(
                "E8 00 00 00 00",
                "call __libc_start_main",
                Target::Named("__libc_start_main"),
            ),
            i("F4", "hlt"),
        ],
        pseudo: vec![
            p(0, "void __noreturn _start()"),
            p(0, "{"),
            pi(1, "unsigned __int64 v1; // rsi", 2),
            pi(1, "unsigned int v2; // edx", 3),
            pi(1, "__libc_start_main(main, 0, 0, v1, v2, 0, 0, 0);", 10),
            p(0, "}"),
        ],
    }
}

fn main_spec() -> FnSpec {
    FnSpec {
        base: MAIN_BASE,
        name: "main",
        prototype: "int __cdecl main(int argc, const char **argv, const char **envp)",
        ins: vec![
            i("55", "push rbp"),
            i("48 89 E5", "mov rbp, rsp"),
            i("48 83 EC 70", "sub rsp, 0x70"),
            c("89 7D AC", "mov [rbp-0x54], edi", "; argc"),
            c("48 89 B5 A0 FF FF FF", "mov [rbp-0x60], rsi", "; argv"),
            i("83 7D AC 01", "cmp dword ptr [rbp-0x54], 1"),
            t("74 32", "je loc_401147", Target::Local(31)),
            i("48 8B 45 A0", "mov rax, [rbp-0x60]"),
            i("48 8B 78 08", "mov rsi, [rax+8]"),
            c("48 8D 7D B0", "lea rdi, [rbp-0x50]", "; input"),
            i("BA 3F 00 00 00", "mov edx, 0x3F"),
            t("E8 00 00 00 00", "call strncpy", Target::Named("strncpy")),
            i("C6 45 EF 00", "mov byte ptr [rbp-0x11], 0"),
            i("48 8B 45 A0", "mov rax, [rbp-0x60]"),
            i("48 8B 78 08", "mov rsi, [rax+8]"),
            c("48 8D 7D B0", "lea rdi, [rbp-0x50]", "; input"),
            t("E8 00 00 00 00", "call strlen", Target::Named("strlen")),
            i("48 89 45 A8", "mov [rbp-0x58], rax"),
            i("48 8B 75 A8", "mov rsi, [rbp-0x58]"),
            c("48 8D 7D B0", "lea rdi, [rbp-0x50]", "; input"),
            t(
                "E8 00 00 00 00",
                "call check_license",
                Target::Named("check_license"),
            ),
            i("84 C0", "test al, al"),
            t("74 14", "je loc_401136", Target::Local(27)),
            cr(
                "48 8D 3D 00 00 00 00",
                "lea rdi, [rip+0x1F2C]",
                "; \"Access granted. Well played.\"",
                STR_GRANTED,
            ),
            t("E8 00 00 00 00", "call puts", Target::Named("puts")),
            i("31 C0", "xor eax, eax"),
            t("EB 0E", "jmp loc_40114E", Target::Local(34)),
            cr(
                "48 8D 3D 00 00 00 00",
                "lea rdi, [rip+0x1F1C]",
                "; \"Access denied.\"",
                STR_DENIED,
            ),
            t("E8 00 00 00 00", "call puts", Target::Named("puts")),
            i("B8 01 00 00 00", "mov eax, 1"),
            t("EB 07", "jmp loc_40114E", Target::Local(34)),
            cr(
                "48 8D 3D 00 00 00 00",
                "lea rdi, [rip+0x1EEC]",
                "; \"Usage: ./crackme <license-key>\"",
                STR_USAGE,
            ),
            t("E8 00 00 00 00", "call puts", Target::Named("puts")),
            i("B8 01 00 00 00", "mov eax, 1"),
            c("C9", "leave", "; done"),
            i("C3", "ret"),
        ],
        pseudo: vec![
            p(
                0,
                "int __cdecl main(int argc, const char **argv, const char **envp)",
            ),
            p(0, "{"),
            p(1, "char input[64]; // [rbp-50h]"),
            p(1, "unsigned __int64 len; // [rbp-58h]"),
            p(0, ""),
            pi(1, "if ( argc == 1 )", 5),
            pi(1, "{", 6),
            pi(2, "puts(\"Usage: ./crackme <license-key>\");", 32),
            pi(2, "return 1;", 33),
            pi(1, "}", 34),
            pi(1, "strncpy(input, argv[1], 0x3F);", 11),
            pi(1, "input[63] = 0;", 12),
            pi(1, "len = strlen(input);", 16),
            pi(1, "if ( check_license(input, len) )", 20),
            pi(1, "{", 21),
            pi(2, "puts(\"Access granted. Well played.\");", 24),
            pi(2, "return 0;", 25),
            pi(1, "}", 26),
            pi(1, "puts(\"Access denied.\");", 28),
            pi(1, "return 1;", 29),
            p(0, "}"),
        ],
    }
}

fn check_spec() -> FnSpec {
    FnSpec {
        base: CHECK_BASE,
        name: "check_license",
        prototype: "unsigned __int8 __fastcall check_license(const char *input, unsigned __int64 len)",
        ins: vec![
            i("55", "push rbp"),
            i("48 89 E5", "mov rbp, rsp"),
            i("48 83 EC 68", "sub rsp, 0x68"),
            c("48 89 B5 A8 FF FF FF", "mov [rbp-0x58], rdi", "; input"),
            c("48 89 B5 A0 FF FF FF", "mov [rbp-0x60], rsi", "; len"),
            i("48 83 BD A8 FF FF FF 00", "cmp qword ptr [rbp-0x58], 0"),
            t("74 4E", "je loc_4011D9", Target::Local(36)),
            i("48 83 BD A0 FF FF FF 1F", "cmp qword ptr [rbp-0x60], 0x1F"),
            t("75 46", "jne loc_4011D9", Target::Local(36)),
            cr(
                "48 8D 35 00 00 00 00",
                "lea rsi, [rip+0x2114]",
                "; unk_403090",
                ENC_KEY,
            ),
            c("48 8D BD D8 FF FF FF", "lea rdi, [rbp-0x28]", "; expected"),
            i("BA 0F 00 00 00", "mov edx, 0xF"),
            t("E8 00 00 00 00", "call memcpy", Target::Named("memcpy")),
            i("C7 45 D4 00 00 00 00", "mov dword ptr [rbp-0x2C], 0"),
            t("EB 2E", "jmp loc_4011C2", Target::Local(26)),
            i("8B 45 D4", "mov eax, [rbp-0x2C]"),
            i("48 98", "cdqe"),
            i("48 8D 14 40", "lea rdx, [rax+rax]"),
            i("48 8B 45 A8", "mov rax, [rbp-0x58]"),
            i("0F B6 04 10", "movzx eax, byte ptr [rax+rdx]"),
            i("8B 55 D4", "mov edx, [rbp-0x2C]"),
            i(
                "0F B6 14 55 D8 FF FF FF",
                "movzx edx, byte ptr [rbp+rdx-0x28]",
            ),
            i("38 D0", "cmp al, dl"),
            t("74 08", "je loc_4011B9", Target::Local(25)),
            t("EB 32", "jmp loc_4011D9", Target::Local(36)),
            i("83 45 D4 01", "add dword ptr [rbp-0x2C], 1"),
            i("83 7D D4 0F", "cmp dword ptr [rbp-0x2C], 0xF"),
            t("7C CC", "jl loc_4011A6", Target::Local(15)),
            i("48 8B 45 A8", "mov rax, [rbp-0x58]"),
            i("0F B6 40 1E", "movzx eax, byte ptr [rax+0x1E]"),
            i("8B 55 E6", "mov edx, [rbp-0x1A]"),
            i("83 F2 A5", "xor edx, 0xA5"),
            i("38 D0", "cmp al, dl"),
            t("75 0A", "jne loc_4011D9", Target::Local(36)),
            i("B8 01 00 00 00", "mov eax, 1"),
            t("EB 05", "jmp loc_4011DE", Target::Local(37)),
            c("31 C0", "xor eax, eax", "; fail"),
            c("C9", "leave", "; done"),
            i("C3", "ret"),
        ],
        pseudo: vec![
            p(
                0,
                "unsigned __int8 __fastcall check_license(const char *input, unsigned __int64 len)",
            ),
            p(0, "{"),
            p(1, "unsigned int i; // eax"),
            p(1, "char expected[16]; // [rbp-28h]"),
            p(0, ""),
            pi(1, "if ( !input )", 5),
            pi(2, "return 0;", 36),
            pi(1, "if ( len != 31 )", 7),
            pi(2, "return 0;", 36),
            pi(1, "memcpy(expected, &unk_403090, 0xF);", 12),
            pi(1, "for ( i = 0; i < 0xF; ++i )", 13),
            pi(1, "{", 14),
            pi(2, "if ( input[2 * i] != expected[i] )", 22),
            pi(3, "goto LABEL_4;", 24),
            pi(1, "}", 25),
            pi(
                1,
                "if ( input[30] != (expected[14] ^ 0xA5) ) // checksum byte",
                32,
            ),
            pi(2, "goto LABEL_4;", 33),
            pi(1, "return 1;", 34),
            p(0, "LABEL_4:"),
            pi(1, "return 0;", 36),
            p(0, "}"),
        ],
    }
}

fn decode_spec() -> FnSpec {
    FnSpec {
        base: DECODE_BASE,
        name: "decode_payload",
        prototype: "__int64 __fastcall decode_payload(unsigned __int8 *buf, unsigned __int64 len)",
        ins: vec![
            i("55", "push rbp"),
            i("48 89 E5", "mov rbp, rsp"),
            i("48 83 EC 20", "sub rsp, 0x20"),
            c("48 89 B5 E8 FF FF FF", "mov [rbp-0x18], rdi", "; buf"),
            c("48 89 B5 E0 FF FF FF", "mov [rbp-0x20], rsi", "; len"),
            i("C6 45 FF 5A", "mov byte ptr [rbp-1], 0x5A"),
            i("48 C7 45 F0 00 00 00 00", "mov qword ptr [rbp-0x10], 0"),
            i("48 83 BD E0 FF FF FF 00", "cmp qword ptr [rbp-0x20], 0"),
            t("74 3E", "je loc_4020F0", Target::Local(25)),
            i("48 8B 45 F0", "mov rax, [rbp-0x10]"),
            i("48 8B 4D E8", "mov rcx, [rbp-0x18]"),
            i("0F B6 14 08", "movzx edx, byte ptr [rcx+rax]"),
            i("0F B6 45 FF", "movzx eax, byte ptr [rbp-1]"),
            i("31 D0", "xor eax, edx"),
            i("48 8B 4D E8", "mov rcx, [rbp-0x18]"),
            i("48 8B 45 F0", "mov rax, [rbp-0x10]"),
            i("88 04 08", "mov [rcx+rax], al"),
            i("0F B6 45 FF", "movzx eax, byte ptr [rbp-1]"),
            i("6B C0 21", "imul eax, eax, 0x21"),
            i("48 8B 4D F0", "mov rcx, [rbp-0x10]"),
            i("8D 51 5A", "lea edx, [rcx+0x5A]"),
            i("31 D0", "xor eax, edx"),
            i("88 45 FF", "mov [rbp-1], al"),
            i("48 83 45 F0 01", "add qword ptr [rbp-0x10], 1"),
            i("48 8B 45 F0", "mov rax, [rbp-0x10]"),
            i("48 3B 45 E0", "cmp rax, [rbp-0x20]"),
            t("72 C2", "jb loc_4020C9", Target::Local(9)),
            i("48 8B 45 E0", "mov rax, [rbp-0x20]"),
            i("C9", "leave"),
            i("C3", "ret"),
        ],
        pseudo: vec![
            p(
                0,
                "__int64 __fastcall decode_payload(unsigned __int8 *buf, unsigned __int64 len)",
            ),
            p(0, "{"),
            p(1, "unsigned __int64 i; // [rbp-10h]"),
            p(1, "unsigned __int8 key; // [rbp-1h]"),
            p(0, ""),
            pi(1, "key = 0x5A;", 5),
            pi(1, "i = 0;", 6),
            pi(1, "if ( len )", 7),
            pi(1, "{", 8),
            pi(2, "do", 9),
            pi(2, "{", 9),
            pi(3, "buf[i] ^= key;", 13),
            pi(3, "key = (key * 33) ^ (i + 0x5A);", 21),
            pi(3, "++i;", 23),
            pi(2, "}", 24),
            pi(2, "while ( i < len );", 26),
            pi(1, "}", 0),
            pi(1, "return len;", 27),
            p(0, "}"),
        ],
    }
}

fn copy_spec() -> FnSpec {
    FnSpec {
        base: COPY_BASE,
        name: "copy_user_input",
        prototype: "void __fastcall copy_user_input(const char *input)",
        ins: vec![
            i("55", "push rbp"),
            i("48 89 E5", "mov rbp, rsp"),
            i("48 83 EC 48", "sub rsp, 0x48"),
            c("48 89 B5 B8 FF FF FF", "mov [rbp-0x48], rdi", "; input"),
            i("48 8B 75 B8", "mov rsi, [rbp-0x48]"),
            c("48 8D 7D C0", "lea rdi, [rbp-0x40]", "; buffer"),
            ct(
                "E8 00 00 00 00",
                "call strcpy",
                "; BUG: unbounded copy",
                Target::Named("strcpy"),
            ),
            c("48 8D 7D C0", "lea rsi, [rbp-0x40]", "; buffer"),
            cr(
                "48 8D 3D 00 00 00 00",
                "lea rdi, [rip+0x1FF2]",
                "; \"Hello, %s!\\n\"",
                STR_HELLO,
            ),
            i("31 C0", "xor eax, eax"),
            t("E8 00 00 00 00", "call printf", Target::Named("printf")),
            i("C9", "leave"),
            i("C3", "ret"),
        ],
        pseudo: vec![
            p(0, "void __fastcall copy_user_input(const char *input)"),
            p(0, "{"),
            p(1, "char buffer[32]; // [rbp-40h]"),
            p(0, ""),
            pi(
                1,
                "strcpy(buffer, input); // BUG: unbounded copy into a 32-byte buffer",
                6,
            ),
            pi(1, "printf(\"Hello, %s!\\n\", buffer);", 10),
            p(0, "}"),
        ],
    }
}

fn hex_decode(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|h| u8::from_str_radix(h, 16).expect("sample hex"))
        .collect()
}

fn build_function(spec: &FnSpec, named: &dyn Fn(&str) -> Option<u64>) -> Function {
    let mut addrs: Vec<u64> = Vec::with_capacity(spec.ins.len());
    let mut cur = spec.base;
    for ins in &spec.ins {
        addrs.push(cur);
        cur += hex_decode(ins.bytes).len() as u64;
    }
    let end = cur;
    let mut instructions: Vec<Instruction> = Vec::with_capacity(spec.ins.len());
    for (idx, s) in spec.ins.iter().enumerate() {
        let (mnemonic, operands) = match s.asm.split_once(' ') {
            Some((m, o)) => (m.to_string(), o.to_string()),
            None => (s.asm.to_string(), String::new()),
        };
        let mut ins = Instruction::new(addrs[idx], hex_decode(s.bytes), &mnemonic, &operands);
        ins.comment = s.comment.map(|c| c.to_string());
        if s.rip != 0 {
            ins.rip_target = Some(s.rip);
        }
        ins.target = match s.target {
            Target::None => None,
            Target::Named(name) => named(name),
            Target::Local(i) => addrs.get(i).copied(),
        };
        if matches!(s.target, Target::Local(_)) && ins.mnemonic.starts_with('j') {
            ins.kind = InstrKind::CondJump;
        }
        if ins.mnemonic == "jmp" {
            ins.kind = InstrKind::Jump;
        }
        instructions.push(ins);
    }
    let pseudo: Vec<PseudoLine> = spec
        .pseudo
        .iter()
        .map(|p| PseudoLine::new(p.indent, p.text, p.ins.and_then(|i| addrs.get(i).copied())))
        .collect();
    Function {
        addr: spec.base,
        end,
        name: spec.name.to_string(),
        instructions,
        pseudo,
        prototype: spec.prototype.to_string(),
        debug_locals: Vec::new(),
        library: None,
    }
}

/// The demo database shown when no file has been opened.
pub fn demo_database() -> Database {
    let specs = vec![
        start_spec(),
        main_spec(),
        check_spec(),
        decode_spec(),
        copy_spec(),
    ];
    let named = |name: &str| -> Option<u64> {
        if let Some(a) = import_addr(name) {
            return Some(a);
        }
        specs.iter().find(|s| s.name == name).map(|s| s.base)
    };
    let functions: Vec<Function> = specs.iter().map(|s| build_function(s, &named)).collect();

    // .plt segment with one 16-byte stub per import.
    let mut plt_data = vec![0xCCu8; 0x70];
    for (i, (_, addr)) in IMPORTS.iter().enumerate() {
        let off = (addr - PLT_BASE) as usize;
        let stub = hex_decode("FF 25 32 2F 00 00 68 00 00 00 00 E9 00 00 00 00");
        plt_data[off..off + stub.len()].copy_from_slice(&stub);
        let _ = i;
    }
    // .text segment spanning all functions, int3 padding like IDA's gaps.
    let text_end = functions.iter().map(|f| f.end).max().unwrap_or(MAIN_BASE);
    let mut text_data = vec![0xCCu8; (text_end - PLT_BASE) as usize];
    for f in &functions {
        for ins in &f.instructions {
            let off = (ins.addr - PLT_BASE) as usize;
            text_data[off..off + ins.bytes.len()].copy_from_slice(&ins.bytes);
        }
    }
    let plt_seg_len = 0x70usize;
    let text_seg = Segment {
        name: ".plt".to_string(),
        addr: PLT_BASE,
        data: text_data[..plt_seg_len].to_vec(),
        file_offset: 0x1000,
        executable: true,
        writable: false,
    };
    let mut text_data_full = text_data;
    text_data_full.drain(..plt_seg_len);
    let text_seg2 = Segment {
        name: ".text".to_string(),
        addr: PLT_BASE + plt_seg_len as u64,
        data: text_data_full,
        file_offset: 0x1070,
        executable: true,
        writable: false,
    };

    // .rodata with the strings and the encrypted expected key.
    let rodata_end = ENC_KEY + 32;
    let mut rodata = vec![0u8; (rodata_end - RODATA_BASE) as usize];
    let place = |data: &mut Vec<u8>, addr: u64, bytes: &[u8]| {
        let off = (addr - RODATA_BASE) as usize;
        data[off..off + bytes.len()].copy_from_slice(bytes);
    };
    place(&mut rodata, STR_USAGE, b"Usage: ./crackme <license-key>\0");
    place(&mut rodata, STR_GRANTED, b"Access granted. Well played.\0");
    place(&mut rodata, STR_DENIED, b"Access denied.\0");
    place(&mut rodata, STR_HELLO, b"Hello, %s!\n\0");
    let encrypted: Vec<u8> = b"K7-9F2-QX41-8Z".iter().map(|b| b ^ 0x5A).collect();
    place(&mut rodata, ENC_KEY, &encrypted);

    let mut db = Database::new("sample_crackme", "MetaPC (x86-64)");
    db.format = "demo".to_string();
    db.isa = "x86_64".to_string();
    db.entry = START_BASE;
    db.segments = vec![
        text_seg,
        text_seg2,
        Segment {
            name: ".rodata".to_string(),
            addr: RODATA_BASE,
            data: rodata,
            file_offset: 0x2000,
            executable: false,
            writable: false,
        },
    ];
    db.functions = functions;
    db.imports = IMPORTS
        .iter()
        .map(|(n, a)| Import {
            name: n.to_string(),
            addr: Some(*a),
        })
        .collect();
    db.strings = vec![
        DataString {
            addr: STR_USAGE,
            text: "Usage: ./crackme <license-key>".to_string(),
            ..Default::default()
        },
        DataString {
            addr: STR_GRANTED,
            text: "Access granted. Well played.".to_string(),
            ..Default::default()
        },
        DataString {
            addr: STR_DENIED,
            text: "Access denied.".to_string(),
            ..Default::default()
        },
        DataString {
            addr: STR_HELLO,
            text: "Hello, %s!\n".to_string(),
            ..Default::default()
        },
    ];
    db.local_types = vec![
        LocalType {
            name: "license_key_t".to_string(),
            size: 32,
            fields: vec![
                ("char".to_string(), "interleaved[31]".to_string(), 0),
                ("unsigned __int8".to_string(), "checksum".to_string(), 31),
            ],
        },
        LocalType {
            name: "payload_hdr_t".to_string(),
            size: 16,
            fields: vec![
                ("unsigned int".to_string(), "magic".to_string(), 0),
                ("unsigned short".to_string(), "version".to_string(), 4),
                ("unsigned short".to_string(), "flags".to_string(), 6),
                ("unsigned __int64".to_string(), "length".to_string(), 8),
            ],
        },
    ];
    db
}

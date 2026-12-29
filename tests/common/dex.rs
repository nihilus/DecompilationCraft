//! Shared hand-built Dalvik Executable (DEX) fixture helpers.
//!
//! Inclusion: `mod common;` in the test file, then e.g.
//! `use common::dex::{build_dex, build_dex_named};`.
//!
//! Layout: 0x70 header, string_ids (8), type_ids (4), proto_ids (1),
//! method_ids (1), class_defs (1), then data (strings, parameter list,
//! code_item, class_data_item). VA == file offset, base 0.

#![allow(dead_code)]

fn u16(v: u16) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

fn u32(v: u32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

fn uleb(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

/// Adler-32 over bytes after the checksum field, as the DEX spec requires.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

pub fn put_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

pub struct Built {
    pub bytes: Vec<u8>,
    pub hello_off: u32,
    pub insns_off: u32,
    pub class_data_off: u32,
}

/// Minimal DEX 035 with class `Test`, method `main`, string "Hello".
pub fn build_dex() -> Built {
    build_dex_named("Test", "main", "Hello")
}

/// Minimal DEX 035 with one class, one static method and one constant
/// string. `class` is the simple class name (descriptor `L<class>;`),
/// `method` the method name, `text` the const-string literal.
pub fn build_dex_named(class: &str, method: &str, text: &str) -> Built {
    let descriptor = format!("L{class};");
    let strings: Vec<&str> = vec![
        &descriptor,
        "Ljava/lang/Object;",
        class,
        method,
        "[Ljava/lang/String;",
        "V",
        "VL",
        text,
    ];
    let data_off = 0x70 + strings.len() * 4 + 4 * 4 + 12 + 8 + 32; // 0xd4
    let mut data: Vec<u8> = Vec::new();
    let mut string_offs: Vec<u32> = Vec::new();
    for &s in &strings {
        string_offs.push((data_off + data.len()) as u32);
        uleb(s.len() as u32, &mut data);
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let params_off = (data_off + data.len()) as u32;
    data.extend_from_slice(&u32(1)); // type_list size
    data.extend_from_slice(&u32(2)); // "[Ljava/lang/String;"

    // code_item: registers=1, ins=1, outs=0, tries=0, debug=0
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let code_off = (data_off + data.len()) as u32;
    let insns: [u16; 5] = [
        0x0013, // const/16 v0, #42 (0x2a)
        0x002a, 0x011a, // const-string v1, #7
        0x0007, // "Hello"
        0x000e, // return-void
    ];
    data.extend_from_slice(&u16(1)); // registers_size
    data.extend_from_slice(&u16(1)); // ins_size
    data.extend_from_slice(&u16(0)); // outs_size
    data.extend_from_slice(&u16(0)); // tries_size
    data.extend_from_slice(&u32(0)); // debug_info_off
    data.extend_from_slice(&u32(insns.len() as u32)); // insns_size (code units)
    for u in insns {
        data.extend_from_slice(&u16(u));
    }
    let insns_off = code_off + 16;

    // class_data_item: static=0, instance=0, direct=1, virtual=0;
    // direct method: method_idx_diff=0, access=public static, code_off
    let class_data_off = (data_off + data.len()) as u32;
    uleb(0, &mut data);
    uleb(0, &mut data);
    uleb(1, &mut data);
    uleb(0, &mut data);
    uleb(0, &mut data); // method_idx_diff
    uleb(0x0009, &mut data); // access_flags
    uleb(code_off, &mut data);

    let header_size = 0x70usize;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + strings.len() * 4;
    let proto_ids_off = type_ids_off + 4 * 4;
    let method_ids_off = proto_ids_off + 12;
    let class_defs_off = method_ids_off + 8;
    let data_off = class_defs_off + 32;
    let file_size = data_off + data.len();
    let mut out = vec![0u8; file_size];
    out[..4].copy_from_slice(b"dex\n");
    out[4..7].copy_from_slice(b"035");
    out[7] = 0;
    // signature[20] at 0x0c is zero-filled.
    put_u32(&mut out, 0x20, file_size as u32);
    put_u32(&mut out, 0x24, 0x70);
    put_u32(&mut out, 0x28, 0x1234_5678); // endian_tag (LE)
    put_u32(&mut out, 0x38, strings.len() as u32);
    put_u32(&mut out, 0x3c, string_ids_off as u32);
    put_u32(&mut out, 0x40, 4); // type_ids_size
    put_u32(&mut out, 0x44, type_ids_off as u32);
    put_u32(&mut out, 0x48, 1); // proto_ids_size
    put_u32(&mut out, 0x4c, proto_ids_off as u32);
    put_u32(&mut out, 0x58, 1); // method_ids_size
    put_u32(&mut out, 0x5c, method_ids_off as u32);
    put_u32(&mut out, 0x60, 1); // class_defs_size
    put_u32(&mut out, 0x64, class_defs_off as u32);
    put_u32(&mut out, 0x68, data.len() as u32);
    put_u32(&mut out, 0x6c, data_off as u32);

    for (i, off) in string_offs.iter().enumerate() {
        put_u32(&mut out, string_ids_off + i * 4, *off);
    }
    // type_ids: L<class>;, Ljava/lang/Object;, [Ljava/lang/String;, V
    for (i, idx) in [0u32, 1, 4, 5].iter().enumerate() {
        put_u32(&mut out, type_ids_off + i * 4, *idx);
    }
    // proto_ids: shorty "VL" (6), return "V" (type 3), params at params_off
    put_u32(&mut out, proto_ids_off, 6);
    put_u32(&mut out, proto_ids_off + 4, 3);
    put_u32(&mut out, proto_ids_off + 8, params_off);
    // method_ids: class L<class>; (0), proto 0, name method (3)
    out[method_ids_off..method_ids_off + 2].copy_from_slice(&0u16.to_le_bytes());
    out[method_ids_off + 2..method_ids_off + 4].copy_from_slice(&0u16.to_le_bytes());
    put_u32(&mut out, method_ids_off + 4, 3);
    // class_defs: class 0, flags public|final|super, superclass 1,
    // interfaces 0, source class (2), annotations 0, class_data, static_values 0
    put_u32(&mut out, class_defs_off, 0);
    put_u32(&mut out, class_defs_off + 4, 0x31);
    put_u32(&mut out, class_defs_off + 8, 1);
    put_u32(&mut out, class_defs_off + 12, 0);
    put_u32(&mut out, class_defs_off + 16, 2);
    put_u32(&mut out, class_defs_off + 20, 0);
    put_u32(&mut out, class_defs_off + 24, class_data_off);
    put_u32(&mut out, class_defs_off + 28, 0);

    out[data_off..].copy_from_slice(&data);
    let checksum = adler32(&out[12..]);
    put_u32(&mut out, 8, checksum);
    Built {
        bytes: out,
        hello_off: string_offs[7],
        insns_off,
        class_data_off,
    }
}

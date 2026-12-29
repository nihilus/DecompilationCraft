//! Unit tests formerly in the #[cfg(test)] module of
//! `src/unpackers/lzma.rs`, rewritten against the public API
//! (`decompilation_craft::unpackers::lzma`).
//! `src/unpackers/upx.rs` had no #[cfg(test)] tests.

use decompilation_craft::unpackers::lzma::{
    LZMA1_HEADER_SIZE, LzmaError, decompress_lzma1, decompress_lzma1_stream, parse_lzma1_header,
};

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(digits.len() % 2, 0);
    digits
        .chunks_exact(2)
        .map(|pair| {
            let hex = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(hex, 16).unwrap()
        })
        .collect()
}

// xz 5.4.5: `xz --format=lzma -9` of the empty string.
// Header: props 0x5d (lc=3, lp=0, pb=2), dict 2^26, unknown size.
const EMPTY_LZMA: &str = "5d00000004ffffffffffffffff0083fffbffffc0000000";
// xz 5.4.5: `xz --format=lzma -9` of b"a".
const TINY_LZMA: &str = "5d00000004ffffffffffffffff0030c1fbffffffe0000000";
// xz 5.4.5: `xz --format=lzma -9` of
// b"The quick brown fox jumps over the lazy dog.\n".
const TEXT_LZMA: &str = "\
    5d00000004ffffffffffffffff002a1a08a2032566f14b78c5a205ff2ee6d9d2201aad34f8e21de84136fadc06\
    69bb3ce410342709ebb366e3ec97eaae23fffe8ea000";
// xz 5.4.5: `xz --format=lzma -9` of b"0123456789ABCDEF" * 640
// (10240 bytes).
const REPEAT_LZMA: &str = "\
    5d00000004ffffffffffffffff00180c42926a67bc0ed1332bfcb8cca15cdc7546c1bff6ffcf110b6db29962d7\
    24c78a4e20b528cd547da738f3543158374f180affff97fccee6242e931fffffe7dc0000";
// xz 5.4.5: `xz --format=lzma -9` of 60000 bytes: the lines
// "%05d\n" for 0..5000, repeated twice, so the second copy
// matches at distance 30000 (align-decoded position slots).
const BIGDIST_LZMA: &str = "\
    5d00000004ffffffffffffffff001868fea21034b1d9498e91d899514081e86f82198546e6906ae964a5474f126f7927\
    c9913cb4486ed4e31d6316128037108dd0c0733f2714cc3e0e4040eb6567448f28e34e4b11037bfce5bc8395a0c16e8e\
    90af9030ee0f43aa0c8cf47cf0874fa2e9ed8b60b6a51264fc610a742658d4ebe79a62dd9191cb1436a82888d02e3f82\
    0c1f0fb8ab0321916bdd80a185a8fb1b1717e2967e5ff1f198d3366905762a42f5a2e3604989f1d17851bb13527792ae\
    84c75b5f9e8f7c92469c99b68438b7bf9aed77a0e1c6c7e5de1061fdd4f52864f6c64d61fbaef836aad06bad3584943c\
    fcbabd278ab6fb86ada50e929e38590e27c231bdee28626d778a09f8917a7919974293df70ecd95a46f3262c2296ef89\
    8686c9ae2c6761489caf572bd7f93b2b7b7c00cc61c4ca07c5a2b9f39f3342f204f6e931480861e81241b50bf67027aa\
    49dfa729ada497b45667390481e92dccd532e49027b93cddeca52eab29f635b2c1d8f78cc4e5b7a565b988eea4365f44\
    8ca0a7573e4d7c1fae6c258995f254c5a4dd5d43ea407317cf614690276bff58a486988f621d416f9b1b6b4916e6e7fd\
    35a4ae44f9ae3fd55fec0a4a4c7601e3f7096b6c331b35277d4333360630522b372160ee2fde19fd0e73a916cd4daa49\
    3b23bb4103ea63d4a950837810d09ff0d7bbdc0a90b4d1474e778dbabd980e3d3be427062b309daa643f31a31b1023e0\
    74310b05e2c7c31b569cd909ab6490cad515fcf4b1f24992c8ec90d02f4e4e4b7803dbd05f54649515d35ade3e4eb41f\
    e194d8b3b6af2b5a42ab02fe7a112d8291eaf2205f827402f9aadc693cbbcac15512f356d97484b2a88ef3b92a8dc8f9\
    d3037cab4e41387896843af4c46a9fe9b4bb36b429f1b303a08f893d5e91ab4b89baa7c751b77df40c187e63305ab3e8\
    c3f34fa1469690962afc1013757daf334ad0ccaa5c1896c76d1b74b5f78181fef6a85f1c0d7ab6afd890cb44c2c1a84f\
    c3bbd2b8ebde65531b2cee194968dd4bf699f074352dc7f9d3acbd419ee966e4b1ea045ab2b669b0e0c09e91da21d839\
    1d5e6ef58f3cd7ea4342155a54c2bb1249d8d9d426700eba458fce6c003dd8e686d1ca42b0a89eb863c15e78944c9d13\
    0ef94c9d504db7dbbfb70fce9451594dd91471d515af1062e2eb89915ba1fae315a3b443c204044db6ec1afe812133f7\
    b9da9e0aafa16263e5014f537e975c93c9a6b7c6c75b938c65e950617c263c3334be51fb09d4aa78c74bc176c6afe9fd\
    f93298dfe609ef3bdde98d6db6811d3aefbaf84dc07d3462642fe3518ca0fee493fb384c8f52f03579029e4f87ccd2ec\
    43d313ad006530019f4b095aba5e19daef1dd1178c5d47a8b01dae9605e6219160e9d0346fda41d115a9a11d61c5703c\
    bc0335f54936264d0abc1c53512e981498799c076e1397b2dc9a52ff49d63cdd43a592c18a5c71f8fea0a41c2864e3fb\
    21c352fb1def8299f0cc8b0db0bf67cc68e9e421dda0901a4d299dffffd15e7ed1";
// xz 5.4.5: `xz --format=lzma --lzma1=dict=64KiB,lc=2,lp=2,pb=1`
// of the custom plaintext below repeated 4 times (388 bytes).
const CUSTOM_LZMA: &str = "\
    4100000100ffffffffffffffff00209b8025105e3f64a6ad9cee30df017aada00cb6008a38e2e6112691bb7a52de7908\
    3eb7a2a15964a6c0dd217dc45533dc3a896e930ad7f8c4e289340e5d9f26e481ac69d92e6a1dc078d2681bae5a319937\
    3c20d495175ebcfc9e4d40";

fn text_plain() -> Vec<u8> {
    b"The quick brown fox jumps over the lazy dog.\n".to_vec()
}

fn repeat_plain() -> Vec<u8> {
    b"0123456789ABCDEF".repeat(640)
}

fn bigdist_plain() -> Vec<u8> {
    let mut lines = Vec::new();
    for i in 0..5000u32 {
        lines.extend_from_slice(format!("{i:05}\n").as_bytes());
    }
    let mut plain = lines.clone();
    plain.extend_from_slice(&lines);
    plain
}

fn custom_plain() -> Vec<u8> {
    b"An LZMA1 stream with unusual literal context properties, \
      repeated repeated repeated for matches.\n"
        .repeat(4)
}

#[test]
fn parse_header_default_properties_and_unknown_size() {
    let bytes = unhex(TEXT_LZMA);
    let header = parse_lzma1_header(&bytes).unwrap();
    assert_eq!(header.props, 0x5d);
    assert_eq!((header.lc, header.lp, header.pb), (3, 0, 2));
    assert_eq!(header.dict_size, 1 << 26);
    assert_eq!(header.uncompressed_size, None);
}

#[test]
fn parse_header_known_size() {
    let mut bytes = unhex(TEXT_LZMA);
    bytes[5..13].copy_from_slice(&45u64.to_le_bytes());
    let header = parse_lzma1_header(&bytes).unwrap();
    assert_eq!(header.uncompressed_size, Some(45));
}

#[test]
fn parse_header_custom_properties() {
    let bytes = unhex(CUSTOM_LZMA);
    let header = parse_lzma1_header(&bytes).unwrap();
    assert_eq!(header.props, 0x41);
    assert_eq!((header.lc, header.lp, header.pb), (2, 2, 1));
    assert_eq!(header.dict_size, 64 * 1024);
}

#[test]
fn parse_header_truncated_and_invalid_properties() {
    assert_eq!(
        parse_lzma1_header(&[0x5d, 0x00]),
        Err(LzmaError::TruncatedInput)
    );
    let mut bytes = unhex(TEXT_LZMA);
    bytes[0] = 225;
    assert_eq!(
        parse_lzma1_header(&bytes),
        Err(LzmaError::InvalidProperties(225))
    );
}

#[test]
fn empty_stream_ends_with_marker() {
    let bytes = unhex(EMPTY_LZMA);
    assert_eq!(decompress_lzma1_stream(&bytes), Ok(Vec::new()));
    let raw = &bytes[LZMA1_HEADER_SIZE..];
    assert_eq!(decompress_lzma1(0x5d, 1 << 26, raw, None), Ok(Vec::new()));
    assert_eq!(
        decompress_lzma1(0x5d, 1 << 26, &[], Some(0)),
        Ok(Vec::new())
    );
}

#[test]
fn text_stream_raw_eos_and_known_size() {
    let bytes = unhex(TEXT_LZMA);
    let plain = text_plain();
    assert_eq!(decompress_lzma1_stream(&bytes), Ok(plain.clone()));
    let raw = &bytes[LZMA1_HEADER_SIZE..];
    assert_eq!(
        decompress_lzma1(0x5d, 1 << 26, raw, None),
        Ok(plain.clone())
    );
    assert_eq!(
        decompress_lzma1(0x5d, 1 << 26, raw, Some(plain.len())),
        Ok(plain)
    );
}

#[test]
fn tiny_stream() {
    let bytes = unhex(TINY_LZMA);
    assert_eq!(decompress_lzma1_stream(&bytes), Ok(vec![b'a']));
}

#[test]
fn repetitive_10k_stream() {
    let bytes = unhex(REPEAT_LZMA);
    assert_eq!(decompress_lzma1_stream(&bytes), Ok(repeat_plain()));
}

#[test]
fn large_distance_stream() {
    let bytes = unhex(BIGDIST_LZMA);
    assert_eq!(decompress_lzma1_stream(&bytes), Ok(bigdist_plain()));
}

#[test]
fn custom_properties_stream() {
    let bytes = unhex(CUSTOM_LZMA);
    assert_eq!(decompress_lzma1_stream(&bytes), Ok(custom_plain()));
}

#[test]
fn truncated_input_is_an_error_not_a_panic() {
    let bytes = unhex(TEXT_LZMA);
    let raw = &bytes[LZMA1_HEADER_SIZE..];
    assert_eq!(
        decompress_lzma1(0x5d, 1 << 26, &raw[..raw.len() / 2], None),
        Err(LzmaError::TruncatedInput)
    );
    assert_eq!(
        decompress_lzma1(0x5d, 1 << 26, &[], None),
        Err(LzmaError::TruncatedInput)
    );
}

#[test]
fn invalid_properties_and_size_mismatch_are_errors() {
    let bytes = unhex(TEXT_LZMA);
    let raw = &bytes[LZMA1_HEADER_SIZE..];
    assert_eq!(
        decompress_lzma1(0xff, 1 << 26, raw, None),
        Err(LzmaError::InvalidProperties(0xff))
    );
    assert_eq!(
        decompress_lzma1(0x5d, 1 << 26, raw, Some(46)),
        Err(LzmaError::SizeMismatch {
            expected: 46,
            actual: 45
        })
    );
}

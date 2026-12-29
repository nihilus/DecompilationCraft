//! Fuzz-smoke: the public `formats::load` must never panic on
//! adversarial bytes. It may return `Ok` or `Err` -- either is a pass;
//! a panic is a test failure reported with the per-iteration seed, the
//! path hint, and a full hexdump of the exact input, so the case can be
//! reproduced without this generator.
//!
//! Only the public `decompilation_craft::formats::load` is exercised
//! (no per-format loaders, no `rand` crate, no other dependencies).
//! All pseudo-randomness comes from the xorshift64* generator below,
//! seeded from fixed constants with a per-iteration seed derived as
//! `seed_for(base, i)`, so every run -- and every iteration in
//! isolation -- is deterministic.
//!
//! Hermeticity (UPX): `formats::load` first runs UPX detection, which
//! fires if the byte sequence `UPX` appears anywhere in the input, and
//! on a hit it writes temp files and shells out to `upx -d`. That is
//! host-dependent (fast/slow/absent `upx` binary) and would make this
//! smoke test non-hermetic, quite apart from wandering temp files. So
//! every buffer is scrubbed before it reaches `load`:
//! `ensure_upx_free` repeatedly regenerates (from the same
//! deterministic stream) the `U` byte of any `UPX` occurrence until
//! none remains, and `load_or_report` asserts the buffer is UPX-free.
//! Consequence: the deliberate `UPX!` magic template below is included
//! in the corpus, but its magic is always broken by the scrub (and
//! usually by the mutations) before `load` sees it, so this file
//! deliberately does not exercise the UPX shell-out path; that path
//! has its own tests (`tests/upx_detect.rs`).

use decompilation_craft::formats::load;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

// ---------------------------------------------------------------------
// Deterministic generator: xorshift64* (Marsaglia/Vigna constants).

struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    fn new(seed: u64) -> Self {
        // Zero is a fixed point of xorshift; map it to a fixed nonzero
        // state so no seed can wedge the generator.
        let state = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        assert!(bound > 0, "next_usize bound must be nonzero");
        (self.next_u64() % bound as u64) as usize
    }

    fn next_byte(&mut self) -> u8 {
        // High bits of the xorshift64* output have the best quality.
        (self.next_u64() >> 32) as u8
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.next_byte();
        }
    }

    /// Next byte guaranteed to differ from `avoid`.
    fn next_byte_ne(&mut self, avoid: u8) -> u8 {
        loop {
            let b = self.next_byte();
            if b != avoid {
                return b;
            }
        }
    }
}

/// Fixed base seeds, one per test block; the per-iteration seed mixes
/// in the iteration index so a failure's seed regenerates exactly that
/// iteration's size/bytes/path rotation.
const SEED_RANDOM_BASE: u64 = 0x51AB_2026_1223_0001;
const SEED_MUTATION_BASE: u64 = 0x51AB_2026_1223_0002;
const SEED_TRUNCATION_BASE: u64 = 0x51AB_2026_1223_0003;

fn seed_for(base: u64, iter: usize) -> u64 {
    base.wrapping_add((iter as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

// ---------------------------------------------------------------------
// UPX avoidance (see module docs): regenerate until no `UPX` remains.

fn find_upx(bytes: &[u8]) -> Option<usize> {
    bytes.windows(3).position(|w| w == b"UPX")
}

fn contains_upx(bytes: &[u8]) -> bool {
    find_upx(bytes).is_some()
}

/// Deterministically re-roll the `U` byte of every `UPX` occurrence
/// until the buffer is UPX-free. Returns how many bytes were scrubbed.
fn ensure_upx_free(bytes: &mut [u8], rng: &mut XorShift64) -> usize {
    let mut scrubbed = 0usize;
    while let Some(pos) = find_upx(bytes) {
        // Replacing `U` with a byte that is not `U` destroys this
        // occurrence for certain; a new byte can at most create a
        // fresh occurrence elsewhere (or overlapping), which the loop
        // then rescans from the start.
        bytes[pos] = rng.next_byte_ne(b'U');
        scrubbed += 1;
        assert!(scrubbed < 10_000, "UPX scrub failed to converge");
    }
    assert!(
        !contains_upx(bytes),
        "buffer still contains UPX after scrub"
    );
    scrubbed
}

// ---------------------------------------------------------------------
// Path hints: real extension strings, rotated deterministically.

const HINT_EXTENSIONS: &[Option<&str>] = &[
    Some("elf"),
    Some("exe"),
    Some("macho"),
    Some("class"),
    Some("jar"),
    Some("zip"),
    Some("idb"),
    Some("gzf"),
    Some("com"),
    Some("o"),
    Some("a"),
    None,
];

fn hint_path(ext: Option<&str>) -> PathBuf {
    match ext {
        Some(e) => PathBuf::from(format!("fuzz_input.{e}")),
        None => PathBuf::from("fuzz_input"),
    }
}

fn rotating_hint(iter: usize) -> PathBuf {
    hint_path(HINT_EXTENSIONS[iter % HINT_EXTENSIONS.len()])
}

// ---------------------------------------------------------------------
// Hexdump, used only in the panic report so the failing input can be
// replayed byte-for-byte without the generator.

fn hexdump(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "(empty buffer)\n".to_string();
    }
    let mut out = String::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("{:08x}  ", row * 16));
        for b in chunk {
            out.push_str(&format!("{b:02x} "));
        }
        for _ in chunk.len()..16 {
            out.push_str("   ");
        }
        out.push_str(" |");
        for &b in chunk {
            out.push(if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            });
        }
        out.push_str("|\n");
    }
    out
}

// ---------------------------------------------------------------------
// One load call that must not panic. Returns true on Ok, false on Err;
// a panic becomes a test failure carrying seed + hexdump.

fn load_or_report(bytes: &[u8], path: &PathBuf, seed: u64, context: &str) -> bool {
    assert!(
        !contains_upx(bytes),
        "hermetic guard: buffer fed to load contains UPX (context={context})"
    );
    let result = catch_unwind(AssertUnwindSafe(|| load(bytes, Some(path.clone()))));
    match result {
        Ok(Ok(_db)) => true,
        Ok(Err(_e)) => false,
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "<non-string panic payload>".to_string()
            };
            panic!(
                "fuzz_smoke: loader panicked: context={context} \
                 seed={seed:#018x} path={} len={}\n\
                 panic payload: {msg}\n\
                 input hexdump:\n{}",
                path.display(),
                bytes.len(),
                hexdump(bytes),
            );
        }
    }
}

// ---------------------------------------------------------------------
// (1) Pure random buffers, sizes 0..=4096, rotating path hints.

#[test]
fn pure_random_buffers_never_panic() {
    const ITERS: usize = 1_000;
    let mut ok = 0usize;
    let mut err = 0usize;
    let mut total_bytes = 0usize;
    let mut upx_scrubbed = 0usize;

    for i in 0..ITERS {
        let seed = seed_for(SEED_RANDOM_BASE, i);
        let mut rng = XorShift64::new(seed);
        let size = rng.next_usize(4097); // 0..=4096
        let mut buf = vec![0u8; size];
        rng.fill(&mut buf);
        upx_scrubbed += ensure_upx_free(&mut buf, &mut rng);

        let path = rotating_hint(i);
        let context = format!("random iter={i} size={size}");
        if load_or_report(&buf, &path, seed, &context) {
            ok += 1;
        } else {
            err += 1;
        }
        total_bytes += size;
    }

    eprintln!(
        "fuzz_smoke random: iters={ITERS} ok={ok} err={err} \
         total_bytes={total_bytes} upx_scrubbed={upx_scrubbed}"
    );
    assert_eq!(ok + err, ITERS);
}

// ---------------------------------------------------------------------
// (2) Magic templates. Each starts with a minimal recognizable header
// for its loader (the exact fields the loader's `detect` keys on),
// zero-padded where the format has a fixed-size header. Mutation
// positions are drawn uniformly over the whole buffer (magic included),
// so some iterations keep a recognizable magic and reach the real
// parser, while others degrade to a near-miss magic and fall through
// to another loader or the raw fallback -- both are in scope here.

struct MagicTemplate {
    name: &'static str,
    hint: Option<&'static str>,
    bytes: Vec<u8>,
}

fn elf64_template() -> Vec<u8> {
    let mut b = vec![0u8; 64]; // Elf64_Ehdr is 64 bytes
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // ELFDATA2LSB
    b[6] = 1; // EV_CURRENT
    b[16..18].copy_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
    b[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // e_machine = EM_X86_64
    b[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    b[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // e_entry
    b[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    b
}

fn pe_template() -> Vec<u8> {
    // DOS header (e_lfanew at 0x3c -> 0x80), then "PE\0\0" + COFF header.
    let mut b = vec![0u8; 0x80 + 24];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // Machine = AMD64
    b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    b
}

fn macho64_le_template() -> Vec<u8> {
    let mut b = vec![0u8; 32]; // mach_header_64
    b[0..4].copy_from_slice(b"\xcf\xfa\xed\xfe"); // MH_MAGIC_64, little-endian host
    b[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // CPU_TYPE_X86_64
    b[8..12].copy_from_slice(&3u32.to_le_bytes()); // CPU_SUBTYPE_X86_64_ALL
    b[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    b
}

fn macho64_be_template() -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(b"\xfe\xed\xfa\xcf"); // MH_MAGIC_64, big-endian host
    b[4..8].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    b[8..12].copy_from_slice(&3u32.to_be_bytes());
    b[12..16].copy_from_slice(&2u32.to_be_bytes());
    b
}

fn java_class_template() -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(b"\xca\xfe\xba\xbe"); // CAFEBABE
    b[6..8].copy_from_slice(&52u16.to_be_bytes()); // major_version (Java 8)
    b[8..10].copy_from_slice(&0u16.to_be_bytes()); // constant_pool_count = 0
    b
}

fn zip_template() -> Vec<u8> {
    let mut b = vec![0u8; 30]; // local file header
    b[0..4].copy_from_slice(b"PK\x03\x04");
    b[4..6].copy_from_slice(&20u16.to_le_bytes()); // version needed
    b[8..10].copy_from_slice(&0u16.to_le_bytes()); // method = stored
    b
}

fn upx_template() -> Vec<u8> {
    // NOTE: scrubbed UPX-free before every load (see module docs); the
    // retained form after scrubbing is a near-miss of this template.
    let mut b = b"UPX!3.96".to_vec();
    b.resize(16, 0);
    b
}

fn ida_template() -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[0..4].copy_from_slice(b"IDA0");
    b
}

fn gzf_template() -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(b"GZF\x03"); // "GZF" + version byte
    b
}

fn ar_template() -> Vec<u8> {
    let mut b = vec![0u8; 68]; // magic + one 60-byte member header
    b[0..8].copy_from_slice(b"!<arch>\n");
    b
}

fn coff_template() -> Vec<u8> {
    let mut b = vec![0u8; 20]; // COFF file header
    b[0..2].copy_from_slice(&0x8664u16.to_le_bytes()); // Machine = AMD64
    b
}

fn magic_templates() -> Vec<MagicTemplate> {
    vec![
        MagicTemplate {
            name: "elf64",
            hint: Some("elf"),
            bytes: elf64_template(),
        },
        MagicTemplate {
            name: "pe",
            hint: Some("exe"),
            bytes: pe_template(),
        },
        MagicTemplate {
            name: "macho64-le",
            hint: Some("macho"),
            bytes: macho64_le_template(),
        },
        MagicTemplate {
            name: "macho64-be",
            hint: Some("macho"),
            bytes: macho64_be_template(),
        },
        MagicTemplate {
            name: "java-class",
            hint: Some("class"),
            bytes: java_class_template(),
        },
        MagicTemplate {
            name: "zip",
            hint: Some("jar"),
            bytes: zip_template(),
        },
        MagicTemplate {
            name: "upx",
            hint: Some("exe"),
            bytes: upx_template(),
        },
        MagicTemplate {
            name: "ida0",
            hint: Some("idb"),
            bytes: ida_template(),
        },
        MagicTemplate {
            name: "gzf",
            hint: Some("gzf"),
            bytes: gzf_template(),
        },
        MagicTemplate {
            name: "ar",
            hint: Some("a"),
            bytes: ar_template(),
        },
        MagicTemplate {
            name: "coff",
            hint: Some("o"),
            bytes: coff_template(),
        },
    ]
}

#[test]
fn magic_mutations_never_panic() {
    const ITERS: usize = 2_000;
    const MAX_TAIL: usize = 192;
    let templates = magic_templates();
    let mut ok = 0usize;
    let mut err = 0usize;
    let mut total_bytes = 0usize;
    let mut upx_scrubbed = 0usize;
    let mut per_template = vec![0usize; templates.len()];

    for i in 0..ITERS {
        let seed = seed_for(SEED_MUTATION_BASE, i);
        let mut rng = XorShift64::new(seed);
        let t_idx = i % templates.len();
        let template = &templates[t_idx];

        // Magic template + random tail, then 1..=64 distinct mutated
        // positions drawn uniformly over the whole buffer.
        let mut buf = template.bytes.clone();
        let tail_len = rng.next_usize(MAX_TAIL + 1); // 0..=192
        let mut tail = vec![0u8; tail_len];
        rng.fill(&mut tail);
        buf.extend_from_slice(&tail);

        let want_mutations = (1 + rng.next_usize(64)).min(buf.len());
        let mut positions: Vec<usize> = Vec::new();
        while positions.len() < want_mutations {
            let pos = rng.next_usize(buf.len());
            if !positions.contains(&pos) {
                positions.push(pos);
            }
        }
        for &pos in &positions {
            buf[pos] = rng.next_byte();
        }
        upx_scrubbed += ensure_upx_free(&mut buf, &mut rng);

        let path = rotating_hint(i);
        let context = format!(
            "mutation iter={i} template={} tail_len={tail_len} mutations={want_mutations}",
            template.name
        );
        if load_or_report(&buf, &path, seed, &context) {
            ok += 1;
        } else {
            err += 1;
        }
        per_template[t_idx] += 1;
        total_bytes += buf.len();
    }

    let per_template_str = templates
        .iter()
        .zip(&per_template)
        .map(|(t, n)| format!("{}={n}", t.name))
        .collect::<Vec<_>>()
        .join(" ");
    eprintln!(
        "fuzz_smoke mutations: iters={ITERS} ok={ok} err={err} \
         total_bytes={total_bytes} upx_scrubbed={upx_scrubbed} \
         per_template[{per_template_str}]"
    );
    assert_eq!(ok + err, ITERS);
}

// ---------------------------------------------------------------------
// (3) Truncated prefixes of every magic template at every length
// 0..=64, each with its own format's path hint. Templates shorter
// than 65 bytes are zero-padded to 64 first so every length exists.

#[test]
fn truncated_magic_prefixes_never_panic() {
    const MAX_LEN: usize = 64;
    let templates = magic_templates();
    let mut ok = 0usize;
    let mut err = 0usize;
    let mut calls = 0usize;
    let mut upx_scrubbed = 0usize;

    for (t_idx, template) in templates.iter().enumerate() {
        let mut padded = template.bytes.clone();
        if padded.len() < MAX_LEN {
            padded.resize(MAX_LEN, 0);
        }
        let path = hint_path(template.hint);
        for len in 0..=MAX_LEN {
            let seed = seed_for(SEED_TRUNCATION_BASE, t_idx * (MAX_LEN + 1) + len);
            let mut rng = XorShift64::new(seed);
            let mut buf = padded[..len].to_vec();
            upx_scrubbed += ensure_upx_free(&mut buf, &mut rng);

            let context = format!("truncation template={} len={len}", template.name);
            if load_or_report(&buf, &path, seed, &context) {
                ok += 1;
            } else {
                err += 1;
            }
            calls += 1;
        }
    }

    eprintln!(
        "fuzz_smoke truncations: calls={calls} ok={ok} err={err} \
         upx_scrubbed={upx_scrubbed} templates={}",
        templates.len()
    );
    assert_eq!(calls, templates.len() * (MAX_LEN + 1));
    assert_eq!(ok + err, calls);
}

// ---------------------------------------------------------------------
// Generator/scrub sanity (no loader calls): the scaffolding itself is
// deterministic and the UPX guard really holds, including on the one
// template that starts out containing `UPX`.

#[test]
fn generator_deterministic_and_upx_scrub_works() {
    let mut a = XorShift64::new(0x1234_5678_9ABC_DEF0);
    let mut b = XorShift64::new(0x1234_5678_9ABC_DEF0);
    let mut buf_a = vec![0u8; 512];
    let mut buf_b = vec![0u8; 512];
    a.fill(&mut buf_a);
    b.fill(&mut buf_b);
    assert_eq!(buf_a, buf_b, "same seed must give the same stream");

    // Seed 0 must not wedge.
    let mut z1 = XorShift64::new(0);
    let mut z2 = XorShift64::new(0);
    assert_eq!(z1.next_u64(), z2.next_u64());

    let mut buf = b"xxUPXUPXyyUPXzz".to_vec();
    let mut rng = XorShift64::new(SEED_RANDOM_BASE);
    let scrubbed = ensure_upx_free(&mut buf, &mut rng);
    assert!(
        scrubbed >= 3,
        "expected at least 3 UPX occurrences scrubbed"
    );
    assert!(!contains_upx(&buf));
    assert_eq!(buf.len(), b"xxUPXUPXyyUPXzz".len(), "scrub must not resize");

    // Every non-UPX template is UPX-free as built; the UPX template is
    // the sole exception and is scrubbed before use.
    for t in magic_templates() {
        if t.name == "upx" {
            assert!(contains_upx(&t.bytes), "upx fixture must contain UPX!");
        } else {
            assert!(!contains_upx(&t.bytes), "{} fixture contains UPX", t.name);
        }
        assert!(!t.bytes.is_empty(), "{} fixture is empty", t.name);
    }

    assert!(hexdump(&[]).contains("empty"));
    assert!(hexdump(&[0x7f, b'E']).contains("7f 45"));
}

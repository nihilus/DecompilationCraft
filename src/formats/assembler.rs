//! Evidence-driven assembler identification shared by the ELF, PE and COFF
//! loaders and the `finalize` fallback. Rows are specificity-ordered:
//! explicit named banners, then assembler-specific sections / Rich product
//! ids, then compiler correlation, which is always labelled `(inferred)`.
//! A bare compiler name never justifies an unqualified assembler claim.

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Context {
    /// Banner strings: ELF `.comment`/`.note`/`.interp`, PE/COFF printable
    /// runs, or a DWARF `DW_AT_producer`.
    Banner,
    /// A section name from the object's section table.
    Section,
    /// A decoded Rich header `compid >> 16` product id, matched in lowercase
    /// four-digit hex.
    RichProduct,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Guard {
    None,
    /// Short assembler acronym: whole word, no path-like characters, and
    /// banner-like context (version, "assembler", copyright, or a short
    /// standalone token). Keeps file paths and prose from matching.
    BannerName,
    /// Clang's `-integrated-as`, never the negation `-fno-integrated-as`.
    IntegratedAs,
    /// Standalone `LLVM` on a `clang version` line that is not a source URL
    /// (clang version strings commonly cite github.com/llvm/llvm-project).
    LlvmWithClang,
    /// SGI/MIPS `.comment` `toolname:vendor:revision:object` form
    /// (ELF-64 Object File Format 2.5, §2.13), only on a MIPS ISA.
    MipsComment,
    /// `plan9` only as a standalone banner or in explicit assembly context:
    /// the digit in the name itself must not satisfy the banner check.
    Plan9Asm,
    /// MASM's `.sxdata` section, only with MSVC linker/compiler evidence.
    SxdataMsvc,
    /// GNU AS's `.note.GNU-stack`, only with a GCC-like compiler (clang
    /// emits the same note from its integrated assembler).
    GnuStackGcc,
}

/// One specificity-ordered signature row: `(pattern, label, context, guard)`.
pub struct Signature {
    pub pattern: &'static str,
    pub label: &'static str,
    pub context: Context,
    pub exact_word: bool,
    pub guard: Guard,
}

/// Explicit evidence rows, in priority order. First match wins.
///
/// Sources for the less common rows:
/// * Rich `0x0103` = Masm1400 and `0x00f1` = prodidMasm1210: System
///   Informer `exprodid.h` / richprint `comp_id.txt`, Webster et al.,
///   "Finding the Needle" (2017).
/// * `.comment` `as:mips` / `as::`: MIPS/SGI "ELF-64 Object File Format",
///   Draft 2.5, §2.13 ("toolname:vendor:revision:object").
/// * MIPSPro `as`: IRIX 6.5.3f `as(1)` ("as - SGI MIPSpro Assembler") and
///   "MIPSpro Assembly Language Programmer's Guide" (007-2418-006).
/// * `.sxdata`: Microsoft COFF SEH handler table emitted by MASM.
static ASSEMBLER_SIGNATURES: &[Signature] = &[
    // Explicit "external GNU assembler" flag first: it contains
    // `-integrated-as` as a substring and negates LLVM's integrated assembler.
    Signature {
        pattern: "-fno-integrated-as",
        label: "GNU AS",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    // Named assembler banners (most specific first).
    Signature {
        pattern: "gnu assembler",
        label: "GNU AS",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "gnu as",
        label: "GNU AS",
        context: Context::Banner,
        exact_word: true,
        guard: Guard::None,
    },
    Signature {
        pattern: "GAS",
        label: "GNU AS",
        context: Context::Banner,
        exact_word: true,
        guard: Guard::BannerName,
    },
    Signature {
        pattern: "microsoft (r) macro assembler",
        label: "MASM",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "microsoft (r) masm",
        label: "MASM",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "masm version",
        label: "MASM",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "masm32",
        label: "MASM",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "ml64 /c",
        label: "MASM",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "ml /c",
        label: "MASM",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "MASM",
        label: "MASM",
        context: Context::Banner,
        exact_word: true,
        guard: Guard::BannerName,
    },
    Signature {
        pattern: "turbo assembler",
        label: "TASM",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "borland tasm",
        label: "TASM",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "tasm version",
        label: "TASM",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "TASM",
        label: "TASM",
        context: Context::Banner,
        exact_word: true,
        guard: Guard::BannerName,
    },
    Signature {
        pattern: "netwide assembler",
        label: "NASM",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "NASM",
        label: "NASM",
        context: Context::Banner,
        exact_word: true,
        guard: Guard::BannerName,
    },
    Signature {
        pattern: "flat assembler",
        label: "FASM",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "FASM",
        label: "FASM",
        context: Context::Banner,
        exact_word: true,
        guard: Guard::BannerName,
    },
    Signature {
        pattern: "mipspro assembly language compiler",
        label: "MIPSPro as",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "sgi mipspro assembler",
        label: "MIPSPro as",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "mipspro assembler",
        label: "MIPSPro as",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "as: mips",
        label: "MIPSPro as",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "as:mips",
        label: "MIPSPro as",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::MipsComment,
    },
    Signature {
        pattern: "as::",
        label: "MIPSPro as",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::MipsComment,
    },
    Signature {
        pattern: "arm assembler",
        label: "ARMASM",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "armasm",
        label: "ARMASM",
        context: Context::Banner,
        exact_word: true,
        guard: Guard::BannerName,
    },
    Signature {
        pattern: "go assembler",
        label: "Go asm",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "go asm",
        label: "Go asm",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "plan 9 assembler",
        label: "Go asm",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "plan9",
        label: "Go asm",
        context: Context::Banner,
        exact_word: true,
        guard: Guard::Plan9Asm,
    },
    // LLVM integrated assembler: clang's default, stated explicitly by
    // `-integrated-as`, `clang -cc1as`, `llvm-mc` or an LLVM banner.
    Signature {
        pattern: "-integrated-as",
        label: "LLVM / Clang 'as'",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::IntegratedAs,
    },
    Signature {
        pattern: "clang -cc1as",
        label: "LLVM / Clang 'as'",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "llvm-mc",
        label: "LLVM / Clang 'as'",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "llvm integrated assembler",
        label: "LLVM / Clang 'as'",
        context: Context::Banner,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "LLVM",
        label: "LLVM / Clang 'as'",
        context: Context::Banner,
        exact_word: true,
        guard: Guard::LlvmWithClang,
    },
    // Assembler-specific sections and Rich product ids.
    Signature {
        pattern: ".sxdata",
        label: "MASM",
        context: Context::Section,
        exact_word: false,
        guard: Guard::SxdataMsvc,
    },
    Signature {
        pattern: "0103",
        label: "MASM",
        context: Context::RichProduct,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: "00f1",
        label: "MASM",
        context: Context::RichProduct,
        exact_word: false,
        guard: Guard::None,
    },
    Signature {
        pattern: ".note.gnu-stack",
        label: "GNU AS (inferred)",
        context: Context::Section,
        exact_word: false,
        guard: Guard::GnuStackGcc,
    },
];

/// Compiler-correlated fallback; every label is `(inferred)`.
static COMPILER_INFERENCE: &[(&str, &str)] = &[
    ("gcc", "GNU AS (inferred)"),
    ("mingw", "GNU AS (inferred)"),
    ("gnu c", "GNU AS (inferred)"),
    ("armclang", "LLVM / Clang 'as' (inferred)"),
    ("clang", "LLVM / Clang 'as' (inferred)"),
    ("rustc", "LLVM / Clang 'as' (inferred)"),
    ("msvc", "MASM (inferred)"),
    ("microsoft visual", "MASM (inferred)"),
    ("microsoft (r) c/c++", "MASM (inferred)"),
];

pub struct AssemblerEvidence<'a> {
    pub banners: &'a [String],
    pub sections: &'a [String],
    pub rich_products: &'a [u16],
    pub compiler: Option<&'a str>,
    pub isa: &'a str,
    pub msvc_link: bool,
}

/// Shared specificity-ordered pass over banner strings, section names and
/// Rich product ids, with compiler correlation as the final `(inferred)` tier.
pub fn identify_assembler(ev: &AssemblerEvidence<'_>) -> Option<String> {
    for sig in ASSEMBLER_SIGNATURES {
        match sig.context {
            Context::Banner => {
                for line in ev.banners {
                    if banner_hit(line, sig, ev) {
                        return Some(sig.label.to_string());
                    }
                }
            }
            Context::Section => {
                for name in ev.sections {
                    if section_hit(name, sig, ev) {
                        return Some(sig.label.to_string());
                    }
                }
            }
            Context::RichProduct => {
                for &product in ev.rich_products {
                    if format!("{product:04x}") == sig.pattern {
                        return Some(sig.label.to_string());
                    }
                }
            }
        }
    }
    let compiler = ev.compiler?.to_lowercase();
    for (needle, label) in COMPILER_INFERENCE {
        if compiler.contains(needle) {
            return Some((*label).to_string());
        }
    }
    None
}

/// Explicit assembler banner evidence from a single string such as
/// `DW_AT_producer`: no compiler inference, so an explicit loader-set
/// assembler is never downgraded by a generic producer.
pub fn assembler_from_producer(producer: &str) -> Option<String> {
    let banners = [producer.to_string()];
    identify_assembler(&AssemblerEvidence {
        banners: &banners,
        sections: &[],
        rich_products: &[],
        compiler: None,
        isa: "",
        msvc_link: false,
    })
}

fn banner_hit(line: &str, sig: &Signature, ev: &AssemblerEvidence<'_>) -> bool {
    let lower = line.to_lowercase();
    let needle = sig.pattern.to_lowercase();
    let mut from = 0usize;
    while let Some(rel) = lower[from..].find(&needle) {
        let at = from + rel;
        let end = at + needle.len();
        let before = lower[..at].chars().next_back();
        let after = lower[end..].chars().next();
        let word_ok = !sig.exact_word
            || (!before.is_some_and(|c| c.is_ascii_alphanumeric())
                && !after.is_some_and(|c| c.is_ascii_alphanumeric()));
        if word_ok && guard_ok(&lower, sig, line, at, ev) {
            return true;
        }
        from = at + 1;
    }
    false
}

fn section_hit(name: &str, sig: &Signature, ev: &AssemblerEvidence<'_>) -> bool {
    let lower = name.to_lowercase();
    if !lower.contains(sig.pattern) {
        return false;
    }
    let compiler = ev.compiler.unwrap_or("").to_lowercase();
    let gnu_compiler = ["gcc", "mingw", "gnu c"]
        .iter()
        .any(|n| compiler.contains(n));
    match sig.guard {
        Guard::SxdataMsvc => ev.msvc_link,
        Guard::GnuStackGcc => gnu_compiler,
        _ => true,
    }
}

fn guard_ok(
    lower: &str,
    sig: &Signature,
    raw: &str,
    at: usize,
    ev: &AssemblerEvidence<'_>,
) -> bool {
    match sig.guard {
        Guard::None => true,
        Guard::BannerName => {
            // Reject paths, filenames and URLs; `-masm=att` is excluded
            // both by the preceding '-' and by the banner-context check.
            if at > 0 && raw.as_bytes()[at - 1] == b'-' {
                return false;
            }
            if path_like(lower) {
                return false;
            }
            banner_context(lower)
        }
        Guard::IntegratedAs => {
            // `-fno-integrated-as` contains `-integrated-as`; only the
            // negation immediately before the match disqualifies it.
            !lower[..at].ends_with("fno")
        }
        Guard::LlvmWithClang => {
            lower.contains("clang version")
                && !path_like(lower)
                && !lower.contains("llvm-project")
                && !lower.contains("llvm.org")
        }
        Guard::MipsComment => {
            // `toolname:vendor:revision:object` from SGI/MIPS ELF `.comment`.
            ev.isa.starts_with("mips")
                && lower
                    .split(':')
                    .nth(2)
                    .is_some_and(|rev| rev.trim_start().starts_with(|c: char| c.is_ascii_digit()))
        }
        Guard::Plan9Asm => {
            !path_like(lower)
                && (lower.split_whitespace().count() == 1
                    || lower.contains(" asm")
                    || lower.contains("assembl"))
        }
        Guard::SxdataMsvc | Guard::GnuStackGcc => true,
    }
}

fn path_like(lower: &str) -> bool {
    lower.contains('/')
        || lower.contains('\\')
        || lower.contains("://")
        || [
            ".exe", ".dll", ".obj", ".inc", ".asm", ".lib", ".cfg", ":\\",
        ]
        .iter()
        .any(|ext| lower.contains(ext))
}

fn banner_context(lower: &str) -> bool {
    lower.contains("version")
        || lower.contains("assembl")
        || lower.contains("copyright")
        || lower.contains("(c)")
        || lower.contains("-f ")
        || lower.contains("/c")
        || lower.contains(" asm")
        || lower.chars().any(|c| c.is_ascii_digit())
        || lower.split_whitespace().count() <= 2
}

fn ada_stripped(name: &str) -> &str {
    // Some targets prepend one underscore to every symbol.
    match name.strip_prefix('_') {
        Some(rest) if rest.contains("__") => rest,
        _ => name,
    }
}

fn ada_capitalize_segment(segment: &str) -> String {
    segment
        .split('_')
        .map(|word| {
            if matches!(word, "io" | "os" | "xml") {
                // GNAT lowercases everything, losing acronym casing.
                word.to_ascii_uppercase()
            } else {
                let mut chars = word.chars();
                match chars.next() {
                    None => String::new(),
                    Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                }
            }
        })
        .collect::<Vec<_>>()
        .join("_")
}

/// Ada (GNAT): `ada__text_io__put__2` -> `Ada.Text_IO.Put`.
///
/// Approximations, because the GNAT encoding is lossy:
/// - segments split on `__`; empty segments are ignored and a single
///   leading `_` (ELF/Mach-O prefix) is stripped when the rest contains
///   `__`;
/// - each `_`-separated word is capitalized with the rest kept as-is,
///   except known acronyms, which are uppercased (`io` -> `IO`,
///   `os` -> `OS`, `xml` -> `XML`);
/// - trailing all-digit segments (`__2`, `__0`) are dropped: they encode
///   overload/identity, not a name segment;
/// - only all-lowercase/digit/`_` names with at least two remaining
///   segments convert; anything else returns `None`.
pub fn ada(name: &str) -> Option<String> {
    let s = ada_stripped(name);
    if !s.contains("__") {
        return None;
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return None;
    }
    let mut parts: Vec<&str> = s.split("__").filter(|p| !p.is_empty()).collect();
    while parts.len() > 1
        && parts.last().map(|p| p.chars().all(|c| c.is_ascii_digit())) == Some(true)
    {
        parts.pop();
    }
    if parts.len() < 2 {
        return None;
    }
    Some(
        parts
            .iter()
            .map(|p| ada_capitalize_segment(p))
            .collect::<Vec<_>>()
            .join("."),
    )
}

pub(super) fn looks_ada(name: &str) -> bool {
    // Guard for demangle(): a C symbol such as `__libc_start_main`
    // (one `__`) must stay unchanged, so require either a known Ada
    // package prefix or at least two `__` separators in a name made
    // only of lowercase letters, digits and underscores.
    let s = ada_stripped(name);
    const PREFIXES: &[&str] = &[
        "ada__",
        "system__",
        "interfaces__",
        "gnat__",
        "implementation__",
    ];
    if PREFIXES.iter().any(|p| s.starts_with(p)) {
        return true;
    }
    s.matches("__").count() >= 2
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

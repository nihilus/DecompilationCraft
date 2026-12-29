fn swift_strip_prefix(mangled: &str) -> Option<&str> {
    mangled
        .strip_prefix("_$s")
        .or_else(|| mangled.strip_prefix("$s"))
}

fn swift_ident(s: &str, pos: &mut usize) -> Option<String> {
    let b = s.as_bytes();
    let first = *b.get(*pos)?;
    if !first.is_ascii_digit() || first == b'0' {
        return None;
    }
    let mut len: usize = 0;
    while let Some(&c) = b.get(*pos) {
        if !c.is_ascii_digit() {
            break;
        }
        len = len.checked_mul(10)?.checked_add((c - b'0') as usize)?;
        *pos += 1;
    }
    if len == 0 || len > 1024 {
        return None;
    }
    let end = (*pos).checked_add(len)?;
    let ident = b.get(*pos..end)?;
    let head = *ident.first()?;
    if !(head.is_ascii_alphabetic() || head == b'_')
        || !ident
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'$')
    {
        return None;
    }
    let text = std::str::from_utf8(ident).ok()?.to_string();
    *pos = end;
    Some(text)
}

fn swift_function_tail(tail: &[u8]) -> bool {
    let body = if let Some(rest) = tail.strip_suffix(b"FZ") {
        rest
    } else if let Some(rest) = tail.strip_suffix(b"F") {
        rest
    } else {
        return false;
    };
    !body.is_empty()
        && body.len() <= 2048
        && body.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

/// Module identifier, zero or more nominal type suffixes (`C`/`V`/`O`/`P`),
/// then optionally a member with a plain function tail ending in `F`.
/// Returns the path components and whether the last one was a member.
fn swift_context_path(s: &str, pos: &mut usize) -> Option<(Vec<String>, bool)> {
    let module = swift_ident(s, pos)?;
    let mut parts = vec![module];
    loop {
        if *pos >= s.len() {
            if parts.len() < 2 {
                return None;
            }
            return Some((parts, false));
        }
        let ident = swift_ident(s, pos)?;
        match s.as_bytes().get(*pos).copied() {
            Some(b'C') | Some(b'V') | Some(b'O') | Some(b'P') => {
                *pos += 1;
                if parts.len() >= 16 {
                    return None;
                }
                parts.push(ident);
            }
            Some(_) => {
                if parts.len() >= 16 {
                    return None;
                }
                parts.push(ident);
                if !swift_function_tail(&s.as_bytes()[*pos..]) {
                    return None;
                }
                *pos = s.len();
                return Some((parts, true));
            }
            None => return None,
        }
    }
}

fn swift_known_type(mangled: &str) -> Option<&'static str> {
    Some(match mangled {
        "Si" => "Int",
        "SS" => "String",
        "Sb" => "Bool",
        "Sf" => "Float",
        "Sd" => "Double",
        "Su" => "UInt",
        "SJ" => "Character",
        "SO" => "ObjectIdentifier",
        "SP" => "UnsafePointer",
        "Sp" => "UnsafeMutablePointer",
        "SV" => "UnsafeRawPointer",
        "Sv" => "UnsafeMutableRawPointer",
        _ => return None,
    })
}

/// Swift stable-mangling subset: `$s` / `_$s` followed by ASCII
/// length-prefixed identifiers forming a module, nominal type path and
/// optionally a function member with a plain tail ending in `F`.
/// Substitutions, generic signatures, labels/types, Punycode and old
/// `_T` manglings are not handled and return `None`.
pub fn swift(mangled: &str) -> Option<String> {
    let s = swift_strip_prefix(mangled)?;
    if s.is_empty() || s.len() > 8192 {
        return None;
    }
    let mut pos = 0usize;
    let (parts, _) = swift_context_path(s, &mut pos)?;
    (pos == s.len()).then(|| parts.join("."))
}

/// Minimal Swift type-name decoding for reflection field records:
/// known standard-library scalar/pointer types and plain nominal type
/// paths. Generic, sugared and function types return `None`.
pub fn swift_type_name(mangled: &str) -> Option<String> {
    if let Some(name) = swift_known_type(mangled) {
        return Some(name.to_string());
    }
    let s = swift_strip_prefix(mangled).unwrap_or(mangled);
    if s.is_empty() || s.len() > 2048 {
        return None;
    }
    let mut pos = 0usize;
    let (parts, is_member) = swift_context_path(s, &mut pos)?;
    (!is_member && pos == s.len()).then(|| parts.join("."))
}

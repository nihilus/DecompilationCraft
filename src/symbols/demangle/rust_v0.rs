/// Rust v0: `_R...` (basic). Handles common nested paths:
/// `Nv` (value), `Nt` (type), `C` (crate), `Ms` (trait impl method) and
/// length-prefixed identifiers; disambiguators (`s<base62>_`) are skipped.
/// Generic arguments are rendered when they parse; lifetimes render as
/// `'_` in argument position and are dropped on references (their
/// numbers are binder indices, not byte positions). Backreferences
/// (`B<base62>_`, a byte offset into the string after `_R`) are resolved
/// by reparsing the entity that started at that offset.
pub fn rust_v0(mangled: &str) -> Option<String> {
    let s = mangled.strip_prefix("_R")?;
    let (name, _rest) = rust_v0_type_or_path(s, s, 0)?;
    Some(name)
}

fn rust_v0_ident(s: &str) -> Option<(String, &str)> {
    // Optional unicode escape `u..._` not handled; plain length-prefixed.
    if s.starts_with('u') {
        return None;
    }
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let n: usize = digits.parse().ok()?;
    let rest = &s[digits.len()..];
    let name: String = rest.chars().take(n).collect();
    if name.chars().count() != n {
        // byte/char mismatch; fall back to byte slice when ascii
        if rest.len() < n {
            return None;
        }
        let name = rest[..n].to_string();
        return Some((name, &rest[n..]));
    }
    let byte_len = name.len();
    Some((name, &rest[byte_len..]))
}

fn rust_v0_disambiguator(s: &str) -> &str {
    // `s<base62 chars>_`
    if let Some(rest) = s.strip_prefix('s') {
        let mut i = 0;
        for c in rest.chars() {
            if c == '_' {
                return &rest[i + c.len_utf8()..];
            }
            if !c.is_ascii_alphanumeric() {
                break;
            }
            i += c.len_utf8();
        }
    }
    s
}

/// Cap on nested backreference reparses, for corrupt symbols.
const RUST_V0_MAX_BACKREF_DEPTH: u32 = 64;

/// `<base-62-number>`: a bare `_` is 0; otherwise the value is one more
/// than the digit string (`0-9`, `a-z`, `A-Z`) read as a base-62 number,
/// so `0_` is 1, `Z_` is 62 and `10_` is 63.
fn rust_v0_base62(s: &str) -> Option<(u64, &str)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut value: u64 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'_' {
            let value = if i == 0 { 0 } else { value.checked_add(1)? };
            return Some((value, &s[i + 1..]));
        }
        let digit = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'z' => u64::from(b - b'a') + 10,
            b'A'..=b'Z' => u64::from(b - b'A') + 36,
            _ => return None,
        };
        value = value.checked_mul(62)?.checked_add(digit)?;
        i += 1;
    }
    None
}

/// Parse `B<base-62-number>` at the head of `s` (a suffix of `whole`,
/// the mangled string after `_R`): returns the byte offset the backref
/// points at and the rest after the terminating `_`. A valid target
/// starts strictly before the backref itself.
fn rust_v0_backref<'a>(s: &'a str, whole: &'a str) -> Option<(usize, &'a str)> {
    let at = whole.len().checked_sub(s.len())?;
    if whole.get(at..) != Some(s) {
        return None;
    }
    let (value, rest) = rust_v0_base62(s.strip_prefix('B')?)?;
    let target = usize::try_from(value).ok()?;
    if target >= at || !whole.is_char_boundary(target) {
        return None;
    }
    Some((target, rest))
}

/// Consume and drop a lifetime `L<base-62-number>`. The number is a
/// de Bruijn index into enclosing binders, not a byte offset.
fn rust_v0_skip_lifetime(s: &str) -> Option<&str> {
    Some(rust_v0_base62(s.strip_prefix('L')?)?.1)
}

/// Consume and drop a binder `G<base-62-number>`.
fn rust_v0_skip_binder(s: &str) -> Option<&str> {
    Some(rust_v0_base62(s.strip_prefix('G')?)?.1)
}

/// A const: `p` (placeholder), a backref to an earlier const, or a type
/// followed by hex const data terminated by `_`.
fn rust_v0_const<'a>(s: &'a str, whole: &'a str, depth: u32) -> Option<(String, &'a str)> {
    if let Some(rest) = s.strip_prefix('p') {
        return Some(("_".to_string(), rest));
    }
    if s.starts_with('B') && depth < RUST_V0_MAX_BACKREF_DEPTH {
        // A backref to a whole earlier const; if the target is only a
        // type, fall through and read this const's data after the type.
        if let Some((target, rest)) = rust_v0_backref(s, whole) {
            if let Some((rendered, _)) = rust_v0_const(&whole[target..], whole, depth + 1) {
                return Some((rendered, rest));
            }
        }
    }
    let (ty, rest) = rust_v0_type_or_path(s, whole, depth)?;
    let (neg, rest) = match rest.strip_prefix('n') {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let end = rest.find('_')?;
    let digits = &rest[..end];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let after = &rest[end + 1..];
    if ty == "bool" {
        let rendered = match digits {
            "0" => "false",
            "1" => "true",
            _ => return None,
        };
        return Some((rendered.to_string(), after));
    }
    if ty == "char" {
        let c = char::from_u32(u32::from_str_radix(digits, 16).ok()?)?;
        let shown = match c {
            '\'' => "\\'".to_string(),
            '\\' => "\\\\".to_string(),
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            '\t' => "\\t".to_string(),
            _ => c.to_string(),
        };
        return Some((format!("'{shown}'"), after));
    }
    let value = u128::from_str_radix(digits, 16).ok()?;
    let rendered = if neg {
        format!("-{value}")
    } else {
        value.to_string()
    };
    Some((rendered, after))
}

fn rust_v0_generic_arg<'a>(s: &'a str, whole: &'a str, depth: u32) -> Option<(String, &'a str)> {
    if s.starts_with('L') {
        return Some(("'_".to_string(), rust_v0_skip_lifetime(s)?));
    }
    if let Some(rest) = s.strip_prefix('K') {
        return rust_v0_const(rest, whole, depth);
    }
    rust_v0_type_or_path(s, whole, depth)
}

/// Parse generic arguments up to and including the closing `E`;
/// renders as `<...>` (empty when there are none).
fn rust_v0_generic_args<'a>(s: &'a str, whole: &'a str, depth: u32) -> Option<(String, &'a str)> {
    let mut args = Vec::new();
    let mut cur = s;
    loop {
        if let Some(rest) = cur.strip_prefix('E') {
            let rendered = if args.is_empty() {
                String::new()
            } else {
                format!("<{}>", args.join(", "))
            };
            return Some((rendered, rest));
        }
        if cur.is_empty() {
            return None;
        }
        let (arg, rest) = rust_v0_generic_arg(cur, whole, depth)?;
        if rest.len() >= cur.len() {
            return None;
        }
        args.push(arg);
        cur = rest;
    }
}

fn rust_v0_path<'a>(s: &'a str, whole: &'a str, depth: u32) -> Option<(String, &'a str)> {
    if let Some(rest) = s.strip_prefix("Nv") {
        let (prefix, rest) = rust_v0_type_or_path(rest, whole, depth)?;
        let rest = rust_v0_disambiguator(rest);
        let (name, rest) = rust_v0_ident(rest)?;
        return Some((format!("{prefix}::{name}"), rest));
    }
    if let Some(rest) = s.strip_prefix("Nt") {
        let (prefix, rest) = rust_v0_type_or_path(rest, whole, depth)?;
        let rest = rust_v0_disambiguator(rest);
        let (name, rest) = rust_v0_ident(rest)?;
        return Some((format!("{prefix}::{name}"), rest));
    }
    if let Some(rest) = s.strip_prefix("Ns") {
        let (prefix, rest) = rust_v0_type_or_path(rest, whole, depth)?;
        let rest = rust_v0_disambiguator(rest);
        let (name, rest) = rust_v0_ident(rest)?;
        return Some((format!("{prefix}::{name}"), rest));
    }
    // Inherent impl: M <impl-disambiguator?> <type> <path>
    if let Some(rest) = s.strip_prefix('M') {
        let rest = rust_v0_disambiguator(rest);
        let (_self_ty, rest) = rust_v0_type_or_path(rest, whole, depth)?;
        let (name, rest) = rust_v0_path(rest, whole, depth)?;
        return Some((name, rest));
    }
    // Trait impl: X <impl-disambiguator?> <type> <trait-path> <path>
    if let Some(rest) = s.strip_prefix('X') {
        let rest = rust_v0_disambiguator(rest);
        let (_self_ty, rest) = rust_v0_type_or_path(rest, whole, depth)?;
        let (_trait, rest) = rust_v0_type_or_path(rest, whole, depth)?;
        let (name, rest) = rust_v0_path(rest, whole, depth)?;
        return Some((name, rest));
    }
    if let Some(rest) = s.strip_prefix('C') {
        let rest = rust_v0_disambiguator(rest);
        let (name, rest) = rust_v0_ident(rest)?;
        return Some((name, rest));
    }
    // Generic args: I <path> {<generic-arg>} E
    if let Some(rest) = s.strip_prefix('I') {
        let (base, cur) = rust_v0_path(rest, whole, depth)?;
        if let Some((args, after)) = rust_v0_generic_args(cur, whole, depth) {
            return Some((format!("{base}{args}"), after));
        }
        // Fallback: skip the arguments best-effort, keep the base path.
        let mut cur = cur;
        let mut nesting = 1i32;
        while nesting > 0 && !cur.is_empty() {
            if cur.starts_with('E') {
                nesting -= 1;
                cur = &cur[1..];
                if nesting == 0 {
                    break;
                }
                continue;
            }
            if cur.starts_with('I') {
                nesting += 1;
                cur = &cur[1..];
                continue;
            }
            if let Some((_, r)) = rust_v0_type_or_path(cur, whole, depth) {
                cur = r;
            } else {
                cur = &cur[cur.chars().next().map(|c| c.len_utf8()).unwrap_or(1)..];
            }
        }
        return Some((base, cur));
    }
    // Backref B <base-62-number>: a byte offset into `whole` where an
    // identical path started. Reparse that path and keep only its
    // rendering; consumption here is just the `B..._` itself.
    if s.starts_with('B') {
        if depth >= RUST_V0_MAX_BACKREF_DEPTH {
            return None;
        }
        let (target, rest) = rust_v0_backref(s, whole)?;
        let (rendered, _) = rust_v0_path(&whole[target..], whole, depth + 1)?;
        return Some((rendered, rest));
    }
    None
}

fn rust_v0_type_or_path<'a>(s: &'a str, whole: &'a str, depth: u32) -> Option<(String, &'a str)> {
    // Primitive types
    let prim = [
        ("a", "i8"),
        ("b", "bool"),
        ("c", "char"),
        ("d", "f64"),
        ("e", "str"),
        ("f", "f32"),
        ("h", "u8"),
        ("i", "isize"),
        ("j", "usize"),
        ("l", "i32"),
        ("m", "u32"),
        ("n", "i128"),
        ("o", "u128"),
        ("p", "_"),
        ("s", "i16"),
        ("t", "u16"),
        ("u", "()"),
        ("v", "..."),
        ("x", "i64"),
        ("y", "u64"),
        ("z", "!"),
    ];
    for (k, v) in prim {
        if let Some(rest) = s.strip_prefix(k) {
            return Some((v.to_string(), rest));
        }
    }
    // Backref to an earlier type (or path used as a type): reparse the
    // entity at that byte offset, consume only the `B..._` here.
    if s.starts_with('B') {
        if depth >= RUST_V0_MAX_BACKREF_DEPTH {
            return None;
        }
        let (target, rest) = rust_v0_backref(s, whole)?;
        let (rendered, _) = rust_v0_type_or_path(&whole[target..], whole, depth + 1)?;
        return Some((rendered, rest));
    }
    // Reference R / Q (mut), with an optional lifetime after the tag
    if let Some(rest) = s.strip_prefix('R') {
        let rest = if rest.starts_with('L') {
            rust_v0_skip_lifetime(rest)?
        } else {
            rest
        };
        let (inner, rest) = rust_v0_type_or_path(rest, whole, depth)?;
        return Some((format!("&{inner}"), rest));
    }
    if let Some(rest) = s.strip_prefix('Q') {
        let rest = if rest.starts_with('L') {
            rust_v0_skip_lifetime(rest)?
        } else {
            rest
        };
        let (inner, rest) = rust_v0_type_or_path(rest, whole, depth)?;
        return Some((format!("&mut {inner}"), rest));
    }
    // Raw pointer P / O (mut)
    if let Some(rest) = s.strip_prefix('P') {
        let (inner, rest) = rust_v0_type_or_path(rest, whole, depth)?;
        return Some((format!("*const {inner}"), rest));
    }
    if let Some(rest) = s.strip_prefix('O') {
        let (inner, rest) = rust_v0_type_or_path(rest, whole, depth)?;
        return Some((format!("*mut {inner}"), rest));
    }
    // Slice S <type>
    if let Some(rest) = s.strip_prefix('S') {
        let (inner, rest) = rust_v0_type_or_path(rest, whole, depth)?;
        return Some((format!("[{inner}]"), rest));
    }
    // Tuple T {<type>} E
    if let Some(rest) = s.strip_prefix('T') {
        let mut cur = rest;
        let mut elems = Vec::new();
        loop {
            if let Some(r) = cur.strip_prefix('E') {
                let rendered = match elems.len() {
                    0 => "()".to_string(),
                    1 => format!("({},)", elems[0]),
                    _ => format!("({})", elems.join(", ")),
                };
                return Some((rendered, r));
            }
            if cur.is_empty() {
                return None;
            }
            let (elem, r) = rust_v0_type_or_path(cur, whole, depth)?;
            if r.len() >= cur.len() {
                return None;
            }
            elems.push(elem);
            cur = r;
        }
    }
    // Array A <type> <const>
    if let Some(rest) = s.strip_prefix('A') {
        let (inner, rest) = rust_v0_type_or_path(rest, whole, depth)?;
        let (len, rest) = rust_v0_const(rest, whole, depth)?;
        return Some((format!("[{inner}; {len}]"), rest));
    }
    // Function pointer F [<binder>] [U] [K <abi>] {<type>} E <type>
    if let Some(rest) = s.strip_prefix('F') {
        let mut cur = rest;
        if cur.starts_with('G') {
            cur = rust_v0_skip_binder(cur)?;
        }
        let mut prefix = String::new();
        if let Some(r) = cur.strip_prefix('U') {
            prefix.push_str("unsafe ");
            cur = r;
        }
        if let Some(r) = cur.strip_prefix('K') {
            cur = r;
            if let Some(r) = cur.strip_prefix('C') {
                prefix.push_str("extern \"C\" ");
                cur = r;
            } else {
                let (abi, r) = rust_v0_ident(cur)?;
                prefix.push_str(&format!("extern \"{abi}\" "));
                cur = r;
            }
        }
        let mut args = Vec::new();
        loop {
            if let Some(r) = cur.strip_prefix('E') {
                cur = r;
                break;
            }
            if cur.is_empty() {
                return None;
            }
            let (arg, r) = rust_v0_type_or_path(cur, whole, depth)?;
            if r.len() >= cur.len() {
                return None;
            }
            args.push(arg);
            cur = r;
        }
        let (ret, rest) = rust_v0_type_or_path(cur, whole, depth)?;
        let suffix = if ret == "()" {
            String::new()
        } else {
            format!(" -> {ret}")
        };
        return Some((format!("{prefix}fn({}){suffix}", args.join(", ")), rest));
    }
    // Dyn trait D [<binder>] {<dyn-trait>} E <lifetime> (lifetime dropped)
    if let Some(rest) = s.strip_prefix('D') {
        let mut cur = rest;
        if cur.starts_with('G') {
            cur = rust_v0_skip_binder(cur)?;
        }
        let mut traits = Vec::new();
        loop {
            if let Some(r) = cur.strip_prefix('E') {
                cur = r;
                break;
            }
            if cur.is_empty() {
                return None;
            }
            let (mut rendered, r) = rust_v0_type_or_path(cur, whole, depth)?;
            if r.len() >= cur.len() {
                return None;
            }
            cur = r;
            let mut bindings = Vec::new();
            while let Some(r) = cur.strip_prefix('p') {
                let (name, r) = rust_v0_ident(r)?;
                let (ty, r) = rust_v0_type_or_path(r, whole, depth)?;
                bindings.push(format!("{name} = {ty}"));
                cur = r;
            }
            if !bindings.is_empty() {
                rendered.push_str(&format!("<{}>", bindings.join(", ")));
            }
            traits.push(rendered);
        }
        if !cur.starts_with('L') {
            return None;
        }
        let rest = rust_v0_skip_lifetime(cur)?;
        let rendered = if traits.is_empty() {
            "dyn".to_string()
        } else {
            format!("dyn {}", traits.join(" + "))
        };
        return Some((rendered, rest));
    }
    // Named type: a path.
    rust_v0_path(s, whole, depth)
}

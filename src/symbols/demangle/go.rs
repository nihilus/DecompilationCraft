/// Go-style symbol names (light cleanup): dots with a known package
/// prefix, a path prefix, or an encoded `..` separator.
pub(super) fn looks_go(name: &str) -> bool {
    // Go symbols typically contain dots (pkg.Func) or slashes (path/pkg.Func).
    name.contains('.')
        && (name.starts_with("main.")
            || name.starts_with("runtime.")
            || name.starts_with("type.")
            || name.starts_with("go.")
            || name.starts_with("internal/")
            || name.contains("..")
            || name.starts_with("github.com/")
            || name.starts_with("golang.org/"))
}

/// Demangle Go symbol names (light cleanup): normalize `..` separators used in
/// method/closure encodings and strip common `go.`/`type..` noise minimally.
pub fn go_symbol(name: &str) -> Option<String> {
    if !looks_go(name) {
        return None;
    }
    let mut s = name.to_string();
    // type..eq.foo -> type.foo.eq / keep readable; simplest: collapse ".." to "."
    while s.contains("..") {
        s = s.replace("..", ".");
    }
    Some(s)
}

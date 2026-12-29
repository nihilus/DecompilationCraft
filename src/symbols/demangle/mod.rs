//! Small demanglers: Itanium C++ (`_Z...`), MSVC (`?name@@...`), Rust
//! v0, Go, Ada (GNAT, `ada__...`) and a minimal Swift (`$s`/`_$s`)
//! identifier-path subset, enough to turn a mangled symbol into a
//! readable path or prototype fragment for the symbol tree. Anything
//! outside the subset returns the input unchanged. [`looks_mangled`]
//! is the shared prefilter for all supported schemes.

mod ada;
mod go;
mod itanium;
mod msvc;
mod rust_v0;
mod swift;

pub use ada::ada;
pub use go::go_symbol;
pub use itanium::itanium;
pub use msvc::msvc;
pub use rust_v0::rust_v0;
pub use swift::{swift, swift_type_name};

use ada::looks_ada;
use go::looks_go;

/// True when `name` uses one of the supported mangling schemes
/// (Itanium, MSVC, Rust v0, Swift, Go or Ada). Callers use this as the
/// prefilter for [`demangle`] so every demangler stays reachable; a true
/// result does not guarantee that the subset parser will succeed.
pub fn looks_mangled(name: &str) -> bool {
    name.starts_with("_Z")
        || name.starts_with('?')
        || name.starts_with("_R")
        || name.starts_with("$s")
        || name.starts_with("_$s")
        || looks_go(name)
        || looks_ada(name)
}

/// Demangle either scheme; returns the input when neither matches.
pub fn demangle(name: &str) -> String {
    if !looks_mangled(name) {
        return name.to_string();
    }
    if name.starts_with("$s") || name.starts_with("_$s") {
        if let Some(d) = swift(name) {
            return d;
        }
    }
    if name.starts_with("_R") {
        if let Some(d) = rust_v0(name) {
            return d;
        }
    }
    if name.starts_with("_Z") {
        if let Some(d) = itanium(name) {
            return d;
        }
    }
    if name.starts_with('?') {
        if let Some(d) = msvc(name) {
            return d;
        }
    }
    if let Some(d) = go_symbol(name) {
        return d;
    }
    if looks_ada(name) {
        if let Some(d) = ada(name) {
            return d;
        }
    }
    name.to_string()
}

//! Sample native DecompilationCraft plugin (Hex-Rays shape over the
//! documented C ABI). Build it with:
//!
//! ```sh
//! rustc --edition 2024 --crate-type cdylib \
//!   plugins/examples/sample_plugin.rs -o sample_plugin.so
//! ```
//!
//! Then load it in the app (`Plugins > Load native plugin...`) or from
//! the CLI: `decompilation-craft --load-plugin ./sample_plugin.so`.
//!
//! `agree` accepts databases whose arch string mentions 64-bit,
//! `run` returns 0, and `decompile` appends an annotation line to the
//! pseudocode buffer it is handed.

use std::ffi::{c_char, c_int};

#[repr(C)]
pub struct DcPlugin {
    pub name: *const c_char,
    pub version: *const c_char,
    pub agree: Option<extern "C" fn(*const c_char, *const c_char) -> c_int>,
    pub run: Option<extern "C" fn() -> c_int>,
    pub decompile: Option<extern "C" fn(*const c_char, *mut c_char, c_int) -> c_int>,
    pub term: Option<extern "C" fn() -> c_int>,
}

// SAFETY: PLUGIN's pointers refer to static, never-mutated strings and
// the function pointers are immutable; sharing the vtable is sound.
unsafe impl Sync for DcPlugin {}

extern "C" fn agree(_path: *const c_char, arch: *const c_char) -> c_int {
    if arch.is_null() {
        return 0;
    }
    let arch = unsafe { std::ffi::CStr::from_ptr(arch) }
        .to_string_lossy()
        .into_owned();
    if arch.contains("64") {
        1
    } else {
        0
    }
}

extern "C" fn run() -> c_int {
    0
}

extern "C" fn decompile(func: *const c_char, buf: *mut c_char, cap: c_int) -> c_int {
    if buf.is_null() || cap <= 0 {
        return -1;
    }
    let name = if func.is_null() {
        "function".to_string()
    } else {
        unsafe { std::ffi::CStr::from_ptr(func) }
            .to_string_lossy()
            .into_owned()
    };
    let note = format!("\n/* annotated by sample_plugin: {name} */");
    let slice = unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, cap as usize) };
    let current_len = slice
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(slice.len());
    let room = (cap as usize).saturating_sub(current_len);
    let take = note.len().min(room);
    slice[current_len..current_len + take].copy_from_slice(&note.as_bytes()[..take]);
    if current_len + take < slice.len() {
        slice[current_len + take] = 0;
    }
    (current_len + take) as c_int
}

extern "C" fn term() -> c_int {
    0
}

static PLUGIN: DcPlugin = DcPlugin {
    name: b"sample-annotator\0".as_ptr() as *const c_char,
    version: b"1.0\0".as_ptr() as *const c_char,
    agree: Some(agree),
    run: Some(run),
    decompile: Some(decompile),
    term: Some(term),
};

#[unsafe(no_mangle)]
pub extern "C" fn decompilationcraft_plugin_entry() -> *const DcPlugin {
    &PLUGIN
}

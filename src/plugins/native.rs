//! Native plugin loading over a small C ABI.
//!
//! A plugin is a shared library exporting:
//!
//! ```c
//! DcPlugin* decompilationcraft_plugin_entry(void);
//! ```
//!
//! returning a static vtable:
//!
//! ```c
//! typedef struct DcPlugin {
//!   const char* name;    // NUL-terminated, static storage
//!   const char* version; // NUL-terminated, static storage
//!   int (*agree)(const char* path, const char* arch);          // or NULL
//!   int (*run)(void);                                          // or NULL
//!   int (*decompile)(const char* func, char* buf, int cap);    // or NULL
//!   int (*term)(void);                                         // or NULL
//! } DcPlugin;
//! ```
//!
//! `decompile` receives the function's plain-text pseudocode in `buf`
//! and may rewrite it in place, returning the new byte length, or a
//! negative value to leave the lines untouched. See
//! `plugins/examples/sample_plugin.rs` for a complete example.

use super::{HexRaysPlugin, HookOutcome, IdaPlugin, PluginContext};
use crate::model::PseudoLine;
use std::ffi::{CStr, CString, c_char, c_int, c_void};

#[repr(C)]
pub struct DcPluginVTable {
    pub name: *const c_char,
    pub version: *const c_char,
    pub agree: Option<extern "C" fn(*const c_char, *const c_char) -> c_int>,
    pub run: Option<extern "C" fn() -> c_int>,
    pub decompile: Option<extern "C" fn(*const c_char, *mut c_char, c_int) -> c_int>,
    pub term: Option<extern "C" fn() -> c_int>,
}

#[cfg(unix)]
unsafe extern "C" {
    fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
}
#[cfg(windows)]
unsafe extern "C" {
    fn LoadLibraryW(filename: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> c_int;
}

#[cfg(unix)]
const RTLD_NOW: c_int = 2;

#[cfg(unix)]
fn open_library(path: &std::path::Path) -> *mut c_void {
    let Ok(cpath) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) else {
        return std::ptr::null_mut();
    };
    unsafe { dlopen(cpath.as_ptr(), RTLD_NOW) }
}
#[cfg(windows)]
fn open_library(path: &std::path::Path) -> *mut c_void {
    use std::os::windows::ffi::OsStrExt;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    unsafe { LoadLibraryW(wide.as_ptr()) }
}
#[cfg(not(any(unix, windows)))]
fn open_library(_path: &std::path::Path) -> *mut c_void {
    std::ptr::null_mut()
}

#[cfg(unix)]
fn lookup_symbol(handle: *mut c_void, name: *const c_char) -> *mut c_void {
    unsafe { dlsym(handle, name) }
}
#[cfg(windows)]
fn lookup_symbol(handle: *mut c_void, name: *const c_char) -> *mut c_void {
    unsafe { GetProcAddress(handle, name) }
}
#[cfg(not(any(unix, windows)))]
fn lookup_symbol(_handle: *mut c_void, _name: *const c_char) -> *mut c_void {
    std::ptr::null_mut()
}

#[cfg(unix)]
fn close_library(handle: *mut c_void) {
    unsafe {
        dlclose(handle);
    }
}
#[cfg(windows)]
fn close_library(handle: *mut c_void) {
    unsafe {
        FreeLibrary(handle);
    }
}
#[cfg(not(any(unix, windows)))]
fn close_library(_handle: *mut c_void) {}

type EntryFn = extern "C" fn() -> *const DcPluginVTable;

pub struct NativePlugin {
    vtable: DcPluginVTable,
    handle: *mut c_void,
    pub name: String,
    pub version: String,
}

unsafe impl Send for NativePlugin {}
unsafe impl Sync for NativePlugin {}

fn cstr_to_string(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

impl NativePlugin {
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let handle = open_library(path);
        if handle.is_null() {
            return Err(format!(
                "loading plugin library failed for {}",
                path.display()
            ));
        }
        let sym = CString::new("decompilationcraft_plugin_entry").unwrap();
        let entry_ptr = lookup_symbol(handle, sym.as_ptr());
        if entry_ptr.is_null() {
            close_library(handle);
            return Err(format!(
                "{}: missing decompilationcraft_plugin_entry",
                path.display()
            ));
        }
        let entry: EntryFn = unsafe { std::mem::transmute(entry_ptr) };
        let vptr = entry();
        if vptr.is_null() {
            close_library(handle);
            return Err(format!("{}: entry returned null", path.display()));
        }
        let vtable = unsafe { std::ptr::read(vptr) };
        let name = cstr_to_string(vtable.name);
        let version = cstr_to_string(vtable.version);
        if name.is_empty() {
            close_library(handle);
            return Err(format!("{}: empty plugin name", path.display()));
        }
        Ok(Self {
            vtable,
            handle,
            name,
            version,
        })
    }
}

impl Drop for NativePlugin {
    fn drop(&mut self) {
        if let Some(term) = self.vtable.term {
            let _ = term();
        }
        if !self.handle.is_null() {
            close_library(self.handle);
            self.handle = std::ptr::null_mut();
        }
    }
}

impl IdaPlugin for NativePlugin {
    fn wanted_name(&self) -> &str {
        &self.name
    }
    fn version(&self) -> &str {
        &self.version
    }
    fn run(&mut self, log: &mut dyn FnMut(String)) {
        match self.vtable.run {
            Some(f) => {
                let rc = f();
                log(format!("[Plugin] {} run() -> {rc}", self.name));
            }
            None => log(format!("[Plugin] {} has no run()", self.name)),
        }
    }
}

impl HexRaysPlugin for NativePlugin {
    fn agree(&self, ctx: &PluginContext) -> bool {
        match self.vtable.agree {
            Some(f) => {
                let path = CString::new(ctx.path.clone()).unwrap_or_default();
                let arch = CString::new(ctx.arch.clone()).unwrap_or_default();
                f(path.as_ptr(), arch.as_ptr()) != 0
            }
            None => true,
        }
    }

    fn decompile_hook(&self, func_name: &str, lines: &mut Vec<PseudoLine>) -> HookOutcome {
        let Some(f) = self.vtable.decompile else {
            return HookOutcome::Continue;
        };
        let mut buf = vec![0u8; 64 * 1024];
        let plain: Vec<String> = lines.iter().map(|l| l.plain()).collect();
        let text = plain.join("\n");
        let n = text.len().min(buf.len());
        buf[..n].copy_from_slice(&text.as_bytes()[..n]);
        let cname = CString::new(func_name).unwrap_or_default();
        let rc = f(
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut c_char,
            buf.len() as c_int,
        );
        if rc < 0 {
            return HookOutcome::Continue;
        }
        let rc = (rc as usize).min(buf.len());
        let out = String::from_utf8_lossy(&buf[..rc]).into_owned();
        let mut new_lines: Vec<PseudoLine> = Vec::new();
        for raw in out.lines() {
            let indent = raw.chars().take_while(|c| *c == ' ').count() / 2;
            new_lines.push(PseudoLine::new(
                indent.min(255) as u8,
                raw.trim_start().to_string(),
                None,
            ));
        }
        if new_lines.is_empty() {
            return HookOutcome::Continue;
        }
        *lines = new_lines;
        HookOutcome::Modified
    }
}

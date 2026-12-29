//! DecompilationCraft: an IDA Pro + Ghidra style decompiler and debugger
//! look-alike built on egui, organised the way Ghidra organises its
//! framework (Features: FileFormats, Processors, Decompiler, FunctionID,
//! PDB) and the way IDA exposes its plugin surface.
//!
//! * `formats`  - binary loaders behind one trait (ELF, PE, Mach-O, raw)
//! * `isa`      - disassemblers behind one trait (x86-64, AArch64)
//! * `decompilers` - pseudocode backends behind one trait (Hex-Rays style
//!   pattern lifter, Ghidra style)
//! * `plugins`  - IDA `plugin_t` / Hex-Rays `plugin_t` lifecycle traits,
//!   a host with agree/run/decompile hooks, native `.so` loading over a
//!   small C ABI, and manifest discovery
//! * `signatures` - LibMatch-style (FLIRT-compatible format) library function identification
//! * `symbols`  - DWARF and PDB parsing, applied to loaded databases
//! * `debugger` - Linux ptrace debugger backend
//!
//! The binary is a thin egui shell, plus headless `--dump-pseudocode`,
//! `--load-plugin` and `--debug-run` modes used by the tests.

pub mod databases;
#[path = "debuggers/debugger.rs"]
pub mod debugger;
#[path = "debuggers/debugger_gdb.rs"]
pub mod debugger_gdb;
pub mod decompiler;
pub use decompiler as decompilers;
pub mod disassembly;
pub mod export;
pub mod formats;
pub mod gui;
#[path = "decompiler/ir.rs"]
pub mod ir;
pub mod isa;
pub mod mcp;
pub mod model;
pub mod pdf;
pub mod plugins;
pub mod print;
pub use databases::project;
pub mod sample;
pub use disassembly::abi;
pub use disassembly::pseudocode;
pub use disassembly::rtti;
pub use disassembly::rtti::delphi as rtti_delphi;
pub use disassembly::rtti::fpc as rtti_fpc;
pub use disassembly::rtti::layout as rtti_layout;
pub use disassembly::rtti::msvc as rtti_msvc;
pub use disassembly::seh;
pub use gui::app;
pub use gui::desktop;
pub use gui::theme;
pub mod scripting;
pub use scripting::{idc, idc_host, python_host};
pub mod settings;
pub mod signatures;
pub mod symbols;
pub mod unpackers;

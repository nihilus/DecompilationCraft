//! Bytecode decompiler backends: intermediate-language targets that
//! are not native machine code (CIL/.NET, VB5/VB6 p-code and
//! WebAssembly today; JVM lives in `frontends/java.rs` + `isa/jvm.rs`).
//! `crate::decompiler::cil`, `::pcode` and `::webasm` remain valid
//! via the re-exports in `decompiler/mod.rs`.

pub mod cil;
pub mod pcode;
pub mod webasm;

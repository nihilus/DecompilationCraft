//! Database-format modules: loaders for serialized analysis databases
//! (IDA Pro .idb/.i64, Ghidra .gzf project databases) and our own
//! internal project format (.dcproj). These parse stored analysis
//! state rather than executable code; executable/container formats
//! live in `crate::formats`, content unpackers in `crate::unpackers`.
//!
//! The old paths `crate::formats::ida_db`, `crate::formats::ghidra_db`
//! and `crate::project` are preserved as re-exports.

pub mod ghidra_db;
pub mod ida_db;
pub mod project;

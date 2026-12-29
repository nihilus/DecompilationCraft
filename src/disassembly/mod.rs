//! Disassembly-analysis modules. Decoders for instruction sets live
//! in `crate::isa`; this module currently hosts RTTI recovery
//! (`rtti`): imported-type/vtable analysis over disassembly output.
//! The old crate-level paths `crate::rtti`, `crate::rtti_msvc`,
//! `crate::rtti_delphi` and `crate::rtti_layout` are preserved as
//! re-exports in `lib.rs`, as are `crate::abi` and `crate::pseudocode`.

pub mod abi;
pub mod pseudocode;
pub mod rtti;
pub mod seh;

//! Scripting support: the IDC interpreter (`idc`) and its
//! database-backed host (`idc_host`). Sample scripts live in
//! `scripts/idc/`. The old crate-level paths `crate::idc` and
//! `crate::idc_host` are preserved as re-exports in `lib.rs`.

pub mod idc;
pub mod idc_host;
pub mod python_host;

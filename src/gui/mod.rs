//! GUI code: the egui application (`app`), desktop integration
//! (`desktop`: follow-OS theme detection) and the HexCraft-derived
//! theme palettes (`theme`). The old crate-level paths `crate::app`,
//! `crate::desktop` and `crate::theme` are preserved as re-exports
//! in `lib.rs`.

pub mod app;
pub mod desktop;
pub mod theme;

//! Theme handling, following the code HexCraft uses in `app.rs`
//! (MIT OR Apache-2.0): egui's light visuals with darker warning/error/
//! link colours (`light_visuals`), semantic colours that stay readable on
//! either background (`ui_colors`), and the System/Dark/Light preference
//! resolved against the desktop theme from `crate::desktop`.
//!
//! On top of that sit the Hex-Rays token colours for the pseudocode and
//! listing views.

use crate::pseudocode::TokKind;
use eframe::egui::{self, Color32, FontId, TextStyle, Theme, ThemePreference, Visuals, vec2};

/// Theme-aware colours for status labels and messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiColors {
    pub warning: Color32,
    pub error: Color32,
    pub success: Color32,
}

/// egui's light visuals with darker warning, error and link colours: the
/// stock orange, red and blue are below 4.5:1 on the light background.
pub fn light_visuals() -> Visuals {
    Visuals {
        warn_fg_color: Color32::from_rgb(150, 80, 0),
        error_fg_color: Color32::from_rgb(190, 0, 0),
        hyperlink_color: Color32::from_rgb(0, 95, 180),
        ..Visuals::light()
    }
}

/// Dark dock chrome reminiscent of IDA 9.x dark mode.
pub fn dark_visuals() -> Visuals {
    let mut v = Visuals::dark();
    v.panel_fill = Color32::from_rgb(0x2B, 0x2D, 0x30);
    v.window_fill = Color32::from_rgb(0x2B, 0x2D, 0x30);
    v.extreme_bg_color = Color32::from_rgb(0x22, 0x24, 0x28);
    v.faint_bg_color = Color32::from_rgb(0x33, 0x36, 0x3A);
    v.widgets.noninteractive.bg_fill = Color32::from_rgb(0x2B, 0x2D, 0x30);
    v
}

/// Colours that stay readable on both the light and the dark background.
///
/// Warning and error come from the active visuals; egui has no semantic
/// success colour, so the green is picked for the theme's background.
pub fn ui_colors(visuals: &Visuals) -> UiColors {
    UiColors {
        warning: visuals.warn_fg_color,
        error: visuals.error_fg_color,
        success: if visuals.dark_mode {
            Color32::from_rgb(120, 210, 130)
        } else {
            Color32::from_rgb(20, 115, 45)
        },
    }
}

/// Apply dense, IDA-like spacing and monospace sizing.
pub fn apply_style(ctx: &egui::Context) {
    let mut style = (*ctx.global_style()).clone();
    style.spacing.item_spacing.y = 2.0;
    style.spacing.button_padding = vec2(4.0, 2.0);
    style
        .text_styles
        .insert(TextStyle::Monospace, FontId::monospace(13.0));
    ctx.set_global_style(style);
}

/// Resolve the user's theme preference the way HexCraft does and install
/// the light-visuals override. Returns the resolved dark/light flag for
/// the code-view palettes.
pub fn apply_theme(
    ui: &mut egui::Ui,
    preference: ThemePreference,
    system_theme: Option<Theme>,
) -> bool {
    let ctx = ui.ctx().clone();
    let light = light_visuals();
    if ctx.style_of(Theme::Light).visuals != light {
        ctx.set_visuals_of(Theme::Light, light);
    }
    let dark = dark_visuals();
    if ctx.style_of(Theme::Dark).visuals != dark {
        ctx.set_visuals_of(Theme::Dark, dark);
    }
    ctx.set_theme(match (preference, system_theme) {
        (ThemePreference::System, Some(desktop)) => desktop.into(),
        (chosen, _) => chosen,
    });
    apply_style(&ctx);
    // `ui` took its style before the calls above.
    ui.set_style(ctx.global_style());
    ctx.theme() == Theme::Dark
}

/// Hex-Rays flavour colours for code tokens, keyed off the resolved theme.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub dark: bool,
    pub syntax: bool,
}

impl Palette {
    pub fn plain(self) -> Color32 {
        if self.dark {
            Color32::from_rgb(0xD6, 0xDE, 0xEB)
        } else {
            Color32::from_rgb(0x1A, 0x1A, 0x1A)
        }
    }

    pub fn pseudocode_bg(self) -> Color32 {
        if self.dark {
            Color32::from_rgb(0x1E, 0x1E, 0x24)
        } else {
            Color32::WHITE
        }
    }

    pub fn listing_bg(self) -> Color32 {
        if self.dark {
            Color32::from_rgb(0x23, 0x23, 0x2A)
        } else {
            Color32::from_rgb(0xF2, 0xF7, 0xFC)
        }
    }

    fn pick(self, dark: Color32, light: Color32) -> Color32 {
        if self.dark { dark } else { light }
    }

    pub fn token_color(self, kind: TokKind) -> Color32 {
        if !self.syntax {
            return self.plain();
        }
        match kind {
            TokKind::Keyword => self.pick(
                Color32::from_rgb(0x6E, 0xA8, 0xFE),
                Color32::from_rgb(0x00, 0x00, 0xC8),
            ),
            TokKind::Type => self.pick(
                Color32::from_rgb(0x4E, 0xC9, 0xB0),
                Color32::from_rgb(0x00, 0x7A, 0x6E),
            ),
            TokKind::Call => self.pick(
                Color32::from_rgb(0xFF, 0xD6, 0x6E),
                Color32::from_rgb(0x8A, 0x5A, 0x00),
            ),
            TokKind::Number => self.pick(
                Color32::from_rgb(0xB5, 0xCE, 0xA8),
                Color32::from_rgb(0x0B, 0x6E, 0x2F),
            ),
            TokKind::StringLit | TokKind::CharLit => self.pick(
                Color32::from_rgb(0xCE, 0x8A, 0x7A),
                Color32::from_rgb(0xB0, 0x3A, 0x2E),
            ),
            TokKind::Comment => self.pick(
                Color32::from_rgb(0x7A, 0x94, 0x7A),
                Color32::from_rgb(0x3E, 0x7C, 0x3E),
            ),
            TokKind::Label => self.pick(
                Color32::from_rgb(0xD2, 0xC3, 0x8F),
                Color32::from_rgb(0x7A, 0x5A, 0x00),
            ),
            TokKind::Macro => self.pick(
                Color32::from_rgb(0x4E, 0xC9, 0xB0),
                Color32::from_rgb(0x00, 0x7A, 0x6E),
            ),
            TokKind::Ident | TokKind::Punct | TokKind::Space => self.plain(),
        }
    }

    pub fn mnemonic_color(self, mnemonic: &str) -> Color32 {
        if !self.syntax {
            return self.plain();
        }
        let m = mnemonic.trim_start_matches("rep ");
        if m == "call" || m == "callf" {
            self.pick(
                Color32::from_rgb(0xFF, 0xD6, 0x6E),
                Color32::from_rgb(0x8A, 0x5A, 0x00),
            )
        } else if m.starts_with('j') || m == "loop" {
            self.pick(
                Color32::from_rgb(0x6E, 0xA8, 0xFE),
                Color32::from_rgb(0x00, 0x00, 0xC8),
            )
        } else if m == "ret" {
            self.pick(
                Color32::from_rgb(0xC8, 0x8A, 0xFE),
                Color32::from_rgb(0x6E, 0x1E, 0xB8),
            )
        } else {
            self.plain()
        }
    }

    pub fn selection_bg(self) -> Color32 {
        self.pick(
            Color32::from_rgb(0x2A, 0x4A, 0x7A),
            Color32::from_rgb(0xC7, 0xE0, 0xF5),
        )
    }
}

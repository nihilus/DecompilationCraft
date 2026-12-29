//! Desktop theme detection, adapted from HexCraft's `desktop.rs`
//! (MIT OR Apache-2.0, same as egui/eframe): on Linux/BSD winit reports no
//! system theme, so read it with `gsettings` the way HexCraft does.

use eframe::egui::Theme;

/// GTK themes that are dark without "dark" in their name.
const UNMARKED_DARK_THEMES: [&str; 2] = ["BlackMATE", "HighContrastInverse"];

/// The theme set on a Linux or BSD desktop, where winit reports none. `None` on
/// Windows and macOS, and when `gsettings` cannot tell.
pub fn system_theme() -> Option<Theme> {
    if cfg!(any(windows, target_os = "macos")) {
        return None;
    }
    let current_desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    let (schema, key) = theme_setting(&current_desktop);
    let output = std::process::Command::new("gsettings")
        .args(["get", schema, key])
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    parse_theme(&String::from_utf8_lossy(&output.stdout))
}

/// The GSettings schema and key that hold the theme of the desktop named by
/// `XDG_CURRENT_DESKTOP`.
pub fn theme_setting(current_desktop: &str) -> (&'static str, &'static str) {
    // MATE and Cinnamon leave GNOME's colour scheme alone.
    for name in current_desktop.split(':') {
        match name {
            "MATE" => return ("org.mate.interface", "gtk-theme"),
            "X-Cinnamon" => return ("org.cinnamon.desktop.interface", "gtk-theme"),
            _ => {}
        }
    }
    ("org.gnome.desktop.interface", "color-scheme")
}

/// Reads what `gsettings get` printed: a colour scheme or a GTK theme name.
pub fn parse_theme(output: &str) -> Option<Theme> {
    let name = output
        .trim()
        .strip_prefix('\'')?
        .strip_suffix('\'')
        .filter(|name| !name.is_empty())?;
    let dark = UNMARKED_DARK_THEMES.contains(&name)
        || name
            .split('-')
            .any(|word| word.eq_ignore_ascii_case("dark"));
    Some(if dark { Theme::Dark } else { Theme::Light })
}

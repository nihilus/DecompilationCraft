//! Headless smoke test: drive the real egui UI with no window and make
//! sure the demo app draws frames without panicking.
//!
//! Mirrors HexCraft's headless pattern (`tests/ui_smoke.rs` `run_frames`
//! and `tests/app_helpers.rs` `window_frame`): a default `egui::Context`,
//! `ctx.run_ui` over a 1280x800 `RawInput`, and `textures_delta.clear()`
//! because the headless test never uploads textures. `run_ui` supplies
//! the same root `Ui` that eframe hands to `eframe::App::ui`, which is
//! what `draw_window` expects; `DecompApp::draw` shows its own panels
//! and central panel, so no extra `CentralPanel` wrapper is needed.
//! `eframe` comes via `[dependencies]` (as in HexCraft), which Cargo
//! also makes available to integration-test targets.

mod common;

use decompilation_craft::settings::Settings;
use decompilation_craft::{app::DecompApp, decompilers};
use eframe::egui;

#[test]
fn headless_app_draws() {
    let ctx = egui::Context::default();
    let mut app = DecompApp::with_settings_path(common::unique_temp_path("smoke-draw"));
    for _ in 0..3 {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 800.0),
            )),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| app.draw_window(ui, || None));
        // The headless test never uploads textures, so release them explicitly.
        output.textures_delta.clear();
        assert!(!output.shapes.is_empty(), "app drew nothing");
    }
    // No pub accessor exposes the current function or the output pane;
    // `system_theme` is DecompApp's only pub field. The reader returns
    // None and no focus event is sent, so it is never overwritten.
    assert_eq!(app.system_theme, None);
}

fn frame(ctx: &egui::Context, app: &mut DecompApp, events: Vec<egui::Event>) -> egui::FullOutput {
    frame_height(ctx, app, events, 800.0)
}

fn frame_height(
    ctx: &egui::Context,
    app: &mut DecompApp,
    events: Vec<egui::Event>,
    height: f32,
) -> egui::FullOutput {
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, height),
        )),
        events,
        ..Default::default()
    };
    let mut output = ctx.run_ui(input, |ui| app.draw_window(ui, || None));
    output.textures_delta.clear();
    assert!(!output.shapes.is_empty(), "app drew nothing");
    output
}

fn text_center(output: &egui::FullOutput, needle: &str, region: egui::Rect) -> Option<egui::Pos2> {
    output.shapes.iter().find_map(|clipped| {
        if let egui::Shape::Text(text) = &clipped.shape
            && region.contains(text.pos)
            && text.galley.text().trim() == needle
        {
            Some(text.pos + text.galley.size() * 0.5)
        } else {
            None
        }
    })
}

fn press(ctx: &egui::Context, app: &mut DecompApp, pos: egui::Pos2) -> egui::FullOutput {
    frame(
        ctx,
        app,
        vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: Default::default(),
            },
        ],
    )
}

fn release(ctx: &egui::Context, app: &mut DecompApp, pos: egui::Pos2) -> egui::FullOutput {
    frame(
        ctx,
        app,
        vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: Default::default(),
            },
        ],
    )
}

fn has_text(output: &egui::FullOutput, needle: &str) -> bool {
    output.shapes.iter().any(|clipped| {
        if let egui::Shape::Text(text) = &clipped.shape {
            text.galley.text().contains(needle)
        } else {
            false
        }
    })
}

#[test]
fn headless_options_menu_selects_every_registered_backend() {
    let ctx = egui::Context::default();
    let mut app = DecompApp::with_settings_path(common::unique_temp_path("smoke-backends"));
    let first = frame(&ctx, &mut app, vec![]);
    let menu_bar = egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1280.0, 40.0));
    let options_pos = text_center(&first, "Options", menu_bar).expect("Options menu in top bar");
    let popup = egui::Rect::from_min_max(
        egui::pos2(options_pos.x - 200.0, 20.0),
        egui::pos2(options_pos.x + 320.0, 760.0),
    );

    for backend in decompilers::all() {
        let id = backend.id();
        let name = backend.name();

        press(&ctx, &mut app, options_pos);
        release(&ctx, &mut app, options_pos);
        // egui runs an invisible sizing pass on the frame a popup opens.
        let opened = frame(&ctx, &mut app, vec![]);
        let item_pos = text_center(&opened, name, popup)
            .unwrap_or_else(|| panic!("Options menu missing backend {id} ({name})"));

        press(&ctx, &mut app, item_pos);
        release(&ctx, &mut app, item_pos);
        let drawn = frame(&ctx, &mut app, vec![]);
        assert!(
            has_text(&drawn, &format!("| backend {id}")),
            "selecting {name} did not activate backend {id}"
        );
    }
}

#[test]
fn selected_theme_persists_across_restart() {
    let ctx = egui::Context::default();
    let path = common::unique_temp_path("smoke-theme");
    let _ = std::fs::remove_file(&path);
    let height = 1600.0;

    // First run: pick Dark from Options > Theme, which must be written to
    // the settings file immediately (not only on a clean exit).
    let mut app = DecompApp::with_settings_path(path.clone());
    let first = frame_height(&ctx, &mut app, vec![], height);
    let menu_bar = egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1280.0, 40.0));
    let options_pos = text_center(&first, "Options", menu_bar).expect("Options menu in top bar");
    let popup = egui::Rect::from_min_max(
        egui::pos2(options_pos.x - 200.0, 20.0),
        egui::pos2(options_pos.x + 400.0, height),
    );

    press(&ctx, &mut app, options_pos);
    release(&ctx, &mut app, options_pos);
    // egui runs an invisible sizing pass on the frame a popup opens.
    let opened = frame_height(&ctx, &mut app, vec![], height);
    let dark_pos = text_center(&opened, "Dark", popup).expect("Theme > Dark entry in Options");
    press(&ctx, &mut app, dark_pos);
    release(&ctx, &mut app, dark_pos);
    let _ = frame_height(&ctx, &mut app, vec![], height);

    assert_eq!(app.theme_preference(), egui::ThemePreference::Dark);
    let saved = Settings::load(&path);
    assert_eq!(
        saved.theme, "dark",
        "theme change must be saved immediately"
    );

    // Second run (fresh app, same settings file): theme is restored.
    let mut restarted = DecompApp::with_settings_path(path.clone());
    let _ = frame_height(&ctx, &mut restarted, vec![], height);
    assert_eq!(restarted.theme_preference(), egui::ThemePreference::Dark);

    // Switch to Light and check it sticks through another restart.
    let first = frame_height(&ctx, &mut restarted, vec![], height);
    let options_pos =
        text_center(&first, "Options", menu_bar).expect("Options menu in top bar on restart");
    press(&ctx, &mut restarted, options_pos);
    release(&ctx, &mut restarted, options_pos);
    // egui runs an invisible sizing pass on the frame a popup opens.
    let opened = frame_height(&ctx, &mut restarted, vec![], height);
    let light_pos = text_center(&opened, "Light", popup).expect("Theme > Light entry in Options");
    press(&ctx, &mut restarted, light_pos);
    release(&ctx, &mut restarted, light_pos);
    let _ = frame_height(&ctx, &mut restarted, vec![], height);
    assert_eq!(restarted.theme_preference(), egui::ThemePreference::Light);
    assert_eq!(Settings::load(&path).theme, "light");

    let mut third = DecompApp::with_settings_path(path.clone());
    let _ = frame_height(&ctx, &mut third, vec![], height);
    assert_eq!(third.theme_preference(), egui::ThemePreference::Light);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn resized_window_size_persists_without_exit() {
    let ctx = egui::Context::default();
    let path = common::unique_temp_path("smoke-window-size");
    let _ = std::fs::remove_file(&path);
    let mut app = DecompApp::with_settings_path(path.clone());
    let frame_at = |ctx: &egui::Context, app: &mut DecompApp, w: f32, h: f32, time: f64| {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(w, h),
            )),
            time: Some(time),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| app.draw_window(ui, || None));
        output.textures_delta.clear();
        assert!(!output.shapes.is_empty(), "app drew nothing");
    };

    // The initial size is captured and written promptly (not just on exit).
    frame_at(&ctx, &mut app, 1280.0, 800.0, 0.0);
    let saved = Settings::load(&path);
    assert_eq!((saved.window_w, saved.window_h), (1280, 800));

    // A resize mid-drag is debounced, then saved after 1 s without exit.
    frame_at(&ctx, &mut app, 1024.0, 768.0, 0.1);
    let saved = Settings::load(&path);
    assert_eq!(
        (saved.window_w, saved.window_h),
        (1280, 800),
        "resize must be debounced, not written every frame"
    );
    frame_at(&ctx, &mut app, 1024.0, 768.0, 1.1);
    let saved = Settings::load(&path);
    assert_eq!((saved.window_w, saved.window_h), (1024, 768));

    // A fresh app at the saved size leaves the persisted size intact.
    let mut restarted = DecompApp::with_settings_path(path.clone());
    frame_at(&ctx, &mut restarted, 1024.0, 768.0, 2.0);
    let saved = Settings::load(&path);
    assert_eq!((saved.window_w, saved.window_h), (1024, 768));

    let _ = std::fs::remove_file(&path);
}

//! Headless coverage for the Xrefs dock, Patch-bytes dialog and Find-bytes
//! dialog. Uses the same no-window egui driving pattern as `tests/smoke.rs`
//! (`Context::run_ui` over a fixed RawInput, dropping texture deltas).

mod common;

use decompilation_craft::app::{DecompApp, xrefs_from, xrefs_to};
use decompilation_craft::model::{Database, ExtraXref};
use eframe::egui;
use std::cell::Cell;

thread_local! {
    // egui Window fade-in animation needs time to advance; a real app's
    // clock does this, while a RawInput with no time stays at 0 forever.
    static FRAME_TIME: Cell<f64> = const { Cell::new(0.0) };
}

fn frame(ctx: &egui::Context, app: &mut DecompApp, events: Vec<egui::Event>) -> egui::FullOutput {
    let time = FRAME_TIME.with(|clock| {
        let next = clock.get() + 0.1;
        clock.set(next);
        next
    });
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 800.0),
        )),
        time: Some(time),
        events,
        ..Default::default()
    };
    let mut output = ctx.run_ui(input, |ui| app.draw_window(ui, || None));
    output.textures_delta.clear();
    assert!(!output.shapes.is_empty(), "app drew nothing");
    output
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

fn click_pos(ctx: &egui::Context, app: &mut DecompApp, pos: egui::Pos2) -> egui::FullOutput {
    let _ = press(ctx, app, pos);
    let _ = release(ctx, app, pos);
    frame(ctx, app, vec![])
}

fn text_center_matching(
    output: &egui::FullOutput,
    region: egui::Rect,
    predicate: impl Fn(&str) -> bool,
) -> Option<egui::Pos2> {
    output.shapes.iter().find_map(|clipped| {
        if let egui::Shape::Text(text) = &clipped.shape
            && region.contains(text.pos)
            && predicate(text.galley.text().trim())
        {
            Some(text.pos + text.galley.size() * 0.5)
        } else {
            None
        }
    })
}

fn text_center_exact(
    output: &egui::FullOutput,
    needle: &str,
    region: egui::Rect,
) -> Option<egui::Pos2> {
    text_center_matching(output, region, |text| text == needle)
}

fn text_center_containing(
    output: &egui::FullOutput,
    needle: &str,
    region: egui::Rect,
) -> Option<egui::Pos2> {
    text_center_matching(output, region, |text| text.contains(needle))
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

fn screen() -> egui::Rect {
    egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1280.0, 800.0))
}

fn menu_bar() -> egui::Rect {
    egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1280.0, 40.0))
}

fn top_bar() -> egui::Rect {
    egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1280.0, 80.0))
}

fn left_dock() -> egui::Rect {
    egui::Rect::from_min_max(egui::pos2(0.0, 40.0), egui::pos2(300.0, 760.0))
}

fn click_menu_item(
    ctx: &egui::Context,
    app: &mut DecompApp,
    menu: &str,
    item: &str,
    region: egui::Rect,
) -> egui::FullOutput {
    let first = frame(ctx, app, vec![]);
    let menu_pos = text_center_exact(&first, menu, menu_bar())
        .unwrap_or_else(|| panic!("{menu} menu in top bar"));
    let _ = click_pos(ctx, app, menu_pos);
    let opened = frame(ctx, app, vec![]);
    let item_pos = text_center_exact(&opened, item, region)
        .unwrap_or_else(|| panic!("{item} item in {menu} menu"));
    let _ = click_pos(ctx, app, item_pos);
    frame(ctx, app, vec![])
}

#[test]
fn xrefs_dock_lists_refs_click_navigates_and_handles_empty_db() {
    let ctx = egui::Context::default();
    let path = common::unique_temp_path("guicov-xrefs");
    let _ = std::fs::remove_file(&path);
    let mut app = DecompApp::with_settings_path(path.clone());

    let first = frame(&ctx, &mut app, vec![]);
    let xrefs_pos =
        text_center_exact(&first, "Xrefs", left_dock()).expect("Xrefs tab in left dock");
    let _ = click_pos(&ctx, &mut app, xrefs_pos);
    let drawn = frame(&ctx, &mut app, vec![]);

    assert_eq!(app.xref_target_addr(), Some(0x401180));
    assert!(
        has_text(&drawn, "Cross-references 0x401180"),
        "Xrefs pane header not drawn"
    );
    assert!(has_text(&drawn, "Xrefs to 0x401180"));
    assert!(has_text(&drawn, "Xrefs from 0x401180"));

    let (to, from) = app.current_xrefs();
    assert!(
        !to.is_empty(),
        "check_license should have callers in the demo database"
    );
    assert!(
        !from.is_empty(),
        "check_license should have outgoing refs in the demo database"
    );
    let caller = to
        .iter()
        .find(|entry| entry.iscode && entry.ty == 17)
        .expect("call check_license site in main");

    let row = format!("0x{:X}", caller.frm);
    let row_pos = text_center_containing(&drawn, &row, left_dock())
        .unwrap_or_else(|| panic!("xref row containing {row}"));
    let _ = click_pos(&ctx, &mut app, row_pos);
    let _ = frame(&ctx, &mut app, vec![]);
    assert_eq!(app.current_function_name(), Some("main"));
    assert_eq!(app.selected_address(), Some(caller.frm));

    // Helpers are panic-free on an empty database and include extra_xrefs.
    let empty = Database::default();
    assert!(xrefs_to(&empty, 0x401180).is_empty());
    assert!(xrefs_from(&empty, 0x401180).is_empty());
    let mut db = Database::default();
    db.extra_xrefs.push(ExtraXref {
        frm: 0x1000,
        to: 0x2000,
        ty: 20,
        iscode: true,
    });
    let extra_to = xrefs_to(&db, 0x2000);
    assert_eq!(extra_to.len(), 1);
    assert_eq!(extra_to[0].frm, 0x1000);
    assert!(extra_to[0].iscode);
    let extra_from = xrefs_from(&db, 0x1000);
    assert_eq!(extra_from.len(), 1);
    assert_eq!(extra_from[0].to, 0x2000);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn patch_dialog_opens_and_applies_patch_marks_modified_and_refreshes_listing() {
    let ctx = egui::Context::default();
    let path = common::unique_temp_path("guicov-patch");
    let _ = std::fs::remove_file(&path);
    let mut app = DecompApp::with_settings_path(path.clone());

    let dialog = click_menu_item(&ctx, &mut app, "Edit", "Patch bytes...", screen());
    assert!(
        has_text(&dialog, "Patch bytes"),
        "Patch bytes dialog missing"
    );
    assert!(
        has_text(&dialog, "No instruction encoder is available in this build"),
        "honest no-encoder note missing"
    );
    let cancel_pos =
        text_center_exact(&dialog, "Cancel", screen()).expect("Cancel button in patch dialog");
    let _ = click_pos(&ctx, &mut app, cancel_pos);
    let _ = frame(&ctx, &mut app, vec![]);

    assert!(!app.is_modified());
    assert!(app.apply_patch_text("0x401180", "zz").is_err());
    assert!(!app.is_modified());
    assert!(app.apply_patch_text("0xDEAD0000", "90").is_err());
    assert!(!app.is_modified());

    assert_eq!(app.apply_patch_text("0x401180", "90").unwrap(), 1);
    assert!(app.is_modified());
    assert_eq!(app.bytes_at(0x401180, 2), vec![0x90, 0x89]);
    assert_eq!(app.selected_address(), Some(0x401180));
    assert!(app.status_message().contains("patched 1 bytes at 0x401180"));

    // The listing must show the refreshed instruction, not the stale bytes.
    let before_listing = frame(&ctx, &mut app, vec![]);
    let listing_pos =
        text_center_exact(&before_listing, "Listing", top_bar()).expect("toolbar Listing selector");
    let _ = click_pos(&ctx, &mut app, listing_pos);
    let listing = frame(&ctx, &mut app, vec![]);
    assert!(has_text(&listing, "00401180"));
    assert!(
        has_text(&listing, "nop"),
        "patched instruction not re-decoded"
    );
    assert!(has_text(&listing, "| modified"), "modified marker missing");

    let _ = std::fs::remove_file(&path);
}

#[test]
fn find_bytes_dialog_opens_and_jumps_for_hex_ascii_and_wildcards() {
    let ctx = egui::Context::default();
    let path = common::unique_temp_path("guicov-find-bytes");
    let _ = std::fs::remove_file(&path);
    let mut app = DecompApp::with_settings_path(path.clone());

    let dialog = click_menu_item(
        &ctx,
        &mut app,
        "Search",
        "Find bytes... (Ctrl+Shift+F)",
        screen(),
    );
    assert!(has_text(&dialog, "Find bytes"), "Find bytes dialog missing");
    assert!(has_text(&dialog, "ASCII text (?? = wildcard)"));
    let cancel_pos =
        text_center_exact(&dialog, "Cancel", screen()).expect("Cancel button in Find bytes dialog");
    let _ = click_pos(&ctx, &mut app, cancel_pos);
    let _ = frame(&ctx, &mut app, vec![]);

    let found = app
        .find_bytes_text("55 48 89 E5 ?? 83 EC 70", false)
        .unwrap();
    assert_eq!(found, Some(0x4010B0));
    assert_eq!(app.current_function_name(), Some("main"));
    assert_eq!(app.selected_address(), Some(0x4010B0));
    assert!(app.status_message().contains("found bytes at 0x4010B0"));

    let found = app.find_bytes_text("Usage: ./crackme", true).unwrap();
    assert_eq!(found, Some(0x403000));
    assert_eq!(app.selected_address(), Some(0x403000));

    let found = app.find_bytes_text("Usage??", true).unwrap();
    assert_eq!(found, Some(0x403000));

    assert!(app.find_bytes_text("zz", false).is_err());
    assert_eq!(
        app.find_bytes_text("DE AD BE EF 13 37", false).unwrap(),
        None
    );
    assert_eq!(app.status_message(), "bytes not found");

    let _ = std::fs::remove_file(&path);
}

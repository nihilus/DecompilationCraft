# Keyboard shortcuts

Shortcuts handled by the GUI (`src/gui/app.rs`, `handle_keyboard`). The global
shortcuts below are ignored while a widget has focus (the handler returns
early when `ctx.memory(...).focused()` is `Some` — in practice, while a
text field is being edited); `Enter` applies inside the dialogs named
there. `Ctrl+…` uses egui's command modifier (Ctrl on Windows/Linux,
Cmd on macOS).

| Keys | Action |
|---|---|
| `F5` | Re-decompile the current function |
| `F2` | Toggle a breakpoint at the selected listing address (does nothing if none is selected) |
| `Ctrl+B` | Toggle a bookmark at the cursor address (the selected listing address, else the current function; Ctrl or Cmd, with no Alt/Shift held) |
| `Tab` | Cycle view: Pseudocode → Listing → SSA → Pseudocode (from Hex View, go to Pseudocode) |
| `Ctrl+G` | Open the Jump to address dialog (prefilled with the selected listing address) |
| `Ctrl+F` | Open the Find in pseudocode dialog |
| `Ctrl+Shift+F` | Open the Find bytes dialog (hex pattern or ASCII text, `??` wildcard) |
| `Ctrl+C` | Copy the displayed pseudocode lines (only when an identifier is selected or lines are displayed) |
| `Ctrl+P` | Print the current view |
| `N` | Rename the selected identifier (no modifiers; does nothing if none is selected) |
| `Y` | Retype the selected identifier (no modifiers; does nothing if none is selected) |
| `↑` / `↓` | Move one line/instruction, clamped (no wrap): in Pseudocode moves the pseudocode line and syncs the listing address; in Listing moves the instruction and syncs the pseudocode line; no-op in SSA and Hex Views |
| `Escape` | Clear the identifier selection |
| `Enter` | Submit the Jump, Find, Find bytes, Patch bytes, Attach-by-PID, Rename, or Retype dialog from its text field |

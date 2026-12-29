use decompilation_craft::model::{Database, Function, Instruction, Segment};
use decompilation_craft::project::{ProjectState, load, save};
use std::collections::{BTreeSet, HashMap};

#[test]
fn save_writes_v3_header_and_roundtrips() {
    let mut db = Database::new("v2_title", "x86-64");
    db.isa = "x86_64".to_string();
    db.format = "elf".to_string();
    db.entry = 0x401_000;
    db.segments = vec![Segment {
        name: ".text".to_string(),
        addr: 0x401_000,
        data: vec![0x31, 0xC0, 0xC3],
        file_offset: 0x1000,
        executable: true,
        writable: false,
    }];
    db.functions = vec![Function {
        addr: 0x401_000,
        end: 0x401_003,
        name: "v2_fn".to_string(),
        instructions: vec![Instruction::new(
            0x401_000,
            vec![0x31, 0xC0],
            "xor",
            "eax, eax",
        )],
        pseudo: Vec::new(),
        prototype: "int v2_fn(void)".to_string(),
        debug_locals: Vec::new(),
        library: None,
    }];
    let state = ProjectState {
        backend: "ghidra".to_string(),
        renames: HashMap::from([("old".to_string(), "new".to_string())]),
        breakpoints: BTreeSet::from([0x401_000]),
        bookmarks: BTreeSet::from([0x401_000, 0x401_108]),
        active_view: "listing".to_string(),
        selected_function: Some(0x401_000),
        ..Default::default()
    };

    let saved = save(&db, &state);
    assert_eq!(
        saved.lines().next(),
        Some("DCPROJ 3"),
        "writer must emit the v3 header:\n{saved}"
    );
    assert!(saved.contains("backend\tghidra\n"), "backend tag:\n{saved}");
    assert!(
        saved.contains("backend\tghidra\nview\tlisting\nsel\t401000\n"),
        "view/sel tags must follow backend:\n{saved}"
    );
    assert!(saved.contains("view\tlisting\n"), "view tag:\n{saved}");
    assert!(saved.contains("sel\t401000\n"), "sel tag:\n{saved}");
    assert!(
        saved.contains("breakpoint\t401000\n"),
        "breakpoint tag:\n{saved}"
    );
    assert!(
        saved.contains("bookmark\t401000\n"),
        "bookmark tag:\n{saved}"
    );
    assert!(
        saved.contains("bookmark\t401108\n"),
        "bookmark tag:\n{saved}"
    );

    let (loaded, loaded_state) = load(&saved).expect("v3 project should load");
    assert_eq!(loaded.title, "v2_title");
    assert_eq!(loaded.entry, 0x401_000);
    assert_eq!(loaded.functions.len(), 1);
    assert_eq!(loaded.functions[0].name, "v2_fn");
    assert_eq!(loaded_state.backend, "ghidra");
    assert_eq!(loaded_state.active_view, "listing");
    assert_eq!(loaded_state.selected_function, Some(0x401_000));
    assert!(loaded_state.breakpoints.contains(&0x401_000));
    assert_eq!(
        loaded_state.bookmarks,
        BTreeSet::from([0x401_000, 0x401_108])
    );
    assert_eq!(
        loaded_state.renames.get("old").map(String::as_str),
        Some("new")
    );
}

#[test]
fn hand_built_v1_loads_with_defaults() {
    // Exactly the layout the v1 writer produced (and the loader expects):
    // `DCPROJ 1` header, tab-separated tags, hex addresses, `end` terminator.
    let v1 = concat!(
        "DCPROJ 1\n",
        "title\tv1_title\n",
        "path\t/v1/bin\n",
        "arch\tx86-64\n",
        "isa\tx86_64\n",
        "format\telf\n",
        "entry\t401000\n",
        "backend\tghidra\n",
        "segment\t.text\t401000\t1000\t1\t0\t31C0C3\n",
        "function\t401000\t401003\tv1_fn\tint v1_fn(void)\n",
        "ins\t401000\t31C0\txor\teax, eax\t\t-\t-\tnormal\n",
        "endfunction\n",
        "rename\told_name\tnew_name\n",
        "breakpoint\t401000\n",
        "end\n",
    );
    let (db, state) = load(v1).expect("v1 project should load");
    assert_eq!(db.title, "v1_title");
    assert_eq!(db.entry, 0x401_000);
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].data, vec![0x31, 0xC0, 0xC3]);
    assert!(db.segments[0].executable);
    assert_eq!(db.functions.len(), 1);
    assert_eq!(db.functions[0].name, "v1_fn");
    assert_eq!(db.functions[0].instructions.len(), 1);
    assert_eq!(state.backend, "ghidra");
    assert!(state.breakpoints.contains(&0x401_000));
    assert_eq!(
        state.renames.get("old_name").map(String::as_str),
        Some("new_name")
    );
    assert!(state.var_renames.is_empty());
    assert!(state.retypes.is_empty());
    assert_eq!(state.active_view, "pseudocode");
    assert_eq!(state.selected_function, None);
    assert!(state.bookmarks.is_empty());

    // A v1 body without backend/breakpoint tags loads with the loader
    // defaults: backend "hexrays", empty breakpoints/renames.
    let v1_minimal = "DCPROJ 1\ntitle\tminimal\nend\n";
    let (db, state) = load(v1_minimal).expect("minimal v1 project should load");
    assert_eq!(db.title, "minimal");
    assert_eq!(state.backend, "hexrays");
    assert!(state.breakpoints.is_empty());
    assert!(state.renames.is_empty());
}

#[test]
fn hand_built_v2_loads_with_view_defaults() {
    let v2 = concat!(
        "DCPROJ 2\n",
        "title\tv2_title\n",
        "backend\tghidra\n",
        "function\t401000\t401003\tv2_fn\tint v2_fn(void)\n",
        "endfunction\n",
        "end\n",
    );
    let (db, state) = load(v2).expect("v2 project should load");
    assert_eq!(db.title, "v2_title");
    assert_eq!(db.functions.len(), 1);
    assert_eq!(state.backend, "ghidra");
    assert_eq!(state.active_view, "pseudocode");
    assert_eq!(state.selected_function, None);
    assert!(state.bookmarks.is_empty());
}

#[test]
fn hand_built_v3_view_listing_restores_fields() {
    let v3 = concat!(
        "DCPROJ 3\n",
        "title\tv3_title\n",
        "backend\tghidra\n",
        "view\tlisting\n",
        "sel\t401000\n",
        "futuretag\twhatever\n",
        "function\t401000\t401003\tv3_fn\tint v3_fn(void)\n",
        "endfunction\n",
        "end\n",
    );
    let (db, state) = load(v3).expect("v3 project should load");
    assert_eq!(db.title, "v3_title");
    assert_eq!(state.active_view, "listing");
    assert_eq!(state.selected_function, Some(0x401_000));

    let v3_none = "DCPROJ 3\ntitle\tnone_title\nview\thex\nsel\t-\nend\n";
    let (_, state) = load(v3_none).expect("v3 project with sel - should load");
    assert_eq!(state.active_view, "hex");
    assert_eq!(state.selected_function, None);
}

#[test]
fn future_and_malformed_versions_are_rejected() {
    for (text, needle) in [
        (
            "DCPROJ 4\ntitle\tx\nend\n",
            "unsupported project version: 4",
        ),
        ("DCPROJ 99\nend\n", "unsupported project version: 99"),
        ("DCPROJ 0\nend\n", "unsupported project version: 0"),
        ("DCPROJ x\nend\n", "unsupported project version"),
        ("DCPROJ\nend\n", "not a DCPROJ file"),
        ("NOPE 2\nend\n", "not a DCPROJ file"),
        ("", "not a DCPROJ file"),
    ] {
        match load(text) {
            Err(err) => assert!(
                err.contains(needle),
                "error for {text:?} must contain {needle:?}, got {err:?}"
            ),
            Ok(_) => panic!("{text:?} must be rejected"),
        }
    }
}

use decompilation_craft::model::{
    DataString, Database, Function, Import, InstrKind, Instruction, LocalType, PseudoLine, Segment,
};
use decompilation_craft::project::{ProjectState, load, save};
use std::collections::{BTreeSet, HashMap};

#[test]
fn project_roundtrip_preserves_database_and_state() {
    let mut ret = Instruction::new(0x401_002, vec![0xC3], "ret", "");
    ret.kind = InstrKind::Ret;

    let mut db = Database::new("roundtrip_title", "x86-64");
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
        name: "roundtrip_fn".to_string(),
        instructions: vec![
            Instruction::new(0x401_000, vec![0x31, 0xC0], "xor", "eax, eax"),
            ret,
        ],
        pseudo: vec![
            PseudoLine::new(0, "int roundtrip_fn(void)", Some(0x401_000)),
            PseudoLine::new(1, "return 0;", Some(0x401_002)),
        ],
        prototype: "int roundtrip_fn(void)".to_string(),
        debug_locals: vec!["input_len".to_string()],
        library: Some((
            "__roundtrip_fn_lib".to_string(),
            "libroundtrip.a".to_string(),
        )),
    }];
    db.imports = vec![Import {
        name: "puts".to_string(),
        addr: Some(0x403_000),
    }];
    db.strings = vec![DataString {
        addr: 0x402_000,
        text: "hello, roundtrip!".to_string(),
        ..Default::default()
    }];
    db.local_types = vec![LocalType {
        name: "point_t".to_string(),
        size: 8,
        fields: vec![
            ("int".to_string(), "x".to_string(), 0),
            ("int".to_string(), "y".to_string(), 4),
        ],
    }];

    let state = ProjectState {
        backend: "ghidra".to_string(),
        renames: HashMap::from([("old_name".to_string(), "new_name".to_string())]),
        breakpoints: BTreeSet::from([0x401_000]),
        ..Default::default()
    };

    let saved = save(&db, &state);
    assert!(
        saved.starts_with("DCPROJ"),
        "saved project must start with DCPROJ header:\n{saved}"
    );

    let (loaded, loaded_state) = load(&saved).expect("saved project should load");

    assert_eq!(loaded.title, "roundtrip_title");
    assert_eq!(loaded.arch, "x86-64");
    assert_eq!(loaded.isa, "x86_64");
    assert_eq!(loaded.format, "elf");
    assert_eq!(loaded.entry, 0x401_000);

    assert_eq!(loaded.segments.len(), 1);
    assert_eq!(loaded.segments[0].name, ".text");
    assert_eq!(loaded.segments[0].addr, 0x401_000);
    assert_eq!(loaded.segments[0].data.len(), 3);
    assert_eq!(loaded.segments[0].data, vec![0x31, 0xC0, 0xC3]);
    assert!(loaded.segments[0].executable);
    assert!(!loaded.segments[0].writable);

    assert_eq!(loaded.functions.len(), 1);
    let func = &loaded.functions[0];
    assert_eq!(func.addr, 0x401_000);
    assert_eq!(func.end, 0x401_003);
    assert_eq!(func.name, "roundtrip_fn");
    assert_eq!(func.prototype, "int roundtrip_fn(void)");

    assert_eq!(func.instructions.len(), 2);
    assert_eq!(func.instructions[0].addr, 0x401_000);
    assert_eq!(func.instructions[0].mnemonic, "xor");
    assert_eq!(func.instructions[0].operands, "eax, eax");
    assert_eq!(func.instructions[0].bytes, vec![0x31, 0xC0]);
    assert_eq!(func.instructions[1].addr, 0x401_002);
    assert_eq!(func.instructions[1].mnemonic, "ret");
    assert_eq!(func.instructions[1].operands, "");
    assert_eq!(func.instructions[1].bytes, vec![0xC3]);
    assert_eq!(func.instructions[1].kind, InstrKind::Ret);

    assert_eq!(func.pseudo.len(), 2);
    assert_eq!(func.pseudo[0].indent, 0);
    assert_eq!(func.pseudo[0].text, "int roundtrip_fn(void)");
    assert_eq!(func.pseudo[0].addr, Some(0x401_000));
    assert_eq!(func.pseudo[1].indent, 1);
    assert_eq!(func.pseudo[1].text, "return 0;");
    assert_eq!(func.pseudo[1].addr, Some(0x401_002));

    assert_eq!(
        func.library,
        Some((
            "__roundtrip_fn_lib".to_string(),
            "libroundtrip.a".to_string()
        ))
    );
    assert_eq!(func.debug_locals, vec!["input_len".to_string()]);

    assert_eq!(loaded.imports.len(), 1);
    assert_eq!(loaded.imports[0].name, "puts");
    assert_eq!(loaded.imports[0].addr, Some(0x403_000));

    assert_eq!(loaded.strings.len(), 1);
    assert_eq!(loaded.strings[0].addr, 0x402_000);
    assert_eq!(loaded.strings[0].text, "hello, roundtrip!");

    assert_eq!(loaded.local_types.len(), 1);
    assert_eq!(loaded.local_types[0].name, "point_t");
    assert_eq!(loaded.local_types[0].size, 8);
    assert_eq!(loaded.local_types[0].fields.len(), 2);
    assert_eq!(loaded.local_types[0].fields[0].0, "int");
    assert_eq!(loaded.local_types[0].fields[0].1, "x");
    assert_eq!(loaded.local_types[0].fields[0].2, 0);
    assert_eq!(loaded.local_types[0].fields[1].0, "int");
    assert_eq!(loaded.local_types[0].fields[1].1, "y");
    assert_eq!(loaded.local_types[0].fields[1].2, 4);

    assert_eq!(loaded_state.backend, "ghidra");
    assert_eq!(
        loaded_state.renames.get("old_name").map(String::as_str),
        Some("new_name")
    );
    assert!(loaded_state.breakpoints.contains(&0x401_000));
}

#[test]
fn data_symbols_roundtrip() {
    let mut db = decompilation_craft::model::Database::new("t", "x86_64");
    db.data_symbols.push((0x401000, "my_data".to_string()));
    db.data_symbols.push((0x402000, "other\tname".to_string()));
    let text = decompilation_craft::project::save(
        &db,
        &decompilation_craft::project::ProjectState::default(),
    );
    let (loaded, _) = decompilation_craft::project::load(&text).expect("reload project");
    assert_eq!(loaded.data_symbols, db.data_symbols);
}

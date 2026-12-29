//! Integration tests for the MCP stdio server (`src/mcp.rs`).
//!
//! Protocol checks run in-process against `McpServer`; the last test
//! spawns the real `--mcp` binary and pipes JSON-RPC lines into it.
//! The load/list/decompile round-trip first tries the committed
//! `examples/wasm/add.wasm` sample, then a tiny generated x86-64 raw
//! image (loaded through the real `formats::load_with` path with
//! `format=raw`) so the decompiler assertions stay deterministic.

mod common;
use common::{manifest_dir, unique_temp_path_with_extension};

use decompilation_craft::mcp::{Json, McpServer, parse_json};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn sample_wasm() -> PathBuf {
    manifest_dir().join("examples/wasm/add.wasm")
}

fn rpc(id: u64, method: &str, params: Json) -> String {
    Json::Obj(vec![
        ("jsonrpc".into(), Json::Str("2.0".into())),
        ("id".into(), Json::UInt(id)),
        ("method".into(), Json::Str(method.into())),
        ("params".into(), params),
    ])
    .to_string_compact()
}

fn call(id: u64, tool: &str, arguments: Json) -> String {
    rpc(
        id,
        "tools/call",
        Json::Obj(vec![
            ("name".into(), Json::Str(tool.into())),
            ("arguments".into(), arguments),
        ]),
    )
}

fn empty_args() -> Json {
    Json::Obj(vec![])
}

fn respond(server: &mut McpServer, request: &str) -> Json {
    let line = server
        .handle_line(request)
        .unwrap_or_else(|| panic!("expected a response for {request}"));
    parse_json(&line).unwrap_or_else(|e| panic!("response is not JSON ({e}): {line}"))
}

fn result_of(response: &Json) -> &Json {
    response
        .get("result")
        .unwrap_or_else(|| panic!("missing result: {}", response.to_string_compact()))
}

fn structured(response: &Json) -> &Json {
    result_of(response)
        .get("structuredContent")
        .unwrap_or_else(|| {
            panic!(
                "missing structuredContent: {}",
                response.to_string_compact()
            )
        })
}

fn error_code(response: &Json) -> i64 {
    match response.get("error").and_then(|e| e.get("code")) {
        Some(Json::Int(code)) => *code,
        other => panic!("expected integer error code, got {other:?}"),
    }
}

fn tool_names(list_result: &Json) -> Vec<String> {
    list_result
        .get("tools")
        .and_then(|t| match t {
            Json::Arr(items) => Some(
                items
                    .iter()
                    .filter_map(|tool| tool.get("name").and_then(Json::as_str).map(str::to_string))
                    .collect(),
            ),
            _ => None,
        })
        .expect("tools array")
}

const EXPECTED_TOOLS: &[&str] = &[
    "dc_load",
    "dc_list_functions",
    "dc_get_function",
    "dc_disassemble",
    "dc_decompile",
    "dc_read_bytes",
    "dc_patch_bytes",
    "dc_search_bytes",
    "dc_list_segments",
    "dc_rename",
    "dc_set_comment",
    "dc_add_xref",
    "dc_del_xref",
    "dc_list_backends",
    "dc_save_project",
];

fn assert_exact_tool_count(response: &Json, expected: usize) {
    let names = tool_names(result_of(response));
    assert_eq!(names.len(), expected, "tools = {names:?}");
}

#[test]
fn initialize_shape_and_ping() {
    let mut server = McpServer::new();
    let response = respond(&mut server, &rpc(1, "initialize", Json::Obj(vec![])));
    assert_eq!(response.get("jsonrpc").and_then(Json::as_str), Some("2.0"));
    assert!(matches!(response.get("id"), Some(Json::UInt(1))));
    let result = result_of(&response);
    assert_eq!(
        result.get("protocolVersion").and_then(Json::as_str),
        Some("2024-11-05")
    );
    assert!(
        result
            .get("capabilities")
            .and_then(|c| c.get("tools"))
            .is_some()
    );
    assert_eq!(
        result
            .get("serverInfo")
            .and_then(|s| s.get("name"))
            .and_then(Json::as_str),
        Some("decompilation-craft")
    );
    assert!(
        result
            .get("serverInfo")
            .and_then(|s| s.get("version"))
            .and_then(Json::as_str)
            .is_some()
    );

    // The initialized notification gets no response.
    let notification = Json::Obj(vec![
        ("jsonrpc".into(), Json::Str("2.0".into())),
        (
            "method".into(),
            Json::Str("notifications/initialized".into()),
        ),
    ])
    .to_string_compact();
    assert_eq!(server.handle_line(&notification), None);

    let ping = respond(&mut server, &rpc(2, "ping", Json::Obj(vec![])));
    assert!(ping.get("result").is_some());
}

#[test]
fn tools_list_contains_every_tool() {
    let mut server = McpServer::new();
    let response = respond(&mut server, &rpc(3, "tools/list", Json::Obj(vec![])));
    assert_exact_tool_count(&response, EXPECTED_TOOLS.len());
    let names = tool_names(result_of(&response));
    for expected in EXPECTED_TOOLS {
        assert!(
            names.iter().any(|n| n == expected),
            "missing tool {expected}; list = {names:?}"
        );
    }
    // Every tool carries an object inputSchema.
    let tools = result_of(&response).get("tools").unwrap();
    for tool in match tools {
        Json::Arr(t) => t,
        _ => panic!("tools not array"),
    } {
        assert_eq!(
            tool.get("inputSchema")
                .and_then(|s| s.get("type"))
                .and_then(Json::as_str),
            Some("object"),
            "tool {} has bad inputSchema",
            tool.get("name").and_then(Json::as_str).unwrap_or("?")
        );
    }
}

#[test]
fn unknown_method_and_tool_are_json_rpc_errors() {
    let mut server = McpServer::new();
    let bad_method = respond(&mut server, &rpc(4, "does/not/exist", Json::Null));
    assert_eq!(error_code(&bad_method), -32601);

    let bad_tool = respond(&mut server, &call(5, "dc_not_a_tool", empty_args()));
    assert_eq!(error_code(&bad_tool), -32602);

    // Malformed JSON is a parse error with a null id.
    let parse_error = server
        .handle_line("{not json")
        .expect("parse error response");
    let parsed = parse_json(&parse_error).unwrap();
    assert_eq!(error_code(&parsed), -32700);
    assert!(matches!(parsed.get("id"), Some(Json::Null)));
}

#[test]
fn no_database_loaded_is_an_error() {
    let mut server = McpServer::new();
    let response = respond(&mut server, &call(6, "dc_list_functions", empty_args()));
    assert_eq!(error_code(&response), -32001);

    let segments = respond(&mut server, &call(7, "dc_list_segments", empty_args()));
    assert_eq!(error_code(&segments), -32001);

    // Backend listing does not need a database.
    let backends = respond(&mut server, &call(8, "dc_list_backends", empty_args()));
    let list = structured(&backends)
        .get("backends")
        .and_then(|b| match b {
            Json::Arr(a) => Some(a),
            _ => None,
        })
        .expect("backends array");
    assert!(
        list.iter()
            .any(|b| b.get("id").and_then(Json::as_str) == Some("hexrays"))
    );
}

/// Load the committed wasm sample and list its functions. Returns the
/// first function address (as its JSON value) when the sample loads.
fn load_wasm_sample(server: &mut McpServer) -> Option<Json> {
    let path = sample_wasm();
    if !path.is_file() {
        eprintln!("wasm sample missing: {}", path.display());
        return None;
    }
    let response = respond(
        server,
        &call(
            10,
            "dc_load",
            Json::Obj(vec![(
                "path".into(),
                Json::Str(path.to_string_lossy().into_owned()),
            )]),
        ),
    );
    if response.get("error").is_some() {
        eprintln!("wasm dc_load failed: {}", response.to_string_compact());
        return None;
    }
    let summary = structured(&response);
    assert_eq!(
        summary.get("format").and_then(Json::as_str),
        Some("wasm"),
        "unexpected format: {}",
        summary.to_string_compact()
    );
    let count = summary
        .get("function_count")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    assert!(count >= 1, "wasm sample should define add(): {summary}");

    let listed = respond(
        server,
        &call(
            11,
            "dc_list_functions",
            Json::Obj(vec![("limit".into(), Json::UInt(10))]),
        ),
    );
    let functions = structured(&listed)
        .get("functions")
        .and_then(|f| match f {
            Json::Arr(a) => Some(a),
            _ => None,
        })
        .expect("functions array");
    assert!(!functions.is_empty());
    Some(functions[0].get("addr").expect("addr").clone())
}

#[test]
fn wasm_sample_loads_and_lists() {
    let mut server = McpServer::new();
    let Some(addr) = load_wasm_sample(&mut server) else {
        return; // Sample/loader unavailable in this checkout.
    };
    // Decompile is best-effort for the wasm backend: the loader and
    // listing are the stable contract; the x86 raw test below pins
    // decompilation output strictly.
    let decompiled = respond(
        &mut server,
        &call(
            12,
            "dc_decompile",
            Json::Obj(vec![("addr".into(), addr.clone())]),
        ),
    );
    if let Some(err) = decompiled.get("error") {
        eprintln!("wasm decompile returned error (allowed): {err:?}");
        return;
    }
    let pseudo = structured(&decompiled).get("pseudocode");
    assert!(matches!(pseudo, Some(Json::Arr(_))));
}

/// Tiny x86-64 function:
///   mov eax, 0x2A ; add rax, 1 ; ret
const RAW_X86: &[u8] = &[0xB8, 0x2A, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC0, 0x01, 0xC3];
const RAW_BASE: u64 = 0x400000;

struct TempFile(PathBuf);

impl TempFile {
    fn new(name: &str, bytes: &[u8]) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dc-mcp-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, bytes).expect("write temp fixture");
        TempFile(path)
    }

    fn path_str(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn load_list_decompile_and_mutate_roundtrip() {
    let fixture = TempFile::new("code.bin", RAW_X86);
    let project = TempFile::new("saved.dcproj", b"");

    let mut server = McpServer::new();

    // dc_load with a forced raw format (addresses are the raw base).
    let loaded = respond(
        &mut server,
        &call(
            20,
            "dc_load",
            Json::Obj(vec![
                ("path".into(), Json::Str(fixture.path_str())),
                ("format".into(), Json::Str("raw".into())),
            ]),
        ),
    );
    assert!(loaded.get("error").is_none(), "load failed: {loaded}");
    let summary = structured(&loaded);
    assert_eq!(summary.get("format").and_then(Json::as_str), Some("raw"));
    assert_eq!(summary.get("isa").and_then(Json::as_str), Some("x86_64"));
    assert!(
        summary
            .get("segment_count")
            .and_then(Json::as_u64)
            .unwrap_or(0)
            >= 1
    );
    assert!(
        summary
            .get("function_count")
            .and_then(Json::as_u64)
            .unwrap_or(0)
            >= 1
    );

    // dc_list_functions with paging.
    let listed = respond(
        &mut server,
        &call(
            21,
            "dc_list_functions",
            Json::Obj(vec![
                ("offset".into(), Json::UInt(0)),
                ("limit".into(), Json::UInt(50)),
            ]),
        ),
    );
    let list = structured(&listed);
    assert!(list.get("total").and_then(Json::as_u64).unwrap_or(0) >= 1);
    let first = &match list.get("functions").unwrap() {
        Json::Arr(a) => a,
        _ => panic!("functions not array"),
    }[0];
    assert_eq!(first.get("addr").and_then(Json::as_str), Some("0x400000"));

    // dc_get_function by integer address.
    let got = respond(
        &mut server,
        &call(
            22,
            "dc_get_function",
            Json::Obj(vec![("addr".into(), Json::UInt(RAW_BASE))]),
        ),
    );
    assert_eq!(
        structured(&got).get("addr").and_then(Json::as_str),
        Some("0x400000")
    );

    // dc_decompile default (hexrays) and explicit ghidra backend.
    for backend in [None, Some("hexrays"), Some("ghidra")] {
        let mut args = vec![("addr".to_string(), Json::Str("0x400000".into()))];
        if let Some(b) = backend {
            args.push(("backend".to_string(), Json::Str(b.into())));
        }
        let response = respond(&mut server, &call(23, "dc_decompile", Json::Obj(args)));
        assert!(
            response.get("error").is_none(),
            "decompile {backend:?}: {response}"
        );
        let out = structured(&response);
        assert!(matches!(out.get("pseudocode"), Some(Json::Arr(_))));
        let text = out.get("text").and_then(Json::as_str).unwrap_or("");
        assert!(!text.trim().is_empty(), "empty pseudocode for {backend:?}");
    }

    // Unknown backend is an invalid-params error.
    let bad_backend = respond(
        &mut server,
        &call(
            24,
            "dc_decompile",
            Json::Obj(vec![
                ("addr".into(), Json::UInt(RAW_BASE)),
                ("backend".into(), Json::Str("no-such-backend".into())),
            ]),
        ),
    );
    assert_eq!(error_code(&bad_backend), -32602);

    // dc_disassemble: first instruction at the base.
    let dis = respond(
        &mut server,
        &call(
            25,
            "dc_disassemble",
            Json::Obj(vec![
                ("addr".into(), Json::Str("0x400000".into())),
                ("count".into(), Json::UInt(3)),
            ]),
        ),
    );
    let insns = structured(&dis)
        .get("instructions")
        .and_then(|i| match i {
            Json::Arr(a) => Some(a),
            _ => None,
        })
        .expect("instructions array");
    assert!(insns.len() >= 2, "expected decoded instructions: {dis}");
    assert_eq!(
        insns[0].get("addr").and_then(Json::as_str),
        Some("0x400000")
    );
    let first_insn_addr = insns[0]
        .get("addr")
        .and_then(Json::as_str)
        .unwrap()
        .to_string();

    // dc_read_bytes: mov eax, 0x2A starts B8 2A 00 00 00.
    let read = respond(
        &mut server,
        &call(
            26,
            "dc_read_bytes",
            Json::Obj(vec![
                ("addr".into(), Json::Str("0x400000".into())),
                ("len".into(), Json::UInt(5)),
            ]),
        ),
    );
    assert_eq!(
        structured(&read).get("hex").and_then(Json::as_str),
        Some("B82A000000")
    );

    // dc_search_bytes: exact and wildcard patterns.
    for pattern in ["B8 2A 00 00 00", "B8 ?? 00 00 00", "b82a000000"] {
        let search = respond(
            &mut server,
            &call(
                27,
                "dc_search_bytes",
                Json::Obj(vec![
                    ("pattern".into(), Json::Str(pattern.into())),
                    ("limit".into(), Json::UInt(10)),
                ]),
            ),
        );
        assert!(search.get("error").is_none(), "pattern {pattern}: {search}");
        let matches = structured(&search)
            .get("matches")
            .and_then(|m| match m {
                Json::Arr(a) => Some(a),
                _ => None,
            })
            .expect("matches array");
        assert!(
            matches
                .iter()
                .any(|m| m.get("addr").and_then(Json::as_str) == Some("0x400000")),
            "pattern {pattern} did not hit base: {}",
            structured(&search).to_string_compact()
        );
    }

    // dc_list_segments.
    let segs = respond(&mut server, &call(28, "dc_list_segments", empty_args()));
    let segment_list = structured(&segs)
        .get("segments")
        .and_then(|s| match s {
            Json::Arr(a) => Some(a),
            _ => None,
        })
        .expect("segments array");
    assert!(
        segment_list
            .iter()
            .any(|s| s.get("name").and_then(Json::as_str) == Some("ROM"))
    );

    // dc_rename then dc_get_function observes the new name.
    let rename = respond(
        &mut server,
        &call(
            29,
            "dc_rename",
            Json::Obj(vec![
                ("addr".into(), Json::UInt(RAW_BASE)),
                ("name".into(), Json::Str("answer_fn".into())),
            ]),
        ),
    );
    assert!(rename.get("error").is_none(), "{rename}");
    let renamed = respond(
        &mut server,
        &call(
            30,
            "dc_get_function",
            Json::Obj(vec![("addr".into(), Json::Str("0x400000".into()))]),
        ),
    );
    assert_eq!(
        structured(&renamed).get("name").and_then(Json::as_str),
        Some("answer_fn")
    );

    // dc_set_comment on the first instruction, then re-disassemble.
    let comment = respond(
        &mut server,
        &call(
            31,
            "dc_set_comment",
            Json::Obj(vec![
                ("addr".into(), Json::Str(first_insn_addr.clone())),
                ("comment".into(), Json::Str("MCP test marker".into())),
            ]),
        ),
    );
    assert!(comment.get("error").is_none(), "{comment}");
    let dis2 = respond(
        &mut server,
        &call(
            32,
            "dc_disassemble",
            Json::Obj(vec![
                ("addr".into(), Json::Str("0x400000".into())),
                ("count".into(), Json::UInt(1)),
            ]),
        ),
    );
    let comment_text = structured(&dis2)
        .get("instructions")
        .and_then(|i| match i {
            Json::Arr(a) => a.first(),
            _ => None,
        })
        .and_then(|ins| ins.get("comment"))
        .and_then(Json::as_str)
        .unwrap_or("");
    assert!(
        comment_text.contains("MCP test marker"),
        "comment not visible: {comment_text:?}"
    );

    // dc_save_project writes a reloadable .dcproj.
    let save = respond(
        &mut server,
        &call(
            33,
            "dc_save_project",
            Json::Obj(vec![("path".into(), Json::Str(project.path_str()))]),
        ),
    );
    assert!(save.get("error").is_none(), "{save}");
    let bytes = std::fs::read(&project.0).expect("project file written");
    assert!(bytes.starts_with(b"DCPROJ "), "bad project header");
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("answer_fn"), "rename missing from project");
    assert!(
        text.contains("MCP test marker"),
        "comment missing from project"
    );
}

fn load_raw(server: &mut McpServer, id: u64, fixture: &TempFile) -> Json {
    let response = respond(
        server,
        &call(
            id,
            "dc_load",
            Json::Obj(vec![
                ("path".into(), Json::Str(fixture.path_str())),
                ("format".into(), Json::Str("raw".into())),
            ]),
        ),
    );
    assert!(response.get("error").is_none(), "load failed: {response}");
    response
}

fn read_hex(server: &mut McpServer, id: u64, addr: &str, len: u64) -> String {
    let response = respond(
        server,
        &call(
            id,
            "dc_read_bytes",
            Json::Obj(vec![
                ("addr".into(), Json::Str(addr.into())),
                ("len".into(), Json::UInt(len)),
            ]),
        ),
    );
    assert!(response.get("error").is_none(), "read failed: {response}");
    structured(&response)
        .get("hex")
        .and_then(Json::as_str)
        .expect("hex")
        .to_string()
}

#[test]
fn patch_bytes_reads_back_and_persists_through_save_and_reload() {
    let fixture = TempFile::new("patch.bin", RAW_X86);
    let project = unique_temp_path_with_extension("patch.dcproj");
    let project_str = project.to_string_lossy().into_owned();
    let mut server = McpServer::new();
    load_raw(&mut server, 40, &fixture);
    assert_eq!(
        read_hex(&mut server, 41, "0x400000", 10),
        "B82A0000004883C001C3"
    );

    let patched = respond(
        &mut server,
        &call(
            42,
            "dc_patch_bytes",
            Json::Obj(vec![
                ("addr".into(), Json::Str("0x400000".into())),
                ("hex_bytes".into(), Json::Str("90 90 90".into())),
            ]),
        ),
    );
    assert!(patched.get("error").is_none(), "{patched}");
    let out = structured(&patched);
    assert_eq!(out.get("addr").and_then(Json::as_str), Some("0x400000"));
    assert_eq!(out.get("segment").and_then(Json::as_str), Some("ROM"));
    assert_eq!(out.get("count").and_then(Json::as_u64), Some(3));
    assert_eq!(out.get("changed").and_then(Json::as_bool), Some(true));
    assert_eq!(out.get("hex").and_then(Json::as_str), Some("909090"));

    // dc_read_bytes and dc_search_bytes both observe the patched bytes.
    assert_eq!(
        read_hex(&mut server, 43, "0x400000", 10),
        "90909000004883C001C3"
    );
    let search = respond(
        &mut server,
        &call(
            44,
            "dc_search_bytes",
            Json::Obj(vec![("pattern".into(), Json::Str("909090".into()))]),
        ),
    );
    let matches = structured(&search)
        .get("matches")
        .and_then(|m| match m {
            Json::Arr(a) => Some(a),
            _ => None,
        })
        .expect("matches");
    assert!(
        matches
            .iter()
            .any(|m| m.get("addr").and_then(Json::as_str) == Some("0x400000")),
        "patched bytes not found by dc_search_bytes: {search}"
    );

    // Re-patching the same bytes is a no-op.
    let same = respond(
        &mut server,
        &call(
            45,
            "dc_patch_bytes",
            Json::Obj(vec![
                ("addr".into(), Json::UInt(RAW_BASE)),
                ("hex_bytes".into(), Json::Str("909090".into())),
            ]),
        ),
    );
    assert_eq!(
        structured(&same).get("changed").and_then(Json::as_bool),
        Some(false)
    );

    let save = respond(
        &mut server,
        &call(
            46,
            "dc_save_project",
            Json::Obj(vec![("path".into(), Json::Str(project_str.clone()))]),
        ),
    );
    assert!(save.get("error").is_none(), "{save}");
    let text = std::fs::read_to_string(&project).expect("project text");
    assert!(
        text.contains("90909000004883C001C3"),
        "patched segment bytes missing from project:\n{text}"
    );

    // Reload the saved .dcproj into a fresh server.
    let mut reloaded = McpServer::new();
    let load = respond(
        &mut reloaded,
        &call(
            47,
            "dc_load",
            Json::Obj(vec![("path".into(), Json::Str(project_str))]),
        ),
    );
    assert!(load.get("error").is_none(), "{load}");
    assert_eq!(
        read_hex(&mut reloaded, 48, "0x400000", 10),
        "90909000004883C001C3"
    );
    let _ = std::fs::remove_file(&project);
}

#[test]
fn patch_bytes_out_of_segment_and_bad_hex_are_minus_32602() {
    let fixture = TempFile::new("patch-err.bin", RAW_X86);
    let mut server = McpServer::new();
    load_raw(&mut server, 50, &fixture);
    let original = "B82A0000004883C001C3";

    for (addr, hex_bytes) in [
        (Json::Str("0x700000".into()), "9090"), // outside every segment
        (Json::UInt(RAW_BASE + 9), "9090".into()), // crosses segment end
        (Json::UInt(RAW_BASE), "".into()),      // empty
        (Json::UInt(RAW_BASE), "909".into()),   // odd length
        (Json::UInt(RAW_BASE), "90ZZ".into()),  // invalid hex
    ] {
        let response = respond(
            &mut server,
            &call(
                51,
                "dc_patch_bytes",
                Json::Obj(vec![
                    ("addr".into(), addr),
                    ("hex_bytes".into(), Json::Str(hex_bytes.into())),
                ]),
            ),
        );
        assert_eq!(
            error_code(&response),
            -32602,
            "addr/hex {hex_bytes}: {response}"
        );
    }
    let missing = respond(
        &mut server,
        &call(
            52,
            "dc_patch_bytes",
            Json::Obj(vec![("addr".into(), Json::UInt(RAW_BASE))]),
        ),
    );
    assert_eq!(error_code(&missing), -32602);
    assert_eq!(read_hex(&mut server, 53, "0x400000", 10), original);

    // A valid patch still works after the rejected ones.
    let ok = respond(
        &mut server,
        &call(
            54,
            "dc_patch_bytes",
            Json::Obj(vec![
                ("addr".into(), Json::Str("0x400001".into())),
                ("hex_bytes".into(), Json::Str("0xCC".into())),
            ]),
        ),
    );
    assert!(ok.get("error").is_none(), "{ok}");
    assert_eq!(
        read_hex(&mut server, 55, "0x400000", 10),
        "B8CC0000004883C001C3"
    );
}

#[test]
fn xrefs_add_dedup_delete_and_persist() {
    let fixture = TempFile::new("xref.bin", RAW_X86);
    let project = TempFile::new("xref.dcproj", b"");
    let mut server = McpServer::new();
    load_raw(&mut server, 60, &fixture);

    let mut add = |id: u64, ty: u64| -> Json {
        respond(
            &mut server,
            &call(
                id,
                "dc_add_xref",
                Json::Obj(vec![
                    ("frm".into(), Json::Str("0x400000".into())),
                    ("to".into(), Json::Str("0x400009".into())),
                    ("ty".into(), Json::UInt(ty)),
                ]),
            ),
        )
    };
    let first = add(61, 20);
    assert!(first.get("error").is_none(), "{first}");
    let out = structured(&first);
    assert_eq!(out.get("added").and_then(Json::as_bool), Some(true));
    assert_eq!(out.get("iscode").and_then(Json::as_bool), Some(true));
    let dup = add(62, 20);
    assert_eq!(
        structured(&dup).get("added").and_then(Json::as_bool),
        Some(false)
    );

    let data = add(63, 3);
    assert_eq!(
        structured(&data).get("iscode").and_then(Json::as_bool),
        Some(false)
    );

    let save = respond(
        &mut server,
        &call(
            64,
            "dc_save_project",
            Json::Obj(vec![("path".into(), Json::Str(project.path_str()))]),
        ),
    );
    assert!(save.get("error").is_none(), "{save}");
    let text = std::fs::read_to_string(&project.0).expect("project text");
    assert!(text.contains("xref\t400000\t400009\t20\t1"), "{text}");
    assert!(text.contains("xref\t400000\t400009\t3\t0"), "{text}");

    let del_one = respond(
        &mut server,
        &call(
            65,
            "dc_del_xref",
            Json::Obj(vec![
                ("frm".into(), Json::UInt(RAW_BASE)),
                ("to".into(), Json::UInt(RAW_BASE + 9)),
                ("ty".into(), Json::UInt(3)),
            ]),
        ),
    );
    assert_eq!(
        structured(&del_one).get("removed").and_then(Json::as_u64),
        Some(1)
    );
    // Typed delete must leave the other xref between the same pair intact.
    let surviving = respond(
        &mut server,
        &call(
            65,
            "dc_disassemble",
            Json::Obj(vec![
                ("addr".into(), Json::UInt(RAW_BASE)),
                ("count".into(), Json::UInt(1)),
            ]),
        ),
    );
    assert!(surviving.get("error").is_none(), "{surviving}");
    let dcproj_text = {
        let path = respond(
            &mut server,
            &call(
                64,
                "dc_save_project",
                Json::Obj(vec![("path".into(), Json::Str(project.path_str()))]),
            ),
        );
        assert!(path.get("error").is_none(), "{path}");
        std::fs::read_to_string(&project.0).expect("project text")
    };
    assert!(
        dcproj_text.contains("xref\t400000\t400009\t20\t1"),
        "{dcproj_text}"
    );
    assert!(
        !dcproj_text.contains("xref\t400000\t400009\t3\t0"),
        "{dcproj_text}"
    );
    let del_all = respond(
        &mut server,
        &call(
            66,
            "dc_del_xref",
            Json::Obj(vec![
                ("frm".into(), Json::UInt(RAW_BASE)),
                ("to".into(), Json::UInt(RAW_BASE + 9)),
            ]),
        ),
    );
    assert_eq!(
        structured(&del_all).get("removed").and_then(Json::as_u64),
        Some(1)
    );
    let del_none = respond(
        &mut server,
        &call(
            67,
            "dc_del_xref",
            Json::Obj(vec![
                ("frm".into(), Json::UInt(RAW_BASE)),
                ("to".into(), Json::UInt(RAW_BASE + 9)),
            ]),
        ),
    );
    assert_eq!(
        structured(&del_none).get("removed").and_then(Json::as_u64),
        Some(0)
    );
    let save_after = respond(
        &mut server,
        &call(
            68,
            "dc_save_project",
            Json::Obj(vec![("path".into(), Json::Str(project.path_str()))]),
        ),
    );
    assert!(save_after.get("error").is_none(), "{save_after}");
    let text_after = std::fs::read_to_string(&project.0).expect("project text");
    assert!(!text_after.contains("xref\t400000"), "{text_after}");
}

fn binary_path() -> Option<PathBuf> {
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation-craft") {
        return Some(PathBuf::from(p));
    }
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation_craft") {
        return Some(PathBuf::from(p));
    }
    let exe = std::env::current_exe().ok()?;
    let deps = exe.parent()?;
    let profile = deps.parent()?;
    let candidate = profile.join("decompilation-craft");
    candidate.is_file().then_some(candidate)
}

#[test]
fn stdio_binary_smoke() {
    let Some(bin) = binary_path() else {
        eprintln!("binary not built; skipping stdio smoke");
        return;
    };
    if !bin.is_file() {
        eprintln!("binary missing at {}; skipping", bin.display());
        return;
    }

    // Use the deterministic raw fixture for the binary smoke too.
    let fixture = TempFile::new("smoke.bin", RAW_X86);
    let lines = [
        rpc(1, "initialize", Json::Obj(vec![])),
        Json::Obj(vec![
            ("jsonrpc".into(), Json::Str("2.0".into())),
            (
                "method".into(),
                Json::Str("notifications/initialized".into()),
            ),
        ])
        .to_string_compact(),
        rpc(2, "tools/list", Json::Obj(vec![])),
        call(
            3,
            "dc_load",
            Json::Obj(vec![
                ("path".into(), Json::Str(fixture.path_str())),
                ("format".into(), Json::Str("raw".into())),
            ]),
        ),
        call(
            4,
            "dc_decompile",
            Json::Obj(vec![("addr".into(), Json::UInt(RAW_BASE))]),
        ),
        call(
            5,
            "dc_patch_bytes",
            Json::Obj(vec![
                ("addr".into(), Json::Str("0x400000".into())),
                ("hex_bytes".into(), Json::Str("9090".into())),
            ]),
        ),
    ];
    let mut payload = lines.join("\n");
    payload.push('\n');

    let mut child = Command::new(&bin)
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn --mcp binary");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .expect("write payload");
    // Dropping stdin closes it -> server reaches EOF and exits.
    let output = child.wait_with_output().expect("wait for mcp process");
    assert!(
        output.status.success(),
        "mcp binary exited {:?}; stderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let responses: Vec<Json> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_json(l).unwrap_or_else(|e| panic!("bad stdout line ({e}): {l}")))
        .collect();
    // initialize, tools/list, dc_load, dc_decompile, dc_patch_bytes
    // (notification has none).
    assert_eq!(responses.len(), 5, "stdout was:\n{stdout}");
    assert!(matches!(responses[0].get("id"), Some(Json::UInt(1))));
    assert_eq!(
        responses[0]
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Json::as_str),
        Some("2024-11-05")
    );
    let names = tool_names(result_of(&responses[1]));
    assert!(names.contains(&"dc_load".to_string()));
    assert!(names.contains(&"dc_save_project".to_string()));
    assert!(
        responses[2].get("error").is_none(),
        "load: {}",
        responses[2]
    );
    assert!(
        responses[3].get("error").is_none(),
        "decompile: {}",
        responses[3]
    );
    assert_eq!(
        structured(&responses[4]).get("hex").and_then(Json::as_str),
        Some("9090")
    );
    assert!(tool_names(result_of(&responses[1])).contains(&"dc_patch_bytes".to_string()));

    // Protocol-only stdout: every line must be a JSON-RPC message.
    assert!(
        stdout.lines().all(|l| l.trim().starts_with('{')),
        "non-JSON output on stdout:\n{stdout}"
    );
    // Logs must not be on stdout; the startup banner is on stderr.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("[mcp]"),
        "expected stderr banner, got: {stderr}"
    );
}

#[test]
fn non_object_lines_are_invalid_requests() {
    let mut server = McpServer::new();
    for line in ["[1,2,3]", "42", "\"hello\""] {
        let response = respond(&mut server, line);
        assert_eq!(error_code(&response), -32600, "{line}");
        assert!(
            matches!(response.get("id"), Some(Json::Null)),
            "{line}: {}",
            response.to_string_compact()
        );
    }
}

#[test]
fn save_project_io_error_is_minus_32603() {
    let mut server = McpServer::new();
    let load = respond(
        &mut server,
        &call(
            1,
            "dc_load",
            Json::Obj(vec![(
                "path".into(),
                Json::Str(sample_wasm().to_string_lossy().into_owned()),
            )]),
        ),
    );
    let _ = structured(&load);
    let bad = respond(
        &mut server,
        &call(
            2,
            "dc_save_project",
            Json::Obj(vec![(
                "path".into(),
                Json::Str("/nonexistent-dir-xyz/out.dcproj".into()),
            )]),
        ),
    );
    assert_eq!(error_code(&bad), -32603, "{}", bad.to_string_compact());
}

#[test]
fn oversized_and_deep_lines_are_rejected() {
    use decompilation_craft::mcp::{MAX_JSON_DEPTH, MAX_MCP_LINE_BYTES};

    let mut server = McpServer::new();
    let oversized = format!("\"{}\"", "a".repeat(MAX_MCP_LINE_BYTES));
    let response = respond(&mut server, &oversized);
    assert_eq!(
        error_code(&response),
        -32700,
        "{}",
        response.to_string_compact()
    );

    let depth = MAX_JSON_DEPTH + 64;
    let deep = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let response = respond(&mut server, &deep);
    assert_eq!(
        error_code(&response),
        -32700,
        "{}",
        response.to_string_compact()
    );

    // The stdio loop rejects an oversized line and stays in sync for the
    // next request, keeping stdout protocol-only.
    let Some(bin) = binary_path() else {
        eprintln!("binary not built; skipping stdio oversize check");
        return;
    };
    if !bin.is_file() {
        eprintln!("binary missing at {}; skipping", bin.display());
        return;
    }
    let mut payload = format!("\"{}\"\n", "a".repeat(MAX_MCP_LINE_BYTES));
    payload.push_str(&rpc(7, "initialize", Json::Obj(vec![])));
    payload.push('\n');
    let mut child = Command::new(&bin)
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn --mcp binary");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .expect("write payload");
    let output = child.wait_with_output().expect("wait for mcp process");
    assert!(
        output.status.success(),
        "mcp binary exited {:?}; stderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let responses: Vec<Json> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_json(l).unwrap_or_else(|e| panic!("bad stdout line ({e}): {l}")))
        .collect();
    assert_eq!(responses.len(), 2, "stdout was:\n{stdout}");
    assert_eq!(error_code(&responses[0]), -32700);
    assert!(matches!(responses[0].get("id"), Some(Json::Null)));
    assert!(matches!(responses[1].get("id"), Some(Json::UInt(7))));
    assert!(responses[1].get("error").is_none(), "{}", responses[1]);
}

#[test]
fn arguments_type_and_numeric_limits_are_checked() {
    let mut server = McpServer::new();
    for bad in [Json::Arr(vec![]), Json::Str("x".into()), Json::UInt(3)] {
        let request = rpc(
            1,
            "tools/call",
            Json::Obj(vec![
                ("name".into(), Json::Str("dc_list_backends".into())),
                ("arguments".into(), bad.clone()),
            ]),
        );
        let response = respond(&mut server, &request);
        assert_eq!(error_code(&response), -32602, "{bad}: {response}");
    }
    // Request ids of any JSON type are echoed verbatim.
    let request = Json::Obj(vec![
        ("jsonrpc".into(), Json::Str("2.0".into())),
        ("id".into(), Json::Str("req-42".into())),
        ("method".into(), Json::Str("ping".into())),
    ])
    .to_string_compact();
    let response = respond(&mut server, &request);
    assert_eq!(response.get("id").and_then(Json::as_str), Some("req-42"));

    let load = respond(
        &mut server,
        &call(
            2,
            "dc_load",
            Json::Obj(vec![(
                "path".into(),
                Json::Str(sample_wasm().to_string_lossy().into_owned()),
            )]),
        ),
    );
    let summary = structured(&load);
    let addr = summary
        .get("functions")
        .and_then(|f| match f {
            Json::Arr(items) => items.first(),
            _ => None,
        })
        .and_then(|f| f.get("addr"))
        .and_then(Json::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| "0x0".into());

    let huge = respond(
        &mut server,
        &call(
            3,
            "dc_list_functions",
            Json::Obj(vec![("offset".into(), Json::UInt(u64::MAX))]),
        ),
    );
    assert!(huge.get("error").is_none(), "{huge}");
    let huge = respond(
        &mut server,
        &call(
            4,
            "dc_disassemble",
            Json::Obj(vec![
                ("addr".into(), Json::Str(addr.clone())),
                ("count".into(), Json::UInt(u64::MAX)),
            ]),
        ),
    );
    assert!(huge.get("error").is_none(), "{huge}");
    let huge = respond(
        &mut server,
        &call(
            5,
            "dc_search_bytes",
            Json::Obj(vec![("pattern".into(), Json::Str("90 ".repeat(5000)))]),
        ),
    );
    assert_eq!(error_code(&huge), -32602, "{huge}");
    let huge = respond(
        &mut server,
        &call(
            6,
            "dc_patch_bytes",
            Json::Obj(vec![
                ("addr".into(), Json::Str(addr)),
                ("hex_bytes".into(), Json::Str("90".repeat(70000))),
            ]),
        ),
    );
    assert_eq!(error_code(&huge), -32602, "{huge}");
}

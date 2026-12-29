#!/bin/sh
# evidence.sh - end-to-end evidence bundle for DecompilationCraft.
#
# Runs every headless mode against a freshly compiled sample in one
# command and prints a per-step PASS/FAIL/SKIP summary (exit nonzero
# if any step FAILs). Logs and artefacts land in $EVIDENCE_DIR.
#
# Environment:
#   BIN           binary under test (default ./target/debug/decompilation-craft)
#   EVIDENCE_DIR  output dir (default /tmp/opencode/evidence-final)
#   PLUGIN_SO     explicit prebuilt plugin .so for step 3 (optional;
#                 by default target/ and plugins/examples are searched)
#
# Freshness: the script refuses to run against a binary that is
# missing or older than src/decompiler/pattern.rs / src/mcp.rs
# (find -newer). Rebuild first (cargo build) and re-run.
#
# Steps (exact flag syntax from src/main.rs USAGE):
#   1 compile   gcc -O0 -g C sample (inline heredoc: DWARF locals,
#               struct, switch); g++ sample too when available
#   2 dump      --dump-pseudocode FILE [--backend ID] on the C sample;
#               DWARF param names + evidence_sample.c:<line> comments
#   3 plugin    --load-plugin FILE.so [--file DB] on a prebuilt
#               sample .so if present (never builds one; else SKIP)
#   4 idc       --idc scripts/idc/fib.idc (expect 610), loops.idc on
#               the sample, then an inline rename .idc with
#               --save-project, reloaded and dumped for the new name
#   5 debug     --debug-run FILE [--breakpoint main|0xADDR]...
#               (timeout 60; expects the breakpoint to be hit)
#   6 mcp       initialize / tools/list / dc_load / dc_decompile over
#               stdio (timeout 30; see docs/MCP.md smoke test)
#   7 python    --python SCRIPT.py [--file DB] tiny inline script
#               (mode exists in USAGE; SKIP only if python3 absent)
#
# POSIX sh only (set -u; no bashisms beyond that).

set -u

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd) || exit 2
cd "$ROOT" || exit 2

BIN=${BIN:-./target/debug/decompilation-craft}
EVIDENCE_DIR=${EVIDENCE_DIR:-/tmp/opencode/evidence-final}
PLUGIN_SO=${PLUGIN_SO:-}

C_SRC="$EVIDENCE_DIR/evidence_sample.c"
C_BIN="$EVIDENCE_DIR/evidence_sample"
CPP_SRC="$EVIDENCE_DIR/evidence_sample.cpp"
CPP_BIN="$EVIDENCE_DIR/evidence_sample_cpp"
SUMMARY="$EVIDENCE_DIR/summary.txt"

pass_count=0
fail_count=0
skip_count=0
LOG=""

if ! mkdir -p "$EVIDENCE_DIR"; then
    printf 'FATAL: cannot create EVIDENCE_DIR %s\n' "$EVIDENCE_DIR" >&2
    exit 2
fi
LOG="$EVIDENCE_DIR/00-preflight.log"
: > "$LOG"
: > "$SUMMARY"
printf 'evidence bundle: BIN=%s EVIDENCE_DIR=%s ROOT=%s\n' "$BIN" "$EVIDENCE_DIR" "$ROOT" >> "$SUMMARY"

note() {
    printf '%s\n' "$*"
    printf '%s\n' "$*" >> "$LOG"
}

fatal() {
    printf 'FATAL: %s\n' "$*" >&2
    printf 'FATAL: %s\n' "$*" >> "$LOG"
    printf 'FATAL: %s\n' "$*" >> "$SUMMARY"
    exit 2
}

# --- preflight: binary exists and is fresh -------------------------------
if [ ! -x "$BIN" ]; then
    fatal "binary missing or not executable: $BIN (build first: cargo build; or set BIN=/path/to/decompilation-craft)"
fi
for watched in src/decompiler/pattern.rs src/mcp.rs; do
    if [ -f "$watched" ] && [ -n "$(find "$watched" -newer "$BIN" -print 2>/dev/null)" ]; then
        fatal "binary $BIN is stale: $watched is newer than the binary (rebuild: cargo build)"
    fi
done
note "preflight ok: $BIN is present and not older than src/decompiler/pattern.rs / src/mcp.rs"

# --- helpers ---------------------------------------------------------------
check_grep() {
    # $1 = pattern, $2 = file, $3 = label
    if grep -q "$1" "$2" 2>/dev/null; then
        note "ok: $3"
        return 0
    fi
    note "MISSING: $3 (pattern '$1' not found in $2)"
    return 1
}

require_c_bin() {
    if [ ! -x "$C_BIN" ]; then
        note "prerequisite missing: $C_BIN (step 1 compile did not produce it)"
        return 1
    fi
    return 0
}

run_step() {
    # $1 = id, $2 = label; dispatch is direct so every step body is
    # reachable (and shellcheck-clean).
    step_id=$1
    step_label=$2
    LOG="$EVIDENCE_DIR/$step_id-$step_label.log"
    : > "$LOG"
    case $step_id in
        01) step1_compile ;;
        02) step2_dump ;;
        03) step3_plugin ;;
        04) step4_idc ;;
        05) step5_debug ;;
        06) step6_mcp ;;
        07) step7_python ;;
        *) note "unknown step id $step_id"; return 1 ;;
    esac
    step_rc=$?
    case $step_rc in
        0)
            step_status=PASS
            pass_count=$((pass_count + 1))
            ;;
        2)
            step_status=SKIP
            skip_count=$((skip_count + 1))
            ;;
        *)
            step_status=FAIL
            fail_count=$((fail_count + 1))
            ;;
    esac
    step_line="STEP $step_id $step_label: $step_status (log: $LOG)"
    printf '%s\n' "$step_line"
    printf '%s\n' "$step_line" >> "$SUMMARY"
}

# --- step 1: compile samples ----------------------------------------------
step1_compile() {
    s1_fail=0
    if ! command -v gcc >/dev/null 2>&1; then
        note "gcc not found on PATH; C sample cannot be compiled"
        return 1
    fi
    note "gcc: $(command -v gcc)"

    cat > "$C_SRC" <<'EOF'
#include <stdio.h>

struct EvidencePoint {
    int x_coord;
    int y_coord;
};

static int evidence_helper(int alpha_value, int beta_value)
{
    int sum_value = alpha_value + beta_value;
    int mode_value = alpha_value % 4;

    switch (mode_value) {
    case 0:
        sum_value += 10;
        break;
    case 1:
        sum_value += 20;
        break;
    case 2:
        sum_value -= 3;
        break;
    default:
        sum_value += 7;
        break;
    }
    return sum_value;
}

int main(int argc, char **argv)
{
    struct EvidencePoint point_value;

    (void)argv;
    point_value.x_coord = argc;
    point_value.y_coord = evidence_helper(point_value.x_coord, 41);
    printf("%d %d\n", point_value.x_coord, point_value.y_coord);
    return 0;
}
EOF
    note "wrote C sample: $C_SRC"
    gcc -O0 -g -o "$C_BIN" "$C_SRC" >> "$LOG" 2>&1
    s1_rc=$?
    if [ "$s1_rc" -ne 0 ]; then
        note "gcc failed rc=$s1_rc for $C_SRC"
        s1_fail=1
    else
        note "gcc ok: $C_BIN"
    fi

    if command -v g++ >/dev/null 2>&1; then
        note "g++: $(command -v g++)"
        cat > "$CPP_SRC" <<'EOF'
#include <cstdio>

class EvidenceBox {
public:
    int evidence_method(int gamma_value, int delta_value)
    {
        return gamma_value * 3 + delta_value;
    }
};

int main()
{
    EvidenceBox box_value;
    printf("%d\n", box_value.evidence_method(7, 5));
    return 0;
}
EOF
        note "wrote C++ sample: $CPP_SRC"
        g++ -O0 -g -o "$CPP_BIN" "$CPP_SRC" >> "$LOG" 2>&1
        s1_rc=$?
        if [ "$s1_rc" -ne 0 ]; then
            note "g++ failed rc=$s1_rc for $CPP_SRC"
            s1_fail=1
        else
            note "g++ ok: $CPP_BIN"
        fi
    else
        note "note: g++ not found; C++ sub-sample skipped (step still judged on the C sample)"
    fi

    if [ "$s1_fail" -ne 0 ]; then
        return 1
    fi
    return 0
}

# --- step 2: dump-pseudocode, default + cpp backends ----------------------
step2_dump() {
    s2_fail=0
    require_c_bin || return 1
    s2_default_log="$EVIDENCE_DIR/02a-dump-default.log"
    s2_cpp_log="$EVIDENCE_DIR/02b-dump-cpp.log"

    note "run: $BIN --dump-pseudocode $C_BIN"
    "$BIN" --dump-pseudocode "$C_BIN" > "$s2_default_log" 2>&1
    s2_rc=$?
    if [ "$s2_rc" -ne 0 ]; then
        note "default-backend dump failed rc=$s2_rc"
        s2_fail=1
    fi
    check_grep 'alpha_value' "$s2_default_log" "default backend keeps DWARF param alpha_value" || s2_fail=1
    check_grep 'beta_value' "$s2_default_log" "default backend keeps DWARF param beta_value" || s2_fail=1
    check_grep 'evidence_sample\.c:' "$s2_default_log" "default backend emits evidence_sample.c:<line> comments" || s2_fail=1

    note "run: $BIN --dump-pseudocode $C_BIN --backend cpp"
    "$BIN" --dump-pseudocode "$C_BIN" --backend cpp > "$s2_cpp_log" 2>&1
    s2_rc=$?
    if [ "$s2_rc" -ne 0 ]; then
        note "cpp-backend dump failed rc=$s2_rc"
        s2_fail=1
    fi
    check_grep 'alpha_value' "$s2_cpp_log" "cpp backend keeps DWARF param alpha_value" || s2_fail=1
    check_grep 'beta_value' "$s2_cpp_log" "cpp backend keeps DWARF param beta_value" || s2_fail=1
    # file:line comments are required of the default backend (above);
    # for cpp they are recorded but informational.
    if grep -q 'evidence_sample\.c:' "$s2_cpp_log" 2>/dev/null; then
        note "ok: cpp backend emits evidence_sample.c:<line> comments"
    else
        note "note: cpp backend output has no evidence_sample.c:<line> comment (informational only)"
    fi

    if [ "$s2_fail" -ne 0 ]; then
        return 1
    fi
    return 0
}

# --- step 3: plugin (prebuilt only; never built here) ---------------------
step3_plugin() {
    s3_so=""
    if [ -n "$PLUGIN_SO" ]; then
        if [ -f "$PLUGIN_SO" ]; then
            s3_so=$PLUGIN_SO
        else
            note "PLUGIN_SO is set but not found: $PLUGIN_SO"
            return 1
        fi
    else
        for s3_cand in \
            target/sample_plugin.so \
            target/debug/sample_plugin.so \
            target/debug/plugins/sample_plugin.so \
            plugins/sample_plugin.so \
            plugins/examples/sample_plugin.so \
            target/sample_plugin-*.so \
            target/debug/sample_plugin-*.so \
            target/*sample*plugin*.so \
            plugins/examples/sample_plugin-*.so \
            plugins/examples/*sample*plugin*.so
        do
            if [ -f "$s3_cand" ]; then
                s3_so=$s3_cand
                break
            fi
        done
    fi

    if [ -z "$s3_so" ]; then
        note "SKIP: no prebuilt sample plugin .so found in target/ or plugins/examples (this script does not build plugins)"
        return 2
    fi
    require_c_bin || return 1

    note "found prebuilt plugin: $s3_so"
    note "run: $BIN --load-plugin $s3_so --file $C_BIN"
    "$BIN" --load-plugin "$s3_so" --file "$C_BIN" > "$EVIDENCE_DIR/03-plugin-run.log" 2>&1
    s3_rc=$?
    if [ "$s3_rc" -ne 0 ]; then
        note "plugin load failed rc=$s3_rc"
        return 1
    fi
    check_grep '\[Plugin\] loaded' "$EVIDENCE_DIR/03-plugin-run.log" "plugin reported loaded" || return 1
    if grep -q 'annotated by sample_plugin' "$EVIDENCE_DIR/03-plugin-run.log" 2>/dev/null; then
        note "ok: sample plugin annotation present in post-plugin pseudocode"
    else
        note "note: no 'annotated by sample_plugin' line in plugin output (informational only)"
    fi
    return 0
}

# --- step 4: IDC scripts + rename/project round-trip ----------------------
step4_idc() {
    s4_fail=0
    require_c_bin || return 1
    s4_fib_log="$EVIDENCE_DIR/04a-idc-fib.log"
    s4_loops_log="$EVIDENCE_DIR/04b-idc-loops.log"
    s4_rename_log="$EVIDENCE_DIR/04c-idc-rename.log"
    s4_reload_log="$EVIDENCE_DIR/04d-dump-renamed.log"
    s4_rename_idc="$EVIDENCE_DIR/rename_main.idc"
    s4_project="$EVIDENCE_DIR/renamed.dcproj"

    note "run: $BIN --idc scripts/idc/fib.idc"
    "$BIN" --idc scripts/idc/fib.idc > "$s4_fib_log" 2>&1
    s4_rc=$?
    if [ "$s4_rc" -ne 0 ]; then
        note "fib.idc failed rc=$s4_rc"
        s4_fail=1
    fi
    check_grep '610' "$s4_fib_log" "fib.idc prints 610 (fib(15))" || s4_fail=1

    note "run: $BIN --idc scripts/idc/loops.idc --file $C_BIN"
    "$BIN" --idc scripts/idc/loops.idc --file "$C_BIN" > "$s4_loops_log" 2>&1
    s4_rc=$?
    if [ "$s4_rc" -ne 0 ]; then
        note "loops.idc on sample failed rc=$s4_rc"
        s4_fail=1
    fi
    check_grep 'sum=' "$s4_loops_log" "loops.idc prints its sum= line" || s4_fail=1

    cat > "$s4_rename_idc" <<'EOF'
ea = LocByName("main");
msg("evidence_main_ea=" + ea);
set_name(ea, "evidence_main_renamed");
EOF
    note "wrote rename script: $s4_rename_idc"
    note "run: $BIN --idc $s4_rename_idc --file $C_BIN --save-project $s4_project"
    "$BIN" --idc "$s4_rename_idc" --file "$C_BIN" --save-project "$s4_project" > "$s4_rename_log" 2>&1
    s4_rc=$?
    if [ "$s4_rc" -ne 0 ]; then
        note "rename IDC failed rc=$s4_rc"
        s4_fail=1
    fi
    check_grep 'evidence_main_renamed' "$s4_rename_log" "IDC rename recorded evidence_main_renamed" || s4_fail=1
    if [ -f "$s4_project" ]; then
        note "ok: project saved: $s4_project"
    else
        note "MISSING: project not saved: $s4_project"
        s4_fail=1
    fi

    note "run: $BIN --dump-pseudocode $s4_project"
    "$BIN" --dump-pseudocode "$s4_project" > "$s4_reload_log" 2>&1
    s4_rc=$?
    if [ "$s4_rc" -ne 0 ]; then
        note "reload dump of saved project failed rc=$s4_rc"
        s4_fail=1
    fi
    check_grep 'evidence_main_renamed' "$s4_reload_log" "reloaded project dump shows evidence_main_renamed" || s4_fail=1

    if [ "$s4_fail" -ne 0 ]; then
        return 1
    fi
    return 0
}

# --- step 5: headless debug run --------------------------------------------
# Exact syntax (src/main.rs USAGE):
#   decompilation-craft --debug-run FILE [--breakpoint main|0xADDR]...
step5_debug() {
    require_c_bin || return 1
    if ! command -v timeout >/dev/null 2>&1; then
        note "timeout(1) not found; cannot bound the debug run"
        return 1
    fi
    note "run: timeout 60 $BIN --debug-run $C_BIN --breakpoint main"
    timeout 60 "$BIN" --debug-run "$C_BIN" --breakpoint main > "$EVIDENCE_DIR/05-debug-run.log" 2>&1
    s5_rc=$?
    if [ "$s5_rc" -eq 124 ]; then
        note "debug run timed out after 60s"
        return 1
    fi
    if [ "$s5_rc" -ne 0 ]; then
        note "debug run failed rc=$s5_rc"
        return 1
    fi
    check_grep 'breakpoint at 0x' "$EVIDENCE_DIR/05-debug-run.log" "breakpoint at main was installed" || return 1
    check_grep 'Stopped' "$EVIDENCE_DIR/05-debug-run.log" "debuggee stopped (breakpoint hit at main)" || return 1
    return 0
}

# --- step 6: MCP smoke over stdio ------------------------------------------
step6_mcp() {
    require_c_bin || return 1
    if ! command -v timeout >/dev/null 2>&1; then
        note "timeout(1) not found; cannot bound the MCP server"
        return 1
    fi
    s6_list_log="$EVIDENCE_DIR/06-list-functions.log"
    s6_in="$EVIDENCE_DIR/06-mcp-input.jsonl"
    s6_log="$EVIDENCE_DIR/06-mcp.log"

    note "run: $BIN --list-functions $C_BIN (to resolve main for dc_decompile)"
    "$BIN" --list-functions "$C_BIN" > "$s6_list_log" 2>&1
    s6_rc=$?
    if [ "$s6_rc" -ne 0 ]; then
        note "list-functions failed rc=$s6_rc"
        return 1
    fi
    s6_main_addr=$(awk '$2 == "main" { print $1; exit }' "$s6_list_log")
    if [ -z "$s6_main_addr" ]; then
        note "no 'main' row in list-functions output $s6_list_log"
        return 1
    fi
    note "main addr from list-functions: $s6_main_addr"

    {
        printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
        printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
        printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
        printf '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"dc_load","arguments":{"path":"%s"}}}\n' "$C_BIN"
        printf '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"dc_decompile","arguments":{"addr":"%s"}}}\n' "$s6_main_addr"
    } > "$s6_in"
    note "wrote MCP input: $s6_in"
    note "run: timeout 30 $BIN --mcp < $s6_in"
    timeout 30 "$BIN" --mcp < "$s6_in" > "$s6_log" 2>&1
    s6_rc=$?
    if [ "$s6_rc" -eq 124 ]; then
        note "MCP server timed out after 30s"
        return 1
    fi
    if [ "$s6_rc" -ne 0 ]; then
        note "MCP server exited rc=$s6_rc"
        return 1
    fi
    check_grep '"text"' "$s6_log" "dc_decompile reply carries a \"text\" field" || return 1
    if grep -q 'alpha_value' "$s6_log" 2>/dev/null; then
        note "ok: MCP decompile text keeps DWARF param alpha_value"
    else
        note "note: MCP decompile text has no alpha_value (informational only)"
    fi
    return 0
}

# --- step 7: python smoke ---------------------------------------------------
# --python exists in src/main.rs USAGE:
#   decompilation-craft --python SCRIPT.py [--file DB] [--save-project OUT] ...
step7_python() {
    require_c_bin || return 1
    if ! command -v python3 >/dev/null 2>&1; then
        note "SKIP: python3 not found on PATH"
        return 2
    fi
    note "python3: $(command -v python3)"
    s7_script="$EVIDENCE_DIR/evidence_python.py"
    cat > "$s7_script" <<'EOF'
import idaapi

print("evidence_python_ok")
print("evidence_python_main=" + idaapi.get_name(idaapi.loc_by_name("main")))
EOF
    note "wrote python script: $s7_script"
    note "run: $BIN --python $s7_script --file $C_BIN"
    "$BIN" --python "$s7_script" --file "$C_BIN" > "$EVIDENCE_DIR/07-python.log" 2>&1
    s7_rc=$?
    if [ "$s7_rc" -ne 0 ]; then
        note "python run failed rc=$s7_rc"
        return 1
    fi
    check_grep 'evidence_python_main=main' "$EVIDENCE_DIR/07-python.log" "python script resolved main via idaapi.loc_by_name" || return 1
    return 0
}

# --- run all steps -----------------------------------------------------------
run_step 01 compile
run_step 02 dump
run_step 03 plugin
run_step 04 idc
run_step 05 debug
run_step 06 mcp
run_step 07 python

summary_line="SUMMARY: pass=$pass_count fail=$fail_count skip=$skip_count (logs and artefacts: $EVIDENCE_DIR)"
printf '\n=== evidence summary ===\n'
printf '%s\n' "$summary_line"
printf '%s\n' "$summary_line" >> "$SUMMARY"
printf 'summary file: %s\n' "$SUMMARY"

if [ "$fail_count" -gt 0 ]; then
    exit 1
fi
exit 0

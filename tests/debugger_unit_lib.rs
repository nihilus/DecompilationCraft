//! Unit tests moved from the `#[cfg(test)]` modules of the debugger
//! backends (`src/debuggers/debugger_linux.rs`,
//! `src/debuggers/debugger_win.rs`, `src/debuggers/debugger_macos.rs`,
//! `src/debuggers/debugger_stub.rs`; `src/debuggers/debugger_gdb.rs`
//! had none), exercised through the public
//! `decompilation_craft::debugger` surface. Each group keeps the
//! cfg gate of the backend it came from: the backends are compiled
//! as the private `imp` module selected by target OS in
//! `src/debuggers/debugger.rs`, so a group is only active on its
//! own OS.

use decompilation_craft::debugger::{
    BreakpointCondition, CfaRule, ConditionOp, MAX_STACK_FRAMES, Registers, call_stack_entries,
    unwind_stack_frames,
};

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
use decompilation_craft::debugger::NativeDebugger;

// --- From src/debuggers/debugger_linux.rs --------------------------------------

#[cfg(target_os = "linux")]
#[test]
fn register_names_roundtrip() {
    let mut r = Registers::default();
    assert!(r.set("r12", 0x1234));
    assert_eq!(r.get("r12"), Some(0x1234));
    assert!(!r.set("nope", 0));
    assert_eq!(Registers::NAMES.len(), 18);
}

#[cfg(target_os = "linux")]
#[test]
fn next_frame_follows_chain_of_three() {
    let read = |addr: u64| match addr {
        0x1000 => Some(0x1010),
        0x1008 => Some(0xAAAA),
        0x1010 => Some(0x1020),
        0x1018 => Some(0xBBBB),
        0x1020 => Some(0x1030),
        0x1028 => Some(0xCCCC),
        _ => None,
    };
    assert_eq!(
        NativeDebugger::next_frame(0x1000, &read),
        Some((0x1010, 0xAAAA))
    );
    assert_eq!(
        NativeDebugger::next_frame(0x1010, &read),
        Some((0x1020, 0xBBBB))
    );
    assert_eq!(
        NativeDebugger::next_frame(0x1020, &read),
        Some((0x1030, 0xCCCC))
    );
}

#[cfg(target_os = "linux")]
#[test]
fn next_frame_stops_on_cycle() {
    // Self-cycle: saved rbp points at itself.
    let read = |addr: u64| match addr {
        0x1000 => Some(0x1000),
        0x1008 => Some(0xAAAA),
        _ => None,
    };
    assert_eq!(NativeDebugger::next_frame(0x1000, &read), None);
    // Decreasing link back down the stack.
    let read = |addr: u64| match addr {
        0x2000 => Some(0x1000),
        0x2008 => Some(0xBBBB),
        _ => None,
    };
    assert_eq!(NativeDebugger::next_frame(0x2000, &read), None);
}

#[cfg(target_os = "linux")]
#[test]
fn next_frame_stops_on_zero() {
    // No frame pointer at all: `read` is never consulted.
    assert_eq!(NativeDebugger::next_frame(0, |_| Some(0xAAAA)), None);
    // Saved rbp of 0 ends the chain.
    let read = |addr: u64| match addr {
        0x1000 => Some(0),
        0x1008 => Some(0xAAAA),
        _ => None,
    };
    assert_eq!(NativeDebugger::next_frame(0x1000, &read), None);
}

#[cfg(target_os = "linux")]
#[test]
fn next_frame_stops_on_read_failure() {
    assert_eq!(NativeDebugger::next_frame(0x1000, |_| None), None);
    // Saved rbp readable, return address not.
    let read = |addr: u64| match addr {
        0x1000 => Some(0x1010),
        _ => None,
    };
    assert_eq!(NativeDebugger::next_frame(0x1000, &read), None);
}

// --- From src/debuggers/debugger_win.rs ----------------------------------------

#[cfg(target_os = "windows")]
#[test]
fn register_names_roundtrip() {
    let mut r = Registers::default();
    assert!(r.set("r12", 0x1234));
    assert_eq!(r.get("r12"), Some(0x1234));
    assert!(!r.set("nope", 0));
    assert_eq!(Registers::NAMES.len(), 18);
}

#[cfg(target_os = "windows")]
#[test]
fn next_frame_follows_chain_of_three() {
    let read = |addr: u64| match addr {
        0x1000 => Some(0x1010),
        0x1008 => Some(0xAAAA),
        0x1010 => Some(0x1020),
        0x1018 => Some(0xBBBB),
        0x1020 => Some(0x1030),
        0x1028 => Some(0xCCCC),
        _ => None,
    };
    assert_eq!(
        NativeDebugger::next_frame(0x1000, &read),
        Some((0x1010, 0xAAAA))
    );
    assert_eq!(
        NativeDebugger::next_frame(0x1010, &read),
        Some((0x1020, 0xBBBB))
    );
    assert_eq!(
        NativeDebugger::next_frame(0x1020, &read),
        Some((0x1030, 0xCCCC))
    );
}

#[cfg(target_os = "windows")]
#[test]
fn next_frame_stops_on_cycle() {
    let read = |addr: u64| match addr {
        0x1000 => Some(0x1000),
        0x1008 => Some(0xAAAA),
        _ => None,
    };
    assert_eq!(NativeDebugger::next_frame(0x1000, &read), None);
    let read = |addr: u64| match addr {
        0x2000 => Some(0x1000),
        0x2008 => Some(0xBBBB),
        _ => None,
    };
    assert_eq!(NativeDebugger::next_frame(0x2000, &read), None);
}

#[cfg(target_os = "windows")]
#[test]
fn next_frame_stops_on_zero() {
    assert_eq!(NativeDebugger::next_frame(0, |_| Some(0xAAAA)), None);
    let read = |addr: u64| match addr {
        0x1000 => Some(0),
        0x1008 => Some(0xAAAA),
        _ => None,
    };
    assert_eq!(NativeDebugger::next_frame(0x1000, &read), None);
}

#[cfg(target_os = "windows")]
#[test]
fn next_frame_stops_on_read_failure() {
    assert_eq!(NativeDebugger::next_frame(0x1000, |_| None), None);
    let read = |addr: u64| match addr {
        0x1000 => Some(0x1010),
        _ => None,
    };
    assert_eq!(NativeDebugger::next_frame(0x1000, &read), None);
}

// --- From src/debuggers/debugger_macos.rs --------------------------------------

#[cfg(target_os = "macos")]
#[test]
fn register_names_roundtrip() {
    let mut r = Registers::default();
    assert!(r.set("r12", 0x1234));
    assert_eq!(r.get("r12"), Some(0x1234));
    assert!(!r.set("nope", 0));
    assert_eq!(Registers::NAMES.len(), 18);
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn arm64_register_mapping() {
    let mut x = [0u64; 29];
    x[0] = 0xA0;
    x[5] = 0xA5;
    x[15] = 0xAF;
    let lr = 0;
    let r = Registers::from_arm64_raw_parts(x, 0xF9, lr, 0x5B, 0xFC, 0x6000_0000);
    assert_eq!(r.rax, 0xA0);
    assert_eq!(r.rdi, 0xA5);
    assert_eq!(r.r15, 0xAF);
    assert_eq!(r.rbp, 0xF9);
    assert_eq!(r.rsp, 0x5B);
    assert_eq!(r.rip, 0xFC);
    assert_eq!(r.eflags, 0x6000_0000);
    // Write-back goes to the mapped slots only.
    let mut edited = r;
    assert!(edited.set("rax", 1));
    let (back_x, _fp, back_lr, _sp, _pc, _cpsr) =
        edited.to_arm64_raw_parts(x, 0xF9, lr, 0x5B, 0xFC, 0x6000_0000);
    assert_eq!(back_x[0], 1);
    assert_eq!(back_x[16], x[16]);
    assert_eq!(back_lr, lr);
}

#[cfg(target_os = "macos")]
#[test]
fn breakpoint_hit_candidates() {
    let bps = [0x1000];
    // x86 int3 reports pc = bp+1, ARM64 BRK reports pc = bp; the
    // other candidate covers a wrong assumption either way.
    assert_eq!(
        NativeDebugger::breakpoint_hit_addr(0x1001, &bps),
        Some(0x1000)
    );
    assert_eq!(
        NativeDebugger::breakpoint_hit_addr(0x1000, &bps),
        Some(0x1000)
    );
    assert_eq!(NativeDebugger::breakpoint_hit_addr(0x2000, &bps), None);
}

// --- From src/debuggers/debugger_stub.rs ---------------------------------------

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
#[test]
fn register_names_roundtrip() {
    let mut r = Registers::default();
    assert!(r.set("r12", 0x1234));
    assert_eq!(r.get("r12"), Some(0x1234));
}

// --- Shared debugger helpers ---------------------------------------------------

#[test]
fn breakpoint_condition_parse_and_evaluate() {
    let mut regs = Registers::default();
    regs.rax = 0x10;
    regs.rsp = 0x1000;

    let eq = BreakpointCondition::parse(" rax == 0x10 ").expect("parse rax==0x10");
    assert_eq!(eq.op, ConditionOp::Eq);
    assert!(eq.evaluate(&regs));

    let ne = BreakpointCondition::parse("$rax != 16").expect("parse $rax!=16");
    assert_eq!(ne.op, ConditionOp::Ne);
    assert!(!ne.evaluate(&regs));
    regs.rax = 0x11;
    assert!(ne.evaluate(&regs));

    let dec = BreakpointCondition::parse("rsp==4096").expect("parse decimal value");
    assert!(dec.evaluate(&regs));
    let pc_alias = BreakpointCondition::parse("$pc==0x401000").expect("parse pc alias");
    assert_eq!(pc_alias.register, "rip");
    assert_eq!(pc_alias.value, 0x401000);

    assert!(BreakpointCondition::parse("nope==1").is_err());
    assert!(BreakpointCondition::parse("rax=1").is_err());
    assert!(BreakpointCondition::parse("rax==0xZZ").is_err());
    assert!(BreakpointCondition::parse("==1").is_err());
}

#[test]
fn unwind_stack_frames_rbp_chain() {
    let mut regs = Registers::default();
    regs.rip = 0x401000;
    regs.rsp = 0x7FF0;
    regs.rbp = 0x7FF000;
    let read = |addr: u64| match addr {
        0x7FF000 => Some(0x7FF020),
        0x7FF008 => Some(0x401100),
        0x7FF020 => Some(0x7FF040),
        0x7FF028 => Some(0x401200),
        0x7FF040 => Some(0x7FF060),
        0x7FF048 => Some(0x401300),
        _ => None,
    };

    let frames = unwind_stack_frames(&regs, 16, read, |_| None);
    let pcs: Vec<u64> = frames.iter().map(|f| f.rip).collect();
    assert_eq!(pcs, vec![0x401000, 0x401100, 0x401200, 0x401300]);
    assert_eq!(frames[1].rsp, 0x7FF010);
    assert_eq!(frames[1].rbp, 0x7FF020);
    assert_eq!(frames[3].rsp, 0x7FF050);
    assert_eq!(unwind_stack_frames(&regs, 2, read, |_| None).len(), 2);
    assert!(unwind_stack_frames(&regs, 0, read, |_| None).is_empty());
}

#[test]
fn unwind_stack_frames_cfa_rsp_and_rbp() {
    let mut regs = Registers::default();
    regs.rip = 0x401000;
    regs.rsp = 0x8000;
    regs.rbp = 0; // leaf frame without a frame pointer
    let read = |addr: u64| match addr {
        0x8008 => Some(0x402000),
        0x8020 => Some(0x403000),
        _ => None,
    };
    let rule = |pc: u64| match pc {
        0x401000 => Some(CfaRule::new("rsp", 0x10)),
        0x402000 => Some(CfaRule::new("rsp", 0x18)),
        _ => None,
    };
    let frames = unwind_stack_frames(&regs, 16, read, rule);
    assert_eq!(
        frames.iter().map(|f| f.rip).collect::<Vec<_>>(),
        vec![0x401000, 0x402000, 0x403000]
    );
    assert_eq!(frames[1].rsp, 0x8010);
    assert_eq!(frames[2].rsp, 0x8028);
    assert_eq!(frames[1].rbp, 0);

    // An rbp-relative CFA rule reads the saved fp at cfa-16 too.
    let mut regs = Registers::default();
    regs.rip = 0x401000;
    regs.rsp = 0x8900;
    regs.rbp = 0x9000;
    let read = |addr: u64| match addr {
        0x9000 => Some(0x9020),
        0x9008 => Some(0x404000),
        0x9020 => Some(0x9040),
        0x9028 => Some(0x405000),
        _ => None,
    };
    let rule = |pc: u64| match pc {
        0x401000 => Some(CfaRule::new("rbp", 0x10)),
        _ => None,
    };
    let frames = unwind_stack_frames(&regs, 16, read, rule);
    assert_eq!(
        frames.iter().map(|f| f.rip).collect::<Vec<_>>(),
        vec![0x401000, 0x404000, 0x405000]
    );
    assert_eq!(frames[1].rbp, 0x9020);
    assert_eq!(frames[2].rsp, 0x9030);
}

#[test]
fn unwind_stack_frames_cycle_and_cap_safe() {
    let mut regs = Registers::default();
    regs.rip = 0x100;
    regs.rsp = 0x800;
    regs.rbp = 0x1000;
    let self_cycle = |addr: u64| match addr {
        0x1000 => Some(0x1000),
        0x1008 => Some(0xAAAA),
        _ => None,
    };
    assert_eq!(
        unwind_stack_frames(&regs, 16, self_cycle, |_| None).len(),
        1
    );

    // Same CFA on every step must not loop forever.
    let repeated_rule = |_| Some(CfaRule::new("rbp", 0x10));
    let read = |addr: u64| match addr {
        0x1000 => Some(0x1010),
        0x1008 => Some(0xAAAA),
        _ => None,
    };
    let frames = unwind_stack_frames(&regs, 16, read, repeated_rule);
    assert!(frames.len() <= 2, "repeated CFA must be cut: {frames:?}");

    // A synthetic advancing stack is bounded by max_frames and the hard cap.
    regs.rip = 0x200;
    regs.rsp = 0x2000;
    regs.rbp = 0;
    let advancing = |addr: u64| Some(addr & 0xFFFF | 0x400000);
    let rule = |_| Some(CfaRule::new("rsp", 8));
    assert_eq!(unwind_stack_frames(&regs, 3, advancing, rule).len(), 3);
    let capped = unwind_stack_frames(&regs, usize::MAX, advancing, rule);
    assert_eq!(capped.len(), MAX_STACK_FRAMES);
}

#[test]
fn call_stack_entries_resolves_symbols() {
    let mut regs = Registers::default();
    regs.rip = 0x401000;
    regs.rsp = 0x7000;
    regs.rbp = 0x7FF000;
    let read = |addr: u64| match addr {
        0x7FF000 => Some(0x7FF020),
        0x7FF008 => Some(0x401100),
        _ => None,
    };
    let frames = call_stack_entries(
        &regs,
        8,
        read,
        |_| None,
        |pc| match pc {
            0x401000 => Some("main".to_string()),
            0x401100 => Some("caller".to_string()),
            _ => None,
        },
    );
    assert_eq!(
        frames,
        vec![
            (0x401000, Some("main".to_string())),
            (0x401100, Some("caller".to_string())),
        ]
    );
}

#[test]
fn parse_hex_bytes_for_memory_edit() {
    use decompilation_craft::gui::app::parse_hex_bytes;
    assert_eq!(
        parse_hex_bytes("90 cc 0x00").expect("valid bytes"),
        vec![0x90, 0xCC, 0x00]
    );
    assert_eq!(
        parse_hex_bytes("0A0b").expect("contiguous bytes"),
        vec![0x0A, 0x0B]
    );
    assert!(parse_hex_bytes("").is_err());
    assert!(parse_hex_bytes("9").is_err());
    assert!(parse_hex_bytes("zz").is_err());
}

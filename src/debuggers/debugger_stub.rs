//! Non-Linux debugger stub: same API as the ptrace backend, every
//! operation reports that this platform has no backend yet.

#[derive(Clone, Copy, Debug, Default)]
pub struct Registers {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub eflags: u64,
}

impl Registers {
    pub const NAMES: [&str; 18] = [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15", "rip", "eflags",
    ];
    pub fn get(&self, name: &str) -> Option<u64> {
        Some(match name {
            "rax" => self.rax,
            "rbx" => self.rbx,
            "rcx" => self.rcx,
            "rdx" => self.rdx,
            "rsi" => self.rsi,
            "rdi" => self.rdi,
            "rbp" => self.rbp,
            "rsp" => self.rsp,
            "r8" => self.r8,
            "r9" => self.r9,
            "r10" => self.r10,
            "r11" => self.r11,
            "r12" => self.r12,
            "r13" => self.r13,
            "r14" => self.r14,
            "r15" => self.r15,
            "rip" => self.rip,
            "eflags" => self.eflags,
            _ => return None,
        })
    }
    pub fn set(&mut self, name: &str, value: u64) -> bool {
        match name {
            "rax" => self.rax = value,
            "rbx" => self.rbx = value,
            "rcx" => self.rcx = value,
            "rdx" => self.rdx = value,
            "rsi" => self.rsi = value,
            "rdi" => self.rdi = value,
            "rbp" => self.rbp = value,
            "rsp" => self.rsp = value,
            "r8" => self.r8 = value,
            "r9" => self.r9 = value,
            "r10" => self.r10 = value,
            "r11" => self.r11 = value,
            "r12" => self.r12 = value,
            "r13" => self.r13 = value,
            "r14" => self.r14 = value,
            "r15" => self.r15 = value,
            "rip" => self.rip = value,
            "eflags" => self.eflags = value,
            _ => return false,
        }
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameInfo {
    pub rip: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub func_addr: Option<u64>,
}

#[derive(Clone, Debug)]
pub enum DebugEvent {
    Stopped { reason: String },
    Exited(i32),
}

const UNSUPPORTED: &str = "debugger backend is only available on Linux (ptrace) in this build";

pub struct Debugger {
    pub load_bias: u64,
    pub exe_path: String,
    pub exited: Option<i32>,
}

impl Debugger {
    pub fn launch(
        exe: &std::path::Path,
        _args: &[String],
        _expected_base: u64,
    ) -> Result<Self, String> {
        Err(format!("{UNSUPPORTED}: cannot launch {}", exe.display()))
    }
    pub fn runtime_addr(&self, static_addr: u64) -> u64 {
        static_addr.wrapping_add(self.load_bias)
    }
    pub fn pid(&self) -> i32 {
        0
    }
    /// No threads: the stub never launches a process.
    pub fn threads(&self) -> Vec<i32> {
        Vec::new()
    }
    /// Pid fallback: the stub tracks no thread.
    pub fn current_tid(&self) -> i32 {
        self.pid()
    }
    /// Always false: there is no tracked thread to select.
    pub fn select_thread(&mut self, _tid: i32) -> bool {
        false
    }
    pub fn is_exited(&self) -> bool {
        true
    }
    pub fn continue_(&mut self) -> Result<DebugEvent, String> {
        Err(UNSUPPORTED.to_string())
    }
    pub fn step_into(&mut self) -> Result<DebugEvent, String> {
        Err(UNSUPPORTED.to_string())
    }
    pub fn step_over(&mut self) -> Result<DebugEvent, String> {
        Err(UNSUPPORTED.to_string())
    }
    pub fn step_out(&mut self) -> Result<DebugEvent, String> {
        Err(UNSUPPORTED.to_string())
    }
    pub fn set_breakpoint(&mut self, _runtime_addr: u64) -> Result<(), String> {
        Err(UNSUPPORTED.to_string())
    }
    pub fn set_breakpoint_with_condition(
        &mut self,
        runtime_addr: u64,
        condition: Option<super::BreakpointCondition>,
    ) -> Result<(), String> {
        if condition.is_some() {
            return Err(format!("{UNSUPPORTED}: conditional breakpoints"));
        }
        self.set_breakpoint(runtime_addr)
    }
    pub fn remove_breakpoint(&mut self, _runtime_addr: u64) -> Result<(), String> {
        Err(UNSUPPORTED.to_string())
    }
    pub fn toggle_breakpoint(&mut self, _runtime_addr: u64) -> Result<bool, String> {
        Err(UNSUPPORTED.to_string())
    }
    pub fn breakpoints(&self) -> Vec<u64> {
        Vec::new()
    }
    pub fn registers(&self) -> Result<Registers, String> {
        Err(UNSUPPORTED.to_string())
    }
    pub fn set_register(&mut self, _name: &str, _value: u64) -> Result<(), String> {
        Err(UNSUPPORTED.to_string())
    }
    pub fn read_memory(&self, _addr: u64, _len: usize) -> Result<Vec<u8>, String> {
        Err(UNSUPPORTED.to_string())
    }
    pub fn stack(&self, _count: usize) -> Vec<(u64, u64)> {
        Vec::new()
    }
    pub fn unwind_frames(&self, _max_frames: usize) -> Vec<FrameInfo> {
        Vec::new()
    }
    pub fn detach(&mut self) {}
}

pub fn headless_session(
    _exe: &std::path::Path,
    _expected_base: u64,
    _static_breakpoints: &[u64],
) -> Result<Vec<String>, String> {
    Err(UNSUPPORTED.to_string())
}

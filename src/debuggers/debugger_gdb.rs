//! GDB Remote Serial Protocol (RSP) client over TCP.
//!
//! This is a small, portable client for QEMU's gdbstub (`qemu -g 1234`,
//! `qemu-system ... -s`). It speaks the packet framing used by QEMU:
//! `+`/`-` acknowledgements, `$packet#cc` checksums, and the common
//! stop/read/write commands. No platform-specific APIs are used.
//!
//! Status: ESTABLISHED

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Per-read deadline; a stub that stops answering must error, not hang.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// x86-64 registers in the GDB register order used by QEMU/gdb.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct X86_64Regs {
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
    pub eflags: u32,
}

impl X86_64Regs {
    pub const NAMES: [&str; 17] = [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15", "rip",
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
            "rip" | "pc" => self.rip,
            "eflags" | "flags" => self.eflags as u64,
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
            "rip" | "pc" => self.rip = value,
            "eflags" | "flags" => self.eflags = value as u32,
            _ => return false,
        }
        true
    }

    /// Encode in GDB x86-64 register order (little-endian).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 * 24);
        for v in [
            self.rax, self.rbx, self.rcx, self.rdx, self.rsi, self.rdi, self.rbp, self.rsp,
            self.r8, self.r9, self.r10, self.r11, self.r12, self.r13, self.r14, self.r15, self.rip,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&(self.eflags as u64).to_le_bytes());
        // cs, ss, ds, es, fs, gs - keep zeros; QEMU accepts the full blob.
        for _ in 0..6 {
            out.extend_from_slice(&0u64.to_le_bytes());
        }
        out
    }

    /// Decode from a GDB `g` reply. Accepts the common 168/216-byte layouts.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 8 * 17 {
            return Err(format!(
                "x86_64 register blob too small: {} bytes",
                bytes.len()
            ));
        }
        let read_u64 = |idx: usize| -> u64 {
            let off = idx * 8;
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[off..off + 8]);
            u64::from_le_bytes(b)
        };
        let eflags = if bytes.len() >= 8 * 18 {
            read_u64(17) as u32
        } else {
            0
        };
        Ok(Self {
            rax: read_u64(0),
            rbx: read_u64(1),
            rcx: read_u64(2),
            rdx: read_u64(3),
            rsi: read_u64(4),
            rdi: read_u64(5),
            rbp: read_u64(6),
            rsp: read_u64(7),
            r8: read_u64(8),
            r9: read_u64(9),
            r10: read_u64(10),
            r11: read_u64(11),
            r12: read_u64(12),
            r13: read_u64(13),
            r14: read_u64(14),
            r15: read_u64(15),
            rip: read_u64(16),
            eflags,
        })
    }
}

/// Minimal AArch64 register set parsed from a GDB `g` reply.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Aarch64Regs {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub cpsr: u32,
}

impl Aarch64Regs {
    pub fn get(&self, name: &str) -> Option<u64> {
        if let Some(rest) = name.strip_prefix('x') {
            if let Ok(idx) = rest.parse::<usize>() {
                if idx < 31 {
                    return Some(self.x[idx]);
                }
            }
        }
        Some(match name {
            "sp" => self.sp,
            "pc" => self.pc,
            "cpsr" | "pstate" => self.cpsr as u64,
            "lr" => self.x[30],
            "fp" => self.x[29],
            _ => return None,
        })
    }

    pub fn set(&mut self, name: &str, value: u64) -> bool {
        if let Some(rest) = name.strip_prefix('x') {
            if let Ok(idx) = rest.parse::<usize>() {
                if idx < 31 {
                    self.x[idx] = value;
                    return true;
                }
            }
        }
        match name {
            "sp" => self.sp = value,
            "pc" => self.pc = value,
            "cpsr" | "pstate" => self.cpsr = value as u32,
            "lr" => self.x[30] = value,
            "fp" => self.x[29] = value,
            _ => return false,
        }
        true
    }

    /// Decode from a GDB aarch64 `g` reply (x0-x30, sp, pc, cpsr).
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let need = 33 * 8;
        if bytes.len() < need {
            return Err(format!(
                "aarch64 register blob too small: {} bytes",
                bytes.len()
            ));
        }
        let read_u64 = |off: usize| -> u64 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[off..off + 8]);
            u64::from_le_bytes(b)
        };
        let mut regs = Self::default();
        for i in 0..31 {
            regs.x[i] = read_u64(i * 8);
        }
        regs.sp = read_u64(31 * 8);
        regs.pc = read_u64(32 * 8);
        if bytes.len() >= need + 4 {
            let mut b = [0u8; 4];
            b.copy_from_slice(&bytes[need..need + 4]);
            regs.cpsr = u32::from_le_bytes(b);
        } else if bytes.len() >= need + 8 {
            regs.cpsr = read_u64(33 * 8) as u32;
        }
        Ok(regs)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(34 * 8);
        for v in self.x {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&self.sp.to_le_bytes());
        out.extend_from_slice(&self.pc.to_le_bytes());
        out.extend_from_slice(&(self.cpsr as u64).to_le_bytes());
        out
    }
}

/// Register set returned by the GDB stub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GdbRegs {
    X86_64(X86_64Regs),
    Aarch64(Aarch64Regs),
}

impl GdbRegs {
    pub fn get(&self, name: &str) -> Option<u64> {
        match self {
            Self::X86_64(r) => r.get(name),
            Self::Aarch64(r) => r.get(name),
        }
    }

    pub fn set(&mut self, name: &str, value: u64) -> bool {
        match self {
            Self::X86_64(r) => r.set(name, value),
            Self::Aarch64(r) => r.set(name, value),
        }
    }

    pub fn pc(&self) -> u64 {
        match self {
            Self::X86_64(r) => r.rip,
            Self::Aarch64(r) => r.pc,
        }
    }

    pub fn sp(&self) -> u64 {
        match self {
            Self::X86_64(r) => r.rsp,
            Self::Aarch64(r) => r.sp,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::X86_64(r) => r.encode(),
            Self::Aarch64(r) => r.encode(),
        }
    }
}

/// Hardware watchpoint kind: RSP `Z`/`z` type 2 (write), 3 (read)
/// or 4 (access), reported in `T` stop replies as `watch:`,
/// `rwatch:` or `awatch:` fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WatchKind {
    Write,
    Read,
    Access,
}

impl WatchKind {
    /// RSP `Z`/`z` packet type number for this kind.
    pub fn z_type(self) -> u8 {
        match self {
            Self::Write => 2,
            Self::Read => 3,
            Self::Access => 4,
        }
    }

    fn from_z_type(z_type: u8) -> Option<Self> {
        match z_type {
            2 => Some(Self::Write),
            3 => Some(Self::Read),
            4 => Some(Self::Access),
            _ => None,
        }
    }

    fn from_stop_token(token: &str) -> Option<Self> {
        match token {
            "watch" => Some(Self::Write),
            "rwatch" => Some(Self::Read),
            "awatch" => Some(Self::Access),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Read => "read",
            Self::Access => "access",
        }
    }
}

/// Parsed stop reply from the stub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopReply {
    pub raw: String,
    pub signal: Option<u8>,
    /// Hardware watchpoint that stopped the target, as
    /// `(kind, address)`, from a `T` reply's `watch:`/`rwatch:`/
    /// `awatch:` field. `None` for stops without one (`S` replies
    /// and `T` replies carrying no watchpoint field).
    pub watchpoint: Option<(WatchKind, u64)>,
    /// Thread that stopped, from a `T` reply's `thread:<id>;`
    /// field (hex), e.g. `T05thread:2a;`. `None` for `S` and
    /// `W`/`X` replies and `T` replies without the field.
    pub thread_id: Option<u64>,
}

impl StopReply {
    pub fn is_exit(&self) -> bool {
        self.raw.starts_with('W') || self.raw.starts_with('X')
    }

    pub fn exit_code(&self) -> Option<i32> {
        if self.raw.starts_with('W') && self.raw.len() >= 3 {
            u8::from_str_radix(&self.raw[1..3], 16)
                .ok()
                .map(|v| v as i32)
        } else {
            None
        }
    }

    pub fn description(&self) -> String {
        let base = if let Some(code) = self.exit_code() {
            format!("exited ({code})")
        } else if let Some((kind, addr)) = self.watchpoint {
            format!("SIGTRAP {} watchpoint at 0x{addr:x}", kind.label())
        } else {
            match self.signal {
                Some(5) => "SIGTRAP".to_string(),
                Some(sig) => format!("signal {sig}"),
                None => self.raw.clone(),
            }
        };
        match self.thread_id {
            Some(tid) => format!("{base} tid {tid}"),
            None => base,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GdbArch {
    X86_64,
    Aarch64,
}

impl GdbArch {
    pub fn parse(name: &str) -> Result<Self, String> {
        let n = name.trim().to_ascii_lowercase();
        match n.as_str() {
            "x86_64" | "x86-64" | "amd64" | "x64" => Ok(Self::X86_64),
            "aarch64" | "arm64" => Ok(Self::Aarch64),
            _ => Err(format!(
                "unsupported gdb arch '{name}' (use x86_64 or aarch64)"
            )),
        }
    }
}

/// A connected GDB remote serial protocol client.
pub struct GdbStub {
    stream: TcpStream,
    arch: GdbArch,
    no_ack_mode: bool,
    /// Installed hardware watchpoints as `(addr, Z type, len)`;
    /// the type is the `WatchKind::z_type` byte (2, 3 or 4).
    watchpoints: BTreeSet<(u64, u8, u64)>,
    /// Thread selected with `Hg` (`set_thread`), if any. Stops do
    /// not update this (a `T` reply's `thread:` field is reported
    /// as `StopReply::thread_id` instead); only an explicit `Hg`
    /// selection does.
    current_tid: Option<u64>,
    /// Cached `vCont` support from `vcont_supported`; `None`
    /// means the stub has not been asked on this connection yet.
    vcont_supported: Option<bool>,
    /// Action letters (`c`, `C`, `s`, `S`, `t`, ...) the stub
    /// reported for `vCont`; empty when unknown or unsupported.
    vcont_actions: String,
}

impl GdbStub {
    /// Connect to a gdbstub TCP endpoint such as `127.0.0.1:1234`.
    pub fn connect(addr: &str) -> Result<Self, String> {
        let stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
        stream
            .set_nodelay(true)
            .map_err(|e| format!("set_nodelay: {e}"))?;
        stream
            .set_read_timeout(Some(READ_TIMEOUT))
            .map_err(|e| format!("set_read_timeout: {e}"))?;
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        Ok(Self {
            stream,
            arch: GdbArch::X86_64,
            no_ack_mode: false,
            watchpoints: BTreeSet::new(),
            current_tid: None,
            vcont_supported: None,
            vcont_actions: String::new(),
        })
    }

    /// Connect and set the expected register architecture.
    pub fn connect_arch(addr: &str, arch: &str) -> Result<Self, String> {
        let mut stub = Self::connect(addr)?;
        stub.arch = GdbArch::parse(arch)?;
        Ok(stub)
    }

    pub fn arch(&self) -> GdbArch {
        self.arch
    }

    pub fn set_arch(&mut self, arch: GdbArch) {
        self.arch = arch;
    }

    /// Thread last selected with `Hg` (`set_thread`), if any.
    pub fn current_tid(&self) -> Option<u64> {
        self.current_tid
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(bytes)
            .map_err(|e| format!("gdbstub write: {e}"))
    }

    fn read_byte(&mut self) -> Result<u8, String> {
        let mut b = [0u8; 1];
        self.stream.read_exact(&mut b).map_err(|e| {
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                format!("gdbstub read timeout after {}s", READ_TIMEOUT.as_secs())
            } else {
                format!("gdbstub read: {e}")
            }
        })?;
        Ok(b[0])
    }

    fn send_packet(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut pkt = Vec::with_capacity(payload.len() + 4);
        pkt.push(b'$');
        pkt.extend_from_slice(payload);
        pkt.push(b'#');
        let csum = checksum(payload);
        pkt.push(hex_nibble(csum >> 4));
        pkt.push(hex_nibble(csum & 0x0f));
        self.write_all(&pkt)?;
        if !self.no_ack_mode {
            let ack = self.read_byte()?;
            if ack == b'-' {
                self.write_all(&pkt)?;
                let ack2 = self.read_byte()?;
                if ack2 != b'+' {
                    return Err(format!("gdbstub rejected packet: {ack2:#04x}"));
                }
            } else if ack != b'+' {
                return Err(format!("gdbstub expected ack, got {ack:#04x}"));
            }
        }
        Ok(())
    }

    fn read_packet(&mut self) -> Result<String, String> {
        loop {
            let b = self.read_byte()?;
            match b {
                b'+' | b'-' => continue, // stray ack
                b'$' => break,
                0x03 => return Ok("S05".to_string()), // interrupt
                _ => continue,
            }
        }
        let mut payload: Vec<u8> = Vec::new();
        loop {
            let b = self.read_byte()?;
            if b == b'#' {
                break;
            }
            if b == b'}' {
                // RSP escape: next byte XOR 0x20
                let esc = self.read_byte()?;
                payload.push(esc ^ 0x20);
                continue;
            }
            payload.push(b);
        }
        let hi = self.read_byte()?;
        let lo = self.read_byte()?;
        let recv = (hex_value(hi)? << 4) | hex_value(lo)?;
        let calc = checksum(&payload);
        if !self.no_ack_mode {
            if recv == calc {
                self.write_all(b"+")?;
            } else {
                self.write_all(b"-")?;
                return Err(format!(
                    "gdbstub checksum mismatch: recv {recv:#04x} calc {calc:#04x}"
                ));
            }
        }
        String::from_utf8(payload).map_err(|e| format!("gdbstub packet not utf8: {e}"))
    }

    fn request(&mut self, payload: &str) -> Result<String, String> {
        self.request_bytes(payload.as_bytes())
    }

    fn request_bytes(&mut self, payload: &[u8]) -> Result<String, String> {
        self.send_packet(payload)?;
        loop {
            let reply = self.read_packet()?;
            // Console output is `O<hex>`; the `OK` reply is not (K is not hex).
            if reply.len() > 1
                && reply.starts_with('O')
                && reply[1..].bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            return Ok(reply);
        }
    }

    fn request_stop(&mut self, payload: &str) -> Result<StopReply, String> {
        let reply = self.request(payload)?;
        parse_stop_reply(&reply)
    }

    /// Query the reason the target stopped (`?`).
    pub fn stop_reason(&mut self) -> Result<StopReply, String> {
        self.request_stop("?")
    }

    /// Read raw register bytes with `g`.
    pub fn read_register_bytes(&mut self) -> Result<Vec<u8>, String> {
        let reply = self.request("g")?;
        if reply.starts_with('E') {
            return Err(format!("gdbstub g error: {reply}"));
        }
        decode_hex(&reply)
    }

    /// Read registers parsed for the configured architecture.
    pub fn read_regs(&mut self) -> Result<GdbRegs, String> {
        let bytes = self.read_register_bytes()?;
        match self.arch {
            GdbArch::X86_64 => Ok(GdbRegs::X86_64(X86_64Regs::decode(&bytes)?)),
            GdbArch::Aarch64 => Ok(GdbRegs::Aarch64(Aarch64Regs::decode(&bytes)?)),
        }
    }

    /// Write raw register bytes with `G`.
    pub fn write_register_bytes(&mut self, bytes: &[u8]) -> Result<(), String> {
        let mut payload = String::with_capacity(1 + bytes.len() * 2);
        payload.push('G');
        for b in bytes {
            payload.push(hex_nibble((*b >> 4) as u8) as char);
            payload.push(hex_nibble(*b & 0x0f) as char);
        }
        let reply = self.request(&payload)?;
        if reply == "OK" {
            Ok(())
        } else {
            Err(format!("gdbstub G error: {reply}"))
        }
    }

    /// Write registers with `G`.
    pub fn write_regs(&mut self, regs: &GdbRegs) -> Result<(), String> {
        self.write_register_bytes(&regs.encode())
    }

    /// Read memory with `m addr,len`.
    pub fn read_mem(&mut self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(len);
        let mut remaining = len;
        let mut cur = addr;
        // Keep packets reasonably small.
        while remaining > 0 {
            let chunk = remaining.min(256);
            let payload = format!("m{cur:x},{chunk:x}");
            let reply = self.request(&payload)?;
            if reply.starts_with('E') {
                return Err(format!("gdbstub m error at 0x{cur:x}: {reply}"));
            }
            let bytes = decode_hex(&reply)?;
            if bytes.is_empty() {
                return Err(format!("gdbstub m returned empty at 0x{cur:x}"));
            }
            cur = cur.wrapping_add(bytes.len() as u64);
            remaining = remaining.saturating_sub(bytes.len());
            out.extend_from_slice(&bytes);
            if bytes.len() < chunk {
                break;
            }
        }
        out.truncate(len);
        Ok(out)
    }

    /// Write memory with binary `X addr,len:binary-data` packets.
    ///
    /// The bytes `$`, `#`, `*` and `}` are escaped as `}` followed by
    /// the byte XOR 0x20 (`$`/`#` would break framing, `}` is the
    /// escape byte itself, and `*` would start run-length encoding).
    /// Each packet carries at most 512 bytes. An empty write sends
    /// nothing.
    pub fn write_mem(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
        const CHUNK: usize = 512;
        let mut cur = addr;
        for chunk in data.chunks(CHUNK) {
            let mut payload = Vec::with_capacity(24 + chunk.len() + 8);
            payload.extend_from_slice(format!("X{cur:x},{:x}:", chunk.len()).as_bytes());
            for &b in chunk {
                match b {
                    b'$' | b'#' | b'*' | b'}' => {
                        payload.push(b'}');
                        payload.push(b ^ 0x20);
                    }
                    _ => payload.push(b),
                }
            }
            let reply = self.request_bytes(&payload)?;
            if reply != "OK" {
                return Err(format!("gdbstub X error at 0x{cur:x}: {reply}"));
            }
            cur = cur.wrapping_add(chunk.len() as u64);
        }
        Ok(())
    }

    /// Enable no-acknowledgement mode (`QStartNoAckMode`).
    ///
    /// The negotiation packet itself is still sent in ack mode; the
    /// flag flips only after the stub replies `OK`, so later packets
    /// are sent without waiting for a `+` ack and replies are no
    /// longer acked either. Returns `Ok(false)` when the stub does
    /// not support the mode (empty reply) and ack mode stays on.
    pub fn enable_no_ack(&mut self) -> Result<bool, String> {
        if self.no_ack_mode {
            return Ok(true);
        }
        let reply = self.request("QStartNoAckMode")?;
        match reply.as_str() {
            "OK" => {
                self.no_ack_mode = true;
                Ok(true)
            }
            "" => Ok(false),
            _ => Err(format!("gdbstub QStartNoAckMode error: {reply}")),
        }
    }

    /// Continue execution (`c`) and wait for a stop reply.
    pub fn cont(&mut self) -> Result<StopReply, String> {
        self.request_stop("c")
    }

    /// Single-step (`s`) and wait for a stop reply.
    pub fn step(&mut self) -> Result<StopReply, String> {
        self.request_stop("s")
    }

    /// Whether the stub supports `vCont`, negotiated with
    /// `qSupported:vContSupported+` and cached on this
    /// connection (later calls do not re-ask). QEMU and GDB
    /// advertise `vContSupported+` in the `qSupported` reply
    /// and list the actions they accept in the `vCont?` reply
    /// (`vCont;c;C;s;S`); stubs that instead list a bare
    /// `vCont` feature followed by action tokens in the
    /// `qSupported` reply are accepted as-is, without the
    /// `vCont?` probe. `tid`-less `c`/`s` packets keep
    /// working either way.
    pub fn vcont_supported(&mut self) -> Result<bool, String> {
        if let Some(supported) = self.vcont_supported {
            return Ok(supported);
        }
        let reply = self.request("qSupported:vContSupported+")?;
        let (supported, actions) = match advertised_vcont(&reply) {
            VContAdvertised::Actions(actions) => (true, actions),
            VContAdvertised::Probe => {
                let probe = self.request("vCont?")?;
                let actions = parse_vcont_reply(&probe);
                (!actions.is_empty(), actions)
            }
            VContAdvertised::SupportedUnknown => {
                // Advertised without actions: trust the
                // advertisement, and ask `vCont?` for the
                // action list when the stub answers it.
                let probe = self.request("vCont?").unwrap_or_default();
                (true, parse_vcont_reply(&probe))
            }
            VContAdvertised::Unsupported => (false, String::new()),
        };
        self.vcont_supported = Some(supported);
        self.vcont_actions = actions;
        Ok(supported)
    }

    /// Whether `vCont` may be used for `action` (`c` or `s`):
    /// negotiated support, and when the stub reported an
    /// action list, the action is on it.
    fn vcont_allows(&self, action: char) -> bool {
        self.vcont_supported == Some(true)
            && (self.vcont_actions.is_empty() || self.vcont_actions.contains(action))
    }

    /// Continue thread `tid` (`vCont;c:<tid hex>`) and wait for
    /// a stop reply; `tid` is hex without leading zeros (`0`
    /// picks any thread). When the stub has no usable `vCont`
    /// support, selects the thread with `Hg` (`set_thread`)
    /// and sends a plain `c` instead; an `Hg` failure is
    /// reported rather than resuming the wrong thread.
    pub fn cont_tid(&mut self, tid: u64) -> Result<StopReply, String> {
        if self.vcont_supported()? && self.vcont_allows('c') {
            return self.request_stop(&format!("vCont;c:{tid:x}"));
        }
        self.set_thread(tid)?;
        self.request_stop("c")
    }

    /// Single-step thread `tid` (`vCont;s:<tid hex>`) and wait
    /// for a stop reply, with the same `Hg` + `s` fallback as
    /// `cont_tid` when `vCont` is unsupported.
    pub fn step_tid(&mut self, tid: u64) -> Result<StopReply, String> {
        if self.vcont_supported()? && self.vcont_allows('s') {
            return self.request_stop(&format!("vCont;s:{tid:x}"));
        }
        self.set_thread(tid)?;
        self.request_stop("s")
    }

    /// Insert a software breakpoint (`Z0,addr,kind`).
    pub fn set_breakpoint(&mut self, addr: u64) -> Result<(), String> {
        let kind = match self.arch {
            GdbArch::X86_64 => 1,
            GdbArch::Aarch64 => 4,
        };
        let payload = format!("Z0,{addr:x},{kind}");
        let reply = self.request(&payload)?;
        if reply == "OK" || reply.is_empty() {
            Ok(())
        } else {
            Err(format!("gdbstub Z0 error: {reply}"))
        }
    }

    /// Remove a software breakpoint (`z0,addr,kind`).
    pub fn remove_breakpoint(&mut self, addr: u64) -> Result<(), String> {
        let kind = match self.arch {
            GdbArch::X86_64 => 1,
            GdbArch::Aarch64 => 4,
        };
        let payload = format!("z0,{addr:x},{kind}");
        let reply = self.request(&payload)?;
        if reply == "OK" || reply.is_empty() {
            Ok(())
        } else {
            Err(format!("gdbstub z0 error: {reply}"))
        }
    }

    /// Insert a hardware watchpoint (`Z2`/`Z3`/`Z4,<addr>,<len>`
    /// for write/read/access): stop when `len` bytes at `addr` are
    /// accessed as `kind` says. `addr` and `len` are hex fields;
    /// for watchpoints the third field is the length in bytes
    /// (for breakpoints it is a kind the stub interprets).
    pub fn set_watchpoint(&mut self, addr: u64, kind: WatchKind, len: u64) -> Result<(), String> {
        if len == 0 {
            return Err("watchpoint length must be at least 1 byte".to_string());
        }
        let payload = format!("Z{},{addr:x},{len:x}", kind.z_type());
        let reply = self.request(&payload)?;
        if reply == "OK" || reply.is_empty() {
            self.watchpoints.insert((addr, kind.z_type(), len));
            Ok(())
        } else {
            Err(format!("gdbstub Z{} error: {reply}", kind.z_type()))
        }
    }

    /// Remove a hardware watchpoint (`z2`/`z3`/`z4,<addr>,<len>`).
    /// The length is not a parameter: it is taken from the tracked
    /// set `set_watchpoint` recorded, and an untracked
    /// `(addr, kind)` is an error (sending a guessed length could
    /// remove a different watchpoint than the caller means).
    pub fn remove_watchpoint(&mut self, addr: u64, kind: WatchKind) -> Result<(), String> {
        let Some(&(_, _, len)) = self
            .watchpoints
            .iter()
            .find(|&&(a, t, _)| a == addr && t == kind.z_type())
        else {
            return Err(format!("no {} watchpoint at 0x{addr:x}", kind.label()));
        };
        let payload = format!("z{},{addr:x},{len:x}", kind.z_type());
        let reply = self.request(&payload)?;
        if reply == "OK" || reply.is_empty() {
            self.watchpoints.remove(&(addr, kind.z_type(), len));
            Ok(())
        } else {
            Err(format!("gdbstub z{} error: {reply}", kind.z_type()))
        }
    }

    /// Installed hardware watchpoints as `(addr, kind, len)`,
    /// sorted by address.
    pub fn watchpoints(&self) -> Vec<(u64, WatchKind, u64)> {
        self.watchpoints
            .iter()
            .filter_map(|&(addr, z_type, len)| {
                WatchKind::from_z_type(z_type).map(|kind| (addr, kind, len))
            })
            .collect()
    }

    /// List the target's threads with `qfThreadInfo` followed by
    /// `qsThreadInfo` pages: `m<ids>` replies carry more pages,
    /// `l<ids>` is the last page, and an empty reply ends the list
    /// (a stub not supporting thread listing answers the first
    /// query empty, which yields no ids - only the current thread
    /// exists as far as the caller knows). Ids are hex u64s,
    /// comma-separated; invalid tokens are skipped.
    pub fn list_threads(&mut self) -> Result<Vec<u64>, String> {
        let mut ids = Vec::new();
        let mut first = true;
        loop {
            let packet = if first {
                "qfThreadInfo"
            } else {
                "qsThreadInfo"
            };
            first = false;
            let reply = self.request(packet)?;
            if reply.is_empty() {
                break;
            }
            let (list, last) = if let Some(list) = reply.strip_prefix('m') {
                (list, false)
            } else if let Some(list) = reply.strip_prefix('l') {
                (list, true)
            } else {
                return Err(format!("gdbstub {packet} error: {reply}"));
            };
            for token in list.split(',') {
                if let Ok(tid) = u64::from_str_radix(token, 16) {
                    ids.push(tid);
                }
            }
            if last {
                break;
            }
        }
        Ok(ids)
    }

    /// Send an `H` packet selecting a thread: `Hg<tid hex>` for
    /// general queries or `Hc<tid hex>` for the next
    /// continue/step. Only `OK` is success: an empty reply means
    /// the stub does not support thread selection, and any other
    /// reply is an error; both are reported with the reply text.
    fn set_h_thread(&mut self, op: u8, tid: u64) -> Result<(), String> {
        let packet = format!("H{}{tid:x}", op as char);
        let reply = self.request(&packet)?;
        match reply.as_str() {
            "OK" => Ok(()),
            "" => Err(format!(
                "gdbstub {packet} unsupported (empty reply) for thread {tid:x}"
            )),
            _ => Err(format!("gdbstub {packet} error: {reply}")),
        }
    }

    /// Select the current thread for general queries (`Hg<tid hex>`);
    /// on success it is recorded as `current_tid`.
    pub fn set_thread(&mut self, tid: u64) -> Result<(), String> {
        self.set_h_thread(b'g', tid)?;
        self.current_tid = Some(tid);
        Ok(())
    }

    /// Select the thread the next continue/step resumes
    /// (`Hc<tid hex>`). This does not change `current_tid`, the
    /// `Hg` general-query thread.
    pub fn set_continue_thread(&mut self, tid: u64) -> Result<(), String> {
        self.set_h_thread(b'c', tid)
    }

    /// Detach from the remote target (`D`).
    pub fn detach(&mut self) -> Result<(), String> {
        let reply = self.request("D").unwrap_or_else(|_| "OK".to_string());
        if reply == "OK" || reply.is_empty() {
            self.watchpoints.clear();
            self.current_tid = None;
            self.vcont_supported = None;
            self.vcont_actions.clear();
            Ok(())
        } else {
            Err(format!("gdbstub D error: {reply}"))
        }
    }
}

fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, b| acc.wrapping_add(*b))
}

fn hex_nibble(v: u8) -> u8 {
    match v & 0x0f {
        n @ 0..=9 => b'0' + n,
        n => b'a' + (n - 10),
    }
}

fn hex_value(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte {b:#04x}")),
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(format!("odd hex length {}", bytes.len()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_value(bytes[i])?;
        let lo = hex_value(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

/// Hardware watchpoint field of a `T` stop reply: `T<signal>`
/// followed by `key:value;` fields, of which `watch:` (write),
/// `rwatch:` (read) and `awatch:` (access) carry the watched
/// address in hex, e.g. `T05watch:401000;`.
fn parse_watchpoint(reply: &str) -> Option<(WatchKind, u64)> {
    let rest = reply.strip_prefix('T')?.get(2..)?;
    for field in rest.split(';') {
        let Some((token, value)) = field.split_once(':') else {
            continue;
        };
        let Some(kind) = WatchKind::from_stop_token(token) else {
            continue;
        };
        if let Ok(addr) = u64::from_str_radix(value, 16) {
            return Some((kind, addr));
        }
    }
    None
}

/// Thread field of a `T` stop reply: `T<signal>` followed by
/// `key:value;` fields, of which `thread:` carries the stopped
/// thread's id in hex, e.g. `T05thread:2a;`. An
/// `p<pid>.<tid>` multiprocess value contributes its `<tid>`
/// part.
fn parse_thread_id(reply: &str) -> Option<u64> {
    let rest = reply.strip_prefix('T')?.get(2..)?;
    for field in rest.split(';') {
        let Some((token, value)) = field.split_once(':') else {
            continue;
        };
        if token != "thread" {
            continue;
        }
        let hex = value.rsplit('.').next().unwrap_or(value);
        if let Ok(tid) = u64::from_str_radix(hex, 16) {
            return Some(tid);
        }
    }
    None
}

/// How a `qSupported` reply advertised `vCont`.
enum VContAdvertised {
    /// Action letters listed in the reply itself (`vCont`
    /// feature token followed by action tokens, or a
    /// `vCont=<actions>` value).
    Actions(String),
    /// `vContSupported+`: the actions come from `vCont?`.
    Probe,
    /// Supported, but no action list was reported.
    SupportedUnknown,
    /// Not advertised (or advertised as `vCont-`).
    Unsupported,
}

/// Parse the `vCont` advertisement out of a `qSupported`
/// reply's `;`-separated feature list.
fn advertised_vcont(reply: &str) -> VContAdvertised {
    const ACTION_CHARS: &str = "cCsSt";
    let fields: Vec<&str> = reply.split(';').map(str::trim).collect();
    let mut probe = false;
    for (i, field) in fields.iter().enumerate() {
        if *field == "vContSupported" || *field == "vContSupported+" {
            probe = true;
            continue;
        }
        if *field == "vCont" {
            let mut actions = String::new();
            for next in &fields[i + 1..] {
                if next.len() == 1 && ACTION_CHARS.contains(*next) {
                    actions.push_str(next);
                } else {
                    break;
                }
            }
            return if actions.is_empty() {
                VContAdvertised::SupportedUnknown
            } else {
                VContAdvertised::Actions(actions)
            };
        }
        if let Some(rest) = field.strip_prefix("vCont") {
            if rest == "-" {
                return VContAdvertised::Unsupported;
            }
            if rest.starts_with('+') {
                return VContAdvertised::SupportedUnknown;
            }
            let value = rest.strip_prefix('=').or_else(|| rest.strip_prefix(':'));
            if let Some(value) = value {
                let actions: String = value
                    .chars()
                    .filter(|c| ACTION_CHARS.contains(*c))
                    .collect();
                return if actions.is_empty() {
                    VContAdvertised::SupportedUnknown
                } else {
                    VContAdvertised::Actions(actions)
                };
            }
        }
    }
    if probe {
        VContAdvertised::Probe
    } else {
        VContAdvertised::Unsupported
    }
}

/// Action letters of a `vCont?` reply (`vCont;c;C;s;S`):
/// empty when the reply is not a `vCont` action list.
fn parse_vcont_reply(reply: &str) -> String {
    let mut fields = reply.split(';');
    if fields.next().map(str::trim) != Some("vCont") {
        return String::new();
    }
    let mut actions = String::new();
    for field in fields {
        if let Some(action) = field.trim().chars().next() {
            if "cCsSt".contains(action) && !actions.contains(action) {
                actions.push(action);
            }
        }
    }
    actions
}

fn parse_stop_reply(reply: &str) -> Result<StopReply, String> {
    if reply.is_empty() {
        return Err("empty gdbstub stop reply".to_string());
    }
    let signal = if (reply.starts_with('S') || reply.starts_with('T')) && reply.len() >= 3 {
        u8::from_str_radix(&reply[1..3], 16).ok()
    } else {
        None
    };
    Ok(StopReply {
        raw: reply.to_string(),
        signal,
        watchpoint: parse_watchpoint(reply),
        thread_id: parse_thread_id(reply),
    })
}

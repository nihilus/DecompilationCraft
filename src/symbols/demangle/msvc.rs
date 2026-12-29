// MSVC demangler (undname fidelity).
//
// Semantics ported from Wine's dlls/msvcrt/undname.c (__unDName,
// flags=0): https://gitlab.winehq.org/wine/wine/-/raw/master/dlls/msvcrt/undname.c
// with LLVM/MicrosoftDemangle-style spacing where Wine is quirky:
// member-function cv-qualifiers print as `) const` (not Wine's
// `)const `), thunk offsets are signed 32-bit, and `vcall` names drop
// Wine's trailing " }'". Template-parameter numbers print with a
// single minus sign.

const DT_NO_LEADING_WS: u8 = 0x01;
const DT_NO_LRSEP_WS: u8 = 0x02;
const DF_IN_ARGS: u8 = 0x01;
const DF_WS_AFTER_QUAL_IF: u8 = 0x02;

const MSVC_MAX_INPUT: usize = 8192;
const MSVC_MAX_DEPTH: usize = 64;
const MSVC_MAX_STACK: usize = 512;

#[derive(Default, Clone)]
struct MsvcDt {
    left: Option<String>,
    right: Option<String>,
    flags: u8,
}

#[derive(Default)]
struct MsvcStrArr {
    elts: Vec<String>,
    num: usize,
    max: usize,
    start: usize,
}

impl MsvcStrArr {
    fn push(&mut self, s: String) {
        if self.num < self.elts.len() {
            self.elts[self.num] = s;
        } else {
            self.elts.push(s);
        }
        self.num += 1;
        if self.num > self.max {
            self.max = self.num;
        }
    }
    fn get(&self, idx: usize) -> Option<String> {
        let i = self.start + idx;
        if i >= self.max {
            return None;
        }
        self.elts.get(i).cloned()
    }
}

#[derive(PartialEq, Clone, Copy)]
enum MsvcPost {
    None,
    Ctor,
    Dtor,
    Cast,
}

struct MsvcParser<'a> {
    s: &'a [u8],
    pos: usize,
    names: MsvcStrArr,
    args: MsvcStrArr,
    stack: Vec<String>,
    suppress_ret: bool,
    depth: usize,
}

fn msvc_os(o: &Option<String>) -> &str {
    o.as_deref().unwrap_or("")
}

impl<'a> MsvcParser<'a> {
    fn new(s: &'a str) -> Self {
        MsvcParser {
            s: s.as_bytes(),
            pos: 0,
            names: MsvcStrArr::default(),
            args: MsvcStrArr::default(),
            stack: Vec::new(),
            suppress_ret: false,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn peek_at(&self, off: usize) -> Option<u8> {
        self.s.get(self.pos + off).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn rest_starts(&self, pat: &[u8]) -> bool {
        self.s.len() >= self.pos + pat.len() && &self.s[self.pos..self.pos + pat.len()] == pat
    }

    fn get_number(&mut self) -> Option<i64> {
        let mut sgn = false;
        if self.peek() == Some(b'?') {
            sgn = true;
            self.pos += 1;
        }
        match self.peek()? {
            b'0'..=b'8' => {
                let d = (self.peek().unwrap() - b'0') as i64 + 1;
                self.pos += 1;
                Some(if sgn { -d } else { d })
            }
            b'9' => {
                self.pos += 1;
                Some(if sgn { -10 } else { 10 })
            }
            b'A'..=b'P' => {
                let mut ret: u32 = 0;
                while let Some(c @ b'A'..=b'P') = self.peek() {
                    ret = ret.wrapping_mul(16).wrapping_add((c - b'A') as u32);
                    self.pos += 1;
                }
                if self.peek() != Some(b'@') {
                    return None;
                }
                self.pos += 1;
                let v = ret as i32 as i64;
                Some(if sgn { -v } else { v })
            }
            _ => None,
        }
    }

    fn get_args(&mut self, z_term: bool, open: u8, close: u8) -> Option<String> {
        if z_term && self.rest_starts(b"XZ") {
            self.pos += 2;
            return Some(format!("{}void{}", open as char, close as char));
        }
        let mut collect: Vec<String> = Vec::new();
        loop {
            let Some(c) = self.peek() else { break };
            if c == b'@' {
                self.pos += 1;
                break;
            }
            if z_term && c == b'Z' {
                self.pos += 1;
                collect.push("...".to_string());
                break;
            }
            if !z_term && self.rest_starts(b"$$V") {
                self.pos += 3;
                continue;
            }
            let p = self.pos;
            let ct = self.demangle_datatype(DF_IN_ARGS)?;
            collect.push(format!("{}{}", msvc_os(&ct.left), msvc_os(&ct.right)));
            if z_term && self.pos - p > 1 && self.args.num < 20 {
                self.args.push(msvc_os(&ct.left).to_string());
                self.args.push(msvc_os(&ct.right).to_string());
            }
        }
        if z_term && self.next() != Some(b'Z') {
            return None;
        }
        if collect.is_empty() {
            return Some(format!("{}{}", open as char, close as char));
        }
        let joined = collect.join(",");
        if close == b'>' && collect.last().is_some_and(|l| l.ends_with('>')) {
            Some(format!("{}{} {}", open as char, joined, close as char))
        } else {
            Some(format!("{}{}{}", open as char, joined, close as char))
        }
    }

    fn append_ext_qual(where_: &mut Option<String>, s: &str, is_ms: bool) {
        let new = match where_.as_ref() {
            Some(w) => {
                if is_ms {
                    format!("{w} {s}")
                } else {
                    format!("{w}{s} ")
                }
            }
            None => {
                if is_ms {
                    s.to_string()
                } else {
                    format!("{s} ")
                }
            }
        };
        *where_ = Some(new);
    }

    fn get_extended_qualifier(&mut self) -> MsvcDt {
        let mut xdt = MsvcDt::default();
        let mut fl: u8 = 0;
        loop {
            match self.peek() {
                Some(b'E') => {
                    Self::append_ext_qual(&mut xdt.right, "__ptr64", true);
                    fl |= 2;
                }
                Some(b'F') => {
                    Self::append_ext_qual(&mut xdt.left, "__unaligned", true);
                    fl |= 2;
                }
                Some(b'I') => {
                    Self::append_ext_qual(&mut xdt.right, "__restrict", true);
                    fl |= 2;
                }
                _ => {
                    if fl == 1 {
                        xdt.flags |= DT_NO_LRSEP_WS;
                    }
                    return xdt;
                }
            }
            self.pos += 1;
        }
    }

    fn get_qualifier(&mut self, want_class: bool) -> Option<(MsvcDt, Option<String>)> {
        let mut xdt = self.get_extended_qualifier();
        let ch = self.next()?;
        let qualif: Option<&str> = match ch {
            b'A' | b'Q' => None,
            b'B' | b'R' => Some("const"),
            b'C' | b'S' => Some("volatile"),
            b'D' | b'T' => Some("const volatile"),
            _ => return None,
        };
        if let Some(q) = qualif {
            xdt.flags &= !DT_NO_LRSEP_WS;
            xdt.left = Some(match xdt.left.take() {
                Some(l) => format!("{q} {l}"),
                None => q.to_string(),
            });
        }
        let class = if (b'Q'..=b'T').contains(&ch) {
            if !want_class {
                return None;
            }
            Some(self.get_class_name()?)
        } else {
            None
        };
        Some((xdt, class))
    }

    fn get_function_qualifier(&mut self) -> Option<Option<String>> {
        let (xdt, _) = self.get_qualifier(false)?;
        let mut parts: Vec<&str> = Vec::new();
        if let Some(l) = xdt.left.as_deref().filter(|s| !s.is_empty()) {
            parts.push(l);
        }
        if let Some(r) = xdt.right.as_deref().filter(|s| !s.is_empty()) {
            parts.push(r);
        }
        if parts.is_empty() {
            Some(None)
        } else {
            Some(Some(format!(" {}", parts.join(" "))))
        }
    }

    fn get_qualified_type(&mut self, qualif: u8, flags: u8) -> Option<MsvcDt> {
        let xdt1 = self.get_extended_qualifier();
        let (mut ref_, str_qualif): (Option<&str>, Option<&str>) = match qualif {
            b'A' => (Some(" &"), None),
            b'B' => (Some(" &"), Some(" volatile")),
            b'P' => (Some(" *"), None),
            b'Q' => (Some(" *"), Some(" const")),
            b'R' => (Some(" *"), Some(" volatile")),
            b'S' => (Some(" *"), Some(" const volatile")),
            b'?' => (None, None),
            b'$' => (Some(" &&"), None),
            _ => return None,
        };
        let mut ct = MsvcDt::default();
        if self.rest_starts(b"$A") {
            self.pos += 2;
            match qualif {
                b'A' | b'B' => ref_ = Some(" %"),
                b'P' | b'Q' | b'R' | b'S' => ref_ = Some(" ^"),
                _ => return None,
            }
        }
        let has_ref_stuff =
            ref_.is_some() || str_qualif.is_some() || xdt1.left.is_some() || xdt1.right.is_some();
        match self.get_qualifier(true) {
            Some((mut xdt2, class)) => {
                let mark = self.stack.len();
                if has_ref_stuff {
                    if let Some(class) = &class {
                        // Wine: "%s%s%s%s::%s%s%s%s" =
                        //   xl?" ", xl, " ", class, ref+1,
                        //   xr?" ", xr, str_qualif
                        ct.left = Some(format!(
                            "{}{} {}::{}{}{}{}",
                            if xdt1.left.is_some() { " " } else { "" },
                            msvc_os(&xdt1.left),
                            class,
                            ref_.map(|r| &r[1..]).unwrap_or(""),
                            if xdt1.right.is_some() { " " } else { "" },
                            msvc_os(&xdt1.right),
                            str_qualif.unwrap_or("")
                        ));
                    } else {
                        ct.left = Some(format!(
                            "{}{}{}{}{}{}",
                            if xdt1.left.is_some() { " " } else { "" },
                            msvc_os(&xdt1.left),
                            ref_.unwrap_or(""),
                            if xdt1.right.is_some() { " " } else { "" },
                            msvc_os(&xdt1.right),
                            str_qualif.unwrap_or("")
                        ));
                    }
                }
                if self.peek() == Some(b'Y') {
                    self.pos += 1;
                    let n1 = self.get_number()?;
                    if !(0..=10000).contains(&n1) {
                        return None;
                    }
                    ct.left = Some(format!(
                        " ({}{}",
                        msvc_os(&xdt2.left),
                        match &ct.left {
                            Some(l) if xdt2.left.is_none() && !l.is_empty() => &l[1..],
                            Some(l) => l.as_str(),
                            None => "",
                        }
                    ));
                    ct.right = Some(")".to_string());
                    xdt2.left = None;
                    let mut num = n1;
                    while num > 0 {
                        let d = self.get_number()?;
                        let r = ct.right.take().unwrap();
                        ct.right = Some(format!("{r}[{d}]"));
                        num -= 1;
                    }
                }
                let sub_ct = self.demangle_datatype(0)?;
                if sub_ct.flags & DT_NO_LEADING_WS != 0 {
                    if let Some(l) = &ct.left {
                        if !l.is_empty() {
                            let cut = l.char_indices().nth(1).map(|(i, _)| i).unwrap_or(l.len());
                            ct.left = Some(l[cut..].to_string());
                        }
                    }
                }
                let mut new_left = format!(
                    "{}{}{}{}",
                    msvc_os(&sub_ct.left),
                    if xdt2.left.is_some() { " " } else { "" },
                    msvc_os(&xdt2.left),
                    msvc_os(&ct.left),
                );
                if (xdt2.left.is_some() || str_qualif.is_some()) && flags & DF_WS_AFTER_QUAL_IF != 0
                {
                    new_left.push(' ');
                }
                ct.left = Some(new_left);
                if sub_ct.right.is_some() {
                    ct.right = Some(format!("{}{}", msvc_os(&ct.right), msvc_os(&sub_ct.right)));
                }
                self.stack.truncate(mark);
            }
            None => {
                if has_ref_stuff {
                    ct.left = Some(format!(
                        "{}{}{}{}{}{}",
                        if xdt1.left.is_some() { " " } else { "" },
                        msvc_os(&xdt1.left),
                        ref_.unwrap_or(""),
                        if xdt1.right.is_some() { " " } else { "" },
                        msvc_os(&xdt1.right),
                        str_qualif.unwrap_or("")
                    ));
                }
            }
        }
        Some(ct)
    }

    fn get_literal_string(&mut self) -> Option<String> {
        let start = self.pos;
        let mut any = false;
        loop {
            let c = self.peek()?;
            if c == b'@' {
                break;
            }
            if !(c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c == b'<' || c == b'>') {
                return None;
            }
            any = true;
            self.pos += 1;
        }
        if !any {
            return None;
        }
        let name = String::from_utf8_lossy(&self.s[start..self.pos]).into_owned();
        self.pos += 1;
        self.names.push(name);
        self.names.get(self.names.num - self.names.start - 1)
    }

    fn get_template_name(&mut self) -> Option<String> {
        let num_mark = self.names.num;
        let start_mark = self.names.start;
        let stack_mark = self.stack.len();
        let args_mark = self.args.num;
        self.names.start = self.names.num;
        let Some(mut name) = self.get_literal_string() else {
            self.names.start = start_mark;
            return None;
        };
        if let Some(args) = self.get_args(false, b'<', b'>') {
            name.push_str(&args);
        }
        self.names.num = num_mark;
        self.names.start = start_mark;
        self.stack.truncate(stack_mark);
        self.args.num = args_mark;
        Some(name)
    }

    fn get_class(&mut self) -> Option<()> {
        while self.peek() != Some(b'@') {
            let c = self.peek()?;
            let name: String = match c {
                b'0'..=b'9' => {
                    let n = self.names.get((c - b'0') as usize)?;
                    self.pos += 1;
                    n
                }
                b'?' => {
                    self.pos += 1;
                    match self.peek()? {
                        b'$' => {
                            self.pos += 1;
                            let n = self.get_template_name()?;
                            self.names.push(n.clone());
                            n
                        }
                        b'A' => {
                            while let Some(ch) = self.peek() {
                                if ch == b'@' {
                                    break;
                                }
                                self.pos += 1;
                            }
                            if self.peek() != Some(b'@') {
                                return None;
                            }
                            self.pos += 1;
                            "`anonymous namespace'".to_string()
                        }
                        b'?' => {
                            let saved_start = self.names.start;
                            let saved_num = self.names.num;
                            let saved_stack = std::mem::take(&mut self.stack);
                            let inner = self.symbol_demangle();
                            self.stack = saved_stack;
                            self.names.start = saved_start;
                            self.names.num = saved_num;
                            let s = inner?;
                            format!("`{s}'")
                        }
                        _ => {
                            let n = self.get_number()?;
                            format!("`{n}'")
                        }
                    }
                }
                _ => self.get_literal_string()?,
            };
            if self.stack.len() >= MSVC_MAX_STACK {
                return None;
            }
            self.stack.push(name);
        }
        self.pos += 1;
        Some(())
    }

    fn get_class_string(&self, start: usize) -> String {
        if start >= self.stack.len() {
            return String::new();
        }
        self.stack[start..]
            .iter()
            .rev()
            .cloned()
            .collect::<Vec<_>>()
            .join("::")
    }

    fn get_class_name(&mut self) -> Option<String> {
        let mark = self.stack.len();
        let s = if self.get_class().is_some() {
            Some(self.get_class_string(mark))
        } else {
            None
        };
        self.stack.truncate(mark);
        s
    }

    fn get_calling_convention(ch: u8) -> Option<(Option<String>, Option<String>)> {
        let exported = if (ch.wrapping_sub(b'A')) % 2 == 1 {
            Some("__dll_export ".to_string())
        } else {
            None
        };
        let conv = match ch {
            b'A' | b'B' => Some("__cdecl"),
            b'C' | b'D' => Some("__pascal"),
            b'E' | b'F' => Some("__thiscall"),
            b'G' | b'H' => Some("__stdcall"),
            b'I' | b'J' => Some("__fastcall"),
            b'K' | b'L' => None,
            b'M' => Some("__clrcall"),
            _ => return None,
        };
        Some((conv.map(|s| s.to_string()), exported))
    }

    fn get_simple_type(c: u8) -> Option<&'static str> {
        Some(match c {
            b'C' => "signed char",
            b'D' => "char",
            b'E' => "unsigned char",
            b'F' => "short",
            b'G' => "unsigned short",
            b'H' => "int",
            b'I' => "unsigned int",
            b'J' => "long",
            b'K' => "unsigned long",
            b'M' => "float",
            b'N' => "double",
            b'O' => "long double",
            b'X' => "void",
            _ => return None,
        })
    }

    fn get_extended_type(c: u8) -> Option<&'static str> {
        Some(match c {
            b'D' => "__int8",
            b'E' => "unsigned __int8",
            b'F' => "__int16",
            b'G' => "unsigned __int16",
            b'H' => "__int32",
            b'I' => "unsigned __int32",
            b'J' => "__int64",
            b'K' => "unsigned __int64",
            b'L' => "__int128",
            b'M' => "unsigned __int128",
            b'N' => "bool",
            b'Q' => "char8_t",
            b'S' => "char16_t",
            b'U' => "char32_t",
            b'W' => "wchar_t",
            _ => return None,
        })
    }

    fn get_function_signature(&mut self) -> Option<(Option<String>, MsvcDt, String)> {
        let mark = self.stack.len();
        let ch = self.next()?;
        let (conv, _exported) = Self::get_calling_convention(ch)?;
        let ret = self.demangle_datatype(0)?;
        let arguments = self.get_args(true, b'(', b')')?;
        self.stack.truncate(mark);
        Some((conv, ret, arguments))
    }

    fn demangle_datatype(&mut self, flags: u8) -> Option<MsvcDt> {
        if self.depth >= MSVC_MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let r = self.demangle_datatype_inner(flags);
        self.depth -= 1;
        r
    }

    fn demangle_datatype_inner(&mut self, flags: u8) -> Option<MsvcDt> {
        let mut ct = MsvcDt::default();
        let dt = self.next()?;
        match dt {
            b'_' => {
                let c = self.next()?;
                ct.left = Self::get_extended_type(c).map(|s| s.to_string());
            }
            b'C' | b'D' | b'E' | b'F' | b'G' | b'H' | b'I' | b'J' | b'K' | b'M' | b'N' | b'O'
            | b'X' | b'Z' => {
                ct.left = Self::get_simple_type(dt).map(|s| s.to_string());
            }
            b'T' | b'U' | b'V' | b'Y' => {
                let struct_name = self.get_class_name()?;
                let type_name = match dt {
                    b'T' => "union ",
                    b'U' => "struct ",
                    b'V' => "class ",
                    _ => "cointerface ",
                };
                ct.left = Some(format!("{type_name}{struct_name}"));
            }
            b'?' => {
                if flags & DF_IN_ARGS != 0 {
                    let n = self.get_number()?;
                    ct.left = Some(if n < 0 {
                        format!("`template-parameter{n}'")
                    } else {
                        format!("`template-parameter-{n}'")
                    });
                } else {
                    ct = self.get_qualified_type(b'?', flags)?;
                }
            }
            b'A' | b'B' => {
                ct = self.get_qualified_type(dt, flags)?;
            }
            b'P' | b'Q' | b'R' | b'S' => {
                let mut dt = dt;
                if flags & DF_IN_ARGS == 0 {
                    dt = b'P';
                }
                if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    let ptr_qualif: Option<&str> = match dt {
                        b'Q' => Some("const"),
                        b'R' => Some("volatile"),
                        b'S' => Some("const volatile"),
                        _ => None,
                    };
                    if self.peek() == Some(b'8') {
                        self.pos += 1;
                        let class = self.get_class_name()?;
                        let fq = self.get_function_qualifier()?;
                        let (conv, ret, arguments) = self.get_function_signature()?;
                        ct.left = Some(format!(
                            "{}{} ({} {}::*{}",
                            msvc_os(&ret.left),
                            msvc_os(&ret.right),
                            conv.as_deref().unwrap_or(""),
                            class,
                            ptr_qualif.unwrap_or("")
                        ));
                        ct.right = Some(format!("){}{}", arguments, fq.as_deref().unwrap_or("")));
                    } else if self.peek() == Some(b'6') {
                        self.pos += 1;
                        let (conv, ret, arguments) = self.get_function_signature()?;
                        ct.left = Some(format!(
                            "{}{} ({}*{}",
                            msvc_os(&ret.left),
                            msvc_os(&ret.right),
                            conv.as_deref().unwrap_or(""),
                            ptr_qualif.unwrap_or("")
                        ));
                        ct.flags = DT_NO_LEADING_WS;
                        ct.right = Some(format!("){arguments}"));
                    } else {
                        return None;
                    }
                } else {
                    ct = self.get_qualified_type(dt, flags)?;
                }
            }
            b'W' => {
                if self.peek() != Some(b'4') {
                    return None;
                }
                self.pos += 1;
                let enum_name = self.get_class_name()?;
                ct.left = Some(format!("enum {enum_name}"));
            }
            b'0'..=b'9' => {
                let d = (dt - b'0') as usize;
                ct.left = Some(self.args.get(d * 2)?);
                ct.right = self.args.get(d * 2 + 1);
            }
            b'$' => match self.next()? {
                b'0' => {
                    let n = self.get_number()?;
                    ct.left = Some(n.to_string());
                }
                b'D' => {
                    let n = self.get_number()?;
                    ct.left = Some(format!("`template-parameter{n}'"));
                }
                b'F' => {
                    let n1 = self.get_number()?;
                    let n2 = self.get_number()?;
                    ct.left = Some(format!("{{{n1},{n2}}}"));
                }
                b'G' => {
                    let n1 = self.get_number()?;
                    let n2 = self.get_number()?;
                    let n3 = self.get_number()?;
                    ct.left = Some(format!("{{{n1},{n2},{n3}}}"));
                }
                b'Q' => {
                    let n = self.get_number()?;
                    ct.left = Some(format!("`non-type-template-parameter{n}'"));
                }
                b'$' => match self.peek()? {
                    b'A' => {
                        self.pos += 1;
                        if self.peek() != Some(b'6') {
                            return None;
                        }
                        self.pos += 1;
                        let (conv, ret, arguments) = self.get_function_signature()?;
                        ct.left = Some(format!(
                            "{}{} {}{}",
                            msvc_os(&ret.left),
                            msvc_os(&ret.right),
                            conv.as_deref().unwrap_or(""),
                            arguments
                        ));
                    }
                    b'B' => {
                        self.pos += 1;
                        let mark = self.stack.len();
                        let mut arr: Option<String> = None;
                        if self.peek() == Some(b'Y') {
                            self.pos += 1;
                            let n1 = self.get_number()?;
                            if !(0..=10000).contains(&n1) {
                                return None;
                            }
                            let mut num = n1;
                            while num > 0 {
                                let d = self.get_number()?;
                                arr = Some(format!("{}[{d}]", arr.unwrap_or_default()));
                                num -= 1;
                            }
                        }
                        let sub = self.demangle_datatype(0)?;
                        ct.left = match &arr {
                            Some(a) => Some(format!("{} {a}", msvc_os(&sub.left))),
                            None => sub.left.clone(),
                        };
                        ct.right = sub.right.clone();
                        self.stack.truncate(mark);
                    }
                    b'C' => {
                        self.pos += 1;
                        let (xdt, _) = self.get_qualifier(false)?;
                        let sub = self.demangle_datatype(flags)?;
                        ct.left = Some(format!("{} {}", msvc_os(&sub.left), msvc_os(&xdt.left)));
                        ct.right = sub.right.clone();
                    }
                    b'Q' => {
                        self.pos += 1;
                        ct = self.get_qualified_type(b'$', flags)?;
                    }
                    b'T' => {
                        self.pos += 1;
                        ct.left = Some("std::nullptr_t".to_string());
                    }
                    _ => return None,
                },
                _ => return None,
            },
            _ => return None,
        }
        if ct.left.is_some() { Some(ct) } else { None }
    }

    fn handle_data(&mut self) -> Option<String> {
        let access: Option<&str> = match self.peek() {
            Some(b'0') => Some("private: "),
            Some(b'1') => Some("protected: "),
            Some(b'2') => Some("public: "),
            _ => None,
        };
        let member_type: Option<&str> = match self.peek() {
            Some(b'0'..=b'2') => Some("static "),
            _ => None,
        };
        let name = self.get_class_string(0);
        let mut ct = MsvcDt::default();
        let mut xdt = MsvcDt::default();
        match self.next()? {
            b'0'..=b'5' => {
                let mark = self.stack.len();
                ct = self.demangle_datatype(0)?;
                let (q, _class) = self.get_qualifier(true)?;
                xdt = q;
                if xdt.left.is_some() && xdt.right.is_some() {
                    xdt.left = Some(format!("{} {}", msvc_os(&xdt.left), msvc_os(&xdt.right)));
                } else if xdt.left.is_none() {
                    xdt.left = xdt.right.clone();
                }
                self.stack.truncate(mark);
            }
            b'6' | b'7' => {
                let (q, _) = self.get_qualifier(false)?;
                xdt = q;
                if self.peek() != Some(b'@') {
                    let cls = self.get_class_name()?;
                    ct.right = Some(format!("{{for `{cls}'}}"));
                }
            }
            b'8' | b'9' => {}
            _ => return None,
        }
        Some(format!(
            "{}{}{}{}{}{}{}{}",
            access.unwrap_or(""),
            member_type.unwrap_or(""),
            msvc_os(&ct.left),
            if xdt.left.is_some() && ct.left.is_some() {
                " "
            } else {
                ""
            },
            msvc_os(&xdt.left),
            if xdt.left.is_some() || ct.left.is_some() {
                " "
            } else {
                ""
            },
            name,
            msvc_os(&ct.right),
        ))
    }

    fn handle_method(&mut self, cast_op: bool) -> Option<String> {
        let accmem = self.next()?;
        let mut access_id: i32 = -1;
        if accmem == b'$' {
            match self.peek() {
                Some(c @ b'0'..=b'5') => access_id = ((c - b'0') / 2) as i32,
                Some(b'R') => {
                    if let Some(d @ b'0'..=b'9') = self.peek_at(1) {
                        access_id = ((d - b'0') / 2) as i32;
                    }
                }
                Some(b'B') => {}
                _ => return None,
            }
        } else if accmem.is_ascii_uppercase() {
            access_id = ((accmem - b'A') / 8) as i32;
        } else {
            return None;
        }
        let access0: Option<&str> = match access_id {
            0 => Some("private: "),
            1 => Some("protected: "),
            2 => Some("public: "),
            _ => None,
        };
        let is_thunk_kind =
            accmem == b'$' || (accmem.is_ascii_uppercase() && (accmem - b'A') % 8 >= 6);
        let access: Option<String> = if is_thunk_kind {
            Some(format!("[thunk]:{}", access0.unwrap_or(" ")))
        } else {
            access0.map(|s| s.to_string())
        };
        let member_type: Option<&str> = if accmem == b'$' {
            if self.peek() != Some(b'B') {
                Some("virtual ")
            } else {
                None
            }
        } else if accmem.is_ascii_uppercase() && accmem <= b'X' {
            match (accmem - b'A') % 8 {
                2 | 3 => Some("static "),
                4..=7 => Some("virtual "),
                _ => None,
            }
        } else {
            None
        };
        let mut name = self.get_class_string(0);
        let mut has_args = true;
        let mut has_ret = true;
        if accmem == b'$' && self.peek() == Some(b'B') {
            self.pos += 1;
            let n = self.get_number()?;
            if self.next() != Some(b'A') {
                return None;
            }
            name = format!("{name}{{{n},{{flat}}}}'");
            has_args = false;
            has_ret = false;
        } else if accmem == b'$' && self.peek() == Some(b'R') {
            self.pos += 2;
            let n1 = self.get_number()?;
            let n2 = self.get_number()?;
            let n3 = self.get_number()?;
            let n4 = self.get_number()?;
            name = format!("{name}`vtordispex{{{n1},{n2},{n3},{n4}}}' ");
        } else if accmem == b'$' {
            self.pos += 1;
            let n1 = self.get_number()?;
            let n2 = self.get_number()?;
            name = format!("{name}`vtordisp{{{n1},{n2}}}' ");
        } else if accmem.is_ascii_uppercase() && (accmem - b'A') % 8 >= 6 {
            let n = self.get_number()?;
            name = format!("{name}`adjustor{{{n}}}' ");
        }
        let mut function_qualifier: Option<String> = None;
        let need_this_qual = accmem == b'$'
            || (accmem.is_ascii_uppercase()
                && accmem <= b'X'
                && !matches!((accmem - b'A') % 8, 2 | 3));
        if has_args && need_this_qual {
            function_qualifier = self.get_function_qualifier()?;
        }
        let conv_ch = self.next()?;
        let (call_conv, exported) = Self::get_calling_convention(conv_ch)?;
        let mut ct_ret = MsvcDt::default();
        if has_ret && self.peek() == Some(b'@') {
            self.pos += 1;
            ct_ret.left = Some("void".to_string());
        } else if has_ret {
            ct_ret = self.demangle_datatype(if cast_op { DF_WS_AFTER_QUAL_IF } else { 0 })?;
        }
        if !has_ret || self.suppress_ret {
            ct_ret.left = None;
            ct_ret.right = None;
        }
        if cast_op {
            name = format!("{name} {}{}", msvc_os(&ct_ret.left), msvc_os(&ct_ret.right));
            ct_ret.left = None;
            ct_ret.right = None;
        }
        let mark = self.stack.len();
        let args_str = if has_args {
            Some(self.get_args(true, b'(', b')')?)
        } else {
            None
        };
        self.stack.truncate(mark);
        Some(format!(
            "{}{}{}{}{}{}{}{}{}{}{}",
            access.as_deref().unwrap_or(""),
            member_type.unwrap_or(""),
            msvc_os(&ct_ret.left),
            if ct_ret.left.is_some() && ct_ret.right.is_none() {
                " "
            } else {
                ""
            },
            call_conv.as_deref().unwrap_or(""),
            if call_conv.is_some() { " " } else { "" },
            exported.as_deref().unwrap_or(""),
            name,
            args_str.as_deref().unwrap_or(""),
            function_qualifier.as_deref().unwrap_or(""),
            msvc_os(&ct_ret.right),
        ))
    }

    fn symbol_demangle(&mut self) -> Option<String> {
        if self.depth >= MSVC_MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let r = self.symbol_demangle_inner();
        self.depth -= 1;
        r
    }

    fn finish_symbol(&mut self, post: MsvcPost) -> Option<String> {
        match self.peek() {
            Some(b'@') => {
                self.pos += 1;
            }
            Some(b'$') => {}
            _ => {
                self.get_class()?;
            }
        }
        match post {
            MsvcPost::Ctor | MsvcPost::Dtor => {
                if self.stack.len() <= 1 {
                    return None;
                }
                let tilde = if post == MsvcPost::Dtor { "~" } else { "" };
                let s1 = self.stack[1].clone();
                let s0 = self.stack[0].clone();
                self.stack[0] = format!("{tilde}{s1}{s0}");
                self.suppress_ret = true;
            }
            MsvcPost::Cast => {
                self.suppress_ret = false;
            }
            MsvcPost::None => {}
        }
        match self.peek() {
            Some(b'0'..=b'9') => self.handle_data(),
            Some(b'A'..=b'Z') | Some(b'$') => self.handle_method(post == MsvcPost::Cast),
            _ => None,
        }
    }

    fn symbol_demangle_inner(&mut self) -> Option<String> {
        if self.peek() != Some(b'?') {
            return None;
        }
        self.pos += 1;
        let mut post = MsvcPost::None;
        if self.peek() == Some(b'?') {
            let mut in_template = false;
            if self.peek_at(1) == Some(b'$') && self.peek_at(2) == Some(b'?') {
                in_template = true;
                self.pos += 2;
            }
            let mut function_name: Option<String>;
            self.pos += 1; // consume second '?', pos at operator char
            match self.peek()? {
                b'0' => {
                    function_name = Some(String::new());
                    post = MsvcPost::Ctor;
                }
                b'1' => {
                    function_name = Some(String::new());
                    post = MsvcPost::Dtor;
                }
                b'2' => function_name = Some("operator new".into()),
                b'3' => function_name = Some("operator delete".into()),
                b'4' => function_name = Some("operator=".into()),
                b'5' => function_name = Some("operator>>".into()),
                b'6' => function_name = Some("operator<<".into()),
                b'7' => function_name = Some("operator!".into()),
                b'8' => function_name = Some("operator==".into()),
                b'9' => function_name = Some("operator!=".into()),
                b'A' => function_name = Some("operator[]".into()),
                b'B' => {
                    function_name = Some("operator".into());
                    post = MsvcPost::Cast;
                }
                b'C' => function_name = Some("operator->".into()),
                b'D' => function_name = Some("operator*".into()),
                b'E' => function_name = Some("operator++".into()),
                b'F' => function_name = Some("operator--".into()),
                b'G' => function_name = Some("operator-".into()),
                b'H' => function_name = Some("operator+".into()),
                b'I' => function_name = Some("operator&".into()),
                b'J' => function_name = Some("operator->*".into()),
                b'K' => function_name = Some("operator/".into()),
                b'L' => function_name = Some("operator%".into()),
                b'M' => function_name = Some("operator<".into()),
                b'N' => function_name = Some("operator<=".into()),
                b'O' => function_name = Some("operator>".into()),
                b'P' => function_name = Some("operator>=".into()),
                b'Q' => function_name = Some("operator,".into()),
                b'R' => function_name = Some("operator()".into()),
                b'S' => function_name = Some("operator~".into()),
                b'T' => function_name = Some("operator^".into()),
                b'U' => function_name = Some("operator|".into()),
                b'V' => function_name = Some("operator&&".into()),
                b'W' => function_name = Some("operator||".into()),
                b'X' => function_name = Some("operator*=".into()),
                b'Y' => function_name = Some("operator+=".into()),
                b'Z' => function_name = Some("operator-=".into()),
                b'_' => {
                    self.pos += 1;
                    match self.peek()? {
                        b'0' => function_name = Some("operator/=".into()),
                        b'1' => function_name = Some("operator%=".into()),
                        b'2' => function_name = Some("operator>>=".into()),
                        b'3' => function_name = Some("operator<<=".into()),
                        b'4' => function_name = Some("operator&=".into()),
                        b'5' => function_name = Some("operator|=".into()),
                        b'6' => function_name = Some("operator^=".into()),
                        b'7' => function_name = Some("`vftable'".into()),
                        b'8' => function_name = Some("`vbtable'".into()),
                        b'9' => function_name = Some("`vcall'".into()),
                        b'A' => function_name = Some("`typeof'".into()),
                        b'B' => function_name = Some("`local static guard'".into()),
                        b'C' => {
                            if self.s.last() == Some(&b'@') {
                                return Some("`string'".to_string());
                            }
                            return None;
                        }
                        b'D' => function_name = Some("`vbase destructor'".into()),
                        b'E' => function_name = Some("`vector deleting destructor'".into()),
                        b'F' => function_name = Some("`default constructor closure'".into()),
                        b'G' => function_name = Some("`scalar deleting destructor'".into()),
                        b'H' => function_name = Some("`vector constructor iterator'".into()),
                        b'I' => function_name = Some("`vector destructor iterator'".into()),
                        b'J' => function_name = Some("`vector vbase constructor iterator'".into()),
                        b'K' => function_name = Some("`virtual displacement map'".into()),
                        b'L' => function_name = Some("`eh vector constructor iterator'".into()),
                        b'M' => function_name = Some("`eh vector destructor iterator'".into()),
                        b'N' => {
                            function_name = Some("`eh vector vbase constructor iterator'".into())
                        }
                        b'O' => function_name = Some("`copy constructor closure'".into()),
                        b'R' => {
                            self.suppress_ret = true;
                            self.pos += 1;
                            match self.peek()? {
                                b'0' => {
                                    self.pos += 1;
                                    let ct = self.demangle_datatype(0)?;
                                    function_name = Some(format!(
                                        "{}{} `RTTI Type Descriptor'",
                                        msvc_os(&ct.left),
                                        msvc_os(&ct.right)
                                    ));
                                    self.pos = self.pos.saturating_sub(1);
                                }
                                b'1' => {
                                    self.pos += 1;
                                    let n1 = self
                                        .get_number()
                                        .map(|n| n.to_string())
                                        .unwrap_or_default();
                                    let n2 = self
                                        .get_number()
                                        .map(|n| n.to_string())
                                        .unwrap_or_default();
                                    let n3 = self
                                        .get_number()
                                        .map(|n| n.to_string())
                                        .unwrap_or_default();
                                    let n4 = self
                                        .get_number()
                                        .map(|n| n.to_string())
                                        .unwrap_or_default();
                                    function_name = Some(format!(
                                        "`RTTI Base Class Descriptor at ({n1},{n2},{n3},{n4})'"
                                    ));
                                    self.pos = self.pos.saturating_sub(1);
                                }
                                b'2' => function_name = Some("`RTTI Base Class Array'".into()),
                                b'3' => {
                                    function_name = Some("`RTTI Class Hierarchy Descriptor'".into())
                                }
                                b'4' => {
                                    function_name = Some("`RTTI Complete Object Locator'".into())
                                }
                                _ => return None,
                            }
                        }
                        b'S' => function_name = Some("`local vftable'".into()),
                        b'T' => function_name = Some("`local vftable constructor closure'".into()),
                        b'U' => function_name = Some("operator new[]".into()),
                        b'V' => function_name = Some("operator delete[]".into()),
                        b'X' => function_name = Some("`placement delete closure'".into()),
                        b'Y' => function_name = Some("`placement delete[] closure'".into()),
                        b'_' => {
                            self.pos += 1;
                            if self.peek() != Some(b'K') {
                                return None;
                            }
                            self.pos += 1;
                            let lit = self.get_literal_string()?;
                            function_name = Some(format!("operator \"\" {lit}"));
                            self.pos = self.pos.saturating_sub(1);
                        }
                        _ => return None,
                    }
                }
                b'$' => {
                    self.pos += 1;
                    let n = self.get_template_name()?;
                    function_name = Some(n);
                    self.pos = self.pos.saturating_sub(1);
                }
                _ => return None,
            }
            self.pos += 1;
            if in_template {
                let args_mark = self.args.num;
                if let Some(args) = self.get_args(false, b'<', b'>') {
                    function_name = Some(match function_name {
                        Some(f) => format!("{f}{args}"),
                        None => args,
                    });
                }
                self.args.num = args_mark;
                self.names.num = 0;
            }
            self.stack.push(function_name?);
        } else if self.peek() == Some(b'$') {
            self.pos += 1;
            let name = self.get_template_name()?;
            let save_pos = self.pos;
            let save_names = (self.names.num, self.names.start);
            let save_args_num = self.args.num;
            let save_suppress = self.suppress_ret;
            self.stack.push(name.clone());
            match self.finish_symbol(post) {
                Some(s) => return Some(s),
                None => {
                    self.pos = save_pos;
                    self.names.num = save_names.0;
                    self.names.start = save_names.1;
                    self.args.num = save_args_num;
                    self.suppress_ret = save_suppress;
                    self.stack.truncate(0);
                    return Some(name);
                }
            }
        }
        self.finish_symbol(post)
    }
}

pub fn msvc(mangled: &str) -> Option<String> {
    if mangled.len() > MSVC_MAX_INPUT || !mangled.starts_with('?') {
        return None;
    }
    let mut p = MsvcParser::new(mangled);
    let r = p.symbol_demangle()?;
    if r.is_empty() { None } else { Some(r) }
}

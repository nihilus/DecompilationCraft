// ---- Itanium C++ demangler (GNU c++filt 2.42 fidelity) ----
// Grammar-driven recursive descent mirroring libiberty cp-demangle.c
// structure: parse tree (Name/Ty/Expr), substitution table appended at
// the same points as GNU, and a modifier-stack type printer so that
// declarator forms (`int (*)()`, `int (Foo::*)() const`, `int const*`)
// come out exactly as c++filt prints them.

#[derive(Clone, Debug)]
enum Ty {
    Builtin(String, u8), // name, print kind (see builtin_kind)
    Name(Name),
    TParam(usize),
    Decltype(Box<Expr>),
    Ptr(Box<Ty>),
    Ref(Box<Ty>),
    RRef(Box<Ty>),
    Qual(Box<Ty>, &'static str, bool), // inner, "const"/"volatile"/"restrict", is_this
    RefThis(Box<Ty>, bool),            // is_rref
    TransSafe(Box<Ty>),
    Noexcept(Box<Ty>, Option<Box<Expr>>),
    ThrowSpec(Box<Ty>, Vec<Ty>),
    Complex(Box<Ty>),
    Imaginary(Box<Ty>),
    VendorQual(Box<Ty>, Name),
    Vector(Box<Ty>, Dim),
    Array(Box<Ty>, Option<Dim>),
    Func(Box<Ty>, Vec<Ty>),
    PtrMem(Box<Ty>, Box<Ty>),
    PackExp(Box<Ty>),
    XObj(Box<Ty>),
}

#[derive(Clone, Debug)]
enum Dim {
    Lit(String),
    Expr(Box<Expr>),
    Num(i64),
}

#[derive(Clone, Debug)]
enum Name {
    Simple(String),
    Qual(Box<Name>, Box<Name>),
    Template(Box<Name>, Vec<Arg>, Option<Box<Expr>>),
    Local(Box<Encoding>, Box<Name>, Option<usize>),
    Lambda(Option<Vec<HeadParm>>, Vec<Ty>, usize),
    UnnamedType(usize),
    UnnamedEnum(Box<Ty>, String),
    StructBind(Vec<String>),
    Ctor(String),
    Dtor(String),
    Conversion(Box<Ty>),
    Oper(String),
    Tagged(Box<Name>, Vec<String>),
    Friend(Box<Name>),
    TParam(usize),
    TypeScope(Box<Ty>),
    ModuleEnt(Box<Name>, Box<Module>),
    ModuleOnly(Module),
}

#[derive(Clone, Debug)]
struct Module {
    prev: Option<Box<Module>>,
    name: String,
    partition: bool,
}

#[derive(Clone, Debug)]
enum HeadParm {
    Type,
    NonType(Box<Ty>),
    Template(Vec<HeadParm>),
    Pack(Box<HeadParm>),
}

#[derive(Clone, Debug)]
enum Arg {
    Ty(Ty),
    Expr(Expr),
    Pack(Vec<Arg>),
}

#[derive(Clone, Debug)]
enum FnQ {
    Cv(&'static str),
    Ref(bool),
    Trans,
    Noexcept(Option<Box<Expr>>),
    Throw(Vec<Ty>),
}

#[derive(Clone, Debug)]
struct Res {
    name: Name,
    quals: Vec<FnQ>,
    xobj: bool,
    tmpl: Option<Vec<Arg>>,
    kind: u8, // 0 normal, 1 ctor, 2 dtor, 3 conversion
    subst: bool,
}

#[derive(Clone, Debug)]
enum Encoding {
    Func {
        name: Res,
        ret: Option<Ty>,
        params: Vec<Ty>,
        cons: Option<Box<Expr>>,
    },
    Data {
        name: Res,
    },
    Special(Special),
}

#[derive(Clone, Debug)]
enum Special {
    Text(&'static str, Box<Ty>),
    Thunk(&'static str, Box<Encoding>),
    Guard(Box<Name>),
    RefTemp(Box<Name>, String),
    CtorVTable(Box<Ty>, Box<Ty>), // base, derived
    HiddenAlias(Box<Encoding>),
    Clone(Box<Encoding>, &'static str),
    TlsInit(Box<Name>),
    TlsWrap(Box<Name>),
    TParmObj(Box<Arg>),
    ModuleInit(Box<Module>),
}

#[derive(Clone, Debug)]
enum Expr {
    Name(Name),
    Mangled(Box<Encoding>),
    Literal(Box<Ty>, String, bool),
    LitText(&'static str),
    TParam(usize),
    FuncParam(usize),
    Nullary(&'static str, String),
    Unary {
        code: &'static str,
        text: String,
        operand: Box<Expr>,
        suffix: bool,
    },
    Cast {
        ty: Box<Ty>,
        operand: Box<Expr>,
    },
    SizeofTy(Box<Ty>),
    Binary {
        code: &'static str,
        text: String,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Call {
        func: Box<Expr>,
        args: Vec<Expr>,
    },
    Trinary {
        code: &'static str,
        a: Box<Expr>,
        b: Box<Expr>,
        c: Box<Expr>,
    },
    NewExpr {
        prefix: Vec<Expr>,
        ty: Box<Ty>,
        init: Option<Box<Expr>>,
    },
    NewCast {
        text: String,
        ty: Box<Ty>,
        expr: Box<Expr>,
    },
    Fold {
        dir: u8,
        text: String,
        e1: Box<Expr>,
        e2: Option<Box<Expr>>,
    },
    PackExpE(Box<Expr>),
    InitList {
        ty: Option<Box<Ty>>,
        list: Vec<Expr>,
    },
    Vendor {
        name: String,
        args: Vec<Arg>,
    },
    ExprList(Vec<Expr>),
    SizeofPackT(Vec<Arg>),
    Designated {
        kind: u8,
        a: Box<Expr>,
        b: Option<Box<Expr>>,
        value: Box<Expr>,
    },
}

#[derive(Clone, Debug)]
enum QualKind {
    Cv(&'static str),
    Trans,
    Noexcept(Option<Box<Expr>>),
    Throw(Vec<Ty>),
}

#[derive(Clone, Debug)]
enum Sub {
    T(Ty),
    Std(String),
}

struct TArgs {
    v: Vec<Arg>,
    cons: Option<Box<Expr>>,
}

enum Op {
    N(&'static str, String, i32),
    Ext(String, i32),
    Cast(Box<Ty>),
}

const MAX_DEPTH: usize = 200;

struct P<'a> {
    s: &'a [u8],
    pos: usize,
    subs: Vec<Ty>,
    depth: usize,
    last: Option<String>,
    expr: bool,
    conv: bool,
}

fn builtin_of(c: u8) -> Option<(&'static str, u8)> {
    // print kinds: 0 default, 1 bool, 2 float, 3 void, 4 int, 5 uint,
    // 6 long, 7 ulong, 8 longlong, 9 ulonglong
    Some(match c {
        b'a' => ("signed char", 0),
        b'b' => ("bool", 1),
        b'c' => ("char", 0),
        b'd' => ("double", 2),
        b'e' => ("long double", 2),
        b'f' => ("float", 2),
        b'g' => ("__float128", 2),
        b'h' => ("unsigned char", 0),
        b'i' => ("int", 4),
        b'j' => ("unsigned int", 5),
        b'l' => ("long", 6),
        b'm' => ("unsigned long", 7),
        b'n' => ("__int128", 0),
        b'o' => ("unsigned __int128", 0),
        b's' => ("short", 0),
        b't' => ("unsigned short", 0),
        b'v' => ("void", 3),
        b'w' => ("wchar_t", 0),
        b'x' => ("long long", 8),
        b'y' => ("unsigned long long", 9),
        b'z' => ("...", 0),
        _ => return None,
    })
}

fn op_info(c1: u8, c2: u8) -> Option<(&'static str, &'static str, i32)> {
    Some(match (c1, c2) {
        (b'a', b'N') => ("aN", "&=", 2),
        (b'a', b'S') => ("aS", "=", 2),
        (b'a', b'a') => ("aa", "&&", 2),
        (b'a', b'd') => ("ad", "&", 1),
        (b'a', b'n') => ("an", "&", 2),
        (b'a', b't') => ("at", "alignof ", 1),
        (b'a', b'w') => ("aw", "co_await ", 1),
        (b'a', b'z') => ("az", "alignof ", 1),
        (b'c', b'c') => ("cc", "const_cast", 2),
        (b'c', b'l') => ("cl", "()", 2),
        (b'c', b'm') => ("cm", ",", 2),
        (b'c', b'o') => ("co", "~", 1),
        (b'd', b'V') => ("dV", "/=", 2),
        (b'd', b'X') => ("dX", "[...]=", 3),
        (b'd', b'a') => ("da", "delete[] ", 1),
        (b'd', b'c') => ("dc", "dynamic_cast", 2),
        (b'd', b'e') => ("de", "*", 1),
        (b'd', b'i') => ("di", "=", 2),
        (b'd', b'l') => ("dl", "delete ", 1),
        (b'd', b's') => ("ds", ".*", 2),
        (b'd', b't') => ("dt", ".", 2),
        (b'd', b'v') => ("dv", "/", 2),
        (b'd', b'x') => ("dx", "]=", 2),
        (b'e', b'O') => ("eO", "^=", 2),
        (b'e', b'o') => ("eo", "^", 2),
        (b'e', b'q') => ("eq", "==", 2),
        (b'f', b'L') => ("fL", "...", 3),
        (b'f', b'R') => ("fR", "...", 3),
        (b'f', b'l') => ("fl", "...", 2),
        (b'f', b'r') => ("fr", "...", 2),
        (b'g', b'e') => ("ge", ">=", 2),
        (b'g', b's') => ("gs", "::", 1),
        (b'g', b't') => ("gt", ">", 2),
        (b'i', b'x') => ("ix", "[]", 2),
        (b'l', b'S') => ("lS", "<<=", 2),
        (b'l', b'e') => ("le", "<=", 2),
        (b'l', b'i') => ("li", "operator\"\" ", 1),
        (b'l', b's') => ("ls", "<<", 2),
        (b'l', b't') => ("lt", "<", 2),
        (b'm', b'I') => ("mI", "-=", 2),
        (b'm', b'L') => ("mL", "*=", 2),
        (b'm', b'i') => ("mi", "-", 2),
        (b'm', b'l') => ("ml", "*", 2),
        (b'm', b'm') => ("mm", "--", 1),
        (b'n', b'a') => ("na", "new[]", 3),
        (b'n', b'e') => ("ne", "!=", 2),
        (b'n', b'g') => ("ng", "-", 1),
        (b'n', b't') => ("nt", "!", 1),
        (b'n', b'w') => ("nw", "new", 3),
        (b'n', b'x') => ("nx", "noexcept", 1),
        (b'o', b'R') => ("oR", "|=", 2),
        (b'o', b'o') => ("oo", "||", 2),
        (b'o', b'r') => ("or", "|", 2),
        (b'p', b'L') => ("pL", "+=", 2),
        (b'p', b'l') => ("pl", "+", 2),
        (b'p', b'm') => ("pm", "->*", 2),
        (b'p', b'p') => ("pp", "++", 1),
        (b'p', b's') => ("ps", "+", 1),
        (b'p', b't') => ("pt", "->", 2),
        (b'q', b'u') => ("qu", "?", 3),
        (b'r', b'M') => ("rM", "%=", 2),
        (b'r', b'S') => ("rS", ">>=", 2),
        (b'r', b'c') => ("rc", "reinterpret_cast", 2),
        (b'r', b'm') => ("rm", "%", 2),
        (b'r', b's') => ("rs", ">>", 2),
        (b's', b'P') => ("sP", "sizeof...", 1),
        (b's', b'Z') => ("sZ", "sizeof...", 1),
        (b's', b'c') => ("sc", "static_cast", 2),
        (b's', b's') => ("ss", "<=>", 2),
        (b's', b't') => ("st", "sizeof ", 1),
        (b's', b'z') => ("sz", "sizeof ", 1),
        (b't', b'r') => ("tr", "throw", 0),
        (b't', b'w') => ("tw", "throw ", 1),
        _ => return None,
    })
}

impl<'a> P<'a> {
    fn new(s: &'a str) -> Self {
        P {
            s: s.as_bytes(),
            pos: 0,
            subs: Vec::new(),
            depth: 0,
            last: None,
            expr: false,
            conv: false,
        }
    }
    fn pk(&self) -> u8 {
        if self.pos < self.s.len() {
            self.s[self.pos]
        } else {
            0
        }
    }
    fn pk2(&self) -> u8 {
        if self.pos + 1 < self.s.len() {
            self.s[self.pos + 1]
        } else {
            0
        }
    }
    fn bump(&mut self) -> u8 {
        let c = self.pk();
        if c != 0 {
            self.pos += 1;
        }
        c
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.pk() == c {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, c: u8) -> Option<()> {
        if self.eat(c) { Some(()) } else { None }
    }
    fn num(&mut self) -> Option<i64> {
        let neg = self.eat(b'n');
        let mut v: i64 = 0;
        let mut any = false;
        while self.pk().is_ascii_digit() {
            v = v
                .checked_mul(10)?
                .checked_add((self.bump() - b'0') as i64)?;
            any = true;
        }
        let _ = any;
        Some(if neg { -v } else { v })
    }
    fn compact(&mut self) -> Option<i64> {
        if self.eat(b'_') {
            return Some(0);
        }
        if self.pk() == b'n' {
            return None;
        }
        let n = self.num()?.checked_add(1)?;
        if n < 0 {
            return None;
        }
        self.expect(b'_')?;
        Some(n)
    }
    fn src(&mut self) -> Option<String> {
        if !self.pk().is_ascii_digit() {
            return None;
        }
        let len = self.num()?;
        if len <= 0 {
            return None;
        }
        let len = len as usize;
        if self.pos + len > self.s.len() {
            return None;
        }
        let raw = String::from_utf8_lossy(&self.s[self.pos..self.pos + len]).into_owned();
        self.pos += len;
        let out = if raw.len() >= 10
            && raw.starts_with("_GLOBAL_")
            && matches!(raw.as_bytes().get(8), Some(b'.') | Some(b'_') | Some(b'$'))
            && raw.as_bytes().get(9) == Some(&b'N')
        {
            "(anonymous namespace)".to_string()
        } else {
            raw
        };
        self.last = Some(out.clone());
        Some(out)
    }
    fn disc(&mut self) -> Option<()> {
        if self.pk() != b'_' {
            return Some(());
        }
        self.bump();
        let mut us = 1;
        if self.pk() == b'_' {
            us = 2;
            self.bump();
        }
        let d = self.num()?;
        if us > 1 && d >= 10 {
            self.expect(b'_')?;
        }
        Some(())
    }
    fn addsub(&mut self, t: Ty) -> Option<()> {
        if self.subs.len() >= self.s.len() + 1 {
            return None;
        }
        self.subs.push(t);
        Some(())
    }

    fn subst(&mut self, _prefix: bool) -> Option<Sub> {
        self.expect(b'S')?;
        let c = self.bump();
        if c == b'_' || c.is_ascii_digit() || c.is_ascii_uppercase() {
            let mut id: u64 = 0;
            if c != b'_' {
                let mut ch = c;
                loop {
                    let d = if ch.is_ascii_digit() {
                        (ch - b'0') as u64
                    } else if ch.is_ascii_uppercase() {
                        (ch - b'A') as u64 + 10
                    } else {
                        return None;
                    };
                    id = id.checked_mul(36)?.checked_add(d)?;
                    ch = self.bump();
                    if ch == b'_' {
                        break;
                    }
                    if ch == 0 {
                        return None;
                    }
                }
                id += 1;
            }
            let id = usize::try_from(id).ok()?;
            if id >= self.subs.len() {
                return None;
            }
            return Some(Sub::T(self.subs[id].clone()));
        }
        let (full, set_last): (&str, Option<&str>) = match c {
            b't' => ("std", None),
            b'a' => ("std::allocator", Some("allocator")),
            b'b' => ("std::basic_string", Some("basic_string")),
            b's' => (
                "std::basic_string<char, std::char_traits<char>, std::allocator<char> >",
                Some("basic_string"),
            ),
            b'i' => (
                "std::basic_istream<char, std::char_traits<char> >",
                Some("basic_istream"),
            ),
            b'o' => (
                "std::basic_ostream<char, std::char_traits<char> >",
                Some("basic_ostream"),
            ),
            b'd' => (
                "std::basic_iostream<char, std::char_traits<char> >",
                Some("basic_iostream"),
            ),
            _ => return None,
        };
        if let Some(l) = set_last {
            self.last = Some(l.to_string());
        }
        let nm = Name::Simple(full.to_string());
        if self.pk() == b'B' {
            let tagged = self.abi_tags(nm)?;
            self.addsub(Ty::Name(tagged.clone()))?;
            return Some(match tagged {
                Name::Tagged(..) => Sub::T(Ty::Name(match tagged {
                    Name::Tagged(inner, _) => *inner,
                    other => other,
                })),
                other => Sub::T(Ty::Name(other)),
            });
        }
        Some(Sub::Std(full.to_string()))
    }

    fn abi_tags(&mut self, mut dc: Name) -> Option<Name> {
        let save_last = self.last.clone();
        while self.pk() == b'B' {
            self.bump();
            let tag = self.src()?;
            dc = match dc {
                Name::Tagged(inner, mut tags) => {
                    tags.push(tag);
                    Name::Tagged(inner, tags)
                }
                other => Name::Tagged(Box::new(other), vec![tag]),
            };
        }
        self.last = save_last;
        Some(dc)
    }

    fn ty(&mut self) -> Option<Ty> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let r = self.ty1();
        self.depth -= 1;
        r
    }
    fn name(&mut self, substable: bool) -> Option<Res> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let r = self.name1(substable);
        self.depth -= 1;
        r
    }
    fn expr(&mut self) -> Option<Expr> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let was = self.expr;
        self.expr = true;
        let r = self.expr1();
        self.expr = was;
        self.depth -= 1;
        r
    }

    fn name_tail(&mut self, n: Name, kind: u8, substable: bool, was_subst: bool) -> Option<Res> {
        let mut name = n;
        let mut tmpl = None;
        let mut subst = was_subst;
        if self.pk() == b'I' {
            if !subst {
                self.addsub(Ty::Name(name.clone()))?;
            }
            let ta = self.tmpl_args()?;
            tmpl = Some(ta.v.clone());
            name = Name::Template(Box::new(name), ta.v, ta.cons);
            subst = false;
        }
        if substable && !subst {
            self.addsub(Ty::Name(name.clone()))?;
        }
        Some(Res {
            name,
            quals: Vec::new(),
            xobj: false,
            tmpl,
            kind,
            subst,
        })
    }

    fn name1(&mut self, substable: bool) -> Option<Res> {
        match self.pk() {
            b'N' => {
                let r = self.nested()?;
                if substable && !r.subst {
                    self.addsub(Ty::Name(r.name.clone()))?;
                }
                Some(r)
            }
            b'Z' => {
                let r = self.local()?;
                if substable && !r.subst {
                    self.addsub(Ty::Name(r.name.clone()))?;
                }
                Some(r)
            }
            b'U' => {
                let (n, k) = self.unqual(None, None)?;
                self.name_tail(n, k, substable, false)
            }
            b'S' => {
                if self.pk2() == b't' {
                    self.bump();
                    self.bump();
                    let (n, k) = self.unqual(Some(Name::Simple("std".into())), None)?;
                    self.name_tail(n, k, substable, false)
                } else {
                    match self.subst(false)? {
                        Sub::Std(s) => self.name_tail(Name::Simple(s), 0, substable, true),
                        Sub::T(t) => {
                            let n = name_from_ty(t);
                            self.name_tail(n, 0, substable, true)
                        }
                    }
                }
            }
            _ => {
                let (n, k) = self.unqual(None, None)?;
                self.name_tail(n, k, substable, false)
            }
        }
    }

    fn nested_quals(&mut self) -> Option<Vec<FnQ>> {
        let mut qs = Vec::new();
        while self.next_qual() {
            qs.push(fnq_of(self.qual_kind()?));
        }
        if self.eat(b'R') {
            qs.push(FnQ::Ref(false));
        } else if self.eat(b'O') {
            qs.push(FnQ::Ref(true));
        }
        Some(qs)
    }

    fn nested(&mut self) -> Option<Res> {
        self.expect(b'N')?;
        let mut xobj = false;
        let mut quals = Vec::new();
        if self.pk() == b'H' {
            self.bump();
            xobj = true;
        } else {
            quals = self.nested_quals()?;
        }
        let (pname, kind, tmpl) = self.prefix(true)?;
        self.expect(b'E')?;
        Some(Res {
            name: pname,
            quals,
            xobj,
            tmpl,
            kind,
            subst: false,
        })
    }

    fn prefix(&mut self, substable: bool) -> Option<(Name, u8, Option<Vec<Arg>>)> {
        let mut ret: Option<Name> = None;
        let mut kind: u8 = 0;
        let mut tmpl: Option<Vec<Arg>> = None;
        loop {
            let p = self.pk();
            let mut skip_check = false;
            if p == b'D' && (self.pk2() == b'T' || self.pk2() == b't') {
                if ret.is_some() {
                    return None;
                }
                let ty = self.ty()?;
                ret = Some(name_from_ty(ty));
                kind = 0;
                tmpl = None;
            } else if p == b'I' {
                let r = ret.take()?;
                let ta = self.tmpl_args()?;
                tmpl = Some(ta.v.clone());
                ret = Some(Name::Template(Box::new(r), ta.v, ta.cons));
            } else if p == b'T' {
                if ret.is_some() {
                    return None;
                }
                let i = self.tparam_idx()?;
                ret = Some(Name::TParam(i));
                kind = 0;
                tmpl = None;
            } else if p == b'M' {
                self.bump();
                continue;
            } else {
                let mut module: Option<Module> = None;
                if p == b'S' {
                    match self.subst(true)? {
                        Sub::T(t) => {
                            if let Ty::Name(Name::ModuleOnly(m)) = &t {
                                module = Some(m.clone());
                                let (n, k) = self.unqual(ret.take(), module)?;
                                ret = Some(n);
                                kind = k;
                                tmpl = None;
                            } else {
                                if ret.is_some() {
                                    return None;
                                }
                                ret = Some(name_from_ty(t));
                                kind = 0;
                                tmpl = None;
                                skip_check = true;
                            }
                        }
                        Sub::Std(s) => {
                            if ret.is_some() {
                                return None;
                            }
                            ret = Some(Name::Simple(s));
                            kind = 0;
                            tmpl = None;
                            skip_check = true;
                        }
                    }
                } else {
                    let (n, k) = self.unqual(ret.take(), None)?;
                    ret = Some(n);
                    kind = k;
                    tmpl = None;
                }
                if skip_check {
                    continue;
                }
            }
            if ret.is_none() {
                return None;
            }
            if self.pk() == b'E' {
                break;
            }
            if substable {
                self.addsub(Ty::Name(ret.clone().unwrap()))?;
            }
        }
        Some((ret?, kind, tmpl))
    }

    fn maybe_module(&mut self, mut module: Option<Module>) -> Option<Option<Module>> {
        while self.pk() == b'W' {
            self.bump();
            let part = self.eat(b'P');
            let nm = self.src()?;
            let m = Module {
                prev: module.map(Box::new),
                name: nm,
                partition: part,
            };
            self.addsub(Ty::Name(Name::ModuleOnly(m.clone())))?;
            module = Some(m);
        }
        Some(module)
    }

    fn unqual(&mut self, scope: Option<Name>, module_in: Option<Module>) -> Option<(Name, u8)> {
        let module = self.maybe_module(module_in)?;
        let mut friend = false;
        if self.pk() == b'F' {
            self.bump();
            friend = true;
        }
        let (mut comp, kind): (Name, u8) = match self.pk() {
            b'0'..=b'9' => (Name::Simple(self.src()?), 0),
            b'a'..=b'z' => {
                if self.pk() == b'l' && self.pk2() == b'i' {
                    self.bump();
                    self.bump();
                    let s = self.src()?;
                    (Name::Oper(format!("operator\"\" {s}")), 0)
                } else {
                    self.operator_comp()?
                }
            }
            b'D' if self.pk2() == b'C' => {
                self.bump();
                self.bump();
                let mut v = Vec::new();
                while self.pk() != b'E' {
                    if self.pk() == 0 {
                        return None;
                    }
                    v.push(self.src()?);
                }
                self.expect(b'E')?;
                (Name::StructBind(v), 0)
            }
            b'C' | b'D' => self.ctor_dtor()?,
            b'L' => {
                self.bump();
                let s = self.src()?;
                self.disc()?;
                (Name::Simple(s), 0)
            }
            b'U' => match self.pk2() {
                b't' => {
                    self.bump();
                    self.bump();
                    let n = self.compact()?;
                    if n < 0 {
                        return None;
                    }
                    let c = Name::UnnamedType(n as usize);
                    self.addsub(Ty::Name(c.clone()))?;
                    (c, 0)
                }
                b'e' => {
                    self.bump();
                    self.bump();
                    let u = self.ty()?;
                    let s = self.src()?;
                    let c = Name::UnnamedEnum(Box::new(u), s);
                    self.addsub(Ty::Name(c.clone()))?;
                    (c, 0)
                }
                b'l' => (self.lambda_name()?, 0),
                _ => return None,
            },
            _ => return None,
        };
        if let Some(m) = module {
            comp = Name::ModuleEnt(Box::new(comp), Box::new(m));
        }
        if self.pk() == b'B' {
            comp = self.abi_tags(comp)?;
        }
        if friend {
            comp = Name::Friend(Box::new(comp));
        }
        if let Some(sc) = scope {
            comp = Name::Qual(Box::new(sc), Box::new(comp));
        }
        Some((comp, kind))
    }

    fn lambda_name(&mut self) -> Option<Name> {
        self.expect(b'U')?;
        self.expect(b'l')?;
        let mut hv = Vec::new();
        while self.pk() == b'T' && matches!(self.pk2(), b'y' | b'n' | b't' | b'p') {
            hv.push(self.head_parm()?);
        }
        let head = if hv.is_empty() { None } else { Some(hv) };
        let params = self.parmlist()?;
        self.expect(b'E')?;
        let num = self.compact()?;
        if num < 0 {
            return None;
        }
        Some(Name::Lambda(head, params, num as usize))
    }

    fn head_parm(&mut self) -> Option<HeadParm> {
        self.expect(b'T')?;
        match self.bump() {
            b'y' => Some(HeadParm::Type),
            b'n' => Some(HeadParm::NonType(Box::new(self.ty()?))),
            b't' => {
                let mut v = Vec::new();
                while self.pk() == b'T' && matches!(self.pk2(), b'y' | b'n' | b't' | b'p') {
                    v.push(self.head_parm()?);
                }
                self.expect(b'E')?;
                Some(HeadParm::Template(v))
            }
            b'p' => Some(HeadParm::Pack(Box::new(self.head_parm()?))),
            _ => None,
        }
    }

    fn operator_comp(&mut self) -> Option<(Name, u8)> {
        let c1 = self.bump();
        let c2 = self.bump();
        if c1 == b'v' && c2.is_ascii_digit() {
            let s = self.src()?;
            return Some((Name::Oper(format!("operator {s}")), 0));
        }
        if c1 == b'c' && c2 == b'v' {
            let save = self.conv;
            self.conv = true;
            let ty = self.ty();
            self.conv = save;
            let ty = ty?;
            return Some((Name::Conversion(Box::new(ty)), 3));
        }
        let (_code, text, _args) = op_info(c1, c2)?;
        let rendered = if text.starts_with(|ch: char| ch.is_ascii_lowercase()) {
            format!("operator {text}")
        } else {
            format!("operator{text}")
        };
        Some((Name::Oper(rendered.trim_end().to_string()), 0))
    }

    fn operator_op(&mut self) -> Option<Op> {
        let c1 = self.bump();
        let c2 = self.bump();
        if c1 == b'v' && c2.is_ascii_digit() {
            let s = self.src()?;
            return Some(Op::Ext(s, (c2 - b'0') as i32));
        }
        if c1 == b'c' && c2 == b'v' {
            let save = self.conv;
            self.conv = !self.expr;
            let ty = self.ty();
            self.conv = save;
            return Some(Op::Cast(Box::new(ty?)));
        }
        let (code, text, args) = op_info(c1, c2)?;
        Some(Op::N(code, text.to_string(), args))
    }

    fn ctor_dtor(&mut self) -> Option<(Name, u8)> {
        let base = self.last.clone()?;
        if self.pk() == b'C' {
            self.bump();
            let inh = self.eat(b'I');
            match self.bump() {
                b'1'..=b'5' => {}
                _ => return None,
            }
            let mut display = base;
            if inh {
                let ty = self.ty()?;
                let n = name_from_ty(ty);
                if let Some(s) = print_name(&n, &Ctx::default()) {
                    display = s;
                }
            }
            Some((Name::Ctor(display), 1))
        } else if self.pk() == b'D' {
            self.bump();
            match self.bump() {
                b'0' | b'1' | b'2' | b'4' | b'5' => {}
                _ => return None,
            }
            Some((Name::Dtor(base), 2))
        } else {
            None
        }
    }

    fn disc_pos(&mut self) -> Option<()> {
        self.disc()
    }

    fn local(&mut self) -> Option<Res> {
        self.expect(b'Z')?;
        let func = self.encoding(false)?;
        self.expect(b'E')?;
        let (entity, kind, tmpl, defarg, equam, exobj) = if self.pk() == b's' {
            self.bump();
            self.disc()?;
            (
                Name::Simple("string literal".into()),
                0,
                None,
                None,
                Vec::new(),
                false,
            )
        } else {
            let mut def = None;
            if self.pk() == b'd' {
                self.bump();
                let n = self.compact()?;
                if n < 0 {
                    return None;
                }
                def = Some(n as usize);
            }
            let r = self.name(false)?;
            let is_lam = matches!(r.name, Name::Lambda(..) | Name::UnnamedType(..));
            if !is_lam {
                self.disc()?;
            }
            (r.name, r.kind, r.tmpl, def, r.quals.clone(), r.xobj)
        };
        Some(Res {
            name: Name::Local(Box::new(func), Box::new(entity), defarg),
            quals: equam,
            xobj: exobj,
            tmpl,
            kind,
            subst: false,
        })
    }

    fn encoding(&mut self, _top: bool) -> Option<Encoding> {
        if self.pk() == b'G' || self.pk() == b'T' {
            return Some(Encoding::Special(self.special()?));
        }
        let r = self.name(false)?;
        if matches!(self.pk(), 0 | b'E' | b'.') {
            return Some(Encoding::Data { name: r });
        }
        let has_ret = r.tmpl.is_some() && !matches!(r.kind, 1 | 2 | 3);
        let (ret, params) = self.bare(has_ret)?;
        let mut cons = None;
        if self.pk() == b'Q' {
            self.bump();
            cons = Some(Box::new(self.expr()?));
        }
        Some(Encoding::Func {
            name: r,
            ret,
            params,
            cons,
        })
    }

    fn special(&mut self) -> Option<Special> {
        if self.eat(b'T') {
            match self.bump() {
                b'V' => Some(Special::Text("vtable for ", Box::new(self.ty()?))),
                b'T' => Some(Special::Text("VTT for ", Box::new(self.ty()?))),
                b'I' => Some(Special::Text("typeinfo for ", Box::new(self.ty()?))),
                b'S' => Some(Special::Text("typeinfo name for ", Box::new(self.ty()?))),
                b'F' => Some(Special::Text("typeinfo fn for ", Box::new(self.ty()?))),
                b'J' => Some(Special::Text("java Class for ", Box::new(self.ty()?))),
                b'H' => Some(Special::TlsInit(Box::new(self.name(false)?.name))),
                b'W' => Some(Special::TlsWrap(Box::new(self.name(false)?.name))),
                b'A' => Some(Special::TParmObj(Box::new(self.tmpl_arg()?))),
                b'h' => {
                    self.call_offset(b'h')?;
                    Some(Special::Thunk(
                        "non-virtual thunk to ",
                        Box::new(self.encoding(false)?),
                    ))
                }
                b'v' => {
                    self.call_offset(b'v')?;
                    Some(Special::Thunk(
                        "virtual thunk to ",
                        Box::new(self.encoding(false)?),
                    ))
                }
                b'c' => {
                    self.call_offset(0)?;
                    self.call_offset(0)?;
                    Some(Special::Thunk(
                        "covariant return thunk to ",
                        Box::new(self.encoding(false)?),
                    ))
                }
                b'C' => {
                    let derived = self.ty()?;
                    let off = self.num()?;
                    if off < 0 {
                        return None;
                    }
                    self.expect(b'_')?;
                    let base = self.ty()?;
                    Some(Special::CtorVTable(Box::new(base), Box::new(derived)))
                }
                _ => None,
            }
        } else if self.eat(b'G') {
            match self.bump() {
                b'V' => Some(Special::Guard(Box::new(self.name(false)?.name))),
                b'R' => {
                    let n = self.name(false)?.name;
                    let num = self.num()?;
                    Some(Special::RefTemp(Box::new(n), num.to_string()))
                }
                b'A' => Some(Special::HiddenAlias(Box::new(self.encoding(false)?))),
                b'I' => {
                    let m = self.maybe_module(None)?;
                    Some(Special::ModuleInit(Box::new(m?)))
                }
                b'T' => match self.bump() {
                    b'n' => Some(Special::Clone(
                        Box::new(self.encoding(false)?),
                        "non-transaction clone for ",
                    )),
                    _ => Some(Special::Clone(
                        Box::new(self.encoding(false)?),
                        "transaction clone for ",
                    )),
                },
                _ => None,
            }
        } else {
            None
        }
    }

    fn call_offset(&mut self, first: u8) -> Option<()> {
        let c = if first == 0 { self.bump() } else { first };
        if c == b'h' {
            self.num()?;
        } else if c == b'v' {
            self.num()?;
            self.expect(b'_')?;
            self.num()?;
        } else {
            return None;
        }
        self.expect(b'_')
    }

    fn tmpl_args(&mut self) -> Option<TArgs> {
        if self.pk() != b'I' && self.pk() != b'J' {
            return None;
        }
        self.bump();
        self.tmpl_args1()
    }

    fn tmpl_args1(&mut self) -> Option<TArgs> {
        let save = self.last.clone();
        if self.pk() == b'E' {
            self.bump();
            return Some(TArgs {
                v: Vec::new(),
                cons: None,
            });
        }
        let mut v = Vec::new();
        loop {
            v.push(self.tmpl_arg()?);
            if self.pk() == b'E' || self.pk() == b'Q' {
                break;
            }
            if self.pk() == 0 {
                return None;
            }
        }
        let mut cons = None;
        if self.pk() == b'Q' {
            self.bump();
            cons = Some(Box::new(self.expr()?));
        }
        self.expect(b'E')?;
        self.last = save;
        Some(TArgs { v, cons })
    }

    fn tmpl_arg(&mut self) -> Option<Arg> {
        match self.pk() {
            b'X' => {
                self.bump();
                let e = self.expr()?;
                self.expect(b'E')?;
                Some(Arg::Expr(e))
            }
            b'L' => Some(Arg::Expr(self.expr()?)),
            b'I' | b'J' => {
                let ta = self.tmpl_args()?;
                Some(Arg::Pack(ta.v))
            }
            _ => Some(Arg::Ty(self.ty()?)),
        }
    }

    fn tparam_idx(&mut self) -> Option<usize> {
        self.expect(b'T')?;
        let n = self.compact()?;
        if n < 0 {
            return None;
        }
        Some(n as usize)
    }

    fn next_qual(&self) -> bool {
        match self.pk() {
            b'r' | b'V' | b'K' => true,
            b'D' => matches!(self.pk2(), b'x' | b'o' | b'O' | b'w'),
            _ => false,
        }
    }

    fn qual_kind(&mut self) -> Option<QualKind> {
        let c = self.bump();
        match c {
            b'r' => Some(QualKind::Cv("restrict")),
            b'V' => Some(QualKind::Cv("volatile")),
            b'K' => Some(QualKind::Cv("const")),
            b'D' => match self.bump() {
                b'x' => Some(QualKind::Trans),
                b'o' => Some(QualKind::Noexcept(None)),
                b'O' => {
                    let e = self.expr()?;
                    self.expect(b'E')?;
                    Some(QualKind::Noexcept(Some(Box::new(e))))
                }
                b'w' => {
                    let ps = self.parmlist()?;
                    self.expect(b'E')?;
                    Some(QualKind::Throw(ps))
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn ty1(&mut self) -> Option<Ty> {
        if self.next_qual() {
            let mut qs = Vec::new();
            while self.next_qual() {
                qs.push(self.qual_kind()?);
            }
            let was_f = self.pk() == b'F';
            let mut inner = if was_f { self.func_ty()? } else { self.ty()? };
            let mut ref_moved: Option<bool> = None;
            if was_f {
                if let Ty::RefThis(f, rref) = inner.clone() {
                    ref_moved = Some(rref);
                    inner = *f;
                }
            }
            let mut out = inner;
            for q in qs.iter().rev() {
                out = wrap_qual_ty(q, out, was_f);
            }
            if let Some(rref) = ref_moved {
                out = Ty::RefThis(Box::new(out), rref);
            }
            self.addsub(out.clone())?;
            return Some(out);
        }
        let mut can_subst = true;
        let ty: Ty = if let Some((nm, kind)) = builtin_of(self.pk()) {
            can_subst = false;
            self.bump();
            Ty::Builtin(nm.to_string(), kind)
        } else {
            match self.pk() {
                b'u' => {
                    self.bump();
                    Ty::Builtin(self.src()?, 0)
                }
                b'F' => self.func_ty()?,
                b'A' => self.array_ty()?,
                b'M' => {
                    self.bump();
                    let cl = self.ty()?;
                    let mem = self.ty()?;
                    Ty::PtrMem(Box::new(cl), Box::new(mem))
                }
                b'T' => {
                    let idx = self.tparam_idx()?;
                    let mut res = Ty::TParam(idx);
                    if self.pk() == b'I' {
                        if !self.conv {
                            self.addsub(res.clone())?;
                            let ta = self.tmpl_args()?;
                            res = Ty::Name(Name::Template(
                                Box::new(Name::TParam(idx)),
                                ta.v,
                                ta.cons,
                            ));
                        } else {
                            let (sp, sl, slast) = (self.pos, self.subs.len(), self.last.clone());
                            match self.tmpl_args() {
                                Some(ta) if self.pk() == b'I' => {
                                    self.addsub(Ty::TParam(idx))?;
                                    res = Ty::Name(Name::Template(
                                        Box::new(Name::TParam(idx)),
                                        ta.v,
                                        ta.cons,
                                    ));
                                }
                                _ => {
                                    self.pos = sp;
                                    self.subs.truncate(sl);
                                    self.last = slast;
                                }
                            }
                        }
                    }
                    res
                }
                b'O' => {
                    self.bump();
                    Ty::RRef(Box::new(self.ty()?))
                }
                b'P' => {
                    self.bump();
                    Ty::Ptr(Box::new(self.ty()?))
                }
                b'R' => {
                    self.bump();
                    Ty::Ref(Box::new(self.ty()?))
                }
                b'C' => {
                    self.bump();
                    Ty::Complex(Box::new(self.ty()?))
                }
                b'G' => {
                    self.bump();
                    Ty::Imaginary(Box::new(self.ty()?))
                }
                b'U' => {
                    if self.pk2().is_ascii_digit() {
                        self.bump();
                        let nm = self.src()?;
                        let mut name = Name::Simple(nm);
                        if self.pk() == b'I' {
                            let ta = self.tmpl_args()?;
                            name = Name::Template(Box::new(name), ta.v, ta.cons);
                        }
                        let inner = self.ty()?;
                        Ty::VendorQual(Box::new(inner), name)
                    } else {
                        // Unnamed/lambda types only as name components:
                        // c++filt 2.42 rejects them as standalone types.
                        return None;
                    }
                }
                b'D' => {
                    can_subst = false;
                    self.bump();
                    match self.bump() {
                        b'T' | b't' => {
                            can_subst = true;
                            let e = self.expr()?;
                            self.expect(b'E')?;
                            Ty::Decltype(Box::new(e))
                        }
                        b'p' => {
                            can_subst = true;
                            Ty::PackExp(Box::new(self.ty()?))
                        }
                        b'a' => Ty::Builtin("auto".into(), 0),
                        b'c' => Ty::Builtin("decltype(auto)".into(), 0),
                        b'f' => Ty::Builtin("decimal32".into(), 0),
                        b'd' => Ty::Builtin("decimal64".into(), 0),
                        b'e' => Ty::Builtin("decimal128".into(), 0),
                        b'h' => Ty::Builtin("half".into(), 2),
                        b'u' => Ty::Builtin("char8_t".into(), 0),
                        b's' => Ty::Builtin("char16_t".into(), 0),
                        b'i' => Ty::Builtin("char32_t".into(), 0),
                        b'n' => Ty::Builtin("decltype(nullptr)".into(), 0),
                        b'F' => {
                            let arg = self.num()?;
                            if self.pk() == b'b' {
                                self.bump();
                                if arg != 16 {
                                    return None;
                                }
                                Ty::Builtin("std::bfloat16_t".into(), 2)
                            } else {
                                let suffix = if self.pk() == b'x' {
                                    self.bump();
                                    "x"
                                } else if self.pk() == b'_' {
                                    self.bump();
                                    ""
                                } else {
                                    return None;
                                };
                                Ty::Builtin(format!("_Float{arg}{suffix}"), 2)
                            }
                        }
                        b'v' => {
                            can_subst = true;
                            let dim = if self.pk() == b'_' {
                                self.bump();
                                Dim::Expr(Box::new(self.expr()?))
                            } else {
                                Dim::Num(self.num()?)
                            };
                            self.expect(b'_')?;
                            Ty::Vector(Box::new(self.ty()?), dim)
                        }
                        _ => return None,
                    }
                }
                _ => {
                    let r = self.name(true)?;
                    let mut out = Ty::Name(r.name);
                    for q in r.quals.iter().rev() {
                        out = wrap_fnq(q, out);
                    }
                    if r.xobj {
                        out = Ty::XObj(Box::new(out));
                    }
                    return Some(out);
                }
            }
        };
        if can_subst {
            self.addsub(ty.clone())?;
        }
        Some(ty)
    }

    fn func_ty(&mut self) -> Option<Ty> {
        self.expect(b'F')?;
        if self.pk() == b'Y' {
            self.bump();
        }
        let (ret, params) = self.bare(true)?;
        let mut ty = Ty::Func(Box::new(ret?), params);
        if self.eat(b'R') {
            ty = Ty::RefThis(Box::new(ty), false);
        } else if self.eat(b'O') {
            ty = Ty::RefThis(Box::new(ty), true);
        }
        self.expect(b'E')?;
        Some(ty)
    }

    fn bare(&mut self, has_ret: bool) -> Option<(Option<Ty>, Vec<Ty>)> {
        let mut has = has_ret;
        if self.pk() == b'J' {
            self.bump();
            has = true;
        }
        let ret = if has { Some(self.ty()?) } else { None };
        let params = self.parmlist()?;
        Some((ret, params))
    }

    fn parmlist(&mut self) -> Option<Vec<Ty>> {
        let mut ps = Vec::new();
        loop {
            let p = self.pk();
            if p == 0 || p == b'E' || p == b'.' || p == b'Q' {
                break;
            }
            if (p == b'R' || p == b'O') && self.pk2() == b'E' {
                break;
            }
            ps.push(self.ty()?);
        }
        if ps.is_empty() {
            return None;
        }
        if ps.len() == 1 {
            if let Ty::Builtin(nm, k) = &ps[0] {
                if nm == "void" && *k == 3 {
                    ps.clear();
                }
            }
        }
        Some(ps)
    }

    fn array_ty(&mut self) -> Option<Ty> {
        self.expect(b'A')?;
        let dim = if self.pk() == b'_' {
            None
        } else if self.pk().is_ascii_digit() {
            let start = self.pos;
            while self.pk().is_ascii_digit() {
                self.bump();
            }
            Some(Dim::Lit(
                String::from_utf8_lossy(&self.s[start..self.pos]).into_owned(),
            ))
        } else {
            Some(Dim::Expr(Box::new(self.expr()?)))
        };
        self.expect(b'_')?;
        let elem = self.ty()?;
        Some(Ty::Array(Box::new(elem), dim))
    }

    fn expr_primary(&mut self) -> Option<Expr> {
        self.expect(b'L')?;
        if self.pk() == b'_' || self.pk() == b'Z' {
            if self.pk() != b'_' || self.pk2() != b'Z' {
                return None;
            }
            self.bump();
            self.bump();
            let enc = self.encoding(false)?;
            self.expect(b'E')?;
            return Some(Expr::Mangled(Box::new(enc)));
        }
        let ty = self.ty()?;
        if let Ty::Builtin(nm, _) = &ty {
            if nm == "decltype(nullptr)" && self.pk() == b'E' {
                self.bump();
                return Some(Expr::LitText("decltype(nullptr)"));
            }
        }
        let neg = self.eat(b'n');
        let start = self.pos;
        while self.pk() != b'E' {
            if self.pk() == 0 {
                return None;
            }
            self.bump();
        }
        let text = String::from_utf8_lossy(&self.s[start..self.pos]).into_owned();
        self.expect(b'E')?;
        Some(Expr::Literal(Box::new(ty), text, neg))
    }

    fn exprlist(&mut self, term: u8) -> Option<Vec<Expr>> {
        if self.pk() == term {
            self.bump();
            return Some(Vec::new());
        }
        let mut v = Vec::new();
        loop {
            v.push(self.expr1()?);
            if self.pk() == term {
                self.bump();
                break;
            }
            if self.pk() == 0 {
                return None;
            }
        }
        Some(v)
    }

    fn unresolved(&mut self) -> Option<Expr> {
        self.bump(); // s
        self.bump(); // r
        let (sp0, sl0, slast0) = (self.pos, self.subs.len(), self.last.clone());
        let p = self.pk();
        // New style (srN...E): try a prefix, then a base name. If that
        // fails -- e.g. old style sr3Foo3bar, where the prefix trial
        // swallows the base name -- retry as <type> <base> (GNU does
        // the same by re-running the whole parse).
        if p.is_ascii_digit() || p.is_ascii_lowercase() || matches!(p, b'C' | b'U' | b'L') {
            if let Some((pref, _, _)) = self.prefix(false) {
                if self.pk() == b'E' {
                    self.bump();
                    if let Some((mut n, _k)) = self.unqual(Some(pref), None) {
                        if self.pk() == b'I' {
                            if let Some(ta) = self.tmpl_args() {
                                n = Name::Template(Box::new(n), ta.v, ta.cons);
                                return Some(Expr::Name(n));
                            }
                        } else {
                            return Some(Expr::Name(n));
                        }
                    }
                }
            }
            self.pos = sp0;
            self.subs.truncate(sl0);
            self.last = slast0;
        }
        let tyname = name_from_ty(self.ty()?);
        let (mut n, _k) = self.unqual(Some(tyname), None)?;
        if self.pk() == b'I' {
            let ta = self.tmpl_args()?;
            n = Name::Template(Box::new(n), ta.v, ta.cons);
        }
        Some(Expr::Name(n))
    }

    fn expr1(&mut self) -> Option<Expr> {
        let p = self.pk();
        if p == b'L' {
            return self.expr_primary();
        }
        if p == b'T' {
            return Some(Expr::TParam(self.tparam_idx()?));
        }
        if p == b's' && self.pk2() == b'r' {
            return self.unresolved();
        }
        if p == b's' && self.pk2() == b'p' {
            self.bump();
            self.bump();
            return Some(Expr::PackExpE(Box::new(self.expr1()?)));
        }
        if p == b'f' && self.pk2() == b'p' {
            self.bump();
            self.bump();
            if self.pk() == b'T' {
                self.bump();
                return Some(Expr::FuncParam(0));
            }
            let n = self.compact()?;
            if n < 0 {
                return None;
            }
            return Some(Expr::FuncParam((n + 1) as usize));
        }
        if p.is_ascii_digit() || (p == b'o' && self.pk2() == b'n') {
            if p == b'o' {
                self.bump();
                self.bump();
            }
            let was = self.expr;
            self.expr = false;
            let r = self.unqual(None, None);
            self.expr = was;
            let (mut n, _k) = r?;
            if self.pk() == b'I' {
                let ta = self.tmpl_args()?;
                n = Name::Template(Box::new(n), ta.v, ta.cons);
            }
            return Some(Expr::Name(n));
        }
        if (p == b'i' || p == b't') && self.pk2() == b'l' {
            let typed = p == b't';
            self.bump();
            self.bump();
            let ty = if typed {
                Some(Box::new(self.ty()?))
            } else {
                None
            };
            let list = self.exprlist(b'E')?;
            return Some(Expr::InitList { ty, list });
        }
        if p == b'u' {
            self.bump();
            let nm = self.src()?;
            let ta = self.tmpl_args1()?;
            return Some(Expr::Vendor {
                name: nm,
                args: ta.v,
            });
        }
        let op = self.operator_op()?;
        if let Op::N(code, _, _) = &op {
            if *code == "st" {
                return Some(Expr::SizeofTy(Box::new(self.ty()?)));
            }
        }
        let (code, text, args): (&'static str, String, i32) = match &op {
            Op::N(c, t, a) => (*c, t.clone(), *a),
            Op::Ext(nm, a) => ("", nm.clone(), *a),
            Op::Cast(_) => ("cv", String::new(), 1),
        };
        match args {
            0 => Some(Expr::Nullary(
                match &op {
                    Op::N(c, _, _) => c,
                    _ => "",
                },
                text,
            )),
            1 => {
                let mut suffix = false;
                if code == "pp" || code == "mm" {
                    if self.pk() == b'_' {
                        self.bump();
                    } else {
                        suffix = true;
                    }
                }
                if let Op::Cast(ty) = op {
                    let operand = if self.eat(b'_') {
                        Expr::ExprList(self.exprlist(b'E')?)
                    } else {
                        self.expr1()?
                    };
                    return Some(Expr::Cast {
                        ty,
                        operand: Box::new(operand),
                    });
                }
                if code == "sP" {
                    let ta = self.tmpl_args1()?;
                    return Some(Expr::SizeofPackT(ta.v));
                }
                let operand = self.expr1()?;
                Some(Expr::Unary {
                    code,
                    text,
                    operand: Box::new(operand),
                    suffix,
                })
            }
            2 => {
                if matches!(code, "sc" | "dc" | "cc" | "rc") {
                    let ty = self.ty()?;
                    let e = self.expr1()?;
                    return Some(Expr::NewCast {
                        text,
                        ty: Box::new(ty),
                        expr: Box::new(e),
                    });
                }
                if code.starts_with('f') {
                    let inner = self.operator_op()?;
                    let itext = op_text(&inner)?;
                    let e = self.expr1()?;
                    return Some(Expr::Fold {
                        dir: code.as_bytes()[1],
                        text: itext,
                        e1: Box::new(e),
                        e2: None,
                    });
                }
                if code == "di" {
                    let (n, _k) = self.unqual(None, None)?;
                    let e = self.expr1()?;
                    return Some(Expr::Designated {
                        kind: b'i',
                        a: Box::new(Expr::Name(n)),
                        b: None,
                        value: Box::new(e),
                    });
                }
                if code == "cl" {
                    let func = self.expr1()?;
                    let args = self.exprlist(b'E')?;
                    return Some(Expr::Call {
                        func: Box::new(func),
                        args,
                    });
                }
                let left = self.expr1()?;
                let right = if code == "dt" || code == "pt" {
                    let q = self.pk();
                    if (q == b'g' && self.pk2() == b's') || (q == b's' && self.pk2() == b'r') {
                        self.expr1()?
                    } else {
                        let (mut n, _k) = self.unqual(None, None)?;
                        if self.pk() == b'I' {
                            let ta = self.tmpl_args()?;
                            n = Name::Template(Box::new(n), ta.v, ta.cons);
                        }
                        Expr::Name(n)
                    }
                } else {
                    self.expr1()?
                };
                Some(Expr::Binary {
                    code,
                    text,
                    left: Box::new(left),
                    right: Box::new(right),
                })
            }
            3 => {
                if code == "qu" {
                    let a = self.expr1()?;
                    let b = self.expr1()?;
                    let c = self.expr1()?;
                    return Some(Expr::Trinary {
                        code,
                        a: Box::new(a),
                        b: Box::new(b),
                        c: Box::new(c),
                    });
                }
                if code == "dX" {
                    let a = self.expr1()?;
                    let b = self.expr1()?;
                    let c = self.expr1()?;
                    return Some(Expr::Designated {
                        kind: b'X',
                        a: Box::new(a),
                        b: Some(Box::new(b)),
                        value: Box::new(c),
                    });
                }
                if code.starts_with('f') {
                    let inner = self.operator_op()?;
                    let itext = op_text(&inner)?;
                    let e1 = self.expr1()?;
                    let e2 = self.expr1()?;
                    return Some(Expr::Fold {
                        dir: code.as_bytes()[1],
                        text: itext,
                        e1: Box::new(e1),
                        e2: Some(Box::new(e2)),
                    });
                }
                if code == "nw" || code == "na" {
                    let prefix = self.exprlist(b'_')?;
                    let ty = self.ty()?;
                    let init = if self.pk() == b'E' {
                        self.bump();
                        None
                    } else if self.pk() == b'p' && self.pk2() == b'i' {
                        self.bump();
                        self.bump();
                        Some(Box::new(Expr::ExprList(self.exprlist(b'E')?)))
                    } else if self.pk() == b'i' && self.pk2() == b'l' {
                        Some(Box::new(self.expr1()?))
                    } else {
                        return None;
                    };
                    return Some(Expr::NewExpr {
                        prefix,
                        ty: Box::new(ty),
                        init,
                    });
                }
                None
            }
            _ => {
                if matches!(code, "dx") {
                    let a = self.expr1()?;
                    let e = self.expr1()?;
                    return Some(Expr::Designated {
                        kind: b'x',
                        a: Box::new(a),
                        b: None,
                        value: Box::new(e),
                    });
                }
                None
            }
        }
    }
}

fn op_text(op: &Op) -> Option<String> {
    match op {
        Op::N(_, t, _) => Some(t.clone()),
        Op::Ext(n, _) => Some(n.clone()),
        Op::Cast(_) => None,
    }
}

fn fnq_of(q: QualKind) -> FnQ {
    match q {
        QualKind::Cv(t) => FnQ::Cv(t),
        QualKind::Trans => FnQ::Trans,
        QualKind::Noexcept(e) => FnQ::Noexcept(e),
        QualKind::Throw(ps) => FnQ::Throw(ps),
    }
}

fn wrap_qual_ty(q: &QualKind, ty: Ty, is_this: bool) -> Ty {
    match q {
        QualKind::Cv(t) => Ty::Qual(Box::new(ty), t, is_this),
        QualKind::Trans => Ty::TransSafe(Box::new(ty)),
        QualKind::Noexcept(e) => Ty::Noexcept(Box::new(ty), e.clone()),
        QualKind::Throw(ps) => Ty::ThrowSpec(Box::new(ty), ps.clone()),
    }
}

fn wrap_fnq(q: &FnQ, ty: Ty) -> Ty {
    match q {
        FnQ::Cv(t) => Ty::Qual(Box::new(ty), t, false),
        FnQ::Ref(r) => Ty::RefThis(Box::new(ty), *r),
        FnQ::Trans => Ty::TransSafe(Box::new(ty)),
        FnQ::Noexcept(e) => Ty::Noexcept(Box::new(ty), e.clone()),
        FnQ::Throw(ps) => Ty::ThrowSpec(Box::new(ty), ps.clone()),
    }
}

fn name_from_ty(t: Ty) -> Name {
    match t {
        Ty::Name(n) => n,
        other => Name::TypeScope(Box::new(other)),
    }
}

/// Itanium: `_Z...` per the Itanium C++ ABI, printed as GNU c++filt
/// (default flags) prints it. Returns None on malformed input.
pub fn itanium(mangled: &str) -> Option<String> {
    let s = mangled.strip_prefix("_Z")?;
    if s.len() > 262144 {
        return None;
    }
    let mut p = P::new(s);
    let enc = p.encoding(true)?;
    let mut clones: Vec<String> = Vec::new();
    while p.pk() == b'.'
        && (p.pk2().is_ascii_lowercase() || p.pk2().is_ascii_digit() || p.pk2() == b'_')
    {
        let start = p.pos;
        p.bump();
        while p.pk().is_ascii_lowercase() || p.pk().is_ascii_digit() || p.pk() == b'_' {
            p.bump();
        }
        while p.pk() == b'.' && p.pk2().is_ascii_digit() {
            p.bump();
            while p.pk().is_ascii_digit() {
                p.bump();
            }
        }
        clones.push(String::from_utf8_lossy(&p.s[start..p.pos]).into_owned());
    }
    if p.pos != p.s.len() {
        return None;
    }
    let mut out = print_encoding(&enc, &Ctx::default(), false)?;
    for c in &clones {
        out += &format!(" [clone {c}]");
    }
    Some(out)
}

// ---------- printing ----------

#[derive(Clone)]
struct Ctx {
    tpl: Vec<Vec<Arg>>,
    cur: Option<Vec<Arg>>,
    lam: bool,
    lam_head: Option<Vec<String>>,
    pack: Option<usize>,
    dep: usize,
}

impl Default for Ctx {
    fn default() -> Self {
        Ctx {
            tpl: Vec::new(),
            cur: None,
            lam: false,
            lam_head: None,
            pack: None,
            dep: 0,
        }
    }
}

fn pop_tpl(ctx: &Ctx) -> Ctx {
    let mut c = ctx.clone();
    c.tpl.pop();
    c
}

fn tparam_arg(idx: usize, ctx: &Ctx) -> Option<Arg> {
    ctx.tpl.last()?.get(idx).cloned()
}

fn resolve_tparam_ty(idx: usize, ctx: &Ctx) -> Option<Ty> {
    match tparam_arg(idx, ctx)? {
        Arg::Ty(t) => Some(t),
        Arg::Pack(list) => {
            let i = ctx.pack.unwrap_or(0);
            match list.get(i) {
                Some(Arg::Ty(t)) => Some(t.clone()),
                _ => None,
            }
        }
        Arg::Expr(_) => None,
    }
}

fn print_tparam_string(idx: usize, ctx: &Ctx) -> Option<String> {
    if ctx.lam {
        if let Some(head) = &ctx.lam_head {
            if idx < head.len() {
                return Some(format!("${}{}", head[idx], idx));
            }
        }
        return Some(format!("auto:{}", idx + 1));
    }
    let arg = tparam_arg(idx, ctx)?;
    let ctx2 = pop_tpl(ctx);
    match arg {
        Arg::Ty(t) => print_ty(&t, &mut Vec::new(), &ctx2),
        Arg::Expr(e) => print_expr(&e, &ctx2),
        Arg::Pack(list) => {
            let i = ctx.pack.unwrap_or(0);
            match list.get(i) {
                Some(a) => render_arg(a, &ctx2),
                None => None,
            }
        }
    }
}

#[derive(Clone)]
enum Mod {
    Simple(u8, String), // kind, suffix; kinds: 0 ptr 1 ref 2 rref 3 qual 4 refthis 5 trans 6 complex 7 imag 8 vendorqual
    PtrMem(Box<Ty>),
    VecD(String),
    Func(Vec<Ty>),
    Arr(Option<Dim>),
    XObj,
}

#[derive(Clone)]
struct ModEnt {
    m: Mod,
    printed: bool,
    fnq: bool,
}

fn last_char(s: &str, prev: Option<char>) -> Option<char> {
    s.chars().last().or(prev)
}

fn print_mod_suffix(ent_m: &Mod, ctx: &Ctx, prev: Option<char>, out_cur: &str) -> Option<String> {
    match ent_m {
        Mod::Simple(_, suf) => Some(suf.clone()),
        Mod::PtrMem(class) => {
            let mut s = String::new();
            if last_char(out_cur, prev) != Some('(') {
                s.push(' ');
            }
            s += &print_ty(class, &mut Vec::new(), ctx)?;
            s += "::*";
            Some(s)
        }
        Mod::VecD(dim) => Some(format!(" __vector({dim})")),
        Mod::XObj => Some(String::new()),
        Mod::Func(_) | Mod::Arr(_) => Some(String::new()),
    }
}

fn print_mod_list(
    mods: &mut [ModEnt],
    suffix: bool,
    ctx: &Ctx,
    prev: Option<char>,
) -> Option<String> {
    let mut out = String::new();
    let mut idxs: Vec<usize> = (0..mods.len()).collect();
    idxs.reverse();
    for idx in idxs {
        if mods[idx].printed {
            continue;
        }
        if !suffix && mods[idx].fnq {
            continue;
        }
        if suffix && !mods[idx].fnq {
            continue;
        }
        mods[idx].printed = true;
        let m = mods[idx].m.clone();
        let p = last_char(&out, prev);
        match m {
            Mod::Func(params) => {
                out += &print_func_logic(&params, &mut mods[..idx], ctx, p)?;
            }
            Mod::Arr(dim) => {
                out += &print_array_logic(&dim, &mut mods[..idx], ctx, p)?;
            }
            other => {
                out += &print_mod_suffix(&other, ctx, p, &out)?;
            }
        }
    }
    Some(out)
}

fn print_func_logic(
    params: &[Ty],
    mods: &mut [ModEnt],
    ctx: &Ctx,
    prev: Option<char>,
) -> Option<String> {
    let mut need_paren = false;
    let mut need_space = false;
    let mut xobj = false;
    for ent in mods.iter().rev() {
        if ent.printed {
            break;
        }
        match &ent.m {
            Mod::Simple(kind, _) => match kind {
                0 | 1 | 2 => need_paren = true,
                3 if !ent.fnq => {
                    need_space = true;
                    need_paren = true;
                }
                6 | 7 | 8 => {
                    need_space = true;
                    need_paren = true;
                }
                _ => {}
            },
            Mod::PtrMem(_) => {
                need_space = true;
                need_paren = true;
            }
            Mod::XObj => xobj = true,
            _ => {}
        }
        if need_paren {
            break;
        }
    }
    let mut out = String::new();
    if need_paren {
        if !need_space && prev != Some('(') && prev != Some('*') {
            need_space = true;
        }
        if need_space && prev != Some(' ') {
            out.push(' ');
        }
        out.push('(');
    }
    out += &print_mod_list(mods, false, ctx, last_char(&out, prev))?;
    if need_paren {
        out.push(')');
    }
    out.push('(');
    if xobj {
        out += "this ";
    }
    out += &print_params(params, ctx)?;
    out.push(')');
    out += &print_mod_list(mods, true, ctx, last_char(&out, prev))?;
    Some(out)
}

fn print_array_logic(
    dim: &Option<Dim>,
    mods: &mut [ModEnt],
    ctx: &Ctx,
    prev: Option<char>,
) -> Option<String> {
    let mut need_space = true;
    let mut need_paren = false;
    for ent in mods.iter().rev() {
        if ent.printed {
            continue;
        }
        match &ent.m {
            Mod::Arr(_) => {
                need_space = false;
            }
            _ => {
                need_paren = true;
                need_space = true;
            }
        }
        break;
    }
    let mut out = String::new();
    if need_paren {
        out += " (";
        out += &print_mod_list(mods, false, ctx, last_char(&out, prev))?;
        out.push(')');
    } else if !mods.is_empty() {
        out += &print_mod_list(mods, false, ctx, prev)?;
    }
    if need_space {
        out.push(' ');
    }
    out.push('[');
    if let Some(d) = dim {
        out += &dim_str(d, ctx)?;
    }
    out.push(']');
    Some(out)
}

fn dim_str(d: &Dim, ctx: &Ctx) -> Option<String> {
    match d {
        Dim::Lit(s) => Some(s.clone()),
        Dim::Num(n) => Some(n.to_string()),
        Dim::Expr(e) => print_expr(e, ctx),
    }
}

fn with_dep(ctx: &Ctx) -> Option<Ctx> {
    if ctx.dep > 250 {
        return None;
    }
    let mut c = ctx.clone();
    c.dep += 1;
    Some(c)
}

fn smash_ref(rref_out: bool, inner: &Ty, ctx: &Ctx) -> (bool, Ty) {
    let mut is_ref = !rref_out;
    let mut cur = inner.clone();
    loop {
        if let Ty::Name(Name::TypeScope(x)) = &cur {
            if matches!(&**x, Ty::Ref(_) | Ty::RRef(_) | Ty::TParam(_)) {
                cur = (**x).clone();
                continue;
            }
        }
        let step: Option<(bool, Ty)> = match &cur {
            Ty::Ref(x) => Some((true, (**x).clone())),
            Ty::RRef(x) => Some((false, (**x).clone())),
            Ty::TParam(i) => match resolve_tparam_ty(*i, ctx) {
                Some(Ty::Ref(x)) => Some((true, *x)),
                Some(Ty::RRef(x)) => Some((false, *x)),
                _ => None,
            },
            _ => None,
        };
        match step {
            Some((inner_ref, x)) => {
                if inner_ref {
                    is_ref = true;
                }
                cur = x;
            }
            None => break,
        }
    }
    (is_ref, cur)
}

fn print_ty(ty: &Ty, mods: &mut Vec<ModEnt>, ctx: &Ctx) -> Option<String> {
    let ctx = with_dep(ctx)?;
    print_ty_internal(ty, mods, &ctx)
}

fn push_mod(mods: &mut Vec<ModEnt>, m: Mod, fnq: bool) -> usize {
    mods.push(ModEnt {
        m,
        printed: false,
        fnq,
    });
    mods.len() - 1
}

fn print_simple_wrap(
    mods: &mut Vec<ModEnt>,
    m: Mod,
    fnq: bool,
    inner: &Ty,
    inner_mods_extra: Option<usize>,
    ctx: &Ctx,
) -> Option<String> {
    let idx = push_mod(mods, m.clone(), fnq);
    let _ = inner_mods_extra;
    let s = print_ty_internal(inner, mods, ctx)?;
    if mods[idx].printed {
        mods.remove(idx);
        return Some(s);
    }
    let printed = mods[idx].printed;
    let suffix = print_mod_suffix(&m, ctx, s.chars().last(), &s)?;
    mods.remove(idx);
    let _ = printed;
    Some(s + &suffix)
}

fn print_ty_internal(ty: &Ty, mods: &mut Vec<ModEnt>, ctx: &Ctx) -> Option<String> {
    match ty {
        Ty::Builtin(nm, _) => Some(nm.clone()),
        Ty::Name(n) => print_name(n, ctx),
        Ty::Decltype(e) => Some(format!("decltype ({})", print_expr(e, ctx)?)),
        Ty::TParam(i) => {
            if ctx.lam {
                return print_tparam_string(*i, ctx);
            }
            let arg = tparam_arg(*i, ctx)?;
            let ctx2 = pop_tpl(ctx);
            match arg {
                Arg::Ty(t) => print_ty(&t, mods, &ctx2),
                Arg::Expr(e) => print_expr(&e, &ctx2),
                Arg::Pack(list) => {
                    let k = ctx.pack.unwrap_or(0);
                    match list.get(k).cloned() {
                        Some(Arg::Ty(t)) => print_ty(&t, mods, &ctx2),
                        Some(Arg::Expr(e)) => print_expr(&e, &ctx2),
                        _ => None,
                    }
                }
            }
        }
        Ty::Ptr(inner) => {
            print_simple_wrap(mods, Mod::Simple(0, "*".into()), false, inner, None, ctx)
        }
        Ty::Ref(inner) => {
            let (is_ref, smashed) = smash_ref(false, inner, ctx);
            print_simple_wrap(
                mods,
                Mod::Simple(
                    if is_ref { 1 } else { 2 },
                    if is_ref { "&".into() } else { "&&".into() },
                ),
                false,
                &smashed,
                None,
                ctx,
            )
        }
        Ty::RRef(inner) => {
            let (is_ref, smashed) = smash_ref(true, inner, ctx);
            print_simple_wrap(
                mods,
                Mod::Simple(
                    if is_ref { 1 } else { 2 },
                    if is_ref { "&".into() } else { "&&".into() },
                ),
                false,
                &smashed,
                None,
                ctx,
            )
        }
        Ty::Qual(inner, text, is_this) => print_simple_wrap(
            mods,
            Mod::Simple(3, format!(" {text}")),
            *is_this,
            inner,
            None,
            ctx,
        ),
        Ty::RefThis(inner, rref) => print_simple_wrap(
            mods,
            Mod::Simple(4, if *rref { " &&".into() } else { " &".into() }),
            true,
            inner,
            None,
            ctx,
        ),
        Ty::TransSafe(inner) => print_simple_wrap(
            mods,
            Mod::Simple(5, " transaction_safe".into()),
            true,
            inner,
            None,
            ctx,
        ),
        Ty::Noexcept(inner, e) => {
            let mut suf = " noexcept".to_string();
            if let Some(ex) = e {
                suf += &format!("({})", print_expr(ex, ctx)?);
            }
            print_simple_wrap(mods, Mod::Simple(5, suf), true, inner, None, ctx)
        }
        Ty::ThrowSpec(inner, ps) => {
            let joined = print_params(ps, ctx)?;
            let suf = format!(" throw({joined})");
            print_simple_wrap(mods, Mod::Simple(5, suf), true, inner, None, ctx)
        }
        Ty::Complex(inner) => print_simple_wrap(
            mods,
            Mod::Simple(6, " _Complex".into()),
            false,
            inner,
            None,
            ctx,
        ),
        Ty::Imaginary(inner) => print_simple_wrap(
            mods,
            Mod::Simple(7, " _Imaginary".into()),
            false,
            inner,
            None,
            ctx,
        ),
        Ty::VendorQual(inner, name) => {
            let suf = format!(" {}", print_name(name, ctx)?);
            print_simple_wrap(mods, Mod::Simple(8, suf), false, inner, None, ctx)
        }
        Ty::Vector(elem, dim) => {
            let ds = dim_str(dim, ctx)?;
            print_simple_wrap(mods, Mod::VecD(ds), false, elem, None, ctx)
        }
        Ty::PtrMem(class, member) => {
            print_simple_wrap(mods, Mod::PtrMem(class.clone()), false, member, None, ctx)
        }
        Ty::XObj(inner) => print_simple_wrap(mods, Mod::XObj, true, inner, None, ctx),
        Ty::Array(elem, dim) => {
            // copied CV quals: ancestor non-this quals, outermost first
            let mut copied: Vec<usize> = Vec::new();
            for (i, ent) in mods.iter().enumerate() {
                if ent.printed {
                    continue;
                }
                if let Mod::Simple(3, _) = ent.m {
                    if !ent.fnq {
                        copied.push(i);
                    }
                }
            }
            // GNU copies quals that are innermost ancestors (head of stack);
            // those are the trailing entries. Keep only trailing run.
            let mut trailing: Vec<usize> = Vec::new();
            for i in (0..mods.len()).rev() {
                if let Mod::Simple(3, _) = &mods[i].m {
                    if !mods[i].fnq && !mods[i].printed {
                        trailing.push(i);
                        continue;
                    }
                }
                break;
            }
            trailing.reverse();
            let use_copied = if trailing.is_empty() {
                Vec::new()
            } else {
                trailing
            };
            let _ = copied;
            let midx = push_mod(mods, Mod::Arr(dim.clone()), false);
            let s = print_ty_internal(elem, mods, ctx)?;
            if mods[midx].printed {
                mods.remove(midx);
                return Some(s);
            }
            mods.remove(midx);
            let mut result = s;
            // cloned suffixes of copied quals, marked printed
            let mut sufs: Vec<String> = Vec::new();
            for &ci in &use_copied {
                if ci < mods.len() {
                    mods[ci].printed = true;
                    if let Mod::Simple(_, suf) = &mods[ci].m {
                        sufs.push(suf.clone());
                    }
                }
            }
            for suf in sufs {
                result += &suf;
            }
            let prev = result.chars().last();
            result += &print_array_logic(dim, mods, ctx, prev)?;
            Some(result)
        }
        Ty::Func(ret, params) => {
            let midx = push_mod(mods, Mod::Func(params.clone()), false);
            let s = print_ty_internal(ret, mods, ctx)?;
            if mods[midx].printed {
                mods.remove(midx);
                return Some(s);
            }
            mods.remove(midx);
            let mut result = s;
            result.push(' ');
            result += &print_func_logic(params, mods, ctx, result.chars().last())?;
            Some(result)
        }
        Ty::PackExp(inner) => {
            if !ctx.lam {
                if let Some(pack) = find_pack_ty(inner, ctx) {
                    let mut parts = Vec::new();
                    for i in 0..pack.len() {
                        let mut c2 = ctx.clone();
                        c2.pack = Some(i);
                        parts.push(print_ty(inner, &mut Vec::new(), &c2)?);
                    }
                    return Some(parts.join(", "));
                }
            }
            let mut s = print_subexpr_ty(inner, ctx)?;
            s += "...";
            Some(s)
        }
    }
}

fn print_subexpr_ty(ty: &Ty, ctx: &Ctx) -> Option<String> {
    let simple = matches!(ty, Ty::Name(Name::Simple(_)) | Ty::Name(Name::Qual(..)));
    let s = print_ty(ty, &mut Vec::new(), ctx)?;
    if simple {
        Some(s)
    } else {
        Some(format!("({s})"))
    }
}

fn find_pack_ty(ty: &Ty, ctx: &Ctx) -> Option<Vec<Arg>> {
    match ty {
        Ty::TParam(i) => match tparam_arg(*i, ctx) {
            Some(Arg::Pack(l)) => Some(l),
            _ => None,
        },
        Ty::Ptr(x)
        | Ty::Ref(x)
        | Ty::RRef(x)
        | Ty::Complex(x)
        | Ty::Imaginary(x)
        | Ty::PackExp(x)
        | Ty::TransSafe(x)
        | Ty::RefThis(x, _)
        | Ty::Qual(x, _, _)
        | Ty::Noexcept(x, _)
        | Ty::ThrowSpec(x, _)
        | Ty::Vector(x, _)
        | Ty::Array(x, _)
        | Ty::PtrMem(_, x)
        | Ty::VendorQual(x, _)
        | Ty::XObj(x) => find_pack_ty(x, ctx),
        Ty::Func(ret, params) => {
            if let Some(p) = find_pack_ty(ret, ctx) {
                return Some(p);
            }
            for p in params {
                if let Some(pk) = find_pack_ty(p, ctx) {
                    return Some(pk);
                }
            }
            None
        }
        Ty::Name(n) => find_pack_name(n, ctx),
        _ => None,
    }
}

fn find_pack_name(n: &Name, ctx: &Ctx) -> Option<Vec<Arg>> {
    match n {
        Name::Template(_, args, _) => {
            for a in args {
                match a {
                    Arg::Pack(l) => return Some(l.clone()),
                    Arg::Ty(t) => {
                        if let Some(pk) = find_pack_ty(t, ctx) {
                            return Some(pk);
                        }
                    }
                    Arg::Expr(e) => {
                        if let Some(pk) = find_pack_expr(e, ctx) {
                            return Some(pk);
                        }
                    }
                }
            }
            None
        }
        Name::Qual(a, b) => find_pack_name(a, ctx).or_else(|| find_pack_name(b, ctx)),
        Name::TypeScope(t) => find_pack_ty(t, ctx),
        Name::TParam(i) => match tparam_arg(*i, ctx) {
            Some(Arg::Pack(l)) => Some(l),
            _ => None,
        },
        _ => None,
    }
}

fn find_pack_expr(e: &Expr, ctx: &Ctx) -> Option<Vec<Arg>> {
    match e {
        Expr::TParam(i) => match tparam_arg(*i, ctx) {
            Some(Arg::Pack(l)) => Some(l),
            _ => None,
        },
        Expr::Unary { operand, .. } => find_pack_expr(operand, ctx),
        Expr::PackExpE(x) => find_pack_expr(x, ctx),
        Expr::Binary { left, right, .. } => {
            find_pack_expr(left, ctx).or_else(|| find_pack_expr(right, ctx))
        }
        Expr::Call { func, args } => {
            if let Some(p) = find_pack_expr(func, ctx) {
                return Some(p);
            }
            for a in args {
                if let Some(pk) = find_pack_expr(a, ctx) {
                    return Some(pk);
                }
            }
            None
        }
        Expr::Name(n) => find_pack_name(n, ctx),
        Expr::Cast { ty, operand } => {
            find_pack_ty(ty, ctx).or_else(|| find_pack_expr(operand, ctx))
        }
        _ => None,
    }
}

fn print_params(params: &[Ty], ctx: &Ctx) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for p in params {
        if let Ty::PackExp(inner) = p {
            if !ctx.lam {
                if let Some(pack) = find_pack_ty(inner, ctx) {
                    for i in 0..pack.len() {
                        let mut cc = ctx.clone();
                        cc.pack = Some(i);
                        let s = print_ty(inner, &mut Vec::new(), &cc)?;
                        if !s.is_empty() {
                            parts.push(s);
                        }
                    }
                    continue;
                }
            }
        }
        parts.push(print_ty(p, &mut Vec::new(), ctx)?);
    }
    Some(parts.join(", "))
}

fn render_arg(a: &Arg, ctx: &Ctx) -> Option<String> {
    match a {
        Arg::Ty(t) => print_ty(t, &mut Vec::new(), ctx),
        Arg::Expr(e) => print_expr(e, ctx),
        Arg::Pack(list) => {
            let mut parts = Vec::new();
            for el in list {
                let s = render_arg(el, ctx)?;
                if !s.is_empty() {
                    parts.push(s);
                }
            }
            Some(parts.join(", "))
        }
    }
}

fn render_args(args: &[Arg], ctx: &Ctx) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for a in args {
        match a {
            Arg::Pack(list) => {
                for el in list {
                    let s = render_arg(el, ctx)?;
                    if !s.is_empty() {
                        parts.push(s);
                    }
                }
            }
            other => {
                let s = render_arg(other, ctx)?;
                if !s.is_empty() {
                    parts.push(s);
                }
            }
        }
    }
    Some(parts.join(", "))
}

fn head_kind(p: &HeadParm) -> &'static str {
    match p {
        HeadParm::Type => "T",
        HeadParm::NonType(_) => "N",
        HeadParm::Template(_) => "TT",
        HeadParm::Pack(inner) => head_kind(inner),
    }
}

fn head_comp(p: &HeadParm, ctx: &Ctx) -> Option<String> {
    match p {
        HeadParm::Type => Some("typename".into()),
        HeadParm::NonType(t) => print_ty(t, &mut Vec::new(), ctx),
        HeadParm::Template(inner) => {
            let mut parts = Vec::new();
            for q in inner {
                parts.push(head_comp(q, ctx)?);
            }
            Some(format!("template<{}> class", parts.join(", ")))
        }
        HeadParm::Pack(inner) => Some(format!("{}...", head_comp(inner, ctx)?)),
    }
}

fn print_module(m: &Module) -> String {
    let mut s = String::new();
    if let Some(prev) = &m.prev {
        s += &print_module(prev);
        s.push(if m.partition { ':' } else { '.' });
    }
    s += &m.name;
    s
}

fn print_name(name: &Name, ctx0: &Ctx) -> Option<String> {
    let ctx = with_dep(ctx0)?;
    let ctx = &ctx;
    match name {
        Name::Simple(s) => Some(s.clone()),
        Name::Qual(scope, comp) => Some(format!(
            "{}::{}",
            print_name(scope, ctx)?,
            print_name(comp, ctx)?
        )),
        Name::Template(base, args, cons) => {
            let mut c2 = ctx.clone();
            c2.cur = Some(args.clone());
            let b = print_name(base, &c2)?;
            let mut a = render_args(args, ctx)?;
            if let Some(cons_e) = cons {
                a += &format!(" requires {}", print_expr(cons_e, ctx)?);
            }
            let mut out = b;
            if out.ends_with('<') {
                out.push(' ');
            }
            out.push('<');
            out += &a;
            if out.ends_with('>') {
                out.push(' ');
            }
            out.push('>');
            Some(out)
        }
        Name::Local(func, entity, defarg) => {
            let f = print_encoding(func, ctx, true)?;
            let e = print_name(entity, ctx)?;
            match defarg {
                Some(n) => Some(format!("{f}::{{default arg#{}}}::{e}", n + 1)),
                None => Some(format!("{f}::{e}")),
            }
        }
        Name::Lambda(head, params, num) => {
            let mut s = "{lambda".to_string();
            if let Some(h) = head {
                let mut parts = Vec::new();
                for (i, p) in h.iter().enumerate() {
                    parts.push(format!("{} ${}{}", head_comp(p, ctx)?, head_kind(p), i));
                }
                s += &format!("<{}>", parts.join(", "));
            }
            let mut cl = ctx.clone();
            cl.lam = true;
            cl.lam_head = head
                .as_ref()
                .map(|h| h.iter().map(|p| head_kind(p).to_string()).collect());
            s.push('(');
            s += &print_params(params, &cl)?;
            s += &format!(")#{}", num + 1);
            s.push('}');
            Some(s)
        }
        Name::UnnamedType(n) => Some(format!("{{unnamed type#{}}}", n + 1)),
        Name::UnnamedEnum(underlying, nm) => Some(format!(
            "{{enum:{}{{{}}}}}",
            print_ty(underlying, &mut Vec::new(), ctx)?,
            nm
        )),
        Name::StructBind(v) => Some(format!("[{}]", v.join(", "))),
        Name::Ctor(s) => Some(s.clone()),
        Name::Dtor(s) => Some(format!("~{s}")),
        Name::Conversion(ty) => {
            let mut c2 = ctx.clone();
            if let Some(cur) = ctx.cur.clone() {
                c2.tpl.push(cur);
            }
            Some(format!("operator {}", print_ty(ty, &mut Vec::new(), &c2)?))
        }
        Name::Oper(s) => Some(s.clone()),
        Name::Tagged(inner, tags) => {
            let mut s = print_name(inner, ctx)?;
            for t in tags {
                s += &format!("[abi:{t}]");
            }
            Some(s)
        }
        Name::Friend(inner) => Some(format!("{}[friend]", print_name(inner, ctx)?)),
        Name::TParam(i) => print_ty(&Ty::TParam(*i), &mut Vec::new(), ctx),
        Name::TypeScope(ty) => print_ty(ty, &mut Vec::new(), ctx),
        Name::ModuleEnt(ent, module) => Some(format!(
            "{}@{}",
            print_name(ent, ctx)?,
            print_module(module)
        )),
        Name::ModuleOnly(m) => Some(print_module(m)),
    }
}

fn fnq_string(quals: &[FnQ], ctx: &Ctx) -> Option<String> {
    let mut s = String::new();
    let mut ref_suf = String::new();
    for q in quals.iter().rev() {
        match q {
            FnQ::Cv(t) => s += &format!(" {t}"),
            FnQ::Trans => s += " transaction_safe",
            FnQ::Noexcept(e) => {
                s += " noexcept";
                if let Some(ex) = e {
                    s += &format!("({})", print_expr(ex, ctx)?);
                }
            }
            FnQ::Throw(ps) => {
                s += &format!(" throw({})", print_params(ps, ctx)?);
            }
            FnQ::Ref(r) => ref_suf = if *r { " &&".into() } else { " &".into() },
        }
    }
    s += &ref_suf;
    Some(s)
}

fn print_encoding(enc: &Encoding, ctx: &Ctx, elide_ret: bool) -> Option<String> {
    match enc {
        Encoding::Data { name } => {
            let mut s = print_name(&name.name, ctx)?;
            s += &fnq_string(&name.quals, ctx)?;
            Some(s)
        }
        Encoding::Func {
            name,
            ret,
            params,
            cons,
        } => {
            let name_str = print_name(&name.name, ctx)?;
            let mut c2 = ctx.clone();
            if let Some(t) = &name.tmpl {
                c2.tpl.push(t.clone());
            }
            let mut s = String::new();
            if let Some(r) = ret {
                if !elide_ret {
                    s += &print_ty(r, &mut Vec::new(), &c2)?;
                    s.push(' ');
                }
            }
            s += &name_str;
            s.push('(');
            if name.xobj {
                s += "this ";
            }
            s += &print_params(params, &c2)?;
            s.push(')');
            s += &fnq_string(&name.quals, &c2)?;
            if let Some(ce) = cons {
                s += &format!(" requires {}", print_expr(ce, &c2)?);
            }
            Some(s)
        }
        Encoding::Special(sp) => print_special(sp, ctx),
    }
}

fn print_special(sp: &Special, ctx: &Ctx) -> Option<String> {
    match sp {
        Special::Text(prefix, ty) => {
            Some(format!("{}{}", prefix, print_ty(ty, &mut Vec::new(), ctx)?))
        }
        Special::Thunk(prefix, enc) => {
            Some(format!("{}{}", prefix, print_encoding(enc, ctx, false)?))
        }
        Special::Guard(n) => Some(format!("guard variable for {}", print_name(n, ctx)?)),
        Special::RefTemp(n, num) => Some(format!(
            "reference temporary #{num} for {}",
            print_name(n, ctx)?
        )),
        Special::CtorVTable(base, derived) => Some(format!(
            "construction vtable for {}-in-{}",
            print_ty(base, &mut Vec::new(), ctx)?,
            print_ty(derived, &mut Vec::new(), ctx)?
        )),
        Special::HiddenAlias(enc) => Some(format!(
            "hidden alias for {}",
            print_encoding(enc, ctx, false)?
        )),
        Special::Clone(enc, kind) => Some(format!("{}{}", kind, print_encoding(enc, ctx, false)?)),
        Special::TlsInit(n) => Some(format!("TLS init function for {}", print_name(n, ctx)?)),
        Special::TlsWrap(n) => Some(format!("TLS wrapper function for {}", print_name(n, ctx)?)),
        Special::TParmObj(a) => Some(format!(
            "template parameter object for {}",
            render_arg(a, ctx)?
        )),
        Special::ModuleInit(m) => Some(format!("initializer for module {}", print_module(m))),
    }
}

fn is_simple_expr(e: &Expr) -> bool {
    match e {
        Expr::Name(Name::Simple(_)) | Expr::Name(Name::Qual(..)) => true,
        Expr::Mangled(enc) => matches!(
            &**enc,
            Encoding::Data { name } if matches!(name.name, Name::Simple(_) | Name::Qual(..))
        ),
        Expr::FuncParam(_) => true,
        Expr::InitList { .. } => true,
        _ => false,
    }
}

fn print_subexpr(e: &Expr, ctx: &Ctx) -> Option<String> {
    let s = print_expr(e, ctx)?;
    if is_simple_expr(e) {
        Some(s)
    } else {
        Some(format!("({s})"))
    }
}

fn pack_len_args(args: &[Arg]) -> usize {
    let mut n = 0;
    for a in args {
        match a {
            Arg::Pack(l) => n += pack_len_args(l),
            _ => n += 1,
        }
    }
    n
}

fn print_expr(e0: &Expr, ctx0: &Ctx) -> Option<String> {
    let ctx = with_dep(ctx0)?;
    let ctx = &ctx;
    match e0 {
        Expr::Name(n) => print_name(n, ctx),
        Expr::Mangled(enc) => print_encoding(enc, ctx, false),
        Expr::LitText(s) => Some(s.to_string()),
        Expr::Literal(ty, text, neg) => {
            if let Ty::Builtin(nm, kind) = &**ty {
                match kind {
                    4 => {
                        return Some(format!("{}{text}", if *neg { "-" } else { "" }));
                    }
                    5 => {
                        return Some(format!("{}{text}u", if *neg { "-" } else { "" }));
                    }
                    6 => {
                        return Some(format!("{}{text}l", if *neg { "-" } else { "" }));
                    }
                    7 => {
                        return Some(format!("{}{text}ul", if *neg { "-" } else { "" }));
                    }
                    8 => {
                        return Some(format!("{}{text}ll", if *neg { "-" } else { "" }));
                    }
                    9 => {
                        return Some(format!("{}{text}ull", if *neg { "-" } else { "" }));
                    }
                    1 if !neg && text == "0" => return Some("false".into()),
                    1 if !neg && text == "1" => return Some("true".into()),
                    2 => {
                        return Some(format!("({nm}){}[{text}]", if *neg { "-" } else { "" }));
                    }
                    _ => {}
                }
            }
            Some(format!(
                "({}){}{text}",
                print_ty(ty, &mut Vec::new(), ctx)?,
                if *neg { "-" } else { "" }
            ))
        }
        Expr::TParam(i) => print_tparam_string(*i, ctx),
        Expr::FuncParam(n) => {
            if *n == 0 {
                Some("this".into())
            } else {
                Some(format!("{{parm#{n}}}"))
            }
        }
        Expr::Nullary(_code, text) => Some(text.clone()),
        Expr::Unary {
            code,
            text,
            operand,
            suffix,
        } => {
            if *suffix {
                return Some(format!("{}{text}", print_subexpr(operand, ctx)?));
            }
            match *code {
                "ad" => {
                    if let Expr::Mangled(enc) = &**operand {
                        match &**enc {
                            Encoding::Func { name, .. } if matches!(name.name, Name::Qual(..)) => {
                                return Some(format!("&{}", print_name(&name.name, ctx)?));
                            }
                            Encoding::Data { name } => {
                                let nm = print_name(&name.name, ctx)?;
                                if matches!(name.name, Name::Simple(_) | Name::Qual(..)) {
                                    return Some(format!("&{nm}"));
                                }
                                return Some(format!("&({nm})"));
                            }
                            _ => {}
                        }
                    }
                    Some(format!("{}{}", text, print_subexpr(operand, ctx)?))
                }
                "gs" => Some(format!("::{}", print_expr(operand, ctx)?)),
                "nx" => Some(format!("{text}({})", print_expr(operand, ctx)?)),
                "sZ" => {
                    let len = match find_pack_expr(operand, ctx) {
                        Some(l) => l.len(),
                        None => 0,
                    };
                    Some(len.to_string())
                }
                _ => Some(format!("{}{}", text, print_subexpr(operand, ctx)?)),
            }
        }
        Expr::Cast { ty, operand } => Some(format!(
            "({}){}",
            print_ty(ty, &mut Vec::new(), ctx)?,
            print_subexpr(operand, ctx)?
        )),
        Expr::SizeofTy(ty) => Some(format!("sizeof ({})", print_ty(ty, &mut Vec::new(), ctx)?)),
        Expr::Binary {
            code,
            text,
            left,
            right,
        } => {
            if *code == "ix" {
                return Some(format!(
                    "{}[{}]",
                    print_subexpr(left, ctx)?,
                    print_expr(right, ctx)?
                ));
            }
            let mut s = String::new();
            if *code == "gt" {
                s.push('(');
            }
            s += &print_subexpr(left, ctx)?;
            s += text;
            s += &print_subexpr(right, ctx)?;
            if *code == "gt" {
                s.push(')');
            }
            Some(s)
        }
        Expr::Call { func, args } => {
            let fstr = match &**func {
                Expr::Mangled(enc) => match &**enc {
                    Encoding::Func { name, .. } => {
                        let nm = &name.name;
                        let base = print_name(nm, ctx)?;
                        if matches!(nm, Name::Simple(_) | Name::Qual(..)) {
                            base
                        } else {
                            format!("({base})")
                        }
                    }
                    Encoding::Data { name } => print_name(&name.name, ctx)?,
                    other => print_encoding(other, ctx, false)?,
                },
                other => print_subexpr(other, ctx)?,
            };
            let mut parts = Vec::new();
            for a in args {
                parts.push(print_expr(a, ctx)?);
            }
            Some(format!("{fstr}({})", parts.join(", ")))
        }
        Expr::Trinary { a, b, c, .. } => Some(format!(
            "{}?{} : {}",
            print_subexpr(a, ctx)?,
            print_subexpr(b, ctx)?,
            print_subexpr(c, ctx)?
        )),
        Expr::NewExpr { prefix, ty, init } => {
            let mut s = "new ".to_string();
            if !prefix.is_empty() {
                s += &print_subexpr(&Expr::ExprList(prefix.clone()), ctx)?;
                s.push(' ');
            }
            s += &print_ty(ty, &mut Vec::new(), ctx)?;
            if let Some(i) = init {
                s += &print_subexpr(i, ctx)?;
            }
            Some(s)
        }
        Expr::NewCast { text, ty, expr } => Some(format!(
            "{text}<{}>({})",
            print_ty(ty, &mut Vec::new(), ctx)?,
            print_expr(expr, ctx)?
        )),
        Expr::Fold { dir, text, e1, e2 } => match dir {
            b'l' => Some(format!("(...{text}{})", print_subexpr(e1, ctx)?)),
            b'r' => Some(format!("({}{text}...)", print_subexpr(e1, ctx)?)),
            _ => Some(format!(
                "({}{text}...{text}{})",
                print_subexpr(e1, ctx)?,
                print_subexpr(e2.as_ref()?, ctx)?
            )),
        },
        Expr::PackExpE(inner) => {
            if !ctx.lam {
                if let Some(pack) = find_pack_expr(inner, ctx) {
                    let mut parts = Vec::new();
                    for i in 0..pack.len() {
                        let mut c2 = ctx.clone();
                        c2.pack = Some(i);
                        parts.push(print_expr(inner, &c2)?);
                    }
                    return Some(parts.join(", "));
                }
            }
            Some(format!("{}...", print_subexpr(inner, ctx)?))
        }
        Expr::InitList { ty, list } => {
            let mut s = String::new();
            if let Some(t) = ty {
                s += &print_ty(t, &mut Vec::new(), ctx)?;
            }
            s.push('{');
            let mut parts = Vec::new();
            for e in list {
                parts.push(print_expr(e, ctx)?);
            }
            s += &parts.join(", ");
            s.push('}');
            Some(s)
        }
        Expr::Vendor { name, args } => Some(format!("{name}({})", render_args(args, ctx)?)),
        Expr::ExprList(list) => {
            let mut parts = Vec::new();
            for e in list {
                parts.push(print_expr(e, ctx)?);
            }
            Some(parts.join(", "))
        }
        Expr::SizeofPackT(args) => Some(pack_len_args(args).to_string()),
        Expr::Designated { kind, a, b, value } => {
            let mut s = match kind {
                b'i' => format!(".{}", print_expr(a, ctx)?),
                b'x' => format!("[{}]", print_expr(a, ctx)?),
                b'X' => format!(
                    "[{} ... {}]",
                    print_expr(a, ctx)?,
                    print_expr(b.as_ref()?, ctx)?
                ),
                _ => return None,
            };
            if matches!(&**value, Expr::Designated { .. }) {
                s += &print_expr(value, ctx)?;
            } else {
                s.push('=');
                s += &print_subexpr(value, ctx)?;
            }
            Some(s)
        }
    }
}

//! Library test: Go and Rust source headers (`symbols::goheader`,
//! `symbols::rustheader`) parsed fully then merged into a synthetic
//! database — types deduped into `local_types`, prototypes onto
//! same-named functions whose prototype is still empty/default
//! (non-empty ones untouched), constants/vars as `[GO]`/`[RUST]`
//! lines in `load_messages`.

mod common;
use common::write_temp_file as temp_file;

use decompilation_craft::model::{Database, Function};
use decompilation_craft::symbols::goheader::apply_go_header;
use decompilation_craft::symbols::rustheader::apply_rust_header;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

fn db_with_funcs(specs: &[(&str, &str)]) -> Database {
    let mut db = Database::new("gorust-headers", "x86_64");
    for (i, (name, prototype)) in specs.iter().enumerate() {
        let addr = 0x1000 + 0x10 * i as u64;
        db.functions.push(Function {
            addr,
            end: addr + 0x10,
            name: name.to_string(),
            instructions: Vec::new(),
            pseudo: Vec::new(),
            prototype: prototype.to_string(),
            debug_locals: Vec::new(),
            library: None,
        });
    }
    db
}

fn proto_of<'a>(db: &'a Database, name: &str) -> &'a str {
    &db.functions
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("function {name} missing"))
        .prototype
}

fn type_of<'a>(db: &'a Database, name: &str) -> &'a decompilation_craft::model::LocalType {
    db.local_types
        .iter()
        .find(|t| t.name == name)
        .unwrap_or_else(|| {
            panic!(
                "LocalType {name} missing: {:?}",
                db.local_types.iter().map(|t| &t.name).collect::<Vec<_>>()
            )
        })
}

fn field<'a>(t: &'a decompilation_craft::model::LocalType, name: &str) -> (String, String) {
    t.fields
        .iter()
        .find(|(_, n, _)| n == name)
        .map(|(ty, n, _)| (ty.clone(), n.clone()))
        .unwrap_or_else(|| panic!("field {name} missing in {:?}: {:?}", t.name, t.fields))
}

const GO_SRC: &str = r##"package main

type Duration int64

type Alias = Duration

type Vector struct {
	Dx, Dy float64
}

type Point struct {
	X, Y   int
	Label  string `json:"label"`
	secret bool
	*Vector
}

type Stringer interface {
	String() string
	Describe(prefix string) (string, error)
	Reader
}

type List[T any] struct {
	Head T
	Next *List[T]
}

const (
	Red = iota
	Green
	Blue
	Mask = 0xFF
)

const Pi = 3.14

var Count int
var Name = "x"

func Print(p *Point) string { return "" }

func (p *Point) String() string { return "" }

func (p Point) Move(dx, dy int) {}

func Map[T any, U any](in []T, f func(T) U) []U { return nil }

func NoBody(x int) int
"##;

#[test]
fn go_header_propagates() {
    let path = temp_file("go", "go", GO_SRC);
    let mut db = db_with_funcs(&[
        ("main.Print", ""),
        ("main.Point.String", ""),
        ("main.Move", ""),
        ("main.Map", ""),
        ("main.NoBody", "KEEP"),
    ]);
    let msgs = apply_go_header(&mut db, &path).expect("go header should parse");
    assert!(
        msgs.iter()
            .any(|m| m.contains("[GO] header") && m.contains("type(s)")),
        "summary missing: {msgs:?}"
    );

    // Types: package-qualified names, struct fields (grouped + embedded).
    let point = type_of(&db, "main.Point");
    assert_eq!(field(point, "X").0, "int");
    assert_eq!(field(point, "Y").0, "int");
    assert_eq!(field(point, "Label").0, "string");
    assert_eq!(field(point, "secret").0, "bool");
    let emb = field(point, "Vector");
    assert_eq!(emb.0, "*Vector");
    let vec = type_of(&db, "main.Vector");
    assert_eq!(field(vec, "Dx").0, "float64");
    assert_eq!(field(vec, "Dy").0, "float64");

    // Named type and alias: size-0 typedefs with the underlying note.
    let dur = type_of(&db, "main.Duration");
    assert_eq!(dur.size, 0);
    assert_eq!(dur.fields[0].0, "int64");
    let alias = type_of(&db, "main.Alias");
    assert_eq!(alias.fields[0].0, "= Duration");

    // Interface method set as fields.
    let stringer = type_of(&db, "main.Stringer");
    assert!(
        field(stringer, "String").0.contains("String() string"),
        "Stringer fields: {:?}",
        stringer.fields
    );
    assert!(
        field(stringer, "Describe")
            .0
            .contains("Describe(prefix string) (string, error)"),
        "Stringer fields: {:?}",
        stringer.fields
    );
    assert_eq!(field(stringer, "Reader").0, "Reader");

    // Generics suffix kept verbatim-ish.
    let list = type_of(&db, "main.List[T any]");
    assert_eq!(field(list, "Head").0, "T");
    assert_eq!(field(list, "Next").0, "*List[T]");

    // Prototypes: matched by name, non-empty prototype untouched.
    assert_eq!(proto_of(&db, "main.Print"), "func Print(p *Point) string");
    assert_eq!(
        proto_of(&db, "main.Point.String"),
        "func (Point).String() string"
    );
    assert_eq!(proto_of(&db, "main.Move"), "func (Point).Move(dx, dy int)");
    assert_eq!(
        proto_of(&db, "main.Map"),
        "func Map[T any, U any](in []T, f func(T) U) []U"
    );
    assert_eq!(proto_of(&db, "main.NoBody"), "KEEP");

    // Constants (iota inheritance) and vars in load_messages.
    for needle in [
        "[GO] const main.Red=iota",
        "[GO] const main.Green=iota",
        "[GO] const main.Blue=iota",
        "[GO] const main.Mask=0xFF",
        "[GO] const main.Pi=3.14",
        "[GO] var main.Count int",
        "[GO] var main.Name = \"x\"",
    ] {
        assert!(
            db.load_messages.iter().any(|m| m == needle),
            "load_messages missing {needle:?}: {:?}",
            db.load_messages
        );
    }

    // Idempotent: a second apply adds no types and no duplicate
    // lines (only the summary, with fresh added/matched counts, is new).
    let types_before = db.local_types.len();
    apply_go_header(&mut db, &path).expect("second go apply");
    assert_eq!(db.local_types.len(), types_before);
    let uniq: std::collections::HashSet<&String> = db.load_messages.iter().collect();
    assert_eq!(uniq.len(), db.load_messages.len());

    // Unreadable file: error, database untouched.
    let mut db2 = db_with_funcs(&[("main.Print", "")]);
    assert!(apply_go_header(&mut db2, &path.with_extension("nope")).is_err());
    assert_eq!(proto_of(&db2, "main.Print"), "");
    assert!(db2.load_messages.is_empty());
}

const RUST_SRC: &str = r##"#[derive(Debug)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

pub struct Unit;

pub struct Pair<T>(pub T, pub T);

pub enum Shape {
    Circle(f64),
    Rect { w: u32, h: u32 },
    Unit = 7,
    Empty,
}

pub type Meters = f64;

pub trait Describe {
    fn describe(&self) -> String;
    fn label(&self, prefix: &str) -> String { String::new() }
}

pub struct Vec2<T> {
    pub items: Vec<T>,
}

impl<T> Vec2<T> {
    pub fn push(&mut self, v: T) {}
    pub fn len(&self) -> usize { 0 }
}

impl Point {
    pub fn new(x: i32, y: i32) -> Self { Point { x, y } }
}

pub const MAX: usize = 100;
pub static mut COUNT: i32 = 0;

pub fn free_fn(a: i32, b: &str) -> bool { true }

macro_rules! mk {
    () => {};
}
"##;

#[test]
fn rust_header_propagates() {
    let path = temp_file("rust", "rs", RUST_SRC);
    let mut db = db_with_funcs(&[
        ("Vec2::push", ""),
        ("Vec2::len", "KEEP"),
        ("Point::new", ""),
        ("free_fn", ""),
    ]);
    let msgs = apply_rust_header(&mut db, &path).expect("rust header should parse");
    assert!(
        msgs.iter()
            .any(|m| m.contains("[RUST] header") && m.contains("type(s)")),
        "summary missing: {msgs:?}"
    );

    // Structs: named, unit, tuple (f0/f1), generic suffix.
    let point = type_of(&db, "Point");
    assert_eq!(field(point, "x").0, "i32");
    assert_eq!(field(point, "y").0, "i32");
    assert!(type_of(&db, "Unit").fields.is_empty());
    let pair = type_of(&db, "Pair<T>");
    assert_eq!(field(pair, "f0").0, "T");
    assert_eq!(field(pair, "f1").0, "T");
    assert_eq!(field(type_of(&db, "Vec2<T>"), "items").0, "Vec<T>");

    // Enum: payloads joined, discriminant in the field name.
    let shape = type_of(&db, "Shape");
    assert_eq!(field(shape, "Circle").0, "f64");
    let rect = field(shape, "Rect").0;
    assert!(
        rect.contains("w: u32") && rect.contains("h: u32"),
        "Rect payload: {rect}"
    );
    assert_eq!(field(shape, "Unit=7").0, "");
    assert_eq!(field(shape, "Empty").0, "");

    // Alias typedef note.
    let meters = type_of(&db, "Meters");
    assert_eq!(meters.fields[0].0, "= f64");

    // Trait methods as fields.
    let describe = type_of(&db, "Describe");
    assert_eq!(
        field(describe, "describe").0,
        "fn describe(&self) -> String"
    );
    assert!(
        field(describe, "label").0.contains("prefix: &str"),
        "Describe fields: {:?}",
        describe.fields
    );

    // Prototypes: impl methods and free fn; KEEP untouched.
    assert_eq!(
        proto_of(&db, "Vec2::push"),
        "Vec2<T>::push(&mut self, v: T)"
    );
    assert_eq!(proto_of(&db, "Vec2::len"), "KEEP");
    assert_eq!(
        proto_of(&db, "Point::new"),
        "Point::new(x: i32, y: i32) -> Self"
    );
    assert_eq!(
        proto_of(&db, "free_fn"),
        "fn free_fn(a: i32, b: &str) -> bool"
    );

    // Const/static lines.
    for needle in [
        "[RUST] const MAX: usize = 100",
        "[RUST] static mut COUNT: i32 = 0",
    ] {
        assert!(
            db.load_messages.iter().any(|m| m == needle),
            "load_messages missing {needle:?}: {:?}",
            db.load_messages
        );
    }

    // Idempotent second apply (summary counts differ; lines deduped).
    let types_before = db.local_types.len();
    apply_rust_header(&mut db, &path).expect("second rust apply");
    assert_eq!(db.local_types.len(), types_before);
    let uniq: std::collections::HashSet<&String> = db.load_messages.iter().collect();
    assert_eq!(uniq.len(), db.load_messages.len());

    // Unreadable file: error, database untouched.
    let mut db2 = db_with_funcs(&[("free_fn", "")]);
    assert!(apply_rust_header(&mut db2, &path.with_extension("nope")).is_err());
    assert_eq!(proto_of(&db2, "free_fn"), "");
    assert!(db2.load_messages.is_empty());
}

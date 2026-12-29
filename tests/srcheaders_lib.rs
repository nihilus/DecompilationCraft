//! Tests for the source-header parsers (`csheader`, `pascalheader`,
//! `adaheader`): each language's fixture is written to a temp file,
//! applied to a synthetic database with stub-named functions, and
//! the merged local types, prototypes and constants are asserted.

use decompilation_craft::model::{Database, Function};
use decompilation_craft::symbols::adaheader::apply_ada_header;
use decompilation_craft::symbols::csheader::apply_cs_header;
use decompilation_craft::symbols::pascalheader::apply_pascal_header;
use std::path::PathBuf;

fn stub_db(names: &[&str]) -> Database {
    let mut db = Database::new("srchead-test", "x86-64");
    for (i, name) in names.iter().enumerate() {
        let addr = 0x401000 + 0x10 * i as u64;
        db.functions.push(Function {
            addr,
            end: addr + 0x10,
            name: name.to_string(),
            instructions: Vec::new(),
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        });
    }
    db
}

fn write_fixture(tag: &str, ext: &str, src: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("srchead_{}_{}.{}", tag, std::process::id(), ext));
    std::fs::write(&path, src).expect("write fixture");
    path
}

fn type_named<'a>(
    db: &'a Database,
    name: &str,
) -> Option<&'a decompilation_craft::model::LocalType> {
    db.local_types.iter().find(|t| t.name == name)
}

fn has_field(db: &Database, type_name: &str, ty: &str, field: &str) -> bool {
    type_named(db, type_name).map_or(false, |t| {
        t.fields.iter().any(|(ft, fn_, _)| ft == ty && fn_ == field)
    })
}

fn proto_of(db: &Database, name: &str) -> String {
    db.functions
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.prototype.clone())
        .unwrap_or_default()
}

#[test]
fn cs_header_merges_types_prototypes_constants() {
    let src = r#"
using System;
using System.Collections.Generic;

// A block-scoped namespace with several type kinds.
namespace Demo.Geometry
{
    public enum Color
    {
        Red = 1,
        Green,
        Blue = 4
    }

    public class Shape
    {
        public const int MaxVertices = 1024;
        private List<int> vertices;
        public double Area { get; set; }
        public virtual double Measure(int scale, ref double acc) => 0.0;
        public void Reset() { vertices.Clear(); }
    }

    public struct Point : IComparable<Point>
    {
        public int X;
        public int Y;
        public Point(int x, int y) { X = x; Y = y; }
        public int DistanceSquared(Point other, out int root) { root = 0; return 0; }
    }

    public record Size(int Width, int Height);
}
"#;
    let path = write_fixture("cs", "cs", src);
    let mut db = stub_db(&["Measure", "DistanceSquared", "Reset"]);
    let msgs = apply_cs_header(&mut db, &path).expect("apply cs header");

    assert!(
        has_field(&db, "Demo.Geometry.Point", "int", "X"),
        "Point.X: {msgs:?}"
    );
    assert!(has_field(&db, "Demo.Geometry.Point", "int", "Y"));
    assert!(has_field(
        &db,
        "Demo.Geometry.Shape",
        "List<int>",
        "vertices"
    ));
    assert!(has_field(&db, "Demo.Geometry.Shape", "double", "Area"));
    assert!(has_field(&db, "Demo.Geometry.Size", "int", "Width"));
    assert!(has_field(&db, "Demo.Geometry.Size", "int", "Height"));

    assert_eq!(
        proto_of(&db, "Measure"),
        "double Measure(int scale, ref double acc)"
    );
    assert_eq!(
        proto_of(&db, "DistanceSquared"),
        "int DistanceSquared(Point other, out int root)"
    );
    assert_eq!(proto_of(&db, "Reset"), "void Reset()");

    let joined = msgs.join("\n");
    assert!(joined.contains("Demo.Geometry.Color.Red=1"), "{joined}");
    assert!(joined.contains("Demo.Geometry.Color.Green=2"), "{joined}");
    assert!(joined.contains("Demo.Geometry.Color.Blue=4"), "{joined}");
    assert!(
        joined.contains("Demo.Geometry.Shape.MaxVertices=1024"),
        "{joined}"
    );
    assert!(joined.contains("IComparable<Point>"), "{joined}");
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("MaxVertices=1024"))
    );

    // File-scoped namespace.
    let src2 = "namespace Demo.FileScoped;\npublic class Widget { public string Name; }\n";
    let path2 = write_fixture("cs2", "cs", src2);
    apply_cs_header(&mut db, &path2).expect("apply cs file-scoped");
    assert!(has_field(&db, "Demo.FileScoped.Widget", "string", "Name"));

    // Unreadable file: error, and the database is untouched.
    let before_types = db.local_types.len();
    let missing = std::env::temp_dir().join("srchead_does_not_exist.cs");
    assert!(apply_cs_header(&mut db, &missing).is_err());
    assert_eq!(db.local_types.len(), before_types);
}

#[test]
fn pascal_header_merges_types_prototypes_constants() {
    let src = r#"
unit GeoMath;
interface
type
  TColor = (Red, Green, Blue);
  TRange = 1..10;
  TPoint = record
    X: Integer;
    Y, Z: Integer;
    procedure Move(Dx: Integer);
    function Norm(var Scale: Integer): Double;
  end;
  TShape = class(TObject)
  private
    FArea: Double;
  public
    property Area: Double read FArea;
    function Measure(const Scale: Integer; out Root: Integer): Double; virtual;
    procedure Reset; override;
  end;
const
  MaxVertices = 1024;
  TitleText = 'geo';
function Add(A, B: Integer): Integer;
procedure Normalize(var P: TPoint; const Label: string);
implementation
function Hidden: Integer;
begin
  Result := 1;
end;
end.
"#;
    let path = write_fixture("pas", "pas", src);
    let mut db = stub_db(&["Add", "Measure", "Normalize", "Hidden"]);
    let msgs = apply_pascal_header(&mut db, &path).expect("apply pascal header");

    assert!(has_field(&db, "TPoint", "Integer", "X"), "{msgs:?}");
    assert!(has_field(&db, "TPoint", "Integer", "Y"));
    assert!(has_field(&db, "TPoint", "Integer", "Z"));
    assert!(has_field(&db, "TShape", "Double", "FArea"));
    assert!(has_field(&db, "TShape", "Double", "Area"));
    assert!(type_named(&db, "TColor").is_some());
    assert!(type_named(&db, "TRange").is_some());

    assert_eq!(proto_of(&db, "Add"), "function Add(A, B: Integer): Integer");
    assert_eq!(
        proto_of(&db, "Measure"),
        "function Measure(const Scale: Integer; out Root: Integer): Double"
    );
    assert_eq!(
        proto_of(&db, "Normalize"),
        "procedure Normalize(var P: TPoint; const Label: string)"
    );
    // Implementation-section declarations are out of subset.
    assert_eq!(proto_of(&db, "Hidden"), "");

    let joined = msgs.join("\n");
    assert!(joined.contains("TRange = 1..10"), "{joined}");
    assert!(joined.contains("TShape = class(TObject)"), "{joined}");
    assert!(joined.contains("MaxVertices=1024"), "{joined}");
    assert!(joined.contains("TitleText='geo'"), "{joined}");
    assert!(joined.contains("TColor.Red=0"), "{joined}");
    assert!(joined.contains("TColor.Blue=2"), "{joined}");
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("MaxVertices=1024"))
    );
}

#[test]
fn ada_header_merges_types_prototypes_constants() {
    let src = r#"
with Ada.Text_IO;
package Demo_Geometry is
   Max_Vertices : constant := 1024;

   type Color is (Red, Green, Blue);
   type Meter_Range is range 0 .. 100;
   subtype Small_Range is Meter_Range range 1 .. 10;

   type Point is record
      X : Integer;
      Y : Integer := 0;
   end record;

   type Shape is abstract tagged private;

   function Measure (Scale : Integer; Acc : in out Double) return Double;
   procedure Reset (S : in out Shape);
   function Distance_Squared (A, B : Point) return Integer;

   package Inner is
      type Vector is record
         Dx : Integer;
         Dy : Integer;
      end record;
      function Length (V : Vector) return Integer;
   end Inner;
private
   type Shape is tagged record
      Area : Float;
   end record;
end Demo_Geometry;
"#;
    let path = write_fixture("ada", "ads", src);
    // GNAT-style stub for the nested function.
    let mut db = stub_db(&[
        "Measure",
        "Reset",
        "Distance_Squared",
        "demo_geometry__inner__length",
    ]);
    let msgs = apply_ada_header(&mut db, &path).expect("apply ada header");

    assert!(
        has_field(&db, "Demo_Geometry.Point", "Integer", "X"),
        "{msgs:?}"
    );
    assert!(has_field(&db, "Demo_Geometry.Point", "Integer", "Y"));
    assert!(has_field(
        &db,
        "Demo_Geometry.Inner.Vector",
        "Integer",
        "Dx"
    ));
    assert!(has_field(
        &db,
        "Demo_Geometry.Inner.Vector",
        "Integer",
        "Dy"
    ));
    assert!(type_named(&db, "Demo_Geometry.Shape").is_some());
    assert!(type_named(&db, "Demo_Geometry.Small_Range").is_some());
    assert!(type_named(&db, "Demo_Geometry.Meter_Range").is_some());

    assert_eq!(
        proto_of(&db, "Measure"),
        "function Measure(Scale: Integer; Acc: in out Double) return Double"
    );
    assert_eq!(proto_of(&db, "Reset"), "procedure Reset(S: in out Shape)");
    assert_eq!(
        proto_of(&db, "Distance_Squared"),
        "function Distance_Squared(A, B: Point) return Integer"
    );
    assert_eq!(
        proto_of(&db, "demo_geometry__inner__length"),
        "function Length(V: Vector) return Integer"
    );

    let joined = msgs.join("\n");
    assert!(joined.contains("Meter_Range = range 0..100"), "{joined}");
    assert!(
        joined.contains("Demo_Geometry.Max_Vertices=1024"),
        "{joined}"
    );
    assert!(joined.contains("Demo_Geometry.Color.Red=0"), "{joined}");
    assert!(joined.contains("Demo_Geometry.Color.Blue=2"), "{joined}");
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("Max_Vertices=1024"))
    );
}

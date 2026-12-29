//! Library-level tests for the default decompiler passes and type
//! inference, built against the public `decompilation_craft` API.

use decompilation_craft::decompilers::passes::run_default_passes;
use decompilation_craft::decompilers::types::infer_types;
use decompilation_craft::ir::{IrBlock, IrFunction, IrStmt, IrValue};

fn func(stmts: Vec<IrStmt>) -> IrFunction {
    IrFunction {
        name: "f".to_string(),
        addr: 0x1000,
        blocks: vec![IrBlock {
            name: "entry".to_string(),
            addr: None,
            stmts,
        }],
    }
}

#[test]
fn run_default_passes_folds_return_to_imm() {
    let mut ir = func(vec![
        IrStmt::Assign {
            dst: IrValue::reg("x"),
            src: IrValue::Imm(5),
        },
        IrStmt::Assign {
            dst: IrValue::reg("y"),
            src: IrValue::Expr("x + 3".to_string()),
        },
        IrStmt::Return(Some(IrValue::reg("y"))),
    ]);

    run_default_passes(&mut ir);

    // The pipeline also dead-eliminates the now-unused assigns, so find
    // the return statement instead of assuming it keeps its index.
    let returned = ir.blocks[0]
        .stmts
        .iter()
        .find_map(|stmt| match stmt {
            IrStmt::Return(Some(value)) => Some(value),
            _ => None,
        })
        .expect("function should retain a return statement");
    assert_eq!(*returned, IrValue::Imm(8));
}

#[test]
fn infer_types_marks_dereferenced_var_as_pointer() {
    let ir = func(vec![IrStmt::Assign {
        dst: IrValue::reg("val"),
        src: IrValue::Mem {
            base: Some(Box::new(IrValue::reg("p"))),
            offset: 0,
            size: 8,
        },
    }]);

    let types = infer_types(&ir);

    assert_eq!(types.get("p").map(String::as_str), Some("void*"));
    assert!(
        types.get("p").is_some_and(|ty| ty.ends_with('*')),
        "expected a pointer type for p, got {:?}",
        types.get("p")
    );
}

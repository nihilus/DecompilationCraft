// Stand-ins for library modules referenced by src/model.rs when the ISA
// tests include it via #[path] and compile without the crate root.
pub mod decompiler {
    pub mod options {
        pub fn indent_width() -> usize {
            4
        }
    }
}

pub mod disassembly {
    pub mod rtti {
        pub mod dispatch {
            #[derive(Clone, Debug, Default)]
            pub struct DispatchSite;
        }
    }
}

pub mod symbols {
    pub mod dwarf {
        #[derive(Clone, Debug, Default)]
        pub struct DwarfFrameInfo;
        #[derive(Clone, Debug, Default)]
        pub struct InlinedFunction;
    }
}

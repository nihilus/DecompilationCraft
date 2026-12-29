//! Built-in plugins shipped with the host. Each follows the Hex-Rays
//! plugin shape: `agree()` gates on the database, `decompile_hook`
//! rewrites lines, `run()` logs through the host.

use super::{HexRaysPlugin, HookOutcome, IdaPlugin, PluginContext};
use crate::model::PseudoLine;

const MAGIC_CONSTANTS: [&str; 6] = [
    "0x9E3779B9",
    "0xDEADBEEF",
    "0xCAFEBABE",
    "0x811C9DC5",
    "0x01000193",
    "0x5A5A5A5A",
];

/// Annotate lines containing recognisable magic constants.
pub struct MagicCommentPlugin;
impl IdaPlugin for MagicCommentPlugin {
    fn wanted_name(&self) -> &str {
        "magic-comments"
    }
    fn version(&self) -> &str {
        "1.0"
    }
    fn run(&mut self, log: &mut dyn FnMut(String)) {
        log("[magic-comments] annotating known magic constants".to_string());
    }
}
impl HexRaysPlugin for MagicCommentPlugin {
    fn decompile_hook(&self, _func_name: &str, lines: &mut Vec<PseudoLine>) -> HookOutcome {
        let mut changed = false;
        for line in lines.iter_mut() {
            if line.text.contains("// magic") {
                continue;
            }
            for magic in MAGIC_CONSTANTS {
                if line.text.contains(magic) {
                    if line.text.contains("//") {
                        line.text.push_str(&format!(" /* magic {magic} */"));
                    } else {
                        line.text.push_str(&format!(" // magic {magic}"));
                    }
                    changed = true;
                    break;
                }
            }
        }
        if changed {
            HookOutcome::Modified
        } else {
            HookOutcome::Continue
        }
    }
}

/// Annotate lines that reference a string literal with its xref text.
pub struct StringXrefPlugin;
impl IdaPlugin for StringXrefPlugin {
    fn wanted_name(&self) -> &str {
        "string-xrefs"
    }
    fn version(&self) -> &str {
        "1.0"
    }
    fn run(&mut self, log: &mut dyn FnMut(String)) {
        log("[string-xrefs] annotating string references".to_string());
    }
}
impl HexRaysPlugin for StringXrefPlugin {
    fn agree(&self, ctx: &PluginContext) -> bool {
        ctx.functions > 0
    }
    fn decompile_hook(&self, _func_name: &str, lines: &mut Vec<PseudoLine>) -> HookOutcome {
        let mut changed = false;
        for line in lines.iter_mut() {
            if line.text.contains('"') && !line.text.contains("// str:") {
                if let Some(start) = line.text.find('"') {
                    if let Some(end) = line.text[start + 1..].find('"') {
                        let lit = &line.text[start..start + 1 + end + 1];
                        if line.text.contains("//") {
                            line.text.push_str(&format!(" /* str: {lit} */"));
                        } else {
                            line.text.push_str(&format!(" // str: {lit}"));
                        }
                        changed = true;
                    }
                }
            }
        }
        if changed {
            HookOutcome::Modified
        } else {
            HookOutcome::Continue
        }
    }
}

/// Prints a banner through the host log when run from the Plugins menu.
pub struct BannerPlugin;
impl IdaPlugin for BannerPlugin {
    fn wanted_name(&self) -> &str {
        "banner"
    }
    fn version(&self) -> &str {
        "1.0"
    }
    fn flags(&self) -> u32 {
        1 // PLUGIN_MOD-ish: loads with the database
    }
    fn run(&mut self, log: &mut dyn FnMut(String)) {
        log("DecompilationCraft plugin host: builtins loaded (magic-comments, string-xrefs, banner)".to_string());
    }
}
impl HexRaysPlugin for BannerPlugin {}

pub fn builtin_plugins() -> Vec<Box<dyn HexRaysPlugin>> {
    vec![
        Box::new(MagicCommentPlugin),
        Box::new(StringXrefPlugin),
        Box::new(BannerPlugin),
    ]
}

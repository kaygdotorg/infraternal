//! Generate the Unicode letter and number ranges shared by the browser and native matcher.
// SPDX-License-Identifier: AGPL-3.0-only

use regex_syntax::hir::{Class, HirKind};
use std::{
    env,
    fs::File,
    io::{BufWriter, Write},
    path::PathBuf,
};

/// Resolve the general-category table at build time so the runtime need not ship a regex engine.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    let expression = regex_syntax::Parser::new().parse(r"[\p{L}\p{N}]")?;
    let HirKind::Class(Class::Unicode(class)) = expression.kind() else {
        return Err("search token pattern must produce one Unicode class".into());
    };
    let output = PathBuf::from(env::var_os("OUT_DIR").ok_or("Cargo did not set OUT_DIR")?);
    let mut out = BufWriter::new(File::create(output.join("word_ranges.rs"))?);
    writeln!(
        out,
        "/// Unicode letter and number ranges in ascending order."
    )?;
    writeln!(out, "const WORD_RANGES: &[(char, char)] = &[")?;
    for range in class.ranges() {
        writeln!(
            out,
            "    ('\\u{{{:x}}}', '\\u{{{:x}}}'),",
            u32::from(range.start()),
            u32::from(range.end()),
        )?;
    }
    writeln!(out, "];")?;
    out.flush()?;
    Ok(())
}

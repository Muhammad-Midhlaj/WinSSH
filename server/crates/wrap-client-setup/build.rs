//! Embeds every file of client/WrapClient in the executable (`FILES`, relative paths) together
//! with the module's version (`MODULE_VERSION`, from WrapClient.psd1), and asks the linker for a
//! manifest that requires elevation, so a double-click brings up the UAC prompt.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut entries: Vec<_> = fs::read_dir(dir)
        .expect("read module directory")
        .map(|e| e.expect("directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect(&path, out);
        } else {
            println!("cargo:rerun-if-changed={}", path.display());
            out.push(path);
        }
    }
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let module = manifest_dir
        .join("../../../client/WrapClient")
        .canonicalize()
        .expect("client/WrapClient");
    let mut files = Vec::new();
    collect(&module, &mut files);

    let psd1 = fs::read_to_string(module.join("WrapClient.psd1")).expect("WrapClient.psd1");
    let version = psd1
        .lines()
        .find_map(|l| {
            let l = l.trim();
            l.strip_prefix("ModuleVersion")
                .and_then(|r| r.split('\'').nth(1))
                .map(str::to_owned)
        })
        .expect("ModuleVersion in WrapClient.psd1");

    let mut src = format!(
        "pub const MODULE_VERSION: &str = {version:?};\npub const FILES: &[(&str, &[u8])] = &[\n"
    );
    for f in &files {
        let rel = f
            .strip_prefix(&module)
            .unwrap()
            .to_string_lossy()
            .replace('/', "\\");
        writeln!(
            src,
            "    ({rel:?}, include_bytes!({:?})),",
            f.to_string_lossy()
        )
        .unwrap();
    }
    src.push_str("];\n");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("files.rs");
    fs::write(out, src).unwrap();

    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bins=/MANIFESTUAC:level='requireAdministrator' uiAccess='false'"
        );
    }
}

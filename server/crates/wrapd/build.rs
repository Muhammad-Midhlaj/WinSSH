//! Compiles the `WRAP/Operational` instrumentation manifest (`wrap.man`, PROTOCOL.md 16.12) into
//! `wrapd.exe`: `mc.exe -um` turns it into a message table (`MSG00001.bin`) and the event
//! metadata (`wrapTEMP.BIN`), this script writes both into a `.res` file as the `RT_MESSAGETABLE`
//! and `WEVT_TEMPLATE` resources `mc.exe`'s `wrap.rc` names, and the linker embeds it in the
//! `wrapd` binary. Without these resources `wevtutil im /rf:wrapd.exe` registers a publisher
//! whose events cannot be rendered, so an MSVC build fails here rather than ship an inert mirror.
//!
//! `mc.exe` comes from the Windows SDK (part of the VS Build Tools C++ workload): `WRAP_SDK_BIN`
//! if set, else `WindowsSdkVerBinPath` (a developer prompt), else the newest
//! `%ProgramFiles(x86)%\Windows Kits\10\bin\<version>\<arch>` holding it. The SDK 10.0.26100
//! `mc.exe` and `rc.exe` crash on Server Core ltsc2022 (the build container), so `rc.exe` is not
//! used at all, and when `mc.exe` is missing or fails the build uses the checked-in `eventlog/`
//! output of `scripts/gen-eventlog-resources.ps1` instead — only if its recorded SHA-256 matches
//! this `wrap.man`. Non-MSVC Windows targets (the MinGW cross-check) skip the step with a warning.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The files of `mc.exe -um` output the resources are built from.
const MC_OUTPUT: [&str; 2] = ["wrapTEMP.BIN", "MSG00001.bin"];

/// `LANGUAGE 0x9,0x1` of `mc.exe`'s `wrap.rc`: `MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US)`.
const LANG_EN_US: u16 = 0x0409;

/// `RT_MESSAGETABLE`.
const RT_MESSAGETABLE: u16 = 11;

fn main() {
    println!("cargo:rerun-if-changed=wrap.man");
    println!("cargo:rerun-if-changed=eventlog");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=WRAP_SDK_BIN");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        println!("cargo:warning=non-MSVC target: wrap.man is not embedded; Event Log mirroring will not render (16.12)");
        return;
    }
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let manifest =
        Path::new(&env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR")).join("wrap.man");

    let compiled = match sdk_bin() {
        Some(bin) => mc(&bin, &manifest, &out),
        None => Err("not found".to_owned()),
    };
    let src = match compiled {
        Ok(()) => out.clone(),
        Err(why) => {
            println!("cargo:warning=mc.exe {why}; using the checked-in eventlog/ output");
            checked_in(&manifest)
        }
    };
    let read = |f: &str| {
        std::fs::read(src.join(f)).unwrap_or_else(|e| panic!("read {}: {e}", src.join(f).display()))
    };
    let mut res = Vec::new();
    // A .res file starts with an empty entry (type 0, name 0) that marks the 32-bit format.
    resource(&mut res, ResId::Num(0), ResId::Num(0), 0, &[]);
    resource(
        &mut res,
        ResId::Num(RT_MESSAGETABLE),
        ResId::Num(1),
        LANG_EN_US,
        &read("MSG00001.bin"),
    );
    resource(
        &mut res,
        ResId::Name("WEVT_TEMPLATE"),
        ResId::Num(1),
        LANG_EN_US,
        &read("wrapTEMP.BIN"),
    );
    let res_path = out.join("wrap.res");
    std::fs::write(&res_path, res).expect("write wrap.res");
    println!("cargo:rustc-link-arg-bins={}", res_path.display());
}

/// A resource type or name: an ordinal or a string.
enum ResId<'a> {
    Num(u16),
    Name(&'a str),
}

impl ResId<'_> {
    fn encode(&self, buf: &mut Vec<u8>) {
        match self {
            ResId::Num(n) => {
                buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
                buf.extend_from_slice(&n.to_le_bytes());
            }
            ResId::Name(s) => {
                for u in s.encode_utf16().chain(std::iter::once(0)) {
                    buf.extend_from_slice(&u.to_le_bytes());
                }
            }
        }
    }
}

/// Appends one `RESOURCEHEADER` and its data, both DWORD-aligned, to a `.res` image.
fn resource(res: &mut Vec<u8>, ty: ResId<'_>, name: ResId<'_>, lang: u16, data: &[u8]) {
    let mut ids = Vec::new();
    ty.encode(&mut ids);
    name.encode(&mut ids);
    while !ids.len().is_multiple_of(4) {
        ids.push(0);
    }
    // DataSize, HeaderSize, TYPE, NAME, DataVersion, MemoryFlags, LanguageId, Version,
    // Characteristics.
    let header_size = 8 + ids.len() + 16;
    // MOVEABLE | PURE for real entries: the output is byte-identical to rc.exe's for wrap.rc.
    let flags: u16 = if data.is_empty() { 0 } else { 0x0030 };
    res.extend_from_slice(&u32::try_from(data.len()).expect("size").to_le_bytes());
    res.extend_from_slice(&u32::try_from(header_size).expect("size").to_le_bytes());
    res.extend_from_slice(&ids);
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&flags.to_le_bytes());
    res.extend_from_slice(&lang.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(data);
    while !res.len().is_multiple_of(4) {
        res.push(0);
    }
}

/// Runs `mc.exe -um` into `out`.
fn mc(bin: &Path, manifest: &Path, out: &Path) -> Result<(), String> {
    for f in MC_OUTPUT {
        let _ = std::fs::remove_file(out.join(f));
    }
    let o = Command::new(bin.join("mc.exe"))
        .arg("-um")
        .arg("-h")
        .arg(out)
        .arg("-r")
        .arg(out)
        .arg(manifest)
        .output()
        .map_err(|e| format!("could not run: {e}"))?;
    if !o.status.success() {
        return Err(format!("failed ({})", o.status));
    }
    match MC_OUTPUT.iter().find(|f| !out.join(f).is_file()) {
        Some(f) => Err(format!("wrote no {f}")),
        None => Ok(()),
    }
}

/// The checked-in `eventlog/` directory (written by `scripts/gen-eventlog-resources.ps1`), after
/// checking that it was generated from this `wrap.man`.
fn checked_in(manifest: &Path) -> PathBuf {
    use sha2::{Digest, Sha256};
    let dir = manifest.with_file_name("eventlog");
    let text: Vec<u8> = std::fs::read(manifest)
        .expect("read wrap.man")
        .into_iter()
        .filter(|b| *b != b'\r')
        .collect();
    let want: String = Sha256::digest(&text)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let have = std::fs::read_to_string(dir.join("wrap.man.sha256")).unwrap_or_default();
    if have.trim() != want {
        panic!(
            "eventlog/ was generated from a different wrap.man (sha256 {:?} != {want}); run \
             scripts/gen-eventlog-resources.ps1 where mc.exe works and commit the result",
            have.trim()
        );
    }
    dir
}

/// The SDK bin directory holding `mc.exe`.
fn sdk_bin() -> Option<PathBuf> {
    let has_mc = |d: &Path| d.join("mc.exe").is_file();
    for var in ["WRAP_SDK_BIN", "WindowsSdkVerBinPath"] {
        if let Some(v) = env::var_os(var) {
            let d = PathBuf::from(v);
            for cand in [d.join(host_arch()), d.clone()] {
                if has_mc(&cand) {
                    return Some(cand);
                }
            }
        }
    }
    let root = PathBuf::from(env::var_os("ProgramFiles(x86)")?)
        .join("Windows Kits")
        .join("10")
        .join("bin");
    let mut versions: Vec<(Vec<u32>, PathBuf)> = std::fs::read_dir(&root)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let v: Option<Vec<u32>> = name.split('.').map(|p| p.parse().ok()).collect();
            Some((v?, e.path().join(host_arch())))
        })
        .filter(|(_, d)| has_mc(d))
        .collect();
    versions.sort();
    versions.pop().map(|(_, d)| d)
}

/// The SDK tool directory for the build machine's architecture.
fn host_arch() -> &'static str {
    match env::var("PROCESSOR_ARCHITECTURE").as_deref() {
        Ok("ARM64") => "arm64",
        Ok("x86") => "x86",
        _ => "x64",
    }
}

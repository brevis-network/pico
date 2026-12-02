//! Writes `SOURCE_FINGERPRINT`, an FNV-1a hash of the Rust sources and manifests of every Pico
//! crate a runtime-loaded AOT library builds (0 when they are not beside this crate, as under
//! `cargo vendor`), and `RUSTC_VERSION`, the compiler's `rustc -vV`, which the
//! library and its host compare: generated code shares their layouts and behaviour, so a library
//! built from other sources or by another compiler is not the host's. FNV-1a because its value is
//! fixed by its definition, unlike std's hashers, which may change between releases.

use std::{
    fs,
    path::{Path, PathBuf},
};

/// The standard 64-bit FNV-1a offset basis, the hash's starting value.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// The standard 64-bit FNV-1a prime: each byte is XORed in, then the hash is multiplied by it.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Folds `bytes` into `hash`.
fn fnv(hash: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(hash, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(FNV_PRIME)
    })
}

/// Every `.rs` file under `dir`, recursively, in sorted order so the hash does not depend on the
/// directory listing's order. Other files (editor or OS droppings) are not sources.
fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Hashes the sources and records the compiler into `$OUT_DIR/fingerprint.rs`.
fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let mut hash = FNV_OFFSET_BASIS;
    // Every Pico crate a library compiles (the CUDA ones it never enables aside), with its manifest,
    // and the workspace manifest they inherit from.
    let workspace = manifest.join("../Cargo.toml");
    let roots = [
        ".",
        "../vm",
        "../aot-pure",
        "../mle-core",
        "../mle-cpu",
        "../verifier",
        "../derive",
    ];
    // Outside the workspace (`cargo vendor`, a registry) those sources are not here: 0, which no
    // library or host accepts.
    let available = workspace.is_file()
        && roots
            .iter()
            .all(|root| manifest.join(root).join("src").is_dir());
    if available {
        let mut found = vec![workspace];
        for root in roots {
            let dir = manifest.join(root);
            found.push(dir.join("Cargo.toml"));
            files(&dir.join("src"), &mut found);
            println!("cargo:rerun-if-changed={}", dir.join("src").display());
        }
        for path in found {
            println!("cargo:rerun-if-changed={}", path.display());
            let name = path.strip_prefix(&manifest).expect("under the manifest");
            hash = fnv(hash, name.to_string_lossy().as_bytes());
            hash = fnv(hash, &fs::read(&path).expect("a source file"));
        }
    } else {
        println!("cargo:rerun-if-changed=build.rs");
        hash = 0;
    }
    // The compiler building this crate, which a library and its host must share: two releases may
    // lay out the same enum differently.
    let rustc = std::env::var("RUSTC").expect("RUSTC");
    let version = std::process::Command::new(&rustc)
        .arg("-vV")
        .output()
        .expect("rustc -vV");
    let version = String::from_utf8(version.stdout).expect("rustc -vV is UTF-8");
    let out = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("fingerprint.rs");
    fs::write(
        out,
        format!(
            "pub const SOURCE_FINGERPRINT: u64 = {hash:#018x};\n\
             /// `rustc -vV` of the compiler that built this crate.\n\
             pub const RUSTC_VERSION: &str = {version:?};\n"
        ),
    )
    .expect("fingerprint.rs");
}

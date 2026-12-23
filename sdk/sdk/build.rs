//! Prepares the two G2 points of the KZG point evaluation (`src/zkvm_accelerators/kzg.rs`), `-G2`
//! and `[τ]G2`, for the Miller loop: their lines go to `$OUT_DIR/kzg_lines.rs` as Montgomery-form
//! limbs, which `bls12_381::G2LineCoeffs::from_raw_unchecked` turns into constants.

use std::{fmt::Write, path::PathBuf};

use bls12_381::{G2Affine, G2Prepared};

include!("src/zkvm_accelerators/kzg_setup.rs");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/zkvm_accelerators/kzg_setup.rs");

    let mut tau_g2 = [0u8; 96];
    for (i, byte) in tau_g2.iter_mut().enumerate() {
        let pair = std::str::from_utf8(&TAU_G2_HEX[2 * i..2 * i + 2]).unwrap();
        *byte = u8::from_str_radix(pair, 16).unwrap();
    }
    let tau_g2 = Option::<G2Affine>::from(G2Affine::from_compressed(&tau_g2))
        .expect("[τ]G2 is a point of G2");

    // The limbs are read only by the `static` initializers of `kzg.rs`, at compile time.
    let mut out =
        String::from("// Written by build.rs.\n#[allow(clippy::large_const_arrays)]\nmod raw {\n");
    for (name, point) in [("NEG_G2", -G2Affine::generator()), ("TAU_G2", tau_g2)] {
        let lines = G2Prepared::from(point)
            .to_raw_line_coeffs()
            .expect("neither point is the identity");
        writeln!(
            out,
            "    pub(super) const {name}_RAW: [[[u64; 6]; 6]; {}] = {lines:?};",
            lines.len()
        )
        .unwrap();
    }
    out.push_str("}\nuse raw::{NEG_G2_RAW, TAU_G2_RAW};\n");
    let path = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("kzg_lines.rs");
    std::fs::write(path, out).unwrap();
}

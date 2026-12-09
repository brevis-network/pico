mod bls;
mod bls12_381_final_exp;
mod bn254_final_exp;
mod bn254_g2_slopes;
mod ecrecover;
pub mod ed_decompress;
mod fp;
mod fp2;
mod glv;
#[cfg(test)]
mod tests;

use hashbrown::HashMap;

/// Answers a guest's write to a hook fd with the values it reads next. It sees only the request,
/// so the interpreter and the AOT runtime serve the same functions and cannot answer differently.
pub type Hook = fn(&[u8]) -> Vec<Vec<u8>>;

const SECP256K1_ECRECOVER: u32 = 5;
/// The file descriptor through which to access `ed_decompress`.
pub const FD_EDDECOMPRESS: u32 = 8;

/// The file descriptor through which to access `hook_fp_sqrt`.
pub const FD_FP_SQRT: u32 = 10;

/// The file descriptor through which to access `hook_fp_inverse`.
pub const FD_FP_INV: u32 = 11;

/// The file descriptor through which to access `hook_bls12_381_sqrt`.
pub const FD_BLS12_381_SQRT: u32 = 12;

/// The file descriptor through which to access `hook_bls12_381_inverse`.
pub const FD_BLS12_381_INVERSE: u32 = 13;

/// The file descriptor through which to access `hook_fp2_inverse`.
pub const FD_FP2_INV: u32 = 14;

/// The file descriptor through which to access `hook_fp2_sqrt`.
pub const FD_FP2_SQRT: u32 = 15;

/// The file descriptor through which to access `hook_secp256k1_glv`.
pub const FD_SECP256K1_GLV: u32 = 16;

/// The file descriptor through which to access `hook_bn254_final_exp`.
pub const FD_BN254_FINAL_EXP: u32 = 17;

/// The file descriptor through which to access `hook_bls12_381_final_exp`.
pub const FD_BLS12_381_FINAL_EXP: u32 = 18;

/// The file descriptor through which to access `hook_bn254_g2_slopes`.
pub const FD_BN254_G2_SLOPES: u32 = 19;

pub fn default_hook_map() -> HashMap<u32, Hook> {
    let hooks: [(u32, Hook); _] = [
        (SECP256K1_ECRECOVER, ecrecover::ecrecover),
        (FD_EDDECOMPRESS, ed_decompress::ed_decompress),
        (FD_FP_SQRT, fp::hook_fp_sqrt),
        (FD_FP_INV, fp::hook_fp_inverse),
        (FD_BLS12_381_SQRT, bls::hook_bls12_381_sqrt),
        (FD_BLS12_381_INVERSE, bls::hook_bls12_381_inverse),
        (FD_FP2_INV, fp2::hook_fp2_inverse),
        (FD_FP2_SQRT, fp2::hook_fp2_sqrt),
        (FD_SECP256K1_GLV, glv::hook_secp256k1_glv),
        (FD_BN254_FINAL_EXP, bn254_final_exp::hook_bn254_final_exp),
        (
            FD_BLS12_381_FINAL_EXP,
            bls12_381_final_exp::hook_bls12_381_final_exp,
        ),
        (FD_BN254_G2_SLOPES, bn254_g2_slopes::hook_bn254_g2_slopes),
    ];
    HashMap::from_iter(hooks)
}

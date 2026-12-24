use crate::syscall_verify_pico_proof;

/// Claims that the program `vk_digest` committed bytes whose SHA-256 is `pv_digest`. Nothing is
/// checked when this runs, and a false claim does not panic: the proof of the run checks it
/// (`pico_sdk::verify::verify_pico_proof`, `docs/deferred.md`).
pub fn verify_pico_proof(vk_digest: &[u32; 8], pv_digest: &[u8; 32]) {
    unsafe {
        syscall_verify_pico_proof(vk_digest, pv_digest);
    }
}

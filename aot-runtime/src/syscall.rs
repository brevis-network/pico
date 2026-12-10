//! Syscall Handling for AOT Emulation
//!
//! This module provides syscall execution support tailored to the AOT runtime.

use super::emulator::AotEmulatorCore;
use crate::precompiles::{self, PrecompileMemory};
use p3_koala_bear::KoalaBear;
use pico_vm::{
    chips::{
        chips::riscv_memory::event::MemoryRecord,
        gadgets::{
            curves::{
                edwards::ed25519::{Ed25519, Ed25519Parameters},
                weierstrass::{bls381::Bls12381, secp256k1::Secp256k1, secp256r1::Secp256r1},
            },
            field::{
                bls381::Bls381BaseField, bn254::Bn254BaseField, field_op::FieldOperation,
                secp256k1::Secp256k1BaseField,
            },
        },
    },
    compiler::riscv::register::Register,
    emulator::riscv::{
        chunk_split::commit_tail_in_flight,
        riscv_emulator::{AbnormalTermination, EmulationError},
        syscalls::SyscallCode,
    },
    mle::ledger,
};

// ============================================================
// Precomputed Syscall Metadata Tables
// ============================================================

/// Precomputed extra cycles indexed by syscall_id (byte 0)
const SYSCALL_EXTRA_CYCLES: [u32; 256] = build_extra_cycles_table();

const fn build_extra_cycles_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    // These values come from byte 2 of the syscall encoding
    table[0x05] = 0x30; // SHA_EXTEND
    table[0x06] = 0x01; // SHA_COMPRESS

    table[0x07] = 0x01; // ED_ADD
    table[0x08] = 0x00; // ED_DECOMPRESS
    table[0x09] = 0x01; // KECCAK_PERMUTE
    table[0x0A] = 0x01; // SECP256K1_ADD
    table[0x0B] = 0x00; // SECP256K1_DOUBLE
    table[0x0C] = 0x00; // SECP256K1_DECOMPRESS
    table[0x0E] = 0x01; // BN254_ADD
    table[0x0F] = 0x00; // BN254_DOUBLE
    table[0x1D] = 0x01; // UINT256_MUL
    table[0x1E] = 0x01; // BLS12381_ADD
    table[0x1F] = 0x00; // BLS12381_DOUBLE
    table[0x1C] = 0x00; // BLS12381_DECOMPRESS
    table[0x20] = 0x01; // BLS12381_FP_ADD
    table[0x21] = 0x01; // BLS12381_FP_SUB
    table[0x22] = 0x01; // BLS12381_FP_MUL
    table[0x23] = 0x01; // BLS12381_FP2_ADD
    table[0x24] = 0x01; // BLS12381_FP2_SUB
    table[0x25] = 0x01; // BLS12381_FP2_MUL
    table[0x26] = 0x01; // BN254_FP_ADD
    table[0x27] = 0x01; // BN254_FP_SUB
    table[0x28] = 0x01; // BN254_FP_MUL
    table[0x29] = 0x01; // BN254_FP2_ADD
    table[0x2A] = 0x01; // BN254_FP2_SUB
    table[0x2B] = 0x01; // BN254_FP2_MUL
    table[0x2C] = 0x01; // SECP256K1_FP_ADD
    table[0x2D] = 0x01; // SECP256K1_FP_SUB
    table[0x2E] = 0x01; // SECP256K1_FP_MUL

    // POSEIDON2_PERMUTE is not dispatched -- see the note in the match below. Kept here so the
    // cycle cost stays recorded.
    table[0x2F] = 0x01; // POSEIDON2_PERMUTE
    table[0x30] = 0x01; // SECP256R1_ADD
    table[0x31] = 0x00; // SECP256R1_DOUBLE
    table[0x32] = 0x00; // SECP256R1_DECOMPRESS
    table[0x33] = 0x01; // BLS12381_G2_ADD
    table[0x34] = 0x00; // BLS12381_G2_DOUBLE
    table[0x35] = 0x00; // BLAKE2B_ROUNDS
    table
}

pub(crate) const fn max_syscall_extra_cycles() -> u32 {
    let mut idx = 0;
    let mut max = 0;
    while idx < 256 {
        let value = SYSCALL_EXTRA_CYCLES[idx];
        if value > max {
            max = value;
        }
        idx += 1;
    }
    max
}

struct SyscallGuard(*mut AotEmulatorCore);

impl SyscallGuard {
    #[inline(always)]
    fn new(emu: &mut AotEmulatorCore) -> Self {
        emu.enter_syscall();
        Self(emu)
    }
}

impl Drop for SyscallGuard {
    fn drop(&mut self) {
        // SAFETY: SyscallGuard is scoped to execute_syscall and never outlives the emulator.
        unsafe { (*self.0).exit_syscall() };
    }
}

// Note: SYSCALL_SHOULD_SEND table (byte 1 of syscall encoding) is not needed
// in AOT runtime. The should_send flag is used by the CPU table during proof
// generation to determine syscall interaction lookup, but AOT focuses on
// execution only. If needed for future trace/proof features, it can be added.

impl AotEmulatorCore {
    fn handle_write(&mut self, fd: u64, write_buf: u64) -> Result<(), String> {
        let fd = syscall_leaf_u32(fd, "write fd")?;
        let nbytes = usize::try_from(self.read_reg_snapshot(Register::X12 as usize))
            .map_err(|_| "write syscall byte count does not fit usize".to_string())?;
        // An empty write reads nothing, so its pointer may dangle, as an empty Rust slice's does.
        if nbytes > 0 && !self.syscall_access_allowed(write_buf, nbytes as u64, false) {
            return Ok(());
        }

        // Pre-allocate buffer with exact capacity
        let mut bytes = Vec::with_capacity(nbytes);

        let mut i = 0usize;
        while i < nbytes {
            let addr = write_buf
                .checked_add(i as u64)
                .ok_or_else(|| "write syscall address overflow".to_string())?;
            let word_addr = addr & !7;
            let word = self.read_mem_dword_snapshot(word_addr);
            bytes.push(Self::read_u8_from_word(word, addr));
            i += 1;
        }

        let slice = bytes.as_slice();

        if fd == 1 || fd == 2 {
            let s = core::str::from_utf8(slice)
                .map_err(|err| format!("write syscall emitted invalid UTF-8: {err}"))?;
            process_output(fd, self, s);
            return Ok(());
        }

        if fd == 3 {
            self.public_values_stream.extend_from_slice(slice);
            return Ok(());
        }

        if fd == 4 {
            // A hint is read next, ahead of any input the guest has not read yet; hints written
            // before one read come out newest first.
            self.input_stream
                .insert(self.input_stream_ptr, slice.to_vec());
            return Ok(());
        }

        let hook = self.hook_map.get(&fd).copied();
        if let Some(hook) = hook {
            let result = hook(slice);
            let ptr = self.input_stream_ptr;
            self.input_stream.splice(ptr..ptr, result);
        } else {
            // The interpreter (`vm/src/emulator/riscv/syscalls/write.rs`) warns and carries on,
            // and the two have to run a guest the same way. Guests do this: the zkCoprocessor
            // guest writes to fd 9, which nothing listens on.
            log::warn!("tried to write to unknown file descriptor {fd}");
        }
        Ok(())
    }

    #[inline(always)]
    fn handle_hint_len(&mut self, _syscall_id: u64) -> Result<u64, String> {
        if self.input_stream_ptr >= self.input_stream.len() {
            return Err(self.fail(EmulationError::InsufficientInput {
                stream_ptr: self.input_stream_ptr,
                stream_len: self.input_stream.len(),
            }));
        }
        Ok(self.input_stream[self.input_stream_ptr].len() as u64)
    }

    fn handle_hint_read(&mut self, _syscall_id: u64, ptr: u64, len: u64) -> Result<(), String> {
        let Ok(len) = usize::try_from(len) else {
            return Err(self.fail(EmulationError::InvalidHintRead(format!(
                "length {len} does not fit this host's usize"
            ))));
        };
        let stream_ptr = self.input_stream_ptr;
        if stream_ptr >= self.input_stream.len() {
            return Err(self.fail(EmulationError::InsufficientInput {
                stream_ptr,
                stream_len: self.input_stream.len(),
            }));
        }

        let supplied = self.input_stream[stream_ptr].len();
        if supplied != len {
            return Err(self.fail(EmulationError::InvalidHintRead(format!(
                "length mismatch: the guest asked for {len} byte(s), input element {stream_ptr} \
                 holds {supplied}"
            ))));
        }
        if !ptr.is_multiple_of(8) {
            return Err(self.fail(EmulationError::InvalidHintRead(format!(
                "address 0x{ptr:016x} is not aligned to 8 bytes"
            ))));
        }
        // The dwords the hint lands in are written like a store's, and an empty one writes
        // nothing, so its pointer may dangle, as an empty Rust vector's does.
        if supplied > 0 && !self.syscall_access_allowed(ptr, 8 * supplied.div_ceil(8) as u64, true)
        {
            return Ok(());
        }

        let chunk_count = supplied.div_ceil(8);

        for chunk_idx in 0..chunk_count {
            let word = {
                let vec = &self.input_stream[stream_ptr];
                let start = chunk_idx * 8;
                let end = core::cmp::min(start + 8, vec.len());
                let mut padded = [0u8; 8];
                let chunk = &vec[start..end];
                padded[..chunk.len()].copy_from_slice(chunk);
                u64::from_le_bytes(padded)
            };

            let Some(addr) = ptr.checked_add((chunk_idx as u64) * 8) else {
                return Err(self.fail(EmulationError::InvalidHintRead(format!(
                    "address overflow: ptr=0x{ptr:016x} chunk_idx={chunk_idx}"
                ))));
            };
            let existing = self.uninitialized_memory.get(addr).copied();
            // A replay of the run's last batch starts from the run's final uninitialized memory,
            // which already holds the words this read writes: a core writing records takes the
            // same word again, as the interpreter does in trace mode.
            if let Some(old) = existing.filter(|&v| v != 0 && !(self.is_emitting() && v == word)) {
                return Err(self.fail(EmulationError::InvalidHintRead(format!(
                    "address is initialized already (uninitialized_memory): addr=0x{addr:016x} \
                     ptr=0x{ptr:016x} chunk_idx={chunk_idx} len={len} stream_ptr={stream_ptr} \
                     old_uninit_dword=0x{old:016x} new_dword=0x{word:016x}"
                ))));
            }
            self.uninitialized_memory.insert(addr, word);

            self.capture_snapshot_for_hint(addr);
            let prev_record = self.memory.insert(
                addr,
                MemoryRecord {
                    value: word,
                    chunk: 0,
                    timestamp: 0,
                },
            );

            if prev_record.value != 0 || prev_record.chunk != 0 || prev_record.timestamp != 0 {
                let uninit = existing.map(|x| format!("0x{x:016x}"));
                return Err(self.fail(EmulationError::InvalidHintRead(format!(
                    "address is initialized already (memory): addr=0x{addr:016x} \
                     ptr=0x{ptr:016x} chunk_idx={chunk_idx} len={len} stream_ptr={stream_ptr} \
                     prev_record={prev_record:?} new_dword=0x{word:016x} \
                     existing_uninit_word={uninit:?}"
                ))));
            }
        }

        self.input_stream_ptr += 1;
        Ok(())
    }

    #[inline(always)]
    fn handle_commit(&mut self, word_idx: u64, word: u64) -> Result<(), String> {
        let idx = decode_u32_abi_index(
            word_idx,
            self.committed_value_digest.len(),
            "commit word_idx",
        )?;
        let word = digest_leaf_word_u32(word, "commit digest word")?;
        self.committed_value_digest[idx] = word;
        if let Some(record) = self.emitting_record_mut() {
            record.public_values.committed_value_digest[idx] = word;
        }
        self.chunk_split_state.commits += 1;
        self.note_digest_word();
        Ok(())
    }

    #[inline(always)]
    fn handle_commit_deferred(&mut self, word_idx: u64, word: u64) -> Result<(), String> {
        let idx = decode_u32_abi_index(
            word_idx,
            self.deferred_proofs_digest.len(),
            "deferred word_idx",
        )?;
        let word = digest_leaf_word_u32(word, "deferred digest word")?;
        self.deferred_proofs_digest[idx] = word;
        // Into the record too, as the interpreter's COMMIT_DEFERRED_PROOFS writes it: the pipeline
        // takes a chunk's deferred digest from its record.
        if let Some(record) = self.emitting_record_mut() {
            record.public_values.deferred_proofs_digest[idx] = word;
        }
        self.chunk_split_state.commits += 1;
        self.note_digest_word();
        Ok(())
    }

    /// A commit tail in flight holds the chunk cut until it lands (see `should_split`).
    #[inline(always)]
    fn note_digest_word(&mut self) {
        self.chunk_split_state.commit_in_flight =
            commit_tail_in_flight(self.chunk_split_state.commits);
    }

    /// Execute a syscall using the AOT syscall system.
    ///
    /// Returns (return_value, next_pc, extra_cycles, should_halt)
    pub fn execute_syscall(
        &mut self,
        syscall_id: u64,
        arg1: u64,
        arg2: u64,
    ) -> Result<(u64, u64, u32, bool), String> {
        let returned = self.run_syscall(syscall_id, arg1, arg2)?;
        // A refused memory access let the syscall run on with zero in its place; its
        // fault ends the run here, where the interpreter's dispatcher ends it.
        if let Some(fault) = &self.fault {
            return Err(fault.to_string());
        }
        Ok(returned)
    }

    fn run_syscall(
        &mut self,
        syscall_id: u64,
        arg1: u64,
        arg2: u64,
    ) -> Result<(u64, u64, u32, bool), String> {
        let syscall_id_u32 = decode_syscall_id_u32(syscall_id)?;
        let Some(syscall_code) = SyscallCode::try_from_u32(syscall_id_u32) else {
            return Err(self.fail(EmulationError::UnsupportedSyscall(syscall_id_u32)));
        };
        // A syscall proven in the chunk sends nothing across chunks (`is_in_chunk`).
        if syscall_code.should_send() != 0 && !syscall_code.is_in_chunk() {
            self.chunk_split_state.record_syscall_event();
            self.emit_syscall(syscall_code, arg1, arg2);
        }
        let _guard = SyscallGuard::new(self);

        if self.is_unconstrained_mode()
            && syscall_id_u32 != SyscallCode::EXIT_UNCONSTRAINED as u32
            && syscall_id_u32 != SyscallCode::WRITE as u32
            && !syscall_code.is_in_chunk()
        {
            return Err(self.fail(EmulationError::InvalidSyscallUsage(u64::from(
                syscall_code.syscall_id(),
            ))));
        }

        let id_byte = (syscall_id_u32 & 0xff) as usize;
        let extra_cycles = SYSCALL_EXTRA_CYCLES[id_byte];
        let syscall_return = u64::from(syscall_id_u32);

        let next_pc = self.pc.wrapping_add(4);

        // MEMCPY and MEMSET: their own accesses and event, in and out of recording alike.
        if syscall_code.is_in_chunk() {
            self.memory_copy(syscall_code == SyscallCode::MEMCPY, arg1, arg2)?;
            return Ok((syscall_return, next_pc, extra_cycles, false));
        }

        // A precompile's events are the interpreter's only if the interpreter's implementation
        // writes them; the arms below are the compute-only copies, for a core that writes nothing.
        // Each path is timed per kind, so the event path's increment over the compute-only one
        // can be read from one run.
        if self.is_emitting() {
            if let Some(returned) = self.emitting(|emu| {
                let start = ledger::precompile_start(syscall_code);
                let returned = emu.emulate_vm_precompile(syscall_code, arg1, arg2);
                if returned.is_some() {
                    ledger::precompile_event_path(start, emu.role, syscall_code);
                }
                returned
            }) {
                return Ok((
                    returned.unwrap_or(syscall_return),
                    next_pc,
                    extra_cycles,
                    false,
                ));
            }
        }

        let start = ledger::precompile_start(syscall_code);
        let result = match dispatch_precompile(self, syscall_id_u32, arg1, arg2) {
            Ok(true) => Ok((syscall_return, next_pc, extra_cycles, false)),
            Err(e) => Err(e),
            Ok(false) => match syscall_id_u32 {
                id if id == SyscallCode::WRITE as u32 => {
                    self.handle_write(arg1, arg2)?;
                    Ok((syscall_return, next_pc, extra_cycles, false))
                }
                id if id == SyscallCode::HINT_LEN as u32 => Ok((
                    self.handle_hint_len(syscall_id)?,
                    next_pc,
                    extra_cycles,
                    false,
                )),
                id if id == SyscallCode::HINT_READ as u32 => {
                    self.handle_hint_read(syscall_id, arg1, arg2)?;
                    Ok((syscall_return, next_pc, extra_cycles, false))
                }
                id if id == SyscallCode::COMMIT as u32 => {
                    self.handle_commit(arg1, arg2)?;
                    Ok((syscall_return, next_pc, extra_cycles, false))
                }
                id if id == SyscallCode::COMMIT_DEFERRED_PROOFS as u32 => {
                    self.handle_commit_deferred(arg1, arg2)?;
                    Ok((syscall_return, next_pc, extra_cycles, false))
                }
                id if id == SyscallCode::VERIFY_PICO_PROOF as u32 => {
                    Ok((syscall_return, next_pc, extra_cycles, false))
                }
                id if id == SyscallCode::ENTER_UNCONSTRAINED as u32 => {
                    self.enter_unconstrained_mode();
                    Ok((1, next_pc, extra_cycles, false))
                }
                id if id == SyscallCode::EXIT_UNCONSTRAINED as u32 => {
                    let restored_pc = self.exit_unconstrained_mode();
                    let next_pc = restored_pc.unwrap_or(next_pc);
                    Ok((0, next_pc, extra_cycles, false))
                }
                id if id == SyscallCode::HALT as u32 => {
                    let exit_code = decode_u32_abi_word(arg1, "halt exit_code")?;
                    if exit_code != 0 {
                        // `arg2` is the reason tag the runtime passes in `a1`, as for the interpreter.
                        return Err(self.fail(AbnormalTermination::halt(exit_code, arg2).into()));
                    }
                    Ok((syscall_return, 0, extra_cycles, true))
                }
                _ => Err(self.fail(EmulationError::UnsupportedSyscall(syscall_id_u32))),
            },
        };
        ledger::precompile_compute(start, self.role, syscall_code);
        result
    }
}

fn process_output(fd: u32, rt: &mut AotEmulatorCore, s: &str) {
    let (prefix, mut buffer) = match fd {
        1 => ("stdout", core::mem::take(&mut rt.stdout)),
        2 => ("stderr", core::mem::take(&mut rt.stderr)),
        _ => unreachable!(),
    };

    buffer.push_str(s);
    let mut remaining = buffer.as_str();
    while let Some((l, r)) = remaining.split_once('\n') {
        log::info!("{}> {}", prefix, l);
        remaining = r;
    }
    let remaining = remaining.to_owned();

    match fd {
        1 => core::mem::replace(&mut rt.stdout, remaining),
        2 => core::mem::replace(&mut rt.stderr, remaining),
        _ => unreachable!(),
    };
}

// The 32-bit ABI words syscalls take, decoded as the interpreter decodes them; free functions,
// so the AOT core and pure execution share them.

#[inline(always)]
pub(crate) fn syscall_leaf_u32(value: u64, context: &str) -> Result<u32, String> {
    u32::try_from(value).map_err(|_| format!("{context} overflow: {value}"))
}

#[inline(always)]
pub(crate) fn decode_syscall_id_u32(value: u64) -> Result<u32, String> {
    let low_byte = value as u8;
    let sign_ext_byte = (low_byte as i8 as i64) as u64;
    if value == sign_ext_byte {
        return Ok(u32::from(low_byte));
    }

    let low = value as u32;
    let zero_ext = u64::from(low);
    let sign_ext = (low as i32 as i64) as u64;

    if value == zero_ext || value == sign_ext {
        return Ok(low);
    }

    Err(format!(
        "invalid rv64 syscall number encoding: 0x{value:016x}"
    ))
}

#[inline(always)]
pub(crate) fn decode_u32_abi_word(value: u64, context: &str) -> Result<u32, String> {
    let low = value as u32;
    let zero_ext = u64::from(low);
    let sign_ext = (low as i32 as i64) as u64;

    if value == zero_ext || value == sign_ext {
        Ok(low)
    } else {
        Err(format!(
            "{context} invalid 32-bit ABI encoding: 0x{value:016x}"
        ))
    }
}

#[inline(always)]
pub(crate) fn decode_u32_abi_index(
    value: u64,
    bound: usize,
    context: &str,
) -> Result<usize, String> {
    let low = value as u32;
    let zero_ext = u64::from(low);
    if value != zero_ext {
        return Err(format!(
            "{context} invalid unsigned index encoding: 0x{value:016x}"
        ));
    }

    let index = usize::try_from(low).map_err(|_| format!("{context} index overflow: {value}"))?;
    if index >= bound {
        return Err(format!("{context} index out of range: {index} >= {bound}"));
    }
    Ok(index)
}

#[inline(always)]
pub(crate) fn digest_leaf_word_u32(value: u64, context: &str) -> Result<u32, String> {
    decode_u32_abi_word(value, context)
}

/// Runs the precompile `syscall_id_u32` names on `mem`; `Ok(false)` if it names no precompile.
///
/// The compute-only implementations, shared by the AOT core (for a core that writes no events) and
/// by pure execution, so a precompile added here reaches both.
pub(crate) fn dispatch_precompile(
    mem: &mut impl PrecompileMemory,
    syscall_id_u32: u32,
    arg1: u64,
    arg2: u64,
) -> Result<bool, String> {
    match syscall_id_u32 {
        id if id == SyscallCode::SHA_EXTEND as u32 => {
            precompiles::sha256::sha256_extend(mem, arg1);
            Ok(true)
        }
        id if id == SyscallCode::SHA_COMPRESS as u32 => {
            precompiles::sha256::sha256_compress(mem, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::KECCAK_PERMUTE as u32 => {
            precompiles::keccak256::keccak_permute(mem, arg1);
            Ok(true)
        }
        id if id == SyscallCode::POSEIDON2_PERMUTE as u32 => {
            // KoalaBear only: the MLE backend these events feed is KoalaBear-only
            // (`mle::machine::riscv::Kb`). A second field would be threaded from here.
            precompiles::poseidon2::poseidon2_permute::<KoalaBear>(
                mem,
                syscall_leaf_u32(arg1, "poseidon2 input_ptr")?,
                syscall_leaf_u32(arg2, "poseidon2 output_ptr")?,
            );
            Ok(true)
        }
        id if id == SyscallCode::ED_ADD as u32 => {
            precompiles::ec::edwards_add::<Ed25519>(mem, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::ED_DECOMPRESS as u32 => {
            precompiles::ec::edwards_decompress::<Ed25519Parameters>(
                mem,
                arg1,
                syscall_leaf_u32(arg2, "edwards decompress sign")?,
            );
            Ok(true)
        }
        id if id == SyscallCode::UINT256_MUL as u32 => {
            precompiles::uint256::uint256_mul(mem, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::SECP256K1_ADD as u32 => {
            precompiles::ec::secp256k1_add_optimized(mem, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::SECP256K1_DOUBLE as u32 => {
            precompiles::ec::secp256k1_double_optimized(mem, arg1);
            Ok(true)
        }
        id if id == SyscallCode::SECP256K1_DECOMPRESS as u32 => {
            precompiles::ec::weierstrass_decompress::<Secp256k1>(
                mem,
                arg1,
                syscall_leaf_u32(arg2, "secp256k1 decompress sign")?,
            );
            Ok(true)
        }
        id if id == SyscallCode::SECP256R1_ADD as u32 => {
            precompiles::ec::secp256r1_add_optimized(mem, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::SECP256R1_DOUBLE as u32 => {
            precompiles::ec::secp256r1_double_optimized(mem, arg1);
            Ok(true)
        }
        id if id == SyscallCode::SECP256R1_DECOMPRESS as u32 => {
            precompiles::ec::weierstrass_decompress::<Secp256r1>(
                mem,
                arg1,
                syscall_leaf_u32(arg2, "secp256r1 decompress sign")?,
            );
            Ok(true)
        }
        id if id == SyscallCode::BN254_ADD as u32 => {
            precompiles::ec::bn254_add_optimized(mem, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::BN254_DOUBLE as u32 => {
            precompiles::ec::bn254_double_optimized(mem, arg1);
            Ok(true)
        }
        id if id == SyscallCode::BLS12381_ADD as u32 => {
            precompiles::ec::bls12381_add_optimized(mem, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::BLS12381_DOUBLE as u32 => {
            precompiles::ec::bls12381_double_optimized(mem, arg1);
            Ok(true)
        }
        id if id == SyscallCode::BLS12381_G2_ADD as u32 => {
            precompiles::ec::bls12381_g2_add(mem, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::BLS12381_G2_DOUBLE as u32 => {
            precompiles::ec::bls12381_g2_double(mem, arg1);
            Ok(true)
        }
        id if id == SyscallCode::BLAKE2B_ROUNDS as u32 => {
            precompiles::blake2b::blake2b_rounds(mem, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::BLS12381_DECOMPRESS as u32 => {
            precompiles::ec::weierstrass_decompress::<Bls12381>(
                mem,
                arg1,
                syscall_leaf_u32(arg2, "bls12381 decompress sign")?,
            );
            Ok(true)
        }
        id if id == SyscallCode::BLS12381_FP_ADD as u32 => {
            precompiles::fptower::fp_op::<Bls381BaseField>(mem, FieldOperation::Add, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::BLS12381_FP_SUB as u32 => {
            precompiles::fptower::fp_op::<Bls381BaseField>(mem, FieldOperation::Sub, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::BLS12381_FP_MUL as u32 => {
            precompiles::fptower::fp_op::<Bls381BaseField>(mem, FieldOperation::Mul, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::BLS12381_FP2_ADD as u32 => {
            precompiles::fptower::fp2_addsub::<Bls381BaseField>(
                mem,
                FieldOperation::Add,
                arg1,
                arg2,
            );
            Ok(true)
        }
        id if id == SyscallCode::BLS12381_FP2_SUB as u32 => {
            precompiles::fptower::fp2_addsub::<Bls381BaseField>(
                mem,
                FieldOperation::Sub,
                arg1,
                arg2,
            );
            Ok(true)
        }
        id if id == SyscallCode::BLS12381_FP2_MUL as u32 => {
            precompiles::fptower::fp2_mul::<Bls381BaseField>(mem, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::BN254_FP_ADD as u32 => {
            precompiles::fptower::fp_op::<Bn254BaseField>(mem, FieldOperation::Add, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::BN254_FP_SUB as u32 => {
            precompiles::fptower::fp_op::<Bn254BaseField>(mem, FieldOperation::Sub, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::BN254_FP_MUL as u32 => {
            precompiles::fptower::fp_op::<Bn254BaseField>(mem, FieldOperation::Mul, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::BN254_FP2_ADD as u32 => {
            precompiles::fptower::fp2_addsub::<Bn254BaseField>(
                mem,
                FieldOperation::Add,
                arg1,
                arg2,
            );
            Ok(true)
        }
        id if id == SyscallCode::BN254_FP2_SUB as u32 => {
            precompiles::fptower::fp2_addsub::<Bn254BaseField>(
                mem,
                FieldOperation::Sub,
                arg1,
                arg2,
            );
            Ok(true)
        }
        id if id == SyscallCode::BN254_FP2_MUL as u32 => {
            precompiles::fptower::fp2_mul::<Bn254BaseField>(mem, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::SECP256K1_FP_ADD as u32 => {
            precompiles::fptower::fp_op::<Secp256k1BaseField>(mem, FieldOperation::Add, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::SECP256K1_FP_SUB as u32 => {
            precompiles::fptower::fp_op::<Secp256k1BaseField>(mem, FieldOperation::Sub, arg1, arg2);
            Ok(true)
        }
        id if id == SyscallCode::SECP256K1_FP_MUL as u32 => {
            precompiles::fptower::fp_op::<Secp256k1BaseField>(mem, FieldOperation::Mul, arg1, arg2);
            Ok(true)
        }
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::AotEmulatorCore;
    use pico_vm::{
        compiler::riscv::program::Program,
        emulator::riscv::{
            emulator::error::halt_reason,
            hook::Hook,
            riscv_emulator::{AbnormalTermination, EmulationError, TerminationReason},
            syscalls::SyscallCode,
        },
    };
    use std::{collections::BTreeMap, sync::Arc};

    const TEST_HOOK_FD: u32 = 123;

    fn test_program() -> Arc<Program> {
        let mut program = Program::new(Vec::new(), 0x1000, 0x1000);
        program.memory_image = Arc::new(BTreeMap::new());
        Arc::new(program)
    }

    fn install_write_bytes(emu: &mut AotEmulatorCore, addr: u64, bytes: &[u8]) {
        for (word_idx, chunk) in bytes.chunks(4).enumerate() {
            let mut word_bytes = [0u8; 4];
            word_bytes[..chunk.len()].copy_from_slice(chunk);
            emu.write_mem_word(
                addr + (word_idx as u64) * 4,
                u64::from(u32::from_le_bytes(word_bytes)),
            );
        }
    }

    fn test_hook(_: &[u8]) -> Vec<Vec<u8>> {
        vec![vec![0x11, 0x22], vec![0x33]]
    }

    #[test]
    fn commit_words_raise_the_in_flight_flag_until_the_digest_is_whole() {
        let mut emu = AotEmulatorCore::new(test_program(), Vec::new());
        for i in 0..8u64 {
            emu.handle_commit(i, 0x1111_1111 * (i + 1))
                .expect("commit word");
            assert_eq!(
                emu.chunk_split_state.commit_in_flight,
                i < 7,
                "after word {i}"
            );
        }
        // The deferred digest is all zero for a guest that defers nothing, and still holds the cut
        // until all eight words are in: the count, not the digest, says it is mid-way.
        for i in 0..8u64 {
            emu.handle_commit_deferred(i, 0).expect("deferred word");
            assert_eq!(
                emu.chunk_split_state.commit_in_flight,
                i < 7,
                "after deferred word {i}"
            );
        }
    }

    #[test]
    fn leaving_unconstrained_mode_rolls_the_in_flight_flag_back_with_the_digest() {
        let mut emu = AotEmulatorCore::new(test_program(), Vec::new());
        emu.enter_unconstrained_mode();
        emu.handle_commit(0, 0x1234_5678).expect("commit word");
        emu.handle_commit_deferred(0, 0).expect("deferred word");
        assert!(emu.chunk_split_state.commit_in_flight);
        emu.exit_unconstrained_mode();
        assert!(!emu.chunk_split_state.commit_in_flight);
        assert_eq!(emu.chunk_split_state.commits, 0);
        assert_eq!(emu.committed_value_digest, [0; 8]);
    }

    #[test]
    fn a_hint_read_of_eight_bytes_writes_one_dword() {
        let mut emu = AotEmulatorCore::new(test_program(), vec![vec![1, 2, 3, 4, 5, 6, 7, 8]]);

        emu.handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0100, 8)
            .expect("hint read should succeed");

        assert_eq!(
            emu.uninitialized_memory.get(0x1_0100),
            Some(&0x0807_0605_0403_0201)
        );
        assert_eq!(emu.memory.get(0x1_0100).value, 0x0807_0605_0403_0201);
    }

    #[test]
    fn a_hint_read_zero_pads_a_short_tail() {
        let mut emu = AotEmulatorCore::new(test_program(), vec![vec![9, 8, 7]]);

        emu.handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0100, 3)
            .expect("hint read should succeed");

        assert_eq!(
            emu.uninitialized_memory.get(0x1_0100),
            Some(&0x0000_0000_0007_0809)
        );
        assert_eq!(emu.memory.get(0x1_0100).value, 0x0000_0000_0007_0809);
        assert_eq!(emu.input_stream_ptr, 1);
    }

    #[test]
    fn a_hint_read_writes_whole_dwords_then_one_padded_tail() {
        let mut emu =
            AotEmulatorCore::new(test_program(), vec![vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]]);

        emu.handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0100, 10)
            .expect("hint read should succeed");

        assert_eq!(
            emu.uninitialized_memory.get(0x1_0100),
            Some(&0x0807_0605_0403_0201)
        );
        assert_eq!(
            emu.uninitialized_memory.get(0x1_0108),
            Some(&0x0000_0000_0000_0A09)
        );
        assert_eq!(emu.memory.get(0x1_0100).value, 0x0807_0605_0403_0201);
        assert_eq!(emu.memory.get(0x1_0108).value, 0x0000_0000_0000_0A09);
    }

    /// The typed error a failed syscall recorded for the batch, which has to be the one whose
    /// message the `Err` carried.
    fn recorded_fault(emu: &mut AotEmulatorCore, message: &str) -> EmulationError {
        let fault = emu
            .fault
            .take()
            .expect("a failed syscall records its typed error");
        assert_eq!(fault.to_string(), message);
        fault
    }

    fn assert_invalid_hint_read(emu: &mut AotEmulatorCore, message: &str, expected: &str) {
        let fault = recorded_fault(emu, message);
        assert!(
            matches!(&fault, EmulationError::InvalidHintRead(detail) if detail.contains(expected)),
            "expected InvalidHintRead containing {expected:?}, got {fault:?}"
        );
    }

    #[test]
    fn a_hint_read_to_an_unaligned_pointer_is_refused() {
        let mut emu = AotEmulatorCore::new(test_program(), vec![vec![1, 2, 3, 4]]);

        let err = emu
            .handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0104, 4)
            .expect_err("unaligned hint read should fail");
        assert_invalid_hint_read(&mut emu, &err, "is not aligned to 8 bytes");
    }

    #[test]
    fn a_hint_read_of_a_length_the_element_does_not_hold_is_refused() {
        let mut emu = AotEmulatorCore::new(test_program(), vec![vec![1, 2, 3, 4]]);

        let err = emu
            .handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0100, 8)
            .expect_err("a length other than the element's should fail");
        assert_invalid_hint_read(&mut emu, &err, "length mismatch");
        assert_eq!(emu.input_stream_ptr, 0, "the element is not consumed");
    }

    #[test]
    fn a_second_hint_read_into_a_dword_is_refused() {
        let mut emu =
            AotEmulatorCore::new(test_program(), vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8]]);

        emu.handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0100, 4)
            .expect("first hint read should succeed");
        assert!(emu.fault.is_none(), "a well-formed read records nothing");

        let err = emu
            .handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0100, 4)
            .expect_err("duplicate initialization should fail");
        assert_invalid_hint_read(&mut emu, &err, "initialized already (uninitialized_memory)");
    }

    #[test]
    fn a_hint_read_over_memory_already_written_is_refused() {
        let mut emu = AotEmulatorCore::new(test_program(), vec![vec![1, 2, 3, 4]]);
        emu.write_mem_dword(0x1_0100, 0x55);

        let err = emu
            .handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0100, 4)
            .expect_err("a hint over written memory should fail");
        assert_invalid_hint_read(&mut emu, &err, "initialized already (memory)");
    }

    #[test]
    fn a_hint_read_past_the_end_of_stdin_is_insufficient_input() {
        let mut emu = AotEmulatorCore::new(test_program(), vec![vec![1, 2, 3, 4]]);
        emu.input_stream_ptr = 1;

        let err = emu
            .handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0100, 4)
            .expect_err("no element is left to read");
        assert!(matches!(
            recorded_fault(&mut emu, &err),
            EmulationError::InsufficientInput {
                stream_ptr: 1,
                stream_len: 1
            }
        ));
    }

    #[test]
    fn a_write_to_fd_4_replenishes_the_input_before_the_next_hint() {
        let mut emu = AotEmulatorCore::new(test_program(), vec![vec![1, 2, 3, 4]]);
        install_write_bytes(&mut emu, 0x1_0200, &[9, 8, 7]);

        emu.handle_hint_len(SyscallCode::HINT_LEN as u64)
            .expect("hint len should succeed");
        emu.handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0100, 4)
            .expect("hint read should succeed");
        assert_eq!(emu.input_stream_ptr, 1);
        assert_eq!(emu.input_stream.len(), 1);

        emu.write_reg(12, 3);
        emu.handle_write(4, 0x1_0200)
            .expect("write to fd 4 should succeed");

        assert_eq!(emu.input_stream_ptr, 1);
        assert_eq!(emu.input_stream.len(), 2);
        assert_eq!(
            emu.handle_hint_len(SyscallCode::HINT_LEN as u64)
                .expect("hint len should succeed"),
            3
        );
        emu.handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0108, 3)
            .expect("hint read should succeed");
        assert_eq!(emu.input_stream_ptr, 2);
        assert_eq!(emu.memory.get(0x1_0100).value, 0x0000_0000_0403_0201);
        assert_eq!(emu.memory.get(0x1_0108).value, 0x0000_0000_0007_0809);
    }

    #[test]
    fn a_hint_write_goes_ahead_of_unread_input() {
        let mut emu = AotEmulatorCore::new(test_program(), vec![vec![1, 2, 3, 4]]);
        install_write_bytes(&mut emu, 0x1_0200, &[9, 8, 7]);

        emu.write_reg(12, 3);
        emu.handle_write(4, 0x1_0200)
            .expect("write to fd 4 should succeed");

        assert_eq!(emu.input_stream, vec![vec![9, 8, 7], vec![1, 2, 3, 4]]);
        assert_eq!(emu.input_stream_ptr, 0);
        emu.handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0100, 3)
            .expect("hint read should succeed");
        assert_eq!(emu.memory.get(0x1_0100).value, 0x0000_0000_0007_0809);
    }

    #[test]
    fn a_hook_write_splices_its_answer_at_the_input_cursor() {
        let mut emu = AotEmulatorCore::new(test_program(), vec![vec![0xaa], vec![0xbb]]);
        install_write_bytes(&mut emu, 0x1_0200, &[0xde, 0xad, 0xbe, 0xef]);
        emu.input_stream_ptr = 1;
        emu.hook_map.insert(TEST_HOOK_FD, test_hook as Hook);

        emu.write_reg(12, 4);
        emu.handle_write(TEST_HOOK_FD as u64, 0x1_0200)
            .expect("hook write should succeed");

        assert_eq!(
            emu.input_stream,
            vec![vec![0xaa], vec![0x11, 0x22], vec![0x33], vec![0xbb]]
        );
        assert_eq!(emu.input_stream_ptr, 1);
        assert_eq!(
            emu.handle_hint_len(SyscallCode::HINT_LEN as u64)
                .expect("hint len should succeed"),
            2
        );
        emu.handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0100, 2)
            .expect("hint read should succeed");
        assert_eq!(emu.input_stream_ptr, 2);
        assert_eq!(
            emu.handle_hint_len(SyscallCode::HINT_LEN as u64)
                .expect("hint len should succeed"),
            1
        );
    }

    #[test]
    fn a_write_to_an_unknown_fd_is_ignored_as_the_interpreter_does() {
        let mut emu = AotEmulatorCore::new(test_program(), vec![vec![0xaa]]);
        install_write_bytes(&mut emu, 0x1_0200, &[1, 2, 3]);

        emu.write_reg(12, 3);
        emu.handle_write(9, 0x1_0200)
            .expect("a write to an fd without a hook is not an error");

        assert_eq!(emu.input_stream, vec![vec![0xaa]]);
        assert_eq!(emu.input_stream_ptr, 0);
        assert!(emu.public_values_stream.is_empty());
    }

    #[test]
    fn a_second_hint_len_without_new_input_is_insufficient_input() {
        let mut emu = AotEmulatorCore::new(test_program(), vec![vec![1, 2, 3, 4]]);

        assert_eq!(
            emu.handle_hint_len(SyscallCode::HINT_LEN as u64)
                .expect("hint len should succeed"),
            4
        );
        emu.handle_hint_read(SyscallCode::HINT_READ as u64, 0x1_0100, 4)
            .expect("hint read should succeed");

        let err = emu
            .handle_hint_len(SyscallCode::HINT_LEN as u64)
            .expect_err("second hint len should fail");
        assert!(matches!(
            recorded_fault(&mut emu, &err),
            EmulationError::InsufficientInput {
                stream_ptr: 1,
                stream_len: 1
            }
        ));
    }

    #[test]
    fn a_commit_digest_word_accepts_a_sign_extended_payload() {
        assert_eq!(
            super::digest_leaf_word_u32(0xffff_ffff_ffff_ffff, "digest").unwrap(),
            u32::MAX
        );
        assert_eq!(
            super::digest_leaf_word_u32(0x0000_0000_8000_0001, "digest").unwrap(),
            0x8000_0001
        );
    }

    #[test]
    fn a_syscall_accepts_sign_extended_hint_ids() {
        let mut emu = AotEmulatorCore::new(test_program(), vec![vec![1, 2, 3, 4]]);

        let (hint_len, _, _, _) = emu
            .execute_syscall(0xffff_ffff_ffff_fff0, 0, 0)
            .expect("sign-extended HINT_LEN should decode");
        assert_eq!(hint_len, 4);

        emu.execute_syscall(0xffff_ffff_ffff_fff1, 0x1_0100, 4)
            .expect("sign-extended HINT_READ should decode");
        assert_eq!(emu.memory.get(0x1_0100).value, 0x0000_0000_0403_0201);
    }

    #[test]
    fn an_unknown_syscall_is_unsupported_rather_than_a_panic() {
        let mut emu = AotEmulatorCore::new(test_program(), Vec::new());

        let err = emu
            .execute_syscall(0x77, 0, 0)
            .expect_err("no syscall has this number");
        assert!(matches!(
            recorded_fault(&mut emu, &err),
            EmulationError::UnsupportedSyscall(0x77)
        ));
    }

    /// Only `WRITE` and `EXIT_UNCONSTRAINED` run inside an unconstrained region, so a nested
    /// `ENTER_UNCONSTRAINED` is refused here and never reaches `enter_unconstrained_mode`.
    #[test]
    fn a_syscall_refused_in_unconstrained_mode_is_invalid_usage() {
        let mut emu = AotEmulatorCore::new(test_program(), vec![vec![1, 2, 3, 4]]);
        emu.execute_syscall(SyscallCode::ENTER_UNCONSTRAINED as u64, 0, 0)
            .expect("enter unconstrained mode");

        for code in [SyscallCode::HINT_LEN, SyscallCode::ENTER_UNCONSTRAINED] {
            let err = emu
                .execute_syscall(code as u64, 0, 0)
                .expect_err("refused in unconstrained mode");
            let fault = recorded_fault(&mut emu, &err);
            assert!(
                matches!(fault, EmulationError::InvalidSyscallUsage(id) if id == u64::from(code.syscall_id())),
                "{code:?}: {fault:?}"
            );
            assert!(emu.is_unconstrained_mode());
        }
    }

    #[test]
    fn a_non_zero_halt_is_the_interpreters_exit_code_error() {
        let mut emu = AotEmulatorCore::new(test_program(), Vec::new());

        let err = emu
            .execute_syscall(SyscallCode::HALT as u64, 1, halt_reason::PANIC)
            .expect_err("a non-zero exit code fails the run");
        assert_eq!(
            recorded_fault(&mut emu, &err).abnormal_termination(),
            Some(&AbnormalTermination {
                reason: TerminationReason::Panic,
                exit_code: 1
            })
        );
    }
}

//! The VM side of AOT registration: the factories the snapshot pipeline asks for an AOT emulator,
//! one for its snapshot thread, which runs the program's ordinary entry point, and, for a program
//! with a recording entry point, one for its replay workers, which run that (and only they can:
//! `AotEmulatorCore::run_record_blocks` refuses any other core).
//!
//! The VM keeps one factory of each per process and the first install wins
//! (`pico_vm::emulator::aot::register_aot_factory` and `register_aot_replay_factory`, which say
//! whether a call was the one, and `register_aot_factories`, which installs a program's pair whole
//! or not at all). This crate's factories run the program it holds, which it takes in one of two
//! ways, and a process takes one of them only:
//!
//! - [`register`] and [`register_interpreted`] fix the program for the life of the process, keyed
//!   by its ELF digest: anything else is refused afterwards. A program linked into the binary goes
//!   this way.
//! - [`activate`] and [`activate_interpreted`] make a program current while the [`AotLease`] they
//!   return lives, and another may take its place once no lease is held. A service that loads a
//!   guest's library at run time goes this way, one guest after another.
//!
//! Both refuse code generated against another codegen stamp, and anything while a factory
//! installed without this crate holds a slot. An install is whole or refused: the program the
//! factories run is in place before the VM takes either, the VM takes the pair in one step, and a
//! refused install leaves no factory of this crate's behind.

use std::sync::{
    atomic::{AtomicPtr, Ordering},
    Arc, Mutex, PoisonError,
};

use pico_vm::{
    chips::chips::riscv_memory::event::MemoryRecord,
    compiler::riscv::program::Program,
    emulator::{
        aot::{
            is_aot_replay_factory_registered, register_aot_factories, register_aot_replay_factory,
            split_segments, splits_batch, AotReplayEmulator, AotSnapshotEmulator,
        },
        opts::EmulatorOpts,
        riscv::{
            memory::ContiguousRiscvMemory, public_values::RecordFinalPvsState,
            record::EmulationRecord, riscv_emulator::EmulationError, state::RiscvEmulationState,
        },
        snapshot::SnapshotCounters,
    },
    machine::report::EmulationReport,
};

use crate::{
    program::{AotError, AotProgram, Sha256Hex},
    AotEmulatorCore,
};

/// The program this crate's factories run, set before the VM takes either, so neither finds it
/// missing; null until then. Only [`REGISTRY`]'s holder stores it.
static CURRENT: AtomicPtr<AotProgram> = AtomicPtr::new(std::ptr::null_mut());

/// How the process took its program, and the leases on it. Held locked for the whole of a
/// registration, so its checks and its install are one step to any other caller.
static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    mode: None,
    leases: 0,
});

struct Registry {
    /// `None` until an install the VM took.
    mode: Option<Mode>,
    /// Live [`AotLease`]s on the current program.
    leases: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// [`register`]: the program is the process's for good.
    Fixed,
    /// [`activate`]: the program is current while a lease lives.
    Switchable,
}

fn installed_program() -> &'static AotProgram {
    let program = CURRENT.load(Ordering::Acquire);
    assert!(!program.is_null(), "set before the VM takes either factory");
    // SAFETY: only ever a `&'static AotProgram`.
    unsafe { &*program }
}

fn set_current(program: &'static AotProgram) {
    CURRENT.store(std::ptr::from_ref(program).cast_mut(), Ordering::Release);
}

fn current() -> Option<&'static AotProgram> {
    // SAFETY: null or a `&'static AotProgram`.
    unsafe { CURRENT.load(Ordering::Acquire).as_ref() }
}

/// Whether `a` and `b` are one program to the registry: the same ELF, and both with or both without
/// a recording entry point.
fn same(a: &AotProgram, b: &AotProgram) -> bool {
    a.elf_sha256 == b.elf_sha256 && a.run_record.is_some() == b.run_record.is_some()
}

struct SharedSnapshotAot {
    emulator: AotEmulatorCore,
    opts: EmulatorOpts,
    run_dispatch: fn(&mut AotEmulatorCore) -> Result<(), String>,
    final_pvs_state: Arc<RecordFinalPvsState>,
    /// The ELF digest [`register`] recorded.
    elf_sha256: [u8; 32],
}

impl SharedSnapshotAot {
    /// The `[AOT]` banner prints for the interpreting stub too; a non-zero count is what shows
    /// compiled code ran.
    fn log_finished(&self) {
        let dispatches = self.emulator.compiled_block_dispatches();
        let cycles = self.emulator.insn_count;
        if self.elf_sha256 == AotProgram::STUB.elf_sha256() {
            log::info!(
                "AOT runtime finished interpreting every block (no compiled code): {cycles} cycles"
            );
        } else {
            log::info!(
                "AOT program for ELF {} finished: {dispatches} compiled-block dispatches in \
                 {cycles} cycles",
                Sha256Hex(&self.elf_sha256)
            );
        }
    }
}

impl AotSnapshotEmulator for SharedSnapshotAot {
    fn next_state_batch(
        &mut self,
    ) -> Result<(RiscvEmulationState, EmulationReport), EmulationError> {
        // Straight to the core's one-segment helper rather than through the trait method below,
        // which consults `split_segments()` and can hand back several: this returns a single
        // state, so every segment before the last would go out with the replay it stands for.
        // A caller that wants the split asks for segments.
        let (snapshot, report) = self
            .emulator
            .next_state_batch(self.opts, self.run_dispatch)?;
        if report.done {
            self.final_pvs_state.set_record_final_pvs(
                self.emulator.committed_value_digest,
                self.emulator.deferred_proofs_digest,
            );
            self.log_finished();
        }
        Ok((snapshot, report))
    }

    fn next_state_batch_segments(
        &mut self,
    ) -> Result<(Vec<(RiscvEmulationState, u64)>, EmulationReport), EmulationError> {
        // Only the leading chunks are worth splitting: after them the replay pool is saturated
        // and cutting a chunk just spreads the same work over more segments. The tail, whose
        // replay runs on a draining pool, is cut instead when `MLE_SPLIT_FROM_CHUNK` asks.
        let segments = if splits_batch(self.emulator.current_batch) {
            split_segments()
        } else {
            1
        };
        let (segments, report) =
            self.emulator
                .next_state_batch_segments(self.opts, self.run_dispatch, segments)?;
        if report.done {
            self.final_pvs_state.set_record_final_pvs(
                self.emulator.committed_value_digest,
                self.emulator.deferred_proofs_digest,
            );
            self.log_finished();
        }
        Ok((segments, report))
    }

    fn cycles(&self) -> u64 {
        self.emulator.insn_count
    }

    fn counters(&self) -> SnapshotCounters {
        let counts = &self.emulator.snapshot_counts;
        let entries = counts.first_touch_loads
            + counts.first_touch_partial_stores
            + counts.first_touch_full_stores;
        SnapshotCounters {
            dispatches: Some(self.emulator.compiled_block_dispatches()),
            prestate_entries: Some(entries),
            prestate_bytes: Some(entries * std::mem::size_of::<MemoryRecord>() as u64),
            first_touch_loads: Some(counts.first_touch_loads),
            first_touch_partial_stores: Some(counts.first_touch_partial_stores),
            first_touch_full_stores: Some(counts.first_touch_full_stores),
            first_touch_registers: Some(counts.first_touch_registers),
        }
    }

    fn get_pv_stream(&mut self) -> Vec<u8> {
        self.emulator.public_values_stream.clone()
    }
}

fn create_snapshot_aot(
    program: Arc<Program>,
    input_stream: Vec<Vec<u8>>,
    opts: EmulatorOpts,
    final_pvs_state: Arc<RecordFinalPvsState>,
) -> Box<dyn AotSnapshotEmulator> {
    let aot = installed_program();
    Box::new(SharedSnapshotAot {
        emulator: AotEmulatorCore::new(program, input_stream),
        opts,
        run_dispatch: aot.run,
        final_pvs_state,
        elf_sha256: aot.elf_sha256,
    })
}

/// A replay worker: the core recovered in place from each snapshot it is handed, running the
/// program's recording entry point.
struct ReplayAot {
    emulator: AotEmulatorCore,
    run_record: fn(&mut AotEmulatorCore) -> Result<(), String>,
}

impl AotReplayEmulator for ReplayAot {
    fn recover_in_place(
        &mut self,
        state: RiscvEmulationState,
        target_global_clk: u64,
        final_segment: bool,
    ) -> ContiguousRiscvMemory {
        self.emulator
            .recover_in_place(state, target_global_clk, final_segment)
    }

    fn replay(&mut self) -> Result<(EmulationRecord, EmulationReport), EmulationError> {
        let (chunk, report) = self.emulator.replay(self.run_record)?;
        Ok((chunk.record, report))
    }

    fn postprocess(&self, record: &mut EmulationRecord) {
        self.emulator.postprocess(record);
    }

    fn compiled_block_dispatches(&self) -> u64 {
        self.emulator.compiled_block_dispatches()
    }

    fn fallback_insns(&self) -> u64 {
        self.emulator.fallback_insns()
    }

    fn recorder_body_dispatches(&self) -> u64 {
        self.emulator.recorder_body_dispatches()
    }

    fn recorder_body_insns(&self) -> u64 {
        self.emulator.recorder_body_insns()
    }

    fn recorder_direct_insns(&self) -> u64 {
        self.emulator.recorder_direct_insns()
    }

    fn replace_memory(&mut self, memory: ContiguousRiscvMemory) -> ContiguousRiscvMemory {
        std::mem::replace(&mut self.emulator.memory, memory)
    }

    fn into_memory(self: Box<Self>) -> ContiguousRiscvMemory {
        self.emulator.memory
    }
}

fn create_replay_aot(
    program: Arc<Program>,
    state: RiscvEmulationState,
    target_global_clk: u64,
    final_segment: bool,
) -> Box<dyn AotReplayEmulator> {
    let aot = installed_program();
    let run_record = aot.run_record.unwrap_or_else(|| {
        panic!(
            "AOT replay workers were asked for while the current AOT program, for ELF {}, has no \
             recording entry point",
            Sha256Hex(&aot.elf_sha256)
        )
    });
    Box::new(ReplayAot {
        emulator: AotEmulatorCore::recover(program, state, target_global_clk, final_segment),
        run_record,
    })
}

/// Registers `program` as this process's AOT code for good: its ordinary entry point for the
/// snapshot thread (`SnapshotMainMode::Aot`), its recording entry point for the replay workers
/// (`ReplayWorkers::Aot`). Without a recording entry point it registers for the snapshot thread
/// alone, and the pipeline refuses AOT replay workers rather than run anything in their place.
///
/// One program per process, identified by its ELF digest and whether it has a recording entry
/// point. Registering the same program again is `Ok`. Refused, with no factory installed:
/// [`AotProgram::STUB`]; a program whose codegen stamp is not [`AotProgram::CODEGEN_STAMP`]; any
/// program other than the one already registered or activated; and any program while a factory
/// installed without this function holds the slot, whether it got there before the call or during
/// it, since the program behind it cannot be known.
pub fn register(program: &'static AotProgram) -> Result<(), AotError> {
    check(program)?;
    install(program)
}

/// The runtime with no compiled code, which [`register_interpreted`] and
/// [`activate_interpreted`] install.
static INTERPRETED: AotProgram = AotProgram::STUB;

/// Registers the AOT runtime without compiled code for good: the snapshot thread interprets every
/// block with the runtime's own interpreter and precompile backends, for any ELF. With no recording
/// entry point, AOT replay workers are refused.
/// It runs no generated code and reports none (`0 compiled-block dispatches`). Same
/// one-per-process rule as [`register`]: a compiled program is refused once this is in, and this
/// once one is.
pub fn register_interpreted() -> Result<(), AotError> {
    install(&INTERPRETED)
}

/// Makes `program` the AOT code the pipeline runs while the returned lease lives, as [`register`]
/// does for good. Another program may take its place once every lease is dropped, so a process can
/// run one guest's code after another's; asking for another while a lease is held is
/// [`AotError::Busy`]. The same program again takes another lease.
///
/// Refused as [`register`] refuses, and also once the process has registered for good, unless
/// `program` is the one it registered. A program without a recording entry point activated where
/// one with it went before leaves the AOT replay workers' factory installed: the pipeline is then
/// not to ask for them, which is the caller's to check.
pub fn activate(program: &'static AotProgram) -> Result<AotLease, AotError> {
    check(program)?;
    lease(program)
}

/// [`activate`] for the runtime with no compiled code ([`register_interpreted`]'s).
pub fn activate_interpreted() -> Result<AotLease, AotError> {
    lease(&INTERPRETED)
}

/// Keeps the program [`activate`] made current in place while it lives.
#[must_use = "the program can be switched as soon as the lease is dropped"]
pub struct AotLease {
    program: &'static AotProgram,
}

impl AotLease {
    /// The program this lease holds in place.
    pub fn program(&self) -> &'static AotProgram {
        self.program
    }
}

impl Drop for AotLease {
    fn drop(&mut self) {
        let mut registry = REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
        registry.leases -= 1;
    }
}

impl std::fmt::Debug for AotLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AotLease({})", Sha256Hex(&self.program.elf_sha256))
    }
}

fn check(program: &AotProgram) -> Result<(), AotError> {
    if program.is_stub() {
        return Err(AotError::Stub);
    }
    if program.codegen_stamp != AotProgram::CODEGEN_STAMP {
        return Err(AotError::CodegenStamp {
            found: program.codegen_stamp,
            expected: AotProgram::CODEGEN_STAMP,
        });
    }
    Ok(())
}

fn conflict(current: &AotProgram, program: &AotProgram) -> AotError {
    AotError::Conflict {
        registered: current.elf_sha256,
        requested: program.elf_sha256,
    }
}

fn install(program: &'static AotProgram) -> Result<(), AotError> {
    let mut registry = REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
    if registry.mode.is_some() {
        let current = installed_program();
        // The first registration alone decides whether AOT replay workers exist.
        return if same(current, program) {
            registry.mode = Some(Mode::Fixed);
            Ok(())
        } else {
            Err(conflict(current, program))
        };
    }
    install_factories(program)?;
    registry.mode = Some(Mode::Fixed);
    Ok(())
}

fn lease(program: &'static AotProgram) -> Result<AotLease, AotError> {
    let mut registry = REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
    match registry.mode {
        None => {
            install_factories(program)?;
            registry.mode = Some(Mode::Switchable);
        }
        Some(Mode::Fixed) => {
            let current = installed_program();
            if !same(current, program) {
                return Err(conflict(current, program));
            }
        }
        Some(Mode::Switchable) => {
            let current = installed_program();
            if !same(current, program) {
                if registry.leases > 0 {
                    return Err(AotError::Busy {
                        active: current.elf_sha256,
                        requested: program.elf_sha256,
                    });
                }
                // The replay workers' factory goes in with the first program that has a recording
                // entry point; the snapshot factory is in already.
                if program.run_record.is_some()
                    && !is_aot_replay_factory_registered()
                    && !register_aot_replay_factory(create_replay_aot)
                {
                    return Err(AotError::ForeignFactory);
                }
                set_current(program);
            }
        }
    }
    registry.leases += 1;
    Ok(AotLease {
        program: current().expect("set by the install above"),
    })
}

/// Hands the VM this crate's factories for `program`, set current first.
fn install_factories(program: &'static AotProgram) -> Result<(), AotError> {
    // `CURRENT` is already set only by an install the VM refused: a factory installed without
    // this crate holds a slot, and a slot is never emptied.
    if current().is_some() {
        return Err(AotError::ForeignFactory);
    }
    set_current(program);
    let replay = program.run_record.map(|_| create_replay_aot as _);
    if !register_aot_factories(create_snapshot_aot, replay) {
        return Err(AotError::ForeignFactory);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pico_vm::{
        compiler::riscv::program::Program,
        emulator::{
            aot::create_aot_emulator, opts::EmulatorOpts, riscv::public_values::RecordFinalPvsState,
        },
        primitives::consts::{DIGEST_SIZE, PV_DIGEST_NUM_WORDS},
    };

    use super::register;
    use crate::{AotEmulatorCore, AotProgram};

    fn run_dispatch_sets_done_and_final_pvs(emu: &mut AotEmulatorCore) -> Result<(), String> {
        emu.committed_value_digest = [7; PV_DIGEST_NUM_WORDS];
        emu.deferred_proofs_digest = [9; DIGEST_SIZE];
        emu.pc = 0;
        emu.insn_count = 11;
        Ok(())
    }

    #[test]
    fn registered_snapshot_factory_uses_shared_next_state_batch_and_sets_final_pvs() {
        static PROGRAM: AotProgram = AotProgram::stamped(
            [1; 32],
            AotProgram::CODEGEN_STAMP,
            run_dispatch_sets_done_and_final_pvs,
        );
        register(&PROGRAM).expect("a stamped program registers");

        let final_pvs_state = Arc::new(RecordFinalPvsState::default());
        let program = Arc::new(Program::new(Vec::new(), 0x1000, 0x1000));
        let mut emulator = create_aot_emulator(
            program,
            Vec::new(),
            EmulatorOpts::test_opts(),
            final_pvs_state.clone(),
        )
        .expect("AOT emulator factory should be registered");

        let (snapshot, report) = emulator
            .next_state_batch()
            .expect("shared snapshot AOT batch should succeed");

        assert!(report.done);
        assert_eq!(report.current_cycle, 11);
        assert_eq!(snapshot.global_clk, 0);
        assert_eq!(
            final_pvs_state.wait_for_final_committed_or_panic(),
            [7; PV_DIGEST_NUM_WORDS]
        );
        assert_eq!(
            final_pvs_state.wait_for_final_deferred_or_panic(),
            [9; DIGEST_SIZE]
        );
    }
}

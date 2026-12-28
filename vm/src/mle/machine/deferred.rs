//! Deferred prover: one node per sub-proof, each verifying a COMPLETE recursion root of a
//! *sub-program* and advancing the deferred-proof hash chain by one step.
//!
//! The nodes it emits are ordinary recursion proofs, destined for the head of the combine tree —
//! chunk continuity admits them nowhere else (see `build_deferred_program`) — where the digest
//! returned here becomes what the guest's own `deferred_proofs_digest` must match once the chain
//! closes at the root.
//!
//! A tree still only CLOSES when the guest's own digest matches what these nodes built: the root
//! pins the chain's left end to zero and its right end to that digest, so a node spliced in
//! without a guest that called `verify_pico_proof` yields a root that does not verify, rather
//! than one that verifies while attesting less than it claims.
//!
//! Proving keys are keygen'd lazily and deduplicated by child layout: a sub-program's root shape
//! follows its own chunk count, so a batch of sub-proofs can need more than one node shape. Under
//! the whitelist every sub-proof is a combine-tier root, so there is exactly one: the node pads to
//! the combine tier too, and its VK is the one whitelist leaf this machine adds
//! ([`DeferredMachine::preregister`]).

use std::{collections::HashMap, sync::Arc};

use p3_field::PrimeCharacteristicRing;

use crate::{
    compiler::recursion::program::RecursionProgram,
    emulator::recursion::public_values::RECURSION_PUBLIC_VALUES_COL_MAP,
    instances::chiptype::recursion_chiptype::RecursionChipType,
    machine::chip::MetaChip,
    mle::{
        compiler::recursion::{ConvertVerifierCircuit, RecursionVkLayout},
        machine::{
            convert::ProofWithVk,
            exe::RiscvVmVk,
            recursion::{
                build_proving_ctx, extract_recursion_vk_layout, pad_recursion_program,
                recursion_air_refs_with_preprocessed, recursion_public_values,
                recursion_vk_layouts_equal, setup_for_deferred_with_program, CombineChild, Engine,
                Kb, Sc,
            },
            shape::RecursionTier,
            vk_map::{vk_identity, MleVkMap},
        },
    },
    primitives::{consts::DIGEST_SIZE, hash_deferred_proof},
};
use pico_mle_core::{
    config::soundness::{admit_production_vk, UnderBudgetError},
    keygen::types::{MultiStarkProvingKey, MultiStarkVerifyingKey},
    protocol::proof::Proof,
    prover::{DeviceDataTransporter, DeviceMultiStarkProvingKey},
    StarkEngine, SystemParams,
};

#[cfg(feature = "cuda")]
use crate::mle::machine::recursion::gpu;

/// One lazily-keygen'd deferred shape: `(child layout, program, pk, vk)`.
type DeferredPkEntry = (
    RecursionVkLayout,
    Arc<RecursionProgram<Kb>>,
    DeferredKey,
    Arc<MultiStarkVerifyingKey<Sc>>,
);

/// A node's proving key, where the machine proves: on the host, or on the GPU it was told to use
/// ([`DeferredMachine::use_device`]).
enum DeferredKey {
    Host(MultiStarkProvingKey<Sc>),
    #[cfg(feature = "cuda")]
    Device(DeviceMultiStarkProvingKey<gpu::GpuPbKb>),
}

/// The host keys of a chain, each as the host engine proves with it, by their index in the machine.
type HostKeys = HashMap<usize, DeviceMultiStarkProvingKey<<Engine as StarkEngine>::PB>>;

pub struct DeferredMachine {
    pub engine: Engine,
    /// Lazily grown; deduplicated by child layout.
    pks: Vec<DeferredPkEntry>,
    pub chips: Vec<MetaChip<Kb, RecursionChipType<Kb>>>,
    /// The MAIN program's exe identity. Every node publishes its digest and entry pc, and
    /// cross-child continuity forces both to agree with the execution leaves.
    riscv_vm_vk: RiscvVmVk,
    vk_verification: bool,
    /// The whitelist (vk_verification mode): the root each node witnesses and the path proving
    /// its child a member. Supplied via [`Self::set_vk_map`].
    vk_map: Option<Arc<MleVkMap>>,
    /// Test hook: skip the host-side whitelist checks so a bad sub-proof reaches the circuit.
    skip_host_checks: bool,
    /// Test hook: keygen nodes without the requirement that the sub-proof defers nothing.
    admit_nested: bool,
    /// The value of the global LogUp's chain every node passes through: the chain's initial
    /// value, which chunk 1 starts at, or a test's forged one.
    global_chain: [Kb; DIGEST_SIZE],
    /// Test hook: keygen nodes whose own fraction of the global LogUp is `(0, 0)`.
    zero_denominator: bool,
    /// Test hook: every key of this machine carries this pre-hash, not its own.
    forged_pre_hash: Option<[Kb; DIGEST_SIZE]>,
    /// The GPU engine the nodes are keygen'd and proved with, once [`Self::use_device`] was
    /// called. Verifying stays on the host.
    #[cfg(feature = "cuda")]
    device: Option<gpu::GpuEngineKb>,
}

impl DeferredMachine {
    /// Deferred nodes prove under the same params as convert and combine (uniform child-verify
    /// cost across the tree).
    pub fn new(params: SystemParams, riscv_vm_vk: RiscvVmVk, vk_verification: bool) -> Self {
        Self {
            engine: StarkEngine::new(params),
            pks: Vec::new(),
            chips: RecursionChipType::<Kb>::mle_recursion_chips(),
            riscv_vm_vk,
            vk_verification,
            vk_map: None,
            skip_host_checks: false,
            admit_nested: false,
            global_chain: pico_mle_core::global_logup::chain_iv(),
            zero_denominator: false,
            forged_pre_hash: None,
            #[cfg(feature = "cuda")]
            device: None,
        }
    }

    /// Keygen and prove the nodes on a GPU from here on: the card the calling thread is bound to
    /// when it keygens or proves. Before the first keygen, so no key of this machine is a host one.
    #[cfg(feature = "cuda")]
    pub fn use_device(&mut self) {
        assert!(self.pks.is_empty(), "use_device after a keygen");
        assert!(
            self.forged_pre_hash.is_none(),
            "a forged pre-hash is a host key's"
        );
        self.device = Some(StarkEngine::new(self.engine.params().clone()));
    }

    /// Negative tests only: let a sub-proof the host checks would refuse reach the circuit, which
    /// is what has to reject it.
    pub fn skip_host_checks_for_testing(&mut self) {
        self.skip_host_checks = true;
    }

    /// Negative tests only: have every node pass `value` through the global LogUp's chain, not
    /// the initial value its neighbours meet it with. The parent's continuity check has to
    /// refuse the node.
    pub fn set_global_chain_for_testing(&mut self, value: [Kb; DIGEST_SIZE]) {
        self.global_chain = value;
    }

    /// Negative tests only: keygen every node of this machine with `(0, 0)` as its own fraction
    /// of the global LogUp, where an honest node has `(0, 1)`. The root has to refuse a tree
    /// with such a node in it. Before the first keygen, so no key of this machine is the honest
    /// one.
    pub fn zero_denominator_for_testing(&mut self) {
        assert!(
            self.pks.is_empty(),
            "zero_denominator_for_testing after a keygen"
        );
        self.zero_denominator = true;
    }

    /// Negative tests only: keygen every node of this machine without the requirement that its
    /// sub-proof's own deferred digest is zero, as the control for a case that must fail on it.
    /// Before the first keygen, so no key of this machine has the requirement.
    pub fn admit_nested_for_testing(&mut self) {
        assert!(
            self.pks.is_empty(),
            "admit_nested_for_testing after a keygen"
        );
        self.admit_nested = true;
    }

    /// Negative tests only: every key of this machine carries `pre_hash` where its own would
    /// be, and its nodes are proved and verify under that key. With another row's pre-hash that
    /// is the honest node's commitment under a pre-hash that is not its row's: the key a
    /// whitelist parent has to refuse at the node's row even where a whitelist lists the pair.
    /// Before the first keygen, so no key of this machine is the honest one.
    pub fn forge_pre_hash_for_testing(&mut self, pre_hash: [Kb; DIGEST_SIZE]) {
        assert!(
            self.pks.is_empty(),
            "forge_pre_hash_for_testing after a keygen"
        );
        #[cfg(feature = "cuda")]
        assert!(self.device.is_none(), "a forged pre-hash is a host key's");
        self.forged_pre_hash = Some(pre_hash);
    }

    /// Supply the whitelist (vk_verification mode; call before proving).
    pub fn set_vk_map(&mut self, map: Arc<MleVkMap>) {
        assert!(self.vk_verification, "vk_map without vk_verification");
        self.vk_map = Some(map);
    }

    /// Keygen the node over a combine-tier child (`CombineMachine::combine_tier_child_layout`) and
    /// return its VK: under the whitelist, the only deferred shape there is, hence the whitelist
    /// leaf `mle_build_vk_map` adds for it.
    pub fn preregister(
        &mut self,
        combine_tier: &RecursionVkLayout,
    ) -> Result<Arc<MultiStarkVerifyingKey<Sc>>, UnderBudgetError> {
        let idx = self.keygen_for(combine_tier)?;
        Ok(self.pks[idx].3.clone())
    }

    /// Find-or-keygen the proving key for a child shape. Returns the `pks` index.
    fn keygen_for(&mut self, layout: &RecursionVkLayout) -> Result<usize, UnderBudgetError> {
        if let Some(idx) = self
            .pks
            .iter()
            .position(|(l, ..)| recursion_vk_layouts_equal(l, layout))
        {
            return Ok(idx);
        }
        let mut program = if self.admit_nested {
            ConvertVerifierCircuit::build_deferred_program_admitting_nested_for_testing::<Kb>(
                layout,
                self.vk_verification,
            )
        } else if self.zero_denominator {
            ConvertVerifierCircuit::build_deferred_program_with_zero_denominator_for_testing::<Kb>(
                layout,
                self.vk_verification,
            )
        } else {
            ConvertVerifierCircuit::build_deferred_program::<Kb>(layout, self.vk_verification)
        };
        // Whitelist mode pads to the combine tier, as combine does, so the node's lean pre_hash
        // is the combine-tier one: to a parent it is just another B-shaped child, and the
        // standard node shapes already cover every pair it can sit in.
        if self.vk_verification {
            pad_recursion_program("deferred", &mut program, RecursionTier::Combine);
        }
        let program = Arc::new(program);
        let stats = program.stats();
        tracing::info!(
            "deferred keygen: child_W={} instrs: base_alu={} ext_alu={} total={}",
            layout.stacking_widths.iter().sum::<usize>(),
            stats.get("BaseAlu").copied().unwrap_or(0),
            stats.get("ExtAlu").copied().unwrap_or(0),
            stats.values().sum::<usize>(),
        );
        #[cfg(feature = "cuda")]
        let on_device = self
            .device
            .as_ref()
            .map(|engine| self.keygen_on_device(engine, &program));
        #[cfg(feature = "cuda")]
        let keyed = on_device.unwrap_or_else(|| self.keygen_on_host(&program));
        #[cfg(not(feature = "cuda"))]
        let keyed = self.keygen_on_host(&program);
        let (key, vk, backend) = keyed;
        admit_production_vk("deferred", backend, &vk)?;
        self.pks.push((layout.clone(), program, key, Arc::new(vk)));
        Ok(self.pks.len() - 1)
    }

    fn keygen_on_host(
        &self,
        program: &Arc<RecursionProgram<Kb>>,
    ) -> (DeferredKey, MultiStarkVerifyingKey<Sc>, &'static str) {
        let airs = recursion_air_refs_with_preprocessed(program);
        let (mut pk, mut vk) = self.engine.keygen_merged_preprocessed(&airs);
        if let Some(pre_hash) = self.forged_pre_hash {
            // The prover's transcript starts from the proving key's copy, the verifier's from
            // the verifying key's.
            pk.vk_pre_hash = pre_hash;
            vk.pre_hash = pre_hash;
        }
        (DeferredKey::Host(pk), vk, "cpu")
    }

    #[cfg(feature = "cuda")]
    fn keygen_on_device(
        &self,
        engine: &gpu::GpuEngineKb,
        program: &Arc<RecursionProgram<Kb>>,
    ) -> (DeferredKey, MultiStarkVerifyingKey<Sc>, &'static str) {
        let (vk, d_pk) = gpu::keygen_recursion_gpu(
            engine,
            program,
            &self.chips,
            crate::mle::machine::riscv::bound_device(),
        );
        // The recursion AIRs' kernels: compiled once per process, as for a convert key.
        cuda_mle::warmup_jit_kernels::<cuda_mle::hash_scheme::KoalaBearPoseidon2HashScheme>(&d_pk);
        (DeferredKey::Device(d_pk), vk, "gpu")
    }

    /// Prove one node per sub-proof, chaining the digest from zero.
    ///
    /// Returns the nodes in chain order — which is also the order they must take at the head of
    /// the combine tree — and the final digest.
    pub fn prove_chain(
        &mut self,
        sub_proofs: &[ProofWithVk],
    ) -> eyre::Result<(Vec<ProofWithVk>, [Kb; DIGEST_SIZE])> {
        if self.vk_verification && !self.skip_host_checks {
            for (i, sub_proof) in sub_proofs.iter().enumerate() {
                self.check_whitelisted(sub_proof)
                    .map_err(|e| eyre::eyre!("sub-proof {i}: {e:#}"))?;
            }
        }
        let mut acc = [Kb::ZERO; DIGEST_SIZE];
        let mut nodes = Vec::with_capacity(sub_proofs.len());
        // Sub-proofs of the same shape share a proving key; transport each one to the device once
        // for the whole chain rather than once per node (combine does the same per layer).
        let mut host_keys = HostKeys::new();
        for sub_proof in sub_proofs {
            nodes.push(self.prove_checked(sub_proof, acc, &mut host_keys)?);
            acc = chain_step(&acc, &sub_proof.0)?;
        }
        Ok((nodes, acc))
    }

    /// Prove the node of one sub-proof, which takes the chain from `start` one step on. The nodes
    /// of a chain do not depend on one another, so each can be proved on a machine of its own from
    /// the value [`chain_starts`] gives it.
    pub fn prove_node(
        &mut self,
        sub_proof: &ProofWithVk,
        start: [Kb; DIGEST_SIZE],
    ) -> eyre::Result<ProofWithVk> {
        if self.vk_verification && !self.skip_host_checks {
            self.check_whitelisted(sub_proof)?;
        }
        self.prove_checked(sub_proof, start, &mut HostKeys::new())
    }

    fn prove_checked(
        &mut self,
        (proof, vk): &ProofWithVk,
        start: [Kb; DIGEST_SIZE],
        host_keys: &mut HostKeys,
    ) -> eyre::Result<ProofWithVk> {
        let layout = extract_recursion_vk_layout(vk, Some(proof));
        let idx = self.keygen_for(&layout)?;
        let (_, program, key, node_vk) = &self.pks[idx];
        let child: CombineChild = (vk.clone(), proof.clone(), layout);
        // The nodes sit right before chunk 1, after the global LogUp's own nodes, so the
        // chain value they pass through is the one chunk 1 starts at.
        let (_, record) = setup_for_deferred_with_program(
            &child,
            Arc::clone(program),
            start,
            self.global_chain,
            self.riscv_vm_vk.digest(),
            self.riscv_vm_vk.pc_start,
            self.vk_map.as_deref(),
        );
        let node = match key {
            DeferredKey::Host(pk) => {
                let ctx = build_proving_ctx(&record, &self.chips, "deferred");
                let d_pk = host_keys
                    .entry(idx)
                    .or_insert_with(|| self.engine.device().transport_pk_to_device(pk));
                self.engine
                    .prove(d_pk, ctx)
                    .map_err(|e| eyre::eyre!("deferred node prove failed: {e:?}"))?
            }
            #[cfg(feature = "cuda")]
            DeferredKey::Device(d_pk) => {
                let engine = self.device.as_ref().expect("a device key has its engine");
                let ctx = gpu::build_ctx_gpu(
                    &record,
                    &self.chips,
                    crate::mle::machine::riscv::bound_device(),
                    "deferred",
                );
                if crate::mle::env_flag("MLE_RECURSION_TRACE_COMPARE") {
                    gpu::assert_ctx_matches_cpu(&ctx, &record, &self.chips);
                }
                cuda_mle::set_prove_phase("deferred");
                engine
                    .prove(d_pk, ctx)
                    .map_err(|e| eyre::eyre!("deferred node prove failed: {e:?}"))?
            }
        };
        Ok((node, node_vk.clone()))
    }

    /// What the circuit would reject anyway, said up front: under the whitelist a sub-proof must be
    /// a complete root whose VK is a member, proved under this map's root.
    fn check_whitelisted(&self, (proof, vk): &ProofWithVk) -> eyre::Result<()> {
        let map = self
            .vk_map
            .as_ref()
            .ok_or_else(|| eyre::eyre!("whitelist mode without a vk map (call set_vk_map)"))?;
        let col = RECURSION_PUBLIC_VALUES_COL_MAP;
        eyre::ensure!(
            map.find(&vk_identity(vk)).is_some(),
            "its VK is not in the whitelist"
        );
        let pvs = recursion_public_values(&proof.public_values)?;
        eyre::ensure!(pvs[col.flag_complete] == Kb::ONE, "not a complete root");
        eyre::ensure!(
            col.vk_root
                .iter()
                .zip(map.root())
                .all(|(&idx, r)| pvs[idx] == r),
            "proved under another whitelist root — sub-proofs must be proved against the same \
             whitelist as the tree that consumes them"
        );
        Ok(())
    }

    /// STARK-verify a node against the honestly keygen'd VK for its shape — substituting the
    /// honest key is what stands in for whitelist membership here, as it does for combine.
    ///
    /// Deliberately only the STARK check: a deferred node's public values carry no standalone
    /// meaning (it attests a chain STEP, not a complete execution), and every relation they must
    /// satisfy is checked by the parent that consumes it — continuity, the merge and
    /// `assert_child_pv_digests`. `CombineMachine::verify`'s further public-value checks have no
    /// counterpart to make here.
    pub fn verify(&self, node: &ProofWithVk) -> eyre::Result<()> {
        let (proof, vk) = node;
        let honest = self
            .pks
            .iter()
            .find(|(_, _, _, v)| {
                v.pre_hash == vk.pre_hash
                    && v.inner.merged_preprocessed_commit == vk.inner.merged_preprocessed_commit
            })
            .ok_or_else(|| eyre::eyre!("no keygen'd deferred shape matches this node's vk"))?;
        self.engine
            .verify(&honest.3, proof)
            .map_err(|e| eyre::eyre!("deferred node failed STARK verify: {e:?}"))
    }

    pub fn num_distinct_shapes(&self) -> usize {
        self.pks.len()
    }
}

/// The digest a chain of deferred nodes over `sub_proofs` ends on, in that order, from zero:
/// what [`DeferredMachine::prove_chain`] returns beside the nodes, and what the guest's own
/// `deferred_proofs_digest` has to equal for the tree to close. Nothing is proved or checked
/// here, so a caller can hold a guest's committed digest against it before it proves a chunk.
pub fn chain_digest(sub_proofs: &[ProofWithVk]) -> eyre::Result<[Kb; DIGEST_SIZE]> {
    sub_proofs
        .iter()
        .try_fold([Kb::ZERO; DIGEST_SIZE], |acc, (proof, _)| {
            chain_step(&acc, proof)
        })
}

/// The value each node of the chain over `sub_proofs` starts from, in their order: zero for the
/// first ([`DeferredMachine::prove_node`]).
pub fn chain_starts(sub_proofs: &[ProofWithVk]) -> eyre::Result<Vec<[Kb; DIGEST_SIZE]>> {
    let mut at = [Kb::ZERO; DIGEST_SIZE];
    sub_proofs
        .iter()
        .map(|(proof, _)| {
            let next = chain_step(&at, proof)?;
            Ok(std::mem::replace(&mut at, next))
        })
        .collect()
}

/// The two ends of the deferred chain that `node` publishes: a deferred node's, or those of a node
/// over a run of them.
pub fn chain_ends(node: &ProofWithVk) -> eyre::Result<[[Kb; DIGEST_SIZE]; 2]> {
    let pvs = recursion_public_values(&node.0.public_values)?;
    let col = RECURSION_PUBLIC_VALUES_COL_MAP;
    Ok([
        col.start_reconstruct_deferred_digest,
        col.end_reconstruct_deferred_digest,
    ]
    .map(|at| at.map(|idx| pvs[idx])))
}

/// Host-side mirror of the in-circuit chain step. Same preimage and sponge as the guest's
/// `hash_deferred_proof`, which is what makes the guest's claimed digest and the tree's
/// reconstructed one comparable.
fn chain_step(prev: &[Kb; DIGEST_SIZE], child: &Proof<Sc>) -> eyre::Result<[Kb; DIGEST_SIZE]> {
    let pvs = recursion_public_values(&child.public_values)?;
    let col = RECURSION_PUBLIC_VALUES_COL_MAP;
    let vk_digest: [Kb; DIGEST_SIZE] = std::array::from_fn(|j| pvs[col.riscv_vk_digest[j]]);
    let mut pv_digest = [Kb::ZERO; 32];
    for (slot, &idx) in pv_digest.iter_mut().zip(
        col.committed_value_digest
            .iter()
            .flat_map(|word| word.0.iter()),
    ) {
        *slot = pvs[idx];
    }
    Ok(hash_deferred_proof(prev, &vk_digest, &pv_digest))
}

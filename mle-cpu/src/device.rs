//! [CpuDevice] implementation: TraceCommitter, DeviceDataTransporter, MultiRapProver,
//! OpeningProver.

use getset::Getters;
use itertools::Itertools;
use p3_field::{ExtensionField, Field, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use p3_util::log2_strict_usize;
use pico_mle_core::{
    keygen::types::{merged_preprocessed_mat_indices, MultiStarkProvingKey},
    poly::{
        matrix::{ColMajorMatrix, StridedColMajorMatrixView},
        Squarable,
    },
    proof::{BatchConstraintProof, GkrProof, StackingProof, WhirProof},
    protocol::stacking::{StackedLayout, StackedPcsError},
    prover::{
        error::HostProverError, evaluator::InteractionEvalPlan, stacked_pcs::StackedPcsData,
        stacked_reduction::prove_stacked_opening_reduction, CommittedTraceData,
        DeviceDataTransporter, DeviceMultiStarkProvingKey, DeviceStarkProvingKey, MultiRapProver,
        OpeningProver, ProverDevice, ProvingContext, TraceCommitter,
    },
    FiatShamirTranscript, StarkProtocolConfig, SystemParams,
};
use tracing::instrument;

use crate::{
    backend::CpuBackend,
    merkle::{rs_encode_and_merkle_cpu, CpuMerkleTree},
    pcs_data::CpuStackedPcsData,
    stacked_reduction::StackedReductionCpu,
};

/// Row-major CPU prover device.
#[derive(Clone, Getters, derive_new::new)]
pub struct CpuDevice<SC> {
    #[getset(get = "pub")]
    config: SC,
    /// See [`Self::set_keep_commit_matrices`].
    #[new(value = "true")]
    keep_commit_matrices: bool,
}

impl<SC: StarkProtocolConfig> CpuDevice<SC> {
    pub fn params(&self) -> &SystemParams {
        self.config.params()
    }

    /// Whether [`TraceCommitter::commit`] keeps the stacked matrix and its codeword in the data
    /// it returns. On by default: the data then opens on its own, which a table committed apart
    /// from a prove needs (a cached main).
    ///
    /// Off, a commit returns the layout and the tree's digest layers alone, and frees the
    /// stacked matrix and the codeword once the rows are hashed. That is for a device whose
    /// commits are a prove's common main: [`OpeningProver::prove_openings`] is handed the
    /// traces again, stacks them again and encodes the codeword when it opens rows of it.
    /// Between the two, while the constraints are proved, the matrices are not read, and they
    /// are three times the stacked cells at `log_blowup = 1`. The GPU device drops the same two
    /// (`cache_stacked_matrix`, `cache_rs_code_matrix`). The proof is the same either way.
    pub fn set_keep_commit_matrices(&mut self, keep: bool) {
        self.keep_commit_matrices = keep;
    }

    /// [`Self::set_keep_commit_matrices`]'s setting.
    pub fn keeps_commit_matrices(&self) -> bool {
        self.keep_commit_matrices
    }
}

/// Rows a task of [`stack_row_major`] transposes: its writes, a column's worth of this many
/// cells for every column of the trace, stay in cache while the rows are read in order.
const STACK_ROWS_PER_TASK: usize = 1 << 10;

/// The stacked matrix `Q_T` of `traces` and its layout: what
/// [`stacked_matrix`](pico_mle_core::prover::stacked_pcs::stacked_matrix) builds from the
/// traces' column-major copies, built from the row-major traces themselves. The traces must be
/// in the same height-sorted order.
///
/// A layout places a trace's columns one after another, each in a slot of its lifted height, so
/// a trace's part of the stacked matrix is the trace transposed, and the stacked matrix is those
/// parts end to end. Each trace is transposed a block of rows at a time, the blocks in parallel.
#[instrument(name = "stacked_matrix", skip_all)]
pub(crate) fn stack_row_major<F: Field>(
    l_skip: usize,
    n_stack: usize,
    traces: &[&RowMajorMatrix<F>],
) -> Result<(ColMajorMatrix<F>, StackedLayout), StackedPcsError> {
    // A trace has columns: its height is read off them, as the column-major copy read it.
    let heights = traces
        .iter()
        .map(|trace| trace.values.len() / trace.width)
        .collect_vec();
    let sorted_meta = traces
        .iter()
        .zip(&heights)
        .map(|(trace, &height)| (trace.width, log2_strict_usize(height)))
        .collect_vec();
    let layout = StackedLayout::new(l_skip, l_skip + n_stack, sorted_meta)?;
    let total_cells: usize = traces
        .iter()
        .zip(&heights)
        .map(|(trace, &height)| height.max(1 << l_skip) * trace.width)
        .sum();
    let height = 1usize << (l_skip + n_stack);
    let width = total_cells.div_ceil(height);
    let mut q_mat = F::zero_vec(
        width
            .checked_mul(height)
            .ok_or(StackedPcsError::StackedMatrixOverflow)?,
    );

    // Each trace's part, in the layout's order: its columns' slots are contiguous.
    let mut rest = q_mat.as_mut_slice();
    let mut handed_out = 0;
    let mut parts = Vec::with_capacity(traces.len());
    for (mat_idx, (trace, &trace_height)) in traces.iter().zip(&heights).enumerate() {
        let first = &layout.sorted_cols[layout.mat_starts[mat_idx]].slice;
        let slot = first.len(l_skip);
        assert_eq!(
            first.col_idx * height + first.row_idx,
            handed_out,
            "the layout places the traces end to end"
        );
        let (part, tail) = rest.split_at_mut(slot * trace.width);
        rest = tail;
        handed_out += slot * trace.width;
        parts.push((*trace, trace_height, slot, first.stride(l_skip), part));
    }
    parts
        .into_par_iter()
        .for_each(|(trace, trace_height, slot, stride, part)| {
            let w = trace.width;
            if stride != 1 {
                // Shorter than `2^l_skip`: a handful of rows, written with a stride.
                for (c, column) in part.chunks_exact_mut(slot).enumerate() {
                    for r in 0..trace_height {
                        column[r * stride] = trace.values[r * w + c];
                    }
                }
                return;
            }
            // `blocks[b][c]` is column `c`'s rows of block `b`.
            let mut columns = part
                .chunks_exact_mut(slot)
                .map(|column| column.chunks_mut(STACK_ROWS_PER_TASK))
                .collect_vec();
            let blocks = (0..slot.div_ceil(STACK_ROWS_PER_TASK))
                .map(|_| {
                    columns
                        .iter_mut()
                        .map(|column| column.next().expect("a block of every column"))
                        .collect_vec()
                })
                .collect_vec();
            blocks
                .into_par_iter()
                .zip(trace.values.par_chunks(STACK_ROWS_PER_TASK * w))
                .for_each(|(mut block, rows)| {
                    for (r, row) in rows.chunks_exact(w).enumerate() {
                        for (column, &value) in block.iter_mut().zip(row) {
                            column[r] = value;
                        }
                    }
                });
        });
    Ok((ColMajorMatrix::new(q_mat, width), layout))
}

impl<SC, TS> ProverDevice<CpuBackend<SC>, TS> for CpuDevice<SC>
where
    SC: StarkProtocolConfig,
    SC::F: Ord,
    SC::EF: TwoAdicField + ExtensionField<SC::F> + Ord,
    TS: FiatShamirTranscript<SC>,
{
    type Error = HostProverError;
}

impl<SC: StarkProtocolConfig> TraceCommitter<CpuBackend<SC>> for CpuDevice<SC>
where
    SC::F: Ord,
{
    type Error = HostProverError;

    // The tuple return mirrors the HAL trait method's signature, so it can't be aliased away here.
    #[allow(clippy::type_complexity)]
    #[instrument(level = "info", name = "trace_commit_cpu", skip_all)]
    fn commit(
        &self,
        traces: &[&RowMajorMatrix<SC::F>],
    ) -> Result<(SC::Digest, CpuStackedPcsData<SC::F, SC::Digest>), Self::Error> {
        let params = self.params();
        // Stacked straight from the row-major traces: no column-major copy of them is made.
        let (q_trace, layout) = stack_row_major(params.l_skip, params.n_stack, traces)?;
        let tree = rs_encode_and_merkle_cpu(
            self.config().hasher(),
            params.l_skip,
            params.log_blowup,
            &q_trace,
            1 << params.k_whir(),
        );
        let root = tree.root()?;
        let mut data = CpuStackedPcsData::new(layout, q_trace, tree);
        if !self.keep_commit_matrices {
            data.drop_matrices();
        }
        Ok((root, data))
    }
}

impl<SC, TS> MultiRapProver<CpuBackend<SC>, TS> for CpuDevice<SC>
where
    SC: StarkProtocolConfig,
    SC::EF: TwoAdicField + ExtensionField<SC::F>,
    TS: FiatShamirTranscript<SC>,
{
    type PartialProof = (GkrProof<SC>, BatchConstraintProof<SC>);
    type Artifacts = Vec<SC::EF>;

    type Error = HostProverError;

    fn prove_rap_constraints(
        &self,
        transcript: &mut TS,
        mpk: &DeviceMultiStarkProvingKey<CpuBackend<SC>>,
        ctx: &ProvingContext<CpuBackend<SC>>,
    ) -> Result<((GkrProof<SC>, BatchConstraintProof<SC>), Vec<SC::EF>), Self::Error> {
        let pico_mle_core::prover::ZerocheckLogupProof {
            gkr,
            batch,
            eval_point,
        } = crate::logup_zerocheck::prove_zerocheck_and_logup::<SC, _>(transcript, mpk, ctx)?;
        Ok(((gkr, batch), eval_point))
    }
}

impl<SC, TS> OpeningProver<CpuBackend<SC>, TS> for CpuDevice<SC>
where
    SC: StarkProtocolConfig,
    SC::F: Ord,
    SC::EF: TwoAdicField + ExtensionField<SC::F> + Ord,
    TS: FiatShamirTranscript<SC>,
{
    type OpeningProof = (StackingProof<SC>, WhirProof<SC>);
    type OpeningPoints = Vec<SC::EF>;

    type Error = HostProverError;

    fn prove_openings(
        &self,
        transcript: &mut TS,
        mpk: &DeviceMultiStarkProvingKey<CpuBackend<SC>>,
        ctx: ProvingContext<CpuBackend<SC>>,
        mut common_main_pcs_data: CpuStackedPcsData<SC::F, SC::Digest>,
        r: Vec<SC::EF>,
    ) -> Result<(StackingProof<SC>, WhirProof<SC>), Self::Error> {
        let params = self.params();

        let (pre_cached_pcs_data_per_commit, need_rot_per_commit) = mpk.opening_prologue(&ctx);

        // A commit that did not keep its stacked matrix (`set_keep_commit_matrices`) is given it
        // back from the traces it was made over, stacked as the commit stacked them: `ctx` is in
        // the order the commit saw.
        if !common_main_pcs_data.has_matrix() {
            let traces = ctx
                .common_main_traces()
                .map(|(_, trace)| trace)
                .collect_vec();
            let (q_trace, layout) = stack_row_major(params.l_skip, params.n_stack, &traces)?;
            assert_eq!(
                layout.sorted_cols.len(),
                common_main_pcs_data.layout.sorted_cols.len(),
                "the traces stack as they were committed"
            );
            common_main_pcs_data.restack(q_trace);
        }
        // The opening reads the stacked matrices, not the traces: the prologue took the
        // preprocessed and cached data it needs, so the traces go before the reduction's and
        // WHIR's own buffers come.
        drop(ctx);

        let mut stacked_per_commit = vec![&common_main_pcs_data];
        for data in &pre_cached_pcs_data_per_commit {
            stacked_per_commit.push(data);
        }
        let (stacking_proof, u_prisma) =
            prove_stacked_opening_reduction::<SC, _, _, _, StackedReductionCpu<SC>>(
                self,
                transcript,
                params.n_stack,
                stacked_per_commit,
                need_rot_per_commit,
                &r,
            );

        let (&u0, u_rest) = u_prisma
            .split_first()
            .ok_or(pico_mle_core::prover::error::WhirProverError::UPrismaEmpty)?;
        let u_cube = u0
            .exp_powers_of_2()
            .take(params.l_skip)
            .chain(u_rest.iter().copied())
            .collect_vec();

        // Convert to col-major for WHIR
        let committed_mats = std::iter::once(&common_main_pcs_data)
            .chain(pre_cached_pcs_data_per_commit.iter().map(|d| d.as_ref()))
            .map(|d| (d.matrix(), &d.tree))
            .collect_vec();

        let whir_proof = crate::whir::prove_whir_opening_cpu::<SC, _>(
            transcript,
            self.config().hasher(),
            params.l_skip,
            params.log_blowup,
            &params.whir,
            &committed_mats,
            &u_cube,
        )?;
        Ok((stacking_proof, whir_proof))
    }
}

impl<SC: StarkProtocolConfig> DeviceDataTransporter<SC, CpuBackend<SC>> for CpuDevice<SC> {
    fn transport_pk_to_device(
        &self,
        mpk: &MultiStarkProvingKey<SC>,
    ) -> DeviceMultiStarkProvingKey<CpuBackend<SC>> {
        // Merged-preprocessed mode: convert the shared PCS data ONCE and hand each AIR a
        // view of its own matrix (`mat_view(mat_idx)`) backed by the shared data.
        // (Converting per AIR instead would multiply memory/CPU by the AIR count.)
        //
        // ⚠️ Known limitation (test coverage): unit tests cover only the ReferenceDevice
        // copy of this logic; this branch is validated by the e2e convert gates — see the
        // note in prove_openings above.
        //
        // Merged mode is carried by `merged_preprocessed_commit`, not by the host PCS data: a key
        // whose commit was deferred to an external committer carries the value with no data. Such
        // a key cannot be transported here — there is nothing to take the per-AIR views from —
        // and falling through to per-air mode would build a proving key that skips the merged
        // commit against a vk that still expects it, a transcript divergence with no error here.
        // Reject it loudly instead, and read the value from the SSOT field rather than recomputing
        // it from the data.
        assert_eq!(
            mpk.merged_preprocessed_commit.is_some(),
            mpk.merged_preprocessed_data.is_some(),
            "merged-preprocessed key with a deferred commit cannot be CPU-transported: it carries \
             no host PCS data (see MultiStarkProvingKey::patch_merged_preprocessed_commit)"
        );
        let merged = mpk.merged_preprocessed_data.as_ref().map(|d| {
            let commit = mpk
                .merged_preprocessed_commit
                .expect("host merged PCS data implies a merged commitment (asserted above)");
            let cpu_data = std::sync::Arc::new(stacked_pcs_data_to_cpu::<SC>(d));
            (commit, cpu_data)
        });
        let merged_mat_indices = merged.is_some().then(|| {
            merged_preprocessed_mat_indices(
                mpk.per_air
                    .iter()
                    .map(|pk| pk.vk.preprocessed_data.as_ref().map(|pd| pd.hypercube_dim)),
            )
        });

        let per_air = mpk
            .per_air
            .iter()
            .enumerate()
            .map(|(air_idx, pk)| {
                let preprocessed_data = if let Some((commit, cpu_data)) = &merged {
                    let host_data = mpk.merged_preprocessed_data.as_ref().unwrap();
                    merged_mat_indices.as_ref().unwrap()[air_idx].map(|mat_idx| {
                        let view: StridedColMajorMatrixView<'_, SC::F> =
                            host_data.mat_view(mat_idx);
                        CommittedTraceData {
                            commitment: *commit,
                            trace: view.to_row_major_matrix(),
                            data: cpu_data.clone(),
                        }
                    })
                } else {
                    pk.preprocessed_data.as_ref().map(|d| {
                        let view: StridedColMajorMatrixView<'_, SC::F> = d.mat_view(0);
                        let trace = view.to_row_major_matrix();
                        CommittedTraceData {
                            commitment: d.commit().unwrap(),
                            trace,
                            data: std::sync::Arc::new(stacked_pcs_data_to_cpu::<SC>(d)),
                        }
                    })
                };
                DeviceStarkProvingKey {
                    air_name: pk.air_name.clone(),
                    vk: pk.vk.clone(),
                    preprocessed_data,
                    other_data: InteractionEvalPlan::from_dag(&pk.vk.symbolic_constraints),
                    symbolic_constraints_cache: std::sync::OnceLock::new(),
                }
            })
            .collect();
        DeviceMultiStarkProvingKey::new(
            per_air,
            mpk.trace_height_constraints.clone(),
            mpk.max_constraint_degree,
            mpk.params.clone(),
            mpk.vk_pre_hash,
            merged,
        )
    }

    fn transport_matrix_to_device(&self, matrix: &ColMajorMatrix<SC::F>) -> RowMajorMatrix<SC::F> {
        let view: StridedColMajorMatrixView<'_, SC::F> = matrix.as_view().into();
        view.to_row_major_matrix()
    }

    /// This device's native matrix *is* row-major, so skip the HAL default's
    /// row-major → col-major → row-major round-trip.
    fn transport_row_major_matrix_to_device(
        &self,
        matrix: &RowMajorMatrix<SC::F>,
    ) -> RowMajorMatrix<SC::F> {
        matrix.clone()
    }

    fn transport_pcs_data_to_device(
        &self,
        pcs_data: &StackedPcsData<SC::F, SC::Digest>,
    ) -> CpuStackedPcsData<SC::F, SC::Digest> {
        stacked_pcs_data_to_cpu::<SC>(pcs_data)
    }

    fn transport_matrix_from_device_to_host(
        &self,
        matrix: &RowMajorMatrix<SC::F>,
    ) -> ColMajorMatrix<SC::F> {
        ColMajorMatrix::from_row_major(matrix)
    }
}

/// Convert the canonical host-format [`StackedPcsData`] (col-major Merkle backing) to the CPU
/// device's [`CpuStackedPcsData`] (row-major backing).
///
/// The eval matrix is cloned as-is (col-major); only the Merkle tree's backing matrix is
/// transposed to row-major. The `digest_layers` are reused verbatim: transposing the backing
/// changes only the in-memory layout of each leaf's row, not the row's contents, so the leaf
/// hashes — and therefore every digest layer and the root — are unchanged.
fn stacked_pcs_data_to_cpu<SC: StarkProtocolConfig>(
    pcs_data: &StackedPcsData<SC::F, SC::Digest>,
) -> CpuStackedPcsData<SC::F, SC::Digest> {
    // Transpose the col-major Merkle backing to row-major via the same helper
    // `transport_matrix_to_device` uses (a stride-1 view over the dense `ColMajorMatrix`).
    let cm_backing = pcs_data.tree.backing_matrix();
    let view: StridedColMajorMatrixView<'_, SC::F> = cm_backing.as_view().into();
    let rm_backing = view.to_row_major_matrix();
    let cpu_tree = CpuMerkleTree::from_raw_parts(
        rm_backing,
        pcs_data.tree.digest_layers().clone(),
        pcs_data.tree.rows_per_query(),
    );
    CpuStackedPcsData::new(pcs_data.layout.clone(), pcs_data.matrix.clone(), cpu_tree)
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeCharacteristicRing;

    use crate::{
        merkle::rs_encode_and_merkle_cpu, whir::prove_whir_opening_cpu, KoalaBearPoseidon2CpuEngine,
    };
    use pico_mle_core::{
        config::koala_bear_poseidon2::{EF, F},
        engine::koala_bear_poseidon2::KoalaBearPoseidon2RefEngine,
        poly::{
            eval_to_coeff_rs_message_with_twiddles, evals_mobius_eq_hypercube,
            matrix::ColMajorMatrix, ntt::TwiddleDft, Mle, Squarable,
        },
        prover::{stacked_pcs::stacked_commit, DeviceDataTransporter},
        test_utils::{
            test_system_params_small, InteractionsFixture11, MixtureFixture, TestFixture,
        },
        verifier::whir::verify_whir_opening,
        StarkEngine, StarkProtocolConfig,
    };

    /// The production CPU backend and the reference backend must both prove the same
    /// interaction-bearing AIR set under one verifying key. Besides the per-kernel tests, this
    /// covers the full cached-plan/fused-accumulation path on both layouts. Running it with both
    /// zero and nonzero LogUp PoW also guards the CPU transcript's grinding semantics.
    #[test]
    fn interaction_proof_verifies_on_reference_and_cpu_backends() {
        for pow_bits in [0, 2] {
            let mut params = test_system_params_small(2, 5, 3);
            params.logup.pow_bits = pow_bits;
            let ref_engine: KoalaBearPoseidon2RefEngine = StarkEngine::new(params.clone());
            let cpu_engine: KoalaBearPoseidon2CpuEngine = StarkEngine::new(params);
            let fixture = InteractionsFixture11;
            let (pk, vk) = fixture.keygen(&ref_engine);

            let ref_proof = fixture.prove(&ref_engine, &pk);
            let cpu_proof = fixture.prove(&cpu_engine, &pk);
            ref_engine.verify(&vk, &ref_proof).unwrap();
            cpu_engine.verify(&vk, &cpu_proof).unwrap();
        }
    }

    /// A device that does not keep a commit's stacked matrix and codeword proves what one that
    /// keeps them proves, field element for field element: the opening stacks the same traces
    /// and encodes the same codeword again. Without proof of work, which is searched in
    /// parallel and may settle on another witness, a proof is a function of its inputs.
    #[test]
    fn a_proof_is_the_same_whether_or_not_the_commit_keeps_its_matrices() {
        let mut params = test_system_params_small(2, 5, 3);
        params.logup.pow_bits = 0;
        params.whir.mu_pow_bits = 0;
        params.whir.folding_pow_bits = 0;
        params.whir.query_phase_pow_bits = 0;
        let keeping: KoalaBearPoseidon2CpuEngine = StarkEngine::new(params.clone());
        let mut dropping: KoalaBearPoseidon2CpuEngine = StarkEngine::new(params);
        assert!(dropping.device().keeps_commit_matrices());
        dropping.device_mut().set_keep_commit_matrices(false);

        let fixture = InteractionsFixture11;
        let (pk, vk) = fixture.keygen(&keeping);
        let kept = fixture.prove(&keeping, &pk);
        let dropped = fixture.prove(&dropping, &pk);
        keeping.verify(&vk, &dropped).unwrap();
        assert_eq!(kept, dropped);

        // Several AIRs, with preprocessed and cached traces beside a common main whose stacked
        // matrix has more columns than one batch of the encoding.
        let mixture = MixtureFixture::standard(5, keeping.config().clone());
        let stacked_height = 1 << (keeping.params().l_skip + keeping.params().n_stack);
        let common_main_cells: usize = mixture
            .generate_proving_ctx()
            .common_main_traces()
            .map(|(_, trace)| trace.values.len())
            .sum();
        assert!(common_main_cells > crate::merkle::ENCODE_COLUMN_BATCH * stacked_height);
        let (pk, vk) = mixture.keygen(&keeping);
        let kept = mixture.prove(&keeping, &pk);
        let dropped = mixture.prove(&dropping, &pk);
        keeping.verify(&vk, &dropped).unwrap();
        assert_eq!(kept, dropped);
    }

    /// The same with a cached main beside the common main: the cached data is committed apart
    /// from the prove and keeps its matrices, the common main's are dropped and had again.
    #[test]
    fn a_proof_with_cached_mains_is_the_same_without_the_common_mains_matrices() {
        use pico_mle_core::test_utils::CachedFixture11;

        let mut params = test_system_params_small(2, 5, 3);
        params.logup.pow_bits = 0;
        params.whir.mu_pow_bits = 0;
        params.whir.folding_pow_bits = 0;
        params.whir.query_phase_pow_bits = 0;
        let keeping: KoalaBearPoseidon2CpuEngine = StarkEngine::new(params.clone());
        let mut dropping: KoalaBearPoseidon2CpuEngine = StarkEngine::new(params);
        dropping.device_mut().set_keep_commit_matrices(false);

        let fixture = CachedFixture11 {
            config: keeping.config().clone(),
        };
        let (pk, vk) = fixture.keygen(&keeping);
        let kept = fixture.prove(&keeping, &pk);
        let dropped = fixture.prove(&dropping, &pk);
        keeping.verify(&vk, &dropped).unwrap();
        assert_eq!(kept, dropped);
    }

    /// A commit that does not keep its matrices returns the root, the layout and the digest
    /// layers of one that does, and nothing to open rows from until it is restacked.
    #[test]
    fn a_commit_without_its_matrices_keeps_the_root_and_the_paths() {
        use pico_mle_core::prover::TraceCommitter;

        let params = test_system_params_small(2, 4, 2);
        let engine: KoalaBearPoseidon2CpuEngine = StarkEngine::new(params);
        let keeping = engine.device().clone();
        let mut dropping = keeping.clone();
        dropping.set_keep_commit_matrices(false);

        let traces = stacking_traces(2, 4);
        let traces = traces.iter().collect::<Vec<_>>();
        let (kept_root, kept) = keeping.commit(&traces).unwrap();
        let (dropped_root, mut dropped) = dropping.commit(&traces).unwrap();
        assert_eq!(kept_root, dropped_root);
        assert!(kept.has_matrix() && kept.tree.codeword().is_some());
        assert!(!dropped.has_matrix() && dropped.tree.codeword().is_none());
        assert_eq!(kept.tree.digest_layers(), dropped.tree.digest_layers());

        // Restacked and encoded again, it opens the rows the kept one opens.
        let (q_trace, _) = super::stack_row_major(2, 4, &traces).unwrap();
        dropped.restack(q_trace);
        assert_eq!(kept.matrix().values, dropped.matrix().values);
        let codeword = crate::merkle::rs_encode_cpu(2, 1, dropped.matrix());
        for query in 0..kept.tree.query_stride() {
            assert_eq!(
                kept.tree.get_opened_rows(query).unwrap(),
                dropped.tree.get_opened_rows_from(&codeword, query).unwrap()
            );
            assert_eq!(
                kept.tree.query_merkle_proof(query).unwrap(),
                dropped.tree.query_merkle_proof(query).unwrap()
            );
        }
    }

    /// Row-major traces in stacking order for a stack of `2^(l_skip + n_stack)` rows: one of the
    /// full height, one a quarter of it, one of `2^l_skip` rows, and two shorter than that,
    /// which are written with a stride.
    fn stacking_traces(l_skip: usize, n_stack: usize) -> Vec<p3_matrix::dense::RowMajorMatrix<F>> {
        let full = l_skip + n_stack;
        [
            (full, 3),
            (full - 2, 5),
            (l_skip, 2),
            (l_skip - 1, 4),
            (0, 1),
        ]
        .into_iter()
        .enumerate()
        .map(|(k, (log_height, width))| {
            let values = (0..(width << log_height) as u32)
                .map(|v| F::from_u32(v * 7 + 1000 * k as u32 + 1))
                .collect();
            p3_matrix::dense::RowMajorMatrix::new(values, width)
        })
        .collect()
    }

    /// `stack_row_major` builds the stacked matrix and the layout `stacked_matrix` builds from
    /// the traces' column-major copies, short traces and several blocks of rows included.
    #[test]
    fn stacking_row_major_traces_gives_the_column_major_stacking() {
        use pico_mle_core::{poly::matrix::MatrixDimensions, prover::stacked_pcs::stacked_matrix};

        // The second geometry's tallest traces take several blocks of rows each.
        for (l_skip, n_stack) in [(2, 4), (4, 9)] {
            assert!((n_stack == 4) || (1 << (l_skip + n_stack - 2)) > super::STACK_ROWS_PER_TASK);
            let traces = stacking_traces(l_skip, n_stack);
            let col_major = traces
                .iter()
                .map(ColMajorMatrix::from_row_major)
                .collect::<Vec<_>>();
            let (expected, expected_layout) =
                stacked_matrix(l_skip, n_stack, &col_major.iter().collect::<Vec<_>>()).unwrap();
            let (stacked, layout) =
                super::stack_row_major(l_skip, n_stack, &traces.iter().collect::<Vec<_>>())
                    .unwrap();
            assert_eq!(stacked.width(), expected.width());
            assert_eq!(stacked.values, expected.values);
            assert_eq!(format!("{layout:?}"), format!("{expected_layout:?}"));
        }
    }

    /// Transporting a reference [`StackedPcsData`] (col-major Merkle backing) to the CPU device's
    /// [`CpuStackedPcsData`] (row-major backing) is a faithful round-trip. The load-bearing check is
    /// `get_opened_rows()`, which reads the *transposed* backing — a transpose bug would corrupt the
    /// opened rows while leaving the (reused) root and proofs intact.
    fn assert_transport_roundtrip(l_skip: usize, n_stack: usize, k_whir: usize) {
        let params = test_system_params_small(l_skip, n_stack, k_whir);
        let engine: KoalaBearPoseidon2CpuEngine = StarkEngine::new(params.clone());
        let config = engine.config();

        // A full-height, multi-column trace so the transpose is non-trivial.
        let height = 1usize << (l_skip + n_stack);
        let width = 3;
        let values: Vec<F> = (0..(width * height) as u32)
            .map(|v| F::from_u32(v + 1))
            .collect();
        let trace = ColMajorMatrix::new(values, width);

        let (root, ref_data) = stacked_commit(
            config.hasher(),
            params.l_skip,
            params.n_stack,
            params.log_blowup,
            params.k_whir(),
            &[&trace],
        )
        .unwrap();

        let cpu_data = engine.device().transport_pcs_data_to_device(&ref_data);

        // Roots agree with each other and with the value `stacked_commit` returned.
        assert_eq!(ref_data.tree.root().unwrap(), root);
        assert_eq!(cpu_data.tree.root().unwrap(), root);

        // Opened rows + authentication paths agree at *every* query index.
        let stride = ref_data.tree.query_stride();
        assert_eq!(cpu_data.tree.query_stride(), stride);
        assert!(stride > 0);
        for q in 0..stride {
            assert_eq!(
                ref_data.tree.get_opened_rows(q).unwrap(),
                cpu_data.tree.get_opened_rows(q).unwrap(),
                "opened rows diverge at query {q} for (l_skip={l_skip}, n_stack={n_stack}, k_whir={k_whir})"
            );
            assert_eq!(
                ref_data.tree.query_merkle_proof(q).unwrap(),
                cpu_data.tree.query_merkle_proof(q).unwrap(),
                "merkle proof diverges at query {q}"
            );
        }
    }

    #[test]
    fn transporter_roundtrip_matches_reference_across_geometries() {
        assert_transport_roundtrip(2, 2, 2);
        assert_transport_roundtrip(0, 3, 1);
    }

    /// The HAL's row-major host-context transport lands the same device context as the
    /// column-major one, including `cached_mains`.
    ///
    /// The RISCV driver only ever uses `AirProvingContext::simple` (`cached_mains = []`), so this
    /// is the only coverage the cached-mains loop and the row-major entry points get.
    #[test]
    fn row_major_ctx_transport_matches_col_major_and_carries_cached_mains() {
        use std::sync::Arc;

        use pico_mle_core::prover::{
            AirProvingContext, CommittedTraceData, ProvingContext, ReferenceColMajorBackend,
            RowMajorHostBackend,
        };

        let (l_skip, n_stack, k_whir) = (2usize, 2usize, 2usize);
        let params = test_system_params_small(l_skip, n_stack, k_whir);
        let engine: KoalaBearPoseidon2CpuEngine = StarkEngine::new(params.clone());
        let device = engine.device();
        let config = engine.config();

        // One cached-main trace (committed) plus a common-main trace.
        let height = 1usize << (l_skip + n_stack);
        let col_major = |off: u32, width: usize| {
            let values: Vec<F> = (0..(width * height) as u32)
                .map(|v| F::from_u32(v + off))
                .collect();
            ColMajorMatrix::new(values, width)
        };
        let cached_trace = col_major(1, 2);
        let common_trace = col_major(500, 3);

        let (commitment, cached_pcs) = stacked_commit(
            config.hasher(),
            params.l_skip,
            params.n_stack,
            params.log_blowup,
            params.k_whir(),
            &[&cached_trace],
        )
        .unwrap();
        let cached_pcs = Arc::new(cached_pcs);

        // Column-major host context (the HAL's anchor format).
        let col_ctx: ProvingContext<ReferenceColMajorBackend<_>> = ProvingContext::new(vec![(
            0,
            AirProvingContext::new(
                vec![CommittedTraceData {
                    commitment,
                    trace: cached_trace.clone(),
                    data: cached_pcs.clone(),
                }],
                common_trace.clone(),
                vec![F::ONE],
            ),
        )]);

        // The same context as a driver holds it: row-major traces, host `StackedPcsData`.
        let to_row_major = |m: &ColMajorMatrix<F>| device.transport_matrix_to_device(m);
        let row_ctx: ProvingContext<RowMajorHostBackend<_>> = ProvingContext::new(vec![(
            0,
            AirProvingContext::new(
                vec![CommittedTraceData {
                    commitment,
                    trace: to_row_major(&cached_trace),
                    data: cached_pcs.clone(),
                }],
                to_row_major(&common_trace),
                vec![F::ONE],
            ),
        )]);

        let from_col = device.transport_proving_ctx_to_device(&col_ctx);
        let from_row = device.transport_row_major_proving_ctx_to_device(&row_ctx);

        assert_eq!(from_col.per_trace.len(), 1);
        assert_eq!(from_row.per_trace.len(), 1);
        let (col_idx, col_air) = &from_col.per_trace[0];
        let (row_idx, row_air) = &from_row.per_trace[0];
        assert_eq!(col_idx, row_idx);
        assert_eq!(col_air.common_main, row_air.common_main);
        assert_eq!(col_air.public_values, row_air.public_values);

        // The cached main survived transport.
        assert_eq!(col_air.cached_mains.len(), 1);
        assert_eq!(row_air.cached_mains.len(), 1);
        let (col_cd, row_cd) = (&col_air.cached_mains[0], &row_air.cached_mains[0]);
        assert_eq!(col_cd.commitment, row_cd.commitment);
        assert_eq!(col_cd.trace, row_cd.trace);
        assert_eq!(
            col_cd.data.tree.root().unwrap(),
            row_cd.data.tree.root().unwrap()
        );
        assert_eq!(row_cd.data.tree.root().unwrap(), commitment);
    }

    /// The true per-column openings `⟨mle_col, evals_mobius_eq_hypercube(u)⟩` of an eval matrix —
    /// exactly the batched claim `prove_whir_opening_cpu` proves — computed with the prover's own
    /// MLE conversion so the two agree by construction.
    fn true_openings(eval_matrix: &ColMajorMatrix<F>, l_skip: usize, u: &[EF]) -> Vec<EF> {
        let twiddles = TwiddleDft::new(l_skip);
        let w = evals_mobius_eq_hypercube(u);
        eval_matrix
            .columns()
            .map(|col| {
                let mut mle = eval_to_coeff_rs_message_with_twiddles(col, &twiddles);
                Mle::coeffs_to_evals_inplace(&mut mle);
                w.iter().zip(&mle).map(|(&wi, &mi)| wi * mi).sum::<EF>()
            })
            .collect()
    }

    fn assert_whir_roundtrip(l_skip: usize, n_stack: usize, k_whir: usize) {
        let params = test_system_params_small(l_skip, n_stack, k_whir);
        let engine: KoalaBearPoseidon2CpuEngine = StarkEngine::new(params.clone());
        let config = engine.config();
        let hasher = config.hasher();

        // Committed eval matrix (height 2^{l_skip+n_stack}) + its CPU RS-codeword Merkle tree.
        let m = l_skip + n_stack;
        let (height, width) = (1usize << m, 2usize);
        let values: Vec<F> = (0..(width * height) as u32)
            .map(|v| F::from_u32(v + 1))
            .collect();
        let eval_matrix = ColMajorMatrix::new(values, width);
        let tree =
            rs_encode_and_merkle_cpu(hasher, l_skip, params.log_blowup, &eval_matrix, 1 << k_whir);
        let commit = tree.root().unwrap();

        // Opening point in cube form: [u0, u0², …, u0^{2^{l_skip-1}}, u_1, …, u_{n_stack}] — the
        // shape the stacked-reduction hands WHIR (see `verifier/mod.rs`'s `u_cube`).
        let u0 = EF::from_u32(0x9e37_79b9);
        let u: Vec<EF> = u0
            .exp_powers_of_2()
            .take(l_skip)
            .chain((0..n_stack).map(|i| EF::from_u32(31 + i as u32)))
            .collect();
        assert_eq!(u.len(), m);

        let openings = vec![true_openings(&eval_matrix, l_skip, &u)];
        let committed_mats = [(&eval_matrix, &tree)];

        // Prove and verify from matching fresh transcripts (WHIR observes no prior state here, so
        // both sides start in lock-step).
        let mut tp = engine.initial_transcript();
        let proof = prove_whir_opening_cpu(
            &mut tp,
            hasher,
            l_skip,
            params.log_blowup,
            &params.whir,
            &committed_mats,
            &u,
        )
        .expect("prove_whir_opening_cpu");

        let mut tv = engine.initial_transcript();
        verify_whir_opening(&mut tv, config, &proof, &openings, &[commit], &u)
            .expect("honest WHIR proof must verify");

        // Tamper #1 — a wrong opening claim (changes `claim` but not the transcript) is rejected.
        let mut bad = openings.clone();
        bad[0][0] += EF::ONE;
        let mut tv = engine.initial_transcript();
        assert!(verify_whir_opening(&mut tv, config, &proof, &bad, &[commit], &u).is_err());

        // Tamper #2 — a mutated proof (a sumcheck round evaluation) is rejected.
        let mut bad_proof = proof.clone();
        bad_proof.whir_sumcheck_polys[0][0] += EF::ONE;
        let mut tv = engine.initial_transcript();
        assert!(
            verify_whir_opening(&mut tv, config, &bad_proof, &openings, &[commit], &u).is_err()
        );

        // Tamper #3 — a wrong commitment (fails the initial-round Merkle check) is rejected.
        let mut bad_commit = commit;
        bad_commit[0] += F::ONE;
        let mut tv = engine.initial_transcript();
        assert!(
            verify_whir_opening(&mut tv, config, &proof, &openings, &[bad_commit], &u).is_err()
        );
    }

    /// `prove_whir_opening_cpu` → `verify_whir_opening` round-trips for an honest opening and rejects a
    /// tampered opening claim, proof, or commitment, across two geometries. The WHIR files otherwise
    /// have no unit coverage (exercised only end-to-end).
    #[test]
    fn whir_cpu_roundtrip_and_tamper_rejection() {
        assert_whir_roundtrip(2, 2, 2);
        assert_whir_roundtrip(0, 3, 1);
    }

    /// A global-LogUp group proof made by this backend: a proof over cached main traces, and the
    /// backend's only proof in the external LogUp challenge mode. The verifier accepts it and
    /// reads off the same fractional sum as off the reference backend's proof of the same tables.
    #[test]
    fn group_proof_agrees_with_the_reference_backend() {
        use p3_field::BasedVectorSpace;
        use pico_mle_core::{
            config::koala_bear_poseidon2::KoalaBearPoseidon2Config,
            global_logup::{
                fixtures::{commit_table, direct_sum, group_proving_ctx, table_rows, to_matrix},
                group_keygen, group_params,
            },
            prover::Prover,
            verifier::verify_with_external_logup,
        };

        type Sc = KoalaBearPoseidon2Config;
        let riscv = test_system_params_small(2, 8, 3);
        let ef = |seed: u32| EF::from_basis_coefficients_fn(|i| F::from_u32(seed + 7 * i as u32));
        let (alpha, beta) = (ef(1_000_003), ef(2_000_029));
        let rows = [
            table_rows::<F>(1, 6, 40),
            table_rows::<F>(2, 6, 64),
            table_rows::<F>(3, 5, 7),
        ];
        let riscv_config = Sc::default_from_params(riscv.clone());
        let tables: Vec<_> = rows
            .iter()
            .map(|rows| commit_table(&riscv_config, to_matrix(rows)))
            .collect();

        fn prove_and_verify<E: StarkEngine<SC = Sc>>(
            engine: &E,
            ctx: pico_mle_core::prover::ProvingContext<
                pico_mle_core::prover::ReferenceColMajorBackend<Sc>,
            >,
            (alpha, beta): (EF, EF),
        ) -> (EF, EF) {
            let pk = group_keygen(engine.config(), ctx.per_trace.len());
            let vk = pk.get_vk();
            let device = engine.device();
            let proof = engine
                .prover()
                .prove(
                    &device.transport_pk_to_device(&pk),
                    device.transport_proving_ctx_to_device(&ctx),
                )
                .expect("group proof");
            verify_with_external_logup(
                engine.config(),
                &vk,
                &proof,
                &mut engine.initial_transcript(),
                alpha,
                beta,
            )
            .expect("group proof verifies")
        }

        let ctx = || group_proving_ctx::<Sc>(tables.clone(), alpha, beta);
        let cpu: KoalaBearPoseidon2CpuEngine = StarkEngine::new(group_params(&riscv));
        let reference: KoalaBearPoseidon2RefEngine = StarkEngine::new(group_params(&riscv));
        let (p, q) = prove_and_verify(&cpu, ctx(), (alpha, beta));
        assert_eq!((p, q), prove_and_verify(&reference, ctx(), (alpha, beta)));
        let (sum, _) = direct_sum(&rows, alpha, beta);
        assert_eq!(p, sum * q);
    }
}

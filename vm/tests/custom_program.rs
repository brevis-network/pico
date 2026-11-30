//! The custom-program builder holds a child's claimed public values to the ones it published,
//! and the child's key to the layout the parent was built for. Release builds record a failed in-circuit assertion; debug builds `debug_assert!` it.
//! A parent that never uses a child's program commitment is refused when it commits.

use std::sync::Arc;

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear as Kb;
use pico_mle_core::{prover::DeviceDataTransporter, StarkEngine};
use pico_vm::{
    compiler::recursion::program::RecursionProgram,
    emulator::recursion::{
        emulator::RecursionRecord,
        public_values::{NUM_PV_ELMS_TO_HASH, RECURSION_PUBLIC_VALUES_COL_MAP},
    },
    instances::chiptype::recursion_chiptype::RecursionChipType,
    mle::{
        compiler::recursion::custom::{ChildPublics, ProgramBuilder},
        machine::recursion::*,
    },
    primitives::consts::{DIGEST_SIZE, RECURSION_NUM_PVS},
};

/// The child's public values republished, its program in slots `0..DIGEST_SIZE` (inside the
/// hashed prefix): a parent has to bind the program it verified its child against.
fn publish_binding(builder: ProgramBuilder<Kb>, publics: ChildPublics) -> RecursionProgram<Kb> {
    let mut public_values = publics.public_values;
    public_values[..DIGEST_SIZE].copy_from_slice(&publics.program);
    builder.publish(public_values)
}

fn failed(record: &RecursionRecord<Kb>) -> usize {
    record
        .assert_zero_ext_events
        .iter()
        .filter(|e| e.val.0.iter().any(|x| *x != Kb::ZERO))
        .count()
}

/// A child proof under small test parameters, its claimed public value 0 optionally replaced.
fn prove(
    program: Arc<RecursionProgram<Kb>>,
    record: &RecursionRecord<Kb>,
    forged: Option<u32>,
) -> CombineChild {
    let engine = Engine::new(pico_mle_core::SystemParams::new_for_testing(8));
    let chips = RecursionChipType::<Kb>::mle_recursion_chips();
    let airs = recursion_air_refs_with_preprocessed::<Sc>(&program);
    let (pk, vk) = engine.keygen_merged_preprocessed(&airs);
    let mut ctx = build_proving_ctx::<Sc>(record, &chips, "test");
    if let Some(x) = forged {
        for (_, trace) in &mut ctx.per_trace {
            if !trace.public_values.is_empty() {
                trace.public_values[0] = Kb::from_u32(x);
            }
        }
    }
    let d_pk = engine.device().transport_pk_to_device(&pk);
    let proof = engine.prove(&d_pk, ctx).unwrap();
    engine.verify(&vk, &proof).unwrap();
    let layout = extract_recursion_vk_layout(&vk, Some(&proof));
    (Arc::new(vk), proof, layout)
}

#[test]
fn a_custom_program_refuses_a_child_with_forged_public_values() {
    // The child publishes 5 in slot 0 and takes no hints.
    let mut builder = ProgramBuilder::<Kb>::new();
    let mut public_values = vec![builder.zero(); RECURSION_NUM_PVS];
    public_values[0] = builder.constant(5);
    let program = Arc::new(builder.publish(public_values));
    let (record, _) = setup_for_custom_program(&[], program.clone());
    assert_eq!(failed(&record), 0);
    assert_eq!(record.public_values.as_array()[0], Kb::from_u32(5));

    for (forged, expect_clean) in [(None, true), (Some(999), false)] {
        // The forged child still verifies on its own: its PublicValues AIR binds the digest only.
        let child = prove(program.clone(), &record, forged);
        let mut builder = ProgramBuilder::<Kb>::new();
        let publics = builder.verify_child(&child.2);
        let parent = Arc::new(publish_binding(builder, publics));
        let clean = std::panic::catch_unwind(move || {
            failed(&setup_for_custom_program(&[child], parent).0) == 0
        })
        .unwrap_or(false);
        assert_eq!(clean, expect_clean, "forged: {forged:?}");
    }
}

/// The child's vk pre-hash is a constant of the parent, not a witness: a parent built for a
/// layout with another pre-hash refuses a child that verifies on its own.
#[test]
fn a_custom_program_refuses_a_child_of_another_pre_hash() {
    let builder = ProgramBuilder::<Kb>::new();
    let public_values = vec![builder.zero(); RECURSION_NUM_PVS];
    let program = Arc::new(builder.publish(public_values));
    let (record, _) = setup_for_custom_program(&[], program.clone());

    for (other_pre_hash, expect_clean) in [(false, true), (true, false)] {
        let child = prove(program.clone(), &record, None);
        let mut layout = child.2.clone();
        if other_pre_hash {
            layout.vk_pre_hash[0] ^= 1;
        }
        let mut builder = ProgramBuilder::<Kb>::new();
        let publics = builder.verify_child(&layout);
        let parent = Arc::new(publish_binding(builder, publics));
        let clean = std::panic::catch_unwind(move || {
            failed(&setup_for_custom_program(&[child], parent).0) == 0
        })
        .unwrap_or(false);
        assert_eq!(clean, expect_clean, "other pre-hash: {other_pre_hash}");
    }
}

/// The pre-hash covers the child's machine and shape, not its program: a parent that republishes
/// only the child's public values would take a child of any program of that layout. The builder
/// refuses such a parent before it is ever proved.
#[test]
#[should_panic(expected = "program commitment (word 0) is never used")]
fn a_custom_program_that_ignores_its_childs_program_is_refused() {
    let builder = ProgramBuilder::<Kb>::new();
    let public_values = vec![builder.zero(); RECURSION_NUM_PVS];
    let program = Arc::new(builder.publish(public_values));
    let (record, _) = setup_for_custom_program(&[], program.clone());
    let child = prove(program, &record, None);

    let mut builder = ProgramBuilder::<Kb>::new();
    let publics = builder.verify_child(&child.2);
    builder.publish(publics.public_values);
}

/// `exit_code` is outside the hashed prefix, so the public-value digest does not bind it: a word of
/// the child's program published there alone is not used.
#[test]
#[should_panic(expected = "program commitment (word 0) is never used")]
fn a_child_program_word_outside_the_hashed_prefix_is_not_a_binding() {
    let col = RECURSION_PUBLIC_VALUES_COL_MAP;
    assert!(col.exit_code >= NUM_PV_ELMS_TO_HASH && !col.digest.contains(&col.exit_code));

    let builder = ProgramBuilder::<Kb>::new();
    let public_values = vec![builder.zero(); RECURSION_NUM_PVS];
    let program = Arc::new(builder.publish(public_values));
    let (record, _) = setup_for_custom_program(&[], program.clone());
    let child = prove(program, &record, None);

    let mut builder = ProgramBuilder::<Kb>::new();
    let publics = builder.verify_child(&child.2);
    let mut public_values = publics.public_values;
    // Words 1.. in the hashed prefix, word 0 only in `exit_code`.
    public_values[..DIGEST_SIZE].copy_from_slice(&publics.program);
    public_values[0] = builder.zero();
    public_values[col.exit_code] = publics.program[0];
    builder.publish(public_values);
}

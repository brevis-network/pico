use distributed_vm::{
    acquire_task_response::Task,
    common::{
        global_scheduler::{AcquireResult, GlobalScheduler, SchedulerTask},
        scheduler_service::SchedulerService,
        transfer_stats,
    },
    scheduler_server::Scheduler,
    AcquireTaskRequest, ReportProofRequest,
};
use std::{sync::Arc, time::Duration};
use tonic::Request;

// Keep this as the only test in this binary. The transfer counters and scheduling
// mode are process-wide, and this test needs one pool to claim all three chunks.
#[tokio::test]
async fn combine_response_carries_proofs_and_proven_chunk_indices() {
    std::env::set_var("USECASE", "local_single_node");
    let scheduler = Arc::new(GlobalScheduler::<u32>::new());
    let service = SchedulerService::new(Arc::clone(&scheduler));
    scheduler.set_block_num(42);
    // Keep a third chunk in flight so the secondary can take this non-root combine.
    for idx in 0..3 {
        scheduler.register_chunk(idx);
        assert!(matches!(
            scheduler.acquire_task("primary-prover"),
            AcquireResult::Task(SchedulerTask::ChunkProof { chunk_idx }) if chunk_idx == idx
        ));
    }
    scheduler.finalize_emulation();

    for (idx, proof) in [(0, 17_u32), (1, 23_u32)] {
        service
            .report_proof(Request::new(ReportProofRequest {
                worker_id: "primary-prover".into(),
                start_chunk: idx,
                end_chunk: idx,
                proof_data: bincode::serialize(&proof).unwrap(),
                keep_local: false,
            }))
            .await
            .unwrap();
    }

    let request = Request::new(AcquireTaskRequest {
        worker_id: "secondary-prover".into(),
        block_num: 42,
    });
    let response = tokio::time::timeout(Duration::from_secs(2), service.acquire_task(request))
        .await
        .expect("the queued combine should be immediately available")
        .unwrap()
        .into_inner();
    assert_eq!(response.proven_chunks, [0, 1]);
    let Some(Task::CombineTask(task)) = response.task else {
        panic!("expected a combine task");
    };
    assert_eq!((task.left_start, task.left_end), (0, 0));
    assert_eq!((task.right_start, task.right_end), (1, 1));
    assert_eq!(
        bincode::deserialize::<u32>(&task.left_proof_data).unwrap(),
        17
    );
    assert_eq!(
        bincode::deserialize::<u32>(&task.right_proof_data).unwrap(),
        23
    );
    assert_eq!(transfer_stats::snapshot(), (8, 2, 8, 2));
}

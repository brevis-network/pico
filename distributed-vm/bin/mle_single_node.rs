//! Single-node MLE/WHIR prover (KoalaBear; GPU with the `cuda` feature).

use clap::Parser;
use distributed_vm::mle::{self, config::MleSingleNodeConfig};

mod single_node_startup;

fn main() {
    single_node_startup::init();
    let cfg = MleSingleNodeConfig::parse();

    // `MLE_REPEAT=N` proves the same block N times, sequentially, in one process. A single run only
    // measures the first block, which pays every process-wide one-shot cost (mem-pool high-water
    // mark, nvrtc JIT, background pool filler). Iteration 2+ is what a long-running prover's
    // steady state looks like -- compare the per-iteration "MLE bench:" lines.
    let repeat = std::env::var("MLE_REPEAT")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(1);

    let repeating = repeat > 1;
    for i in 1..=repeat {
        if repeating {
            tracing::info!(target: "bench", "MLE repeat: iteration {i}/{repeat} starting");
        }
        mle::run(&cfg, repeating.then_some(i));
        if repeating {
            tracing::info!(target: "bench", "MLE repeat: iteration {i}/{repeat} done");
        }
    }
}

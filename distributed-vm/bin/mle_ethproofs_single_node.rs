//! EthProofs single-node MLE/WHIR prover (KoalaBear; GPU with the `cuda` feature).
//!
//! Blocks arrive over gRPC from RSP; see `distributed_vm::mle::ethproofs`.

use clap::Parser;
use distributed_vm::mle::ethproofs::{self, MleEthProofsConfig};

mod single_node_startup;

fn main() {
    single_node_startup::init();
    ethproofs::run(&MleEthProofsConfig::parse());
}

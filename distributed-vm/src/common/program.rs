use super::BlockNum;
use crate::ProvingRequest;

/// The aggregator replaces the VK digest in its input with this local copy.
pub const VK_DIGEST_PATH: &str = "./perf/bench_data/vk_digest.bin";

#[derive(Debug, Clone)]
pub enum ProgramInput {
    Simple {
        /// block number
        block: BlockNum,
        /// input data
        input: Option<Vec<u8>>,
    },
    Common {
        /// proving task ID
        task_id: u64,
        /// inputs
        inputs: Vec<String>,
    },
    Aggregator {
        block: BlockNum,
    },
    Subblock {
        block: BlockNum,
    },
    AggregatorRaw {
        block: u64,
        num_subblocks: u32,
        builder_bytes: Vec<u8>, // bincode of the stdin builder
    },
    SubblockRaw {
        block: u64,
        num_subblocks: u32,
        subblock_index: u32,
        builder_bytes: Vec<u8>, // bincode of the stdin builder
    },
}

impl From<ProvingRequest> for ProgramInput {
    fn from(req: ProvingRequest) -> Self {
        let block = req.block_number;
        let input = req.input_buffer;
        Self::Simple { block, input }
    }
}

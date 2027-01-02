//! A per-card pool of GPU memory built on CUDA's virtual memory management; on by default,
//! `MLE_PAGED_POOL=0` turns it off.
//!
//! The CUDA async pool gives every large allocation its own physical block of exactly its size and
//! never returns it, so a buffer whose size changes from chunk to chunk (the GKR leaves) leaves
//! holes that no later request fits: on the reth workload a card's pool sits ~5 GiB above its live
//! peak. This pool reserves one large VA range and maps physical frames into it itself. When no
//! free range is long enough, it maps wholly free frames side by side at a new address (zero copy)
//! instead of growing, so the pool stays close to the live peak.
//!
//! Frames (32 MiB, `MLE_PAGED_POOL_FRAME_MIB`) are larger than the allocation unit (8 MiB): the
//! driver charges per mapping, not per byte, so a large frame makes each move several times
//! cheaper, while the small unit keeps rounding waste low. See `pool.rs` for the bookkeeping.

mod cuda;
pub(crate) mod driver;
#[cfg(test)]
mod gpu_tests;
#[cfg(test)]
mod mock;
mod pool;
#[cfg(test)]
mod tests;

use std::ffi::c_void;

pub use self::pool::Stats as PagedPoolStats;
use self::{
    cuda::CudaDriver,
    driver::On,
    pool::{Config, Pool, PoolError},
};
use crate::runtime::{
    error::{CudaError, MemoryError},
    stream::cudaStream_t,
};

const MIB: usize = pool::MIB;
const GIB: usize = pool::GIB;

/// The allocation unit: requests of at least this many bytes go to the pool.
pub const UNIT: usize = 8 * MIB;

fn env_usize(name: &str, default: usize) -> usize {
    match std::env::var(name) {
        Ok(v) => v
            .parse()
            .unwrap_or_else(|_| panic!("{name} must be a whole number")),
        Err(_) => default,
    }
}

fn to_memory_error(e: PoolError) -> MemoryError {
    match e {
        // The manager's OOM self-heal recognises `cudaErrorMemoryAllocation`.
        PoolError::Oom | PoolError::VaExhausted => MemoryError::Cuda(CudaError::new(2)),
        PoolError::Driver(d) => MemoryError::Cuda(CudaError::new(d.code)),
        PoolError::InvalidPointer | PoolError::Zero => MemoryError::InvalidPointer,
    }
}

/// One card's pool. Every call must run with that card current, under the card's manager lock.
pub(crate) struct DevicePool {
    pool: Pool<CudaDriver>,
}

impl DevicePool {
    /// Make the pool for `device` and map its startup frames (`MLE_PAGED_POOL_GIB`, default 18).
    pub fn new(device: i32, on: On<cudaStream_t>) -> Result<Self, String> {
        let gran = CudaDriver::probe(device).map_err(|e| format!("no VMM support ({e:?})"))?;
        let frame = env_usize("MLE_PAGED_POOL_FRAME_MIB", 32) * MIB;
        if !frame.is_multiple_of(gran) || !frame.is_multiple_of(UNIT) {
            return Err(format!(
                "frame {} is not a multiple of the granularity {} and of {}",
                bytesize::ByteSize(frame as u64),
                bytesize::ByteSize(gran as u64),
                bytesize::ByteSize(UNIT as u64)
            ));
        }
        let cfg = Config {
            frame,
            unit: UNIT,
            prealloc: env_usize("MLE_PAGED_POOL_GIB", 18) * GIB,
            ..Config::default()
        };
        let pool = Pool::new(CudaDriver { device }, cfg, on).map_err(|e| format!("{e:?}"))?;
        Ok(Self { pool })
    }

    pub fn alloc(&mut self, size: usize, on: On<cudaStream_t>) -> Result<*mut c_void, MemoryError> {
        self.pool
            .alloc(size, on)
            .map(|va| va as *mut c_void)
            .map_err(to_memory_error)
    }

    /// Returns the rounded size that was freed.
    pub fn free(&mut self, ptr: *mut c_void, on: On<cudaStream_t>) -> Result<usize, MemoryError> {
        self.pool.free(ptr as u64, on).map_err(to_memory_error)
    }

    /// Return every wholly free frame. The caller must have synchronized the device.
    pub fn trim(&mut self) {
        self.pool.trim();
    }

    pub fn rounded(&self, size: usize) -> usize {
        size.div_ceil(UNIT) * UNIT
    }

    pub fn frame(&self) -> usize {
        self.pool.config().frame
    }

    pub fn mapped_bytes(&self) -> usize {
        self.pool.mapped_bytes()
    }

    pub fn high_bytes(&self) -> usize {
        self.pool.high_bytes()
    }

    pub fn reset_high(&mut self) {
        self.pool.reset_high();
    }

    pub fn free_bytes(&self) -> usize {
        self.pool.free_bytes()
    }

    pub fn live_bytes(&self) -> usize {
        self.pool.live_bytes()
    }

    pub fn high_live_bytes(&self) -> usize {
        self.pool.high_live_bytes()
    }

    pub fn stats(&self) -> PagedPoolStats {
        self.pool.stats
    }
}

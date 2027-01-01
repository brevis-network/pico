//! The real [`Driver`]: CUDA's virtual memory management calls (in `paged_pool_driver.cu`) plus
//! the runtime's events and stream waits.

use super::driver::{Driver, DriverError, Va};
use crate::runtime::stream::{cudaStream_t, stream_wait_event, CudaEvent};

/// `CUDA_ERROR_OUT_OF_MEMORY` / `cudaErrorMemoryAllocation`.
const OOM: i32 = 2;

unsafe extern "C" {
    fn pp_probe(device: i32, granularity: *mut usize) -> i32;
    fn pp_va_reserve(bytes: usize, align: usize, va: *mut u64) -> i32;
    fn pp_va_release(va: u64, bytes: usize) -> i32;
    fn pp_create(device: i32, n: usize, frame: usize, out: *mut u64) -> i32;
    fn pp_destroy(handles: *const u64, n: usize) -> i32;
    fn pp_map_run(device: i32, va: u64, frame: usize, handles: *const u64, n: usize) -> i32;
    fn pp_unmap(va: u64, bytes: usize) -> i32;
}

fn err(code: i32) -> DriverError {
    DriverError {
        code,
        oom: code == OOM,
    }
}

fn ok(code: i32) -> Result<(), DriverError> {
    if code == 0 {
        Ok(())
    } else {
        Err(err(code))
    }
}

/// One card's driver. Every call must run with that card current.
pub struct CudaDriver {
    pub device: i32,
}

impl CudaDriver {
    /// The card's minimum mapping granularity, or an error when it has no VMM support.
    pub fn probe(device: i32) -> Result<usize, DriverError> {
        let mut g = 0usize;
        // SAFETY: `&mut g` is a live out-parameter.
        ok(unsafe { pp_probe(device, &mut g) })?;
        Ok(g)
    }
}

impl Driver for CudaDriver {
    type Handle = u64;
    type Event = CudaEvent;
    type Stream = cudaStream_t;

    fn va_reserve(&mut self, bytes: usize, align: usize) -> Result<Va, DriverError> {
        let mut va = 0u64;
        // SAFETY: `&mut va` is a live out-parameter.
        ok(unsafe { pp_va_reserve(bytes, align, &mut va) })?;
        Ok(va)
    }

    fn va_release(&mut self, va: Va, bytes: usize) {
        // SAFETY: `va` was returned by `va_reserve` with this size, and nothing is mapped in it.
        let code = unsafe { pp_va_release(va, bytes) };
        if code != 0 {
            tracing::error!(code, "paged pool: releasing the VA reservation failed");
        }
    }

    fn create(&mut self, n: usize, frame: usize) -> Result<Vec<u64>, DriverError> {
        let mut out = vec![0u64; n];
        // SAFETY: `out` has room for `n` handles.
        ok(unsafe { pp_create(self.device, n, frame, out.as_mut_ptr()) })?;
        Ok(out)
    }

    fn destroy(&mut self, handles: &[u64]) {
        // SAFETY: the handles came from `create` and none is mapped any more.
        let code = unsafe { pp_destroy(handles.as_ptr(), handles.len()) };
        if code != 0 {
            tracing::error!(code, "paged pool: releasing physical memory failed");
        }
    }

    fn map_run(&mut self, va: Va, frame: usize, handles: &[u64]) -> Result<(), DriverError> {
        // SAFETY: `[va, va + len * frame)` is reserved and unmapped; the handles are live.
        ok(unsafe { pp_map_run(self.device, va, frame, handles.as_ptr(), handles.len()) })
    }

    fn unmap(&mut self, va: Va, bytes: usize) -> Result<(), DriverError> {
        // SAFETY: the range consists of whole mappings that no queued work uses any more.
        ok(unsafe { pp_unmap(va, bytes) })
    }

    fn record(&mut self, stream: cudaStream_t) -> Result<CudaEvent, DriverError> {
        let e = CudaEvent::new().map_err(|e| err(e.code))?;
        // SAFETY: `stream` is a live stream on this card (the caller's).
        unsafe { e.record(stream) }.map_err(|e| err(e.code))?;
        Ok(e)
    }

    fn done(&self, e: &CudaEvent) -> bool {
        e.completed()
    }

    fn wait(&mut self, stream: cudaStream_t, e: &CudaEvent) -> Result<(), DriverError> {
        // SAFETY: as in `record`.
        unsafe { stream_wait_event(stream, e) }.map_err(|e| err(e.code))
    }
}

//! What the pool needs from the GPU driver. The real implementation is in `cuda.rs`; tests and
//! the trace simulator use `mock.rs`. Keeping the pool generic over this trait is what lets its
//! bookkeeping be tested without a GPU.

/// A device virtual address.
pub type Va = u64;

/// A failed driver call: the CUDA result code, and whether it means "out of memory".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverError {
    pub code: i32,
    pub oom: bool,
}

/// The stream a call runs on: the driver's stream id (unique per stream) and the raw handle.
#[derive(Debug, Clone, Copy)]
pub struct On<S> {
    pub id: u64,
    pub raw: S,
}

pub trait Driver {
    /// A physical memory handle (one frame).
    type Handle: Copy + Eq + std::fmt::Debug;
    /// A recorded point in a stream.
    type Event;
    /// A raw stream handle.
    type Stream: Copy;

    /// Reserve `bytes` of virtual address space, aligned to `align`.
    fn va_reserve(&mut self, bytes: usize, align: usize) -> Result<Va, DriverError>;
    /// Give back a reservation made by [`Driver::va_reserve`].
    fn va_release(&mut self, va: Va, bytes: usize);
    /// Create `n` physical frames of `frame` bytes each: all of them, or none.
    fn create(&mut self, n: usize, frame: usize) -> Result<Vec<Self::Handle>, DriverError>;
    /// Destroy frames. None of them may be mapped anywhere.
    fn destroy(&mut self, handles: &[Self::Handle]);
    /// Map `handles` back to back starting at `va` and make the range read-write for the device:
    /// all of them, or (on error) none.
    fn map_run(
        &mut self,
        va: Va,
        frame: usize,
        handles: &[Self::Handle],
    ) -> Result<(), DriverError>;
    /// Unmap `[va, va + bytes)`, which must consist of whole mappings.
    fn unmap(&mut self, va: Va, bytes: usize) -> Result<(), DriverError>;
    /// Record an event at the current end of `stream`.
    fn record(&mut self, stream: Self::Stream) -> Result<Self::Event, DriverError>;
    /// Whether all work before `event` has finished.
    fn done(&self, event: &Self::Event) -> bool;
    /// Make `stream` wait for `event` before running anything queued after this call.
    fn wait(&mut self, stream: Self::Stream, event: &Self::Event) -> Result<(), DriverError>;
}

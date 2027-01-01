//! A driver that only keeps books: what is mapped where, which handles exist, which events have
//! completed. Used by the tests and by the trace simulator. It panics on any call a real driver
//! would reject (overlapping maps, partial unmaps, destroying a mapped handle), so pool bugs show
//! up as test failures.

use std::{
    collections::{BTreeMap, HashSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use super::driver::{Driver, DriverError, Va};

#[derive(Clone, Debug)]
pub struct MockEvent {
    pub id: usize,
    done: Arc<AtomicBool>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MockCalls {
    pub create: u64,
    pub created: u64,
    pub destroyed: u64,
    pub map_runs: u64,
    pub mapped: u64,
    pub unmaps: u64,
    pub unmapped: u64,
    pub records: u64,
    pub waits: u64,
}

#[derive(Default)]
pub struct Mock {
    next_va: u64,
    next_h: u64,
    handles: HashSet<u64>,
    /// mapping start -> (handle, length)
    pub maps: BTreeMap<Va, (u64, usize)>,
    pending: Vec<MockEvent>,
    next_event: usize,
    /// Events complete as soon as they are recorded.
    pub auto_done: bool,
    /// Fail the n-th next `create` / `map_run` call (0 = the next one).
    pub fail_create_in: Option<usize>,
    pub fail_map_in: Option<usize>,
    /// Refuse to hold more than this many frames (models running out of device memory).
    pub max_frames: Option<usize>,
    pub calls: MockCalls,
}

fn countdown(c: &mut Option<usize>) -> bool {
    match c {
        Some(0) => {
            *c = None;
            true
        }
        Some(n) => {
            *n -= 1;
            false
        }
        None => false,
    }
}

impl Mock {
    pub fn new() -> Mock {
        Self {
            next_va: 1 << 40,
            next_h: 1,
            ..Default::default()
        }
    }

    /// Complete every recorded event.
    pub fn complete_all(&mut self) {
        for e in self.pending.drain(..) {
            e.done.store(true, Ordering::Relaxed);
        }
    }

    /// Complete the pending events whose index `keep` returns false for.
    pub fn complete_where(&mut self, mut pick: impl FnMut(&MockEvent) -> bool) {
        let mut rest = Vec::new();
        for e in self.pending.drain(..) {
            if pick(&e) {
                e.done.store(true, Ordering::Relaxed);
            } else {
                rest.push(e);
            }
        }
        self.pending = rest;
    }

    /// The id the next recorded event will get (for the trace replay tool).
    #[allow(dead_code)]
    pub fn next_event_id(&self) -> usize {
        self.next_event
    }

    pub fn live_handles(&self) -> usize {
        self.handles.len()
    }
}

impl Driver for Mock {
    type Handle = u64;
    type Event = MockEvent;
    type Stream = u64;

    fn va_reserve(&mut self, bytes: usize, align: usize) -> Result<Va, DriverError> {
        let a = self.next_va.div_ceil(align as u64) * align as u64;
        self.next_va = a + bytes as u64;
        Ok(a)
    }

    fn va_release(&mut self, _va: Va, _bytes: usize) {
        assert!(
            self.maps.is_empty(),
            "VA released with {} mappings left",
            self.maps.len()
        );
    }

    fn create(&mut self, n: usize, _frame: usize) -> Result<Vec<u64>, DriverError> {
        self.calls.create += 1;
        if countdown(&mut self.fail_create_in)
            || self.max_frames.is_some_and(|m| self.handles.len() + n > m)
        {
            return Err(DriverError { code: 2, oom: true });
        }
        let hs: Vec<u64> = (0..n as u64).map(|i| self.next_h + i).collect();
        self.next_h += n as u64;
        self.handles.extend(&hs);
        self.calls.created += n as u64;
        Ok(hs)
    }

    fn destroy(&mut self, handles: &[u64]) {
        for h in handles {
            assert!(self.handles.remove(h), "destroy of unknown handle {h}");
            assert!(
                !self.maps.values().any(|(m, _)| m == h),
                "destroy of handle {h} that is still mapped"
            );
        }
        self.calls.destroyed += handles.len() as u64;
    }

    fn map_run(&mut self, va: Va, frame: usize, handles: &[u64]) -> Result<(), DriverError> {
        self.calls.map_runs += 1;
        let fail = countdown(&mut self.fail_map_in);
        let end = va + (handles.len() * frame) as u64;
        if let Some((&a, &(_, l))) = self.maps.range(..end).next_back() {
            assert!(
                a + l as u64 <= va,
                "map_run [{va:#x},{end:#x}) overlaps mapping at {a:#x}"
            );
        }
        for h in handles {
            assert!(self.handles.contains(h), "map of unknown handle {h}");
        }
        if fail {
            return Err(DriverError {
                code: 1,
                oom: false,
            });
        }
        for (i, h) in handles.iter().enumerate() {
            self.maps.insert(va + (i * frame) as u64, (*h, frame));
        }
        self.calls.mapped += handles.len() as u64;
        Ok(())
    }

    fn unmap(&mut self, va: Va, bytes: usize) -> Result<(), DriverError> {
        self.calls.unmaps += 1;
        let end = va + bytes as u64;
        let mut x = va;
        while x < end {
            let (_, l) = self
                .maps
                .remove(&x)
                .unwrap_or_else(|| panic!("unmap at {x:#x}: not a mapping start"));
            x += l as u64;
            self.calls.unmapped += 1;
        }
        assert_eq!(x, end, "unmap [{va:#x},{end:#x}) splits a mapping");
        Ok(())
    }

    fn record(&mut self, _stream: u64) -> Result<MockEvent, DriverError> {
        self.calls.records += 1;
        let e = MockEvent {
            id: self.next_event,
            done: Arc::new(AtomicBool::new(self.auto_done)),
        };
        self.next_event += 1;
        if !self.auto_done {
            self.pending.push(e.clone());
        }
        Ok(e)
    }

    fn done(&self, e: &MockEvent) -> bool {
        e.done.load(Ordering::Relaxed)
    }

    fn wait(&mut self, _stream: u64, _e: &MockEvent) -> Result<(), DriverError> {
        self.calls.waits += 1;
        Ok(())
    }
}

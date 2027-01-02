//! The pool's bookkeeping: an address-ordered segment table over one reserved VA range, a slot
//! table saying which physical frame backs each frame-sized VA slot, and the allocation paths.
//!
//! Two sizes are kept apart on purpose: a *frame* (the physical handle, and the unit that is ever
//! remapped; 32 MiB by default) and a *unit* (the allocation granule; 8 MiB). Driver calls cost
//! the same per mapping whatever its size, so large frames make every remap several times cheaper,
//! while the small unit keeps rounding waste low. The price is that only a frame with no live
//! byte in it can move.
//!
//! Every byte of the reserved range belongs to exactly one segment:
//! - `Hole`: no mapping (frame-aligned);
//! - `Free`: mapped, unused, with a guard saying which streams may use it;
//! - `Live`: handed out;
//! - `Retiring`: its frame was moved to another address, but work queued before the free may
//!   still use the old address, so the old mapping stays until the guard's event completes
//!   (one frame; the frame is not destroyed while it lasts).
//!
//! A slow-path allocation is planned first (pure), then executed (driver calls; on failure
//! nothing in the tables has changed), then committed (pure).

use std::{collections::BTreeMap, sync::Arc};

use super::driver::{Driver, DriverError, On, Va};

pub const MIB: usize = 1 << 20;
pub const GIB: usize = 1 << 30;

#[derive(Clone, Debug)]
pub struct Config {
    /// Physical frame size: a multiple of the device granularity and of `unit`.
    pub frame: usize,
    /// Allocation granule.
    pub unit: usize,
    /// Reserved VA. The lower half is the normal area, the upper half the big area.
    pub va_bytes: usize,
    /// Requests of at least this size are "big": they grow in place and start in a fresh slot.
    pub big: usize,
    /// Slot size in the big area: how far a big buffer can grow in place.
    pub slot: usize,
    /// Bytes mapped when the pool is made.
    pub prealloc: usize,
}

impl Default for Config {
    fn default() -> Config {
        Self {
            frame: 32 * MIB,
            unit: 8 * MIB,
            va_bytes: 8 << 40,
            big: GIB,
            slot: 64 * GIB,
            prealloc: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolError {
    /// Not enough device memory (a frame could not be created).
    Oom,
    /// The reserved VA has no room for the placement.
    VaExhausted,
    /// `free` of an address that is not the start of a live allocation.
    InvalidPointer,
    /// A request of zero bytes.
    Zero,
    Driver(DriverError),
}

impl From<DriverError> for PoolError {
    fn from(e: DriverError) -> Self {
        if e.oom {
            PoolError::Oom
        } else {
            PoolError::Driver(e)
        }
    }
}

/// Counters for the census line.
#[derive(Debug, Clone, Copy, Default)]
pub struct Stats {
    pub allocs: u64,
    pub slow: u64,
    pub grew_in_place: u64,
    pub fresh_slot: u64,
    /// Frames moved to a new address.
    pub moved_frames: u64,
    /// Frames created / destroyed.
    pub created_frames: u64,
    pub destroyed_frames: u64,
    /// Moved frames whose free was still pending on another stream (the stream waited).
    pub waited_frames: u64,
    /// Old mappings removed once their event completed.
    pub retired_mappings: u64,
    pub trims: u64,
}

enum Guard<E> {
    Ready,
    Pending { stream: u64, event: Arc<E> },
}

impl<E> Clone for Guard<E> {
    fn clone(&self) -> Self {
        match self {
            Guard::Ready => Guard::Ready,
            Guard::Pending { stream, event } => Guard::Pending {
                stream: *stream,
                event: event.clone(),
            },
        }
    }
}

impl<E> Guard<E> {
    /// Usable by `stream` without waiting.
    fn usable_by(&self, stream: u64) -> bool {
        match self {
            Guard::Ready => true,
            Guard::Pending { stream: s, .. } => *s == stream,
        }
    }
}

enum State<E> {
    Hole,
    Free {
        guard: Guard<E>,
        age: u64,
    },
    Live,
    /// `frame`: the id of the frame still mapped here.
    Retiring {
        guard: Guard<E>,
        frame: u32,
    },
}

impl<E> Clone for State<E> {
    fn clone(&self) -> Self {
        match self {
            State::Hole => State::Hole,
            State::Free { guard, age } => State::Free {
                guard: guard.clone(),
                age: *age,
            },
            State::Live => State::Live,
            State::Retiring { guard, frame } => State::Retiring {
                guard: guard.clone(),
                frame: *frame,
            },
        }
    }
}

struct Seg<E> {
    len: usize,
    state: State<E>,
}

/// A planned slow-path allocation.
struct Plan {
    /// Where the new frames go.
    dst: Va,
    /// Frames to map there.
    frames: usize,
    /// Moved frames, in placement order: (old VA, needs a wait).
    sources: Vec<(Va, bool)>,
    /// The free segment being grown in place, if any.
    grow: Option<Va>,
}

pub struct Pool<D: Driver> {
    d: D,
    cfg: Config,
    base: Va,
    mid: Va,
    end: Va,
    segs: BTreeMap<Va, Seg<D::Event>>,
    /// Per frame-sized VA slot: the frame id mapped there.
    slots: Vec<Option<u32>>,
    frames: Vec<Option<D::Handle>>,
    spare_ids: Vec<u32>,
    nframes: usize,
    high_frames: usize,
    /// Bytes handed out, and their high-water since the last [`Self::reset_high`].
    live: usize,
    high_live: usize,
    age: u64,
    pub stats: Stats,
}

impl<D: Driver> Pool<D> {
    pub fn new(mut d: D, cfg: Config, on: On<D::Stream>) -> Result<Self, PoolError> {
        assert!(
            cfg.unit > 0 && cfg.frame.is_multiple_of(cfg.unit),
            "frame must be a multiple of unit"
        );
        assert!(cfg.slot.is_multiple_of(cfg.frame) && cfg.va_bytes.is_multiple_of(2 * cfg.slot));
        let base = d.va_reserve(cfg.va_bytes, cfg.frame)?;
        let end = base + cfg.va_bytes as u64;
        let mid = base + (cfg.va_bytes / 2) as u64;
        let mut segs = BTreeMap::new();
        segs.insert(
            base,
            Seg {
                len: cfg.va_bytes / 2,
                state: State::Hole,
            },
        );
        segs.insert(
            mid,
            Seg {
                len: cfg.va_bytes / 2,
                state: State::Hole,
            },
        );
        let mut pool = Pool {
            d,
            slots: vec![None; cfg.va_bytes / cfg.frame],
            cfg,
            base,
            mid,
            end,
            segs,
            frames: Vec::new(),
            spare_ids: Vec::new(),
            nframes: 0,
            high_frames: 0,
            live: 0,
            high_live: 0,
            age: 0,
            stats: Stats::default(),
        };
        if pool.cfg.prealloc > 0 {
            let p = pool.alloc(pool.cfg.prealloc, on)?;
            pool.free(p, on)?;
            // The warm-up allocation is no use anyone made.
            pool.high_live = 0;
        }
        Ok(pool)
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn driver(&self) -> &D {
        &self.d
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.d
    }

    /// Bytes of physical memory currently held.
    pub fn mapped_bytes(&self) -> usize {
        self.nframes * self.cfg.frame
    }

    /// High-water of [`Self::mapped_bytes`] since the last [`Self::reset_high`].
    pub fn high_bytes(&self) -> usize {
        self.high_frames * self.cfg.frame
    }

    pub fn reset_high(&mut self) {
        self.high_frames = self.nframes;
        self.high_live = self.live;
    }

    /// Bytes mapped and not handed out (what can be allocated without creating frames, if it
    /// were contiguous).
    pub fn free_bytes(&self) -> usize {
        self.segs
            .values()
            .filter(|s| matches!(s.state, State::Free { .. }))
            .map(|s| s.len)
            .sum()
    }

    /// Bytes handed out and not yet freed, at their rounded sizes.
    pub fn live_bytes(&self) -> usize {
        self.live
    }

    /// High-water of [`Self::live_bytes`] since the last [`Self::reset_high`].
    pub fn high_live_bytes(&self) -> usize {
        self.high_live
    }

    /// The rounded size of the live allocation at `va`, if there is one.
    pub fn live_len(&self, va: Va) -> Option<usize> {
        match self.segs.get(&va) {
            Some(Seg {
                len,
                state: State::Live,
            }) => Some(*len),
            _ => None,
        }
    }

    // ------------------------------------------------------------------ public paths

    pub fn alloc(&mut self, bytes: usize, on: On<D::Stream>) -> Result<Va, PoolError> {
        if bytes == 0 {
            return Err(PoolError::Zero);
        }
        let req = bytes.div_ceil(self.cfg.unit) * self.cfg.unit;
        self.stats.allocs += 1;
        self.retire_completed();
        self.promote_completed();
        if let Some(at) = self.best_fit(req, on.id) {
            return Ok(self.carve(at, req));
        }
        self.slow(req, on)
    }

    /// Free the allocation at `va` on `on`'s stream; returns its rounded size.
    pub fn free(&mut self, va: Va, on: On<D::Stream>) -> Result<usize, PoolError> {
        let len = self.live_len(va).ok_or(PoolError::InvalidPointer)?;
        let event = Arc::new(self.d.record(on.raw)?);
        self.live -= len;
        let age = self.next_age();
        self.segs.get_mut(&va).unwrap().state = State::Free {
            guard: Guard::Pending {
                stream: on.id,
                event,
            },
            age,
        };
        self.merge_fresh_free(va, on.id);
        Ok(len)
    }

    /// Give every wholly free frame whose free has completed back to the driver. Call it after
    /// synchronizing the device so that this is every free frame; if the sync failed (another
    /// thread capturing a graph refuses it), frames still guarded by a pending event stay mapped,
    /// since work queued before their free may still use them.
    pub fn trim(&mut self) {
        self.stats.trims += 1;
        self.retire_completed();
        self.promote_completed();
        let f = self.cfg.frame as u64;
        // Frames moved away from an address whose guard is still pending: their old mapping
        // stays, so they do too.
        let retiring: Vec<u32> = self
            .segs
            .values()
            .filter_map(|s| match s.state {
                State::Retiring { frame, .. } => Some(frame),
                _ => None,
            })
            .collect();
        let mut whole: Vec<Va> = Vec::new();
        for (&a, s) in &self.segs {
            if let State::Free {
                guard: Guard::Ready,
                ..
            } = s.state
            {
                let (lo, hi) = (a.div_ceil(f) * f, (a + s.len as u64) / f * f);
                let mut x = lo;
                while x < hi {
                    let id = self.slots[self.slot_of(x)].expect("free frame without a slot");
                    if !retiring.contains(&id) {
                        whole.push(x);
                    }
                    x += f;
                }
            }
        }
        for fva in whole {
            self.split_at(fva);
            self.split_at(fva + f);
            if self.d.unmap(fva, self.cfg.frame).is_err() {
                continue;
            }
            let si = self.slot_of(fva);
            let id = self.slots[si].take().expect("free frame without a slot");
            let h = self.frames[id as usize].take().unwrap();
            self.d.destroy(&[h]);
            self.spare_ids.push(id);
            self.nframes -= 1;
            self.stats.destroyed_frames += 1;
            self.segs.get_mut(&fva).unwrap().state = State::Hole;
            self.merge_holes(fva);
        }
        self.coalesce_ready();
    }

    // ------------------------------------------------------------------ fast path

    fn best_fit(&self, req: usize, stream: u64) -> Option<Va> {
        let mut best: Option<(usize, Va)> = None;
        for (&a, s) in &self.segs {
            if let State::Free { guard, .. } = &s.state {
                if s.len >= req && guard.usable_by(stream) && best.is_none_or(|(l, _)| s.len < l) {
                    best = Some((s.len, a));
                }
            }
        }
        best.map(|(_, a)| a)
    }

    /// Turn the head `req` bytes of the free segment at `at` into a live one.
    fn carve(&mut self, at: Va, req: usize) -> Va {
        let len = self.segs[&at].len;
        debug_assert!(len >= req);
        if len > req {
            self.split_at(at + req as u64);
        }
        self.segs.get_mut(&at).unwrap().state = State::Live;
        self.live += req;
        self.high_live = self.high_live.max(self.live);
        at
    }

    // ------------------------------------------------------------------ slow path

    fn slow(&mut self, req: usize, on: On<D::Stream>) -> Result<Va, PoolError> {
        self.stats.slow += 1;
        let plan = self.plan(req, on.id)?;
        let new = plan.frames - plan.sources.len();

        // Execute. Nothing below changes the tables until every driver call has succeeded.
        let created = if new > 0 {
            self.d.create(new, self.cfg.frame)?
        } else {
            Vec::new()
        };
        let undo = |d: &mut D, created: &[D::Handle]| {
            if !created.is_empty() {
                d.destroy(created);
            }
        };
        for &(src, wait) in &plan.sources {
            if wait {
                if let Some(Guard::Pending { event, .. }) = self.free_guard_at(src) {
                    if let Err(e) = self.d.wait(on.raw, &event) {
                        undo(&mut self.d, &created);
                        return Err(e.into());
                    }
                }
            }
        }
        let event = match self.d.record(on.raw) {
            Ok(e) => Arc::new(e),
            Err(e) => {
                undo(&mut self.d, &created);
                return Err(e.into());
            }
        };
        let mut handles: Vec<D::Handle> = Vec::with_capacity(plan.frames);
        for &(src, _) in &plan.sources {
            let id = self.slots[self.slot_of(src)].expect("source frame without a slot");
            handles.push(self.frames[id as usize].unwrap());
        }
        handles.extend_from_slice(&created);
        if let Err(e) = self.d.map_run(plan.dst, self.cfg.frame, &handles) {
            undo(&mut self.d, &created);
            return Err(e.into());
        }

        // Commit.
        let f = self.cfg.frame as u64;
        let mut ids: Vec<u32> = Vec::with_capacity(plan.frames);
        for &(src, wait) in &plan.sources {
            self.split_at(src);
            self.split_at(src + f);
            let si = self.slot_of(src);
            let frame = self.slots[si].take().unwrap();
            let seg = self.segs.get_mut(&src).unwrap();
            let guard = match &seg.state {
                State::Free { guard, .. } => guard.clone(),
                _ => unreachable!("source frame is not free"),
            };
            seg.state = State::Retiring { guard, frame };
            ids.push(frame);
            self.stats.waited_frames += wait as u64;
        }
        for h in created {
            let id = match self.spare_ids.pop() {
                Some(id) => {
                    self.frames[id as usize] = Some(h);
                    id
                }
                None => {
                    self.frames.push(Some(h));
                    (self.frames.len() - 1) as u32
                }
            };
            ids.push(id);
        }
        self.nframes += new;
        self.high_frames = self.high_frames.max(self.nframes);
        self.stats.created_frames += new as u64;
        self.stats.moved_frames += plan.sources.len() as u64;
        for (i, id) in ids.into_iter().enumerate() {
            let s = self.slot_of(plan.dst + i as u64 * f);
            debug_assert!(self.slots[s].is_none());
            self.slots[s] = Some(id);
        }
        let span = plan.frames * self.cfg.frame;
        self.split_at(plan.dst);
        self.split_at(plan.dst + span as u64);
        let age = self.next_age();
        let guard = Guard::Pending {
            stream: on.id,
            event,
        };
        self.segs.get_mut(&plan.dst).unwrap().state = State::Free { guard, age };
        let start = match plan.grow {
            Some(g) => {
                self.stats.grew_in_place += 1;
                self.join_free(g, plan.dst);
                g
            }
            None => {
                if self.in_big(plan.dst) {
                    self.stats.fresh_slot += 1;
                }
                self.merge_fresh_free(plan.dst, on.id)
            }
        };
        Ok(self.carve(start, req))
    }

    fn plan(&self, req: usize, stream: u64) -> Result<Plan, PoolError> {
        let f = self.cfg.frame;
        // Grow in place: the largest usable free segment of at least `big` (but short of the
        // request) whose following VA is a hole long enough for the shortfall.
        if req >= self.cfg.big {
            let mut best: Option<(usize, Va, usize)> = None;
            for (&a, s) in &self.segs {
                let State::Free { guard, .. } = &s.state else {
                    continue;
                };
                if s.len < self.cfg.big || s.len >= req || !guard.usable_by(stream) {
                    continue;
                }
                let end = a + s.len as u64;
                if !end.is_multiple_of(f as u64)
                    || self.in_big(a) != self.in_big(end)
                    || end == self.end
                {
                    continue;
                }
                let k = (req - s.len).div_ceil(f);
                let after = match self.segs.get(&end) {
                    Some(Seg {
                        len,
                        state: State::Hole,
                    }) => *len,
                    _ => continue,
                };
                if after >= k * f && best.is_none_or(|(l, _, _)| s.len > l) {
                    best = Some((s.len, a, k));
                }
            }
            if let Some((len, a, k)) = best {
                return Ok(Plan {
                    dst: a + len as u64,
                    frames: k,
                    sources: self.sources(k, stream, Some(a)),
                    grow: Some(a),
                });
            }
        }
        let k = req.div_ceil(f);
        let dst = self
            .place(k * f, req >= self.cfg.big)
            .ok_or(PoolError::VaExhausted)?;
        Ok(Plan {
            dst,
            frames: k,
            sources: self.sources(k, stream, None),
            grow: None,
        })
    }

    /// Up to `k` wholly free frames to move, those usable without a wait first, older first.
    fn sources(&self, k: usize, stream: u64, exclude: Option<Va>) -> Vec<(Va, bool)> {
        let f = self.cfg.frame as u64;
        let mut c: Vec<(bool, u64, Va)> = Vec::new();
        for (&a, s) in &self.segs {
            if Some(a) == exclude {
                continue;
            }
            let State::Free { guard, age } = &s.state else {
                continue;
            };
            let wait = !guard.usable_by(stream);
            let (lo, hi) = (a.div_ceil(f) * f, (a + s.len as u64) / f * f);
            let mut x = lo;
            while x < hi {
                c.push((wait, *age, x));
                x += f;
            }
        }
        c.sort_unstable();
        c.truncate(k);
        c.into_iter().map(|(w, _, x)| (x, w)).collect()
    }

    /// A frame-aligned hole of `bytes`: for a big request the start of the lowest wholly empty
    /// slot of the big area (falling back to the normal area), else the smallest normal hole.
    fn place(&self, bytes: usize, big: bool) -> Option<Va> {
        if big {
            let slot = self.cfg.slot as u64;
            let need = bytes.max(self.cfg.slot) as u64;
            for (&a, s) in self.segs.range(self.mid..) {
                if let State::Hole = s.state {
                    let start = self.mid + (a - self.mid).div_ceil(slot) * slot;
                    if start + need <= a + s.len as u64 {
                        return Some(start);
                    }
                }
            }
        }
        let mut best: Option<(usize, Va)> = None;
        for (&a, s) in self.segs.range(..self.mid) {
            if let State::Hole = s.state {
                if s.len >= bytes && best.is_none_or(|(l, _)| s.len < l) {
                    best = Some((s.len, a));
                }
            }
        }
        best.map(|(_, a)| a)
    }

    // ------------------------------------------------------------------ housekeeping

    /// Unmap the old address of every moved frame whose guard has completed.
    fn retire_completed(&mut self) {
        let done: Vec<(Va, usize)> = self
            .segs
            .iter()
            .filter_map(|(&a, s)| match &s.state {
                State::Retiring {
                    guard: Guard::Ready,
                    ..
                } => Some((a, s.len)),
                State::Retiring {
                    guard: Guard::Pending { event, .. },
                    ..
                } if self.d.done(event) => Some((a, s.len)),
                _ => None,
            })
            .collect();
        for (a, len) in done {
            if self.d.unmap(a, len).is_err() {
                continue; // keep it Retiring; the VA stays unused
            }
            self.stats.retired_mappings += (len / self.cfg.frame) as u64;
            self.segs.get_mut(&a).unwrap().state = State::Hole;
            self.merge_holes(a);
        }
    }

    /// Mark free segments whose event completed as usable by anyone, and merge neighbours that
    /// both are.
    fn promote_completed(&mut self) {
        let mut changed = false;
        for s in self.segs.values_mut() {
            if let State::Free {
                guard: g @ Guard::Pending { .. },
                ..
            } = &mut s.state
            {
                if let Guard::Pending { event, .. } = g {
                    if self.d.done(event) {
                        *g = Guard::Ready;
                        changed = true;
                    }
                }
            }
        }
        if changed {
            self.coalesce_ready();
        }
    }

    fn coalesce_ready(&mut self) {
        let starts: Vec<Va> = self.segs.keys().copied().collect();
        for a in starts {
            // Absorbed into an earlier segment by a previous merge.
            if !self.segs.contains_key(&a) {
                continue;
            }
            loop {
                let next = a + self.segs[&a].len as u64;
                let both_ready = matches!(
                    self.segs[&a].state,
                    State::Free {
                        guard: Guard::Ready,
                        ..
                    }
                ) && matches!(
                    self.segs.get(&next).map(|s| &s.state),
                    Some(State::Free {
                        guard: Guard::Ready,
                        ..
                    })
                );
                if !both_ready || next == self.mid {
                    break;
                }
                let b = self.segs.remove(&next).unwrap();
                let sa = self.segs.get_mut(&a).unwrap();
                sa.len += b.len;
                if let (State::Free { age: x, .. }, State::Free { age: y, .. }) =
                    (&mut sa.state, &b.state)
                {
                    *x = (*x).min(*y);
                }
            }
        }
    }

    /// The free segment at `va` was just made (its guard is the latest point on `stream`):
    /// merge it with neighbours that `stream` may use, keeping its guard. Returns the start.
    fn merge_fresh_free(&mut self, va: Va, stream: u64) -> Va {
        let mut start = va;
        let next = va + self.segs[&va].len as u64;
        if next != self.mid && self.free_usable_at(next, stream) {
            let b = self.segs.remove(&next).unwrap();
            self.segs.get_mut(&va).unwrap().len += b.len;
        }
        if va != self.mid {
            if let Some((&p, ps)) = self.segs.range(..va).next_back() {
                if p + ps.len as u64 == va && self.free_usable_at(p, stream) {
                    let me = self.segs.remove(&va).unwrap();
                    let prev = self.segs.get_mut(&p).unwrap();
                    prev.len += me.len;
                    prev.state = me.state;
                    start = p;
                }
            }
        }
        start
    }

    /// Append the fresh free segment at `dst` to the free segment `grow` that ends there; the
    /// fresh one's guard (the latest point on the stream) covers both.
    fn join_free(&mut self, grow: Va, dst: Va) {
        debug_assert_eq!(grow + self.segs[&grow].len as u64, dst);
        let b = self.segs.remove(&dst).unwrap();
        let g = self.segs.get_mut(&grow).unwrap();
        g.len += b.len;
        g.state = b.state;
    }

    fn free_usable_at(&self, va: Va, stream: u64) -> bool {
        matches!(self.segs.get(&va), Some(Seg { state: State::Free { guard, .. }, .. }) if guard.usable_by(stream))
    }

    fn free_guard_at(&self, va: Va) -> Option<Guard<D::Event>> {
        let (_, s) = self.segs.range(..=va).next_back()?;
        match &s.state {
            State::Free { guard, .. } => Some(guard.clone()),
            _ => None,
        }
    }

    fn merge_holes(&mut self, va: Va) {
        let mut a = va;
        if a != self.mid {
            if let Some((&p, ps)) = self.segs.range(..a).next_back() {
                if p + ps.len as u64 == a && matches!(ps.state, State::Hole) {
                    let me = self.segs.remove(&a).unwrap();
                    self.segs.get_mut(&p).unwrap().len += me.len;
                    a = p;
                }
            }
        }
        let next = a + self.segs[&a].len as u64;
        if next != self.mid && matches!(self.segs.get(&next).map(|s| &s.state), Some(State::Hole)) {
            let b = self.segs.remove(&next).unwrap();
            self.segs.get_mut(&a).unwrap().len += b.len;
        }
    }

    /// Make `at` a segment boundary (no-op if it already is one or is the end).
    fn split_at(&mut self, at: Va) {
        if at >= self.end || self.segs.contains_key(&at) {
            return;
        }
        let (&s, seg) = self.segs.range_mut(..at).next_back().unwrap();
        let tail = (s + seg.len as u64 - at) as usize;
        debug_assert!(tail > 0);
        seg.len -= tail;
        let state = seg.state.clone();
        self.segs.insert(at, Seg { len: tail, state });
    }

    fn slot_of(&self, va: Va) -> usize {
        ((va - self.base) / self.cfg.frame as u64) as usize
    }

    fn in_big(&self, va: Va) -> bool {
        va >= self.mid
    }

    fn next_age(&mut self) -> u64 {
        self.age += 1;
        self.age
    }

    // ------------------------------------------------------------------ checks

    /// Check every invariant of the tables; `Err` names the first one broken.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn check(&self) -> Result<(), String> {
        let (f, u) = (self.cfg.frame as u64, self.cfg.unit as u64);
        let live: usize = self
            .segs
            .values()
            .filter(|s| matches!(s.state, State::Live))
            .map(|s| s.len)
            .sum();
        if live != self.live {
            return Err(format!(
                "live counter {} but segments hold {live}",
                self.live
            ));
        }
        let mut at = self.base;
        let mut prev: Option<&State<D::Event>> = None;
        let mut seen = vec![false; self.frames.len()];
        for (&a, s) in &self.segs {
            if a != at {
                return Err(format!("gap or overlap at {a:#x} (expected {at:#x})"));
            }
            if s.len == 0 || !(s.len as u64).is_multiple_of(u) {
                return Err(format!("segment {a:#x} has length {}", s.len));
            }
            let e = a + s.len as u64;
            if a < self.mid && e > self.mid {
                return Err(format!("segment {a:#x} crosses the area boundary"));
            }
            let aligned = a % f == 0 && e.is_multiple_of(f);
            match &s.state {
                State::Hole | State::Retiring { .. } if !aligned => {
                    return Err(format!("hole/retiring segment {a:#x} not frame aligned"))
                }
                State::Retiring { frame, .. } => {
                    if s.len != self.cfg.frame {
                        return Err(format!("retiring segment {a:#x} is not one frame"));
                    }
                    if self.frames.get(*frame as usize).is_none_or(|h| h.is_none()) {
                        return Err(format!("retiring {a:#x} maps destroyed frame {frame}"));
                    }
                }
                _ => {}
            }
            if a != self.mid {
                match (prev, &s.state) {
                    (Some(State::Hole), State::Hole) => {
                        return Err(format!("adjacent holes at {a:#x}"))
                    }
                    (
                        Some(State::Free {
                            guard: Guard::Ready,
                            ..
                        }),
                        State::Free {
                            guard: Guard::Ready,
                            ..
                        },
                    ) => return Err(format!("adjacent ready free segments at {a:#x}")),
                    _ => {}
                }
            }
            // Slots: mapped iff covered by free/live.
            let backed = matches!(s.state, State::Free { .. } | State::Live);
            let (lo, hi) = (a / f * f, e.div_ceil(f) * f);
            let mut x = lo;
            while x < hi {
                let slot = self.slots[self.slot_of(x)];
                let whole = x >= a && x + f <= e;
                if backed && slot.is_none() {
                    return Err(format!("slot {x:#x} under {a:#x} has no frame"));
                }
                if !backed && whole && slot.is_some() {
                    return Err(format!("slot {x:#x} under unbacked {a:#x} has a frame"));
                }
                x += f;
            }
            at = e;
            prev = Some(&s.state);
        }
        if at != self.end {
            return Err(format!("segments end at {at:#x}, not {:#x}", self.end));
        }
        let mut count = 0;
        for id in self.slots.iter().flatten() {
            let i = *id as usize;
            if i >= seen.len() || self.frames[i].is_none() {
                return Err(format!("slot holds a dead frame id {i}"));
            }
            if seen[i] {
                return Err(format!("frame id {i} mapped in two slots"));
            }
            seen[i] = true;
            count += 1;
        }
        if count != self.nframes || self.frames.iter().flatten().count() != self.nframes {
            return Err(format!(
                "frame count {count} / {} != {}",
                self.frames.iter().flatten().count(),
                self.nframes
            ));
        }
        Ok(())
    }

    /// What the driver should have mapped: every slot with a frame, plus every retiring range
    /// (frame VA, handle or None for retiring).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn expected_mappings(&self) -> Vec<(Va, Option<D::Handle>)> {
        let f = self.cfg.frame as u64;
        let mut out = Vec::new();
        for (i, id) in self.slots.iter().enumerate() {
            if let Some(id) = id {
                out.push((self.base + i as u64 * f, self.frames[*id as usize]));
            }
        }
        for (&a, s) in &self.segs {
            if let State::Retiring { .. } = s.state {
                let mut x = a;
                while x < a + s.len as u64 {
                    out.push((x, None));
                    x += f;
                }
            }
        }
        out.sort_by_key(|(v, _)| *v);
        out
    }

    /// The handles backing `[va, va + len)`, in order.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn handles_of(&self, va: Va, len: usize) -> Vec<Option<D::Handle>> {
        let f = self.cfg.frame as u64;
        let (lo, hi) = (va / f * f, (va + len as u64).div_ceil(f) * f);
        let mut out = Vec::new();
        let mut x = lo;
        while x < hi {
            out.push(self.slots[self.slot_of(x)].and_then(|id| self.frames[id as usize]));
            x += f;
        }
        out
    }
}

impl<D: Driver> Drop for Pool<D> {
    /// The caller must have synchronized the device.
    fn drop(&mut self) {
        let f = self.cfg.frame as u64;
        let retiring: Vec<(Va, usize)> = self
            .segs
            .iter()
            .filter(|(_, s)| matches!(s.state, State::Retiring { .. }))
            .map(|(&a, s)| (a, s.len))
            .collect();
        for (a, len) in retiring {
            let _ = self.d.unmap(a, len);
        }
        let mut handles: Vec<D::Handle> = Vec::new();
        for i in 0..self.slots.len() {
            if let Some(id) = self.slots[i].take() {
                let _ = self.d.unmap(self.base + i as u64 * f, self.cfg.frame);
                handles.push(self.frames[id as usize].take().unwrap());
            }
        }
        if !handles.is_empty() {
            self.d.destroy(&handles);
        }
        self.d.va_release(self.base, self.cfg.va_bytes);
    }
}

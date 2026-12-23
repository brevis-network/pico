//! Threads that live as long as the process, for host work the prover hands off per chunk or per
//! block: packing a chunk's Global table, unpacking a block's tables ahead of its group proofs.
//!
//! Under `tcmalloc`, a thread that exits leaves its thread cache behind unless the binary is
//! linked with `-Wl,--wrap=pthread_create` (#178, #188), and a binary outside this repository
//! may not be. Work that comes a thousand times a block therefore runs on a few threads that are
//! started once and never exit.

use std::{
    io,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Mutex, Once, PoisonError},
};

use crossbeam::channel::{unbounded, Receiver, Sender};

/// A job for a [`Workers`] thread.
pub type Job = Box<dyn FnOnce() + Send>;

/// Starts a named thread running `body`, as [`std::thread::Builder::spawn`] does.
type Spawn = fn(String, Box<dyn FnOnce() + Send>) -> io::Result<()>;

/// A set of threads, named after `name`, that take [`Job`]s from one queue. They start on first
/// use, as many as a caller asks for, and run until the process ends. A job that panics is
/// caught and the thread goes on to the next one.
pub struct Workers {
    name: &'static str,
    spawn: Spawn,
    state: Mutex<State>,
    warned: Once,
}

#[derive(Default)]
struct State {
    queue: Option<(Sender<Job>, Receiver<Job>)>,
    started: usize,
}

impl Workers {
    pub const fn new(name: &'static str) -> Self {
        Self::with_spawn(name, |name, body| {
            std::thread::Builder::new().name(name).spawn(body).map(drop)
        })
    }

    const fn with_spawn(name: &'static str, spawn: Spawn) -> Self {
        Self {
            name,
            spawn,
            state: Mutex::new(State {
                queue: None,
                started: 0,
            }),
            warned: Once::new(),
        }
    }

    /// Queues `job` for these threads, first starting them up to `threads` if fewer run. Gives
    /// the job back if no thread runs, for the caller to do it itself.
    pub fn run(&self, threads: usize, job: Job) -> Result<(), Job> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (sender, receiver) = state.queue.get_or_insert_with(unbounded).clone();
        while state.started < threads {
            let receiver = receiver.clone();
            let body: Box<dyn FnOnce() + Send> = Box::new(move || {
                for job in receiver {
                    // The job reports its own failure, if it has someone to report it to.
                    let _ = catch_unwind(AssertUnwindSafe(job));
                }
            });
            match (self.spawn)(format!("{}-{}", self.name, state.started), body) {
                Ok(()) => state.started += 1,
                Err(error) => {
                    self.warned.call_once(|| {
                        tracing::warn!(
                            "started {} of the {threads} `{}` threads ({error}); the rest of \
                             their work waits for them or is done by the caller",
                            state.started,
                            self.name
                        )
                    });
                    break;
                }
            }
        }
        if state.started == 0 {
            return Err(job);
        }
        drop(state);
        // The threads hold the receiver for good, so the queue stays open.
        sender.send(job).map_err(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn jobs_run_on_threads_that_outlive_them() {
        static WORKERS: Workers = Workers::new("test-outlive");
        let (sender, receiver) = mpsc::channel();
        for _ in 0..3 {
            let sender = sender.clone();
            WORKERS
                .run(
                    1,
                    Box::new(move || {
                        sender.send(std::thread::current().id()).unwrap();
                    }),
                )
                .unwrap_or_else(|_| panic!("a worker runs"));
        }
        let ids: Vec<_> = receiver.iter().take(3).collect();
        assert!(
            ids.windows(2).all(|w| w[0] == w[1]),
            "one thread ran them all"
        );
        assert_eq!(WORKERS.state.lock().unwrap().started, 1);
    }

    #[test]
    fn a_job_that_panics_leaves_its_thread_running() {
        static WORKERS: Workers = Workers::new("test-panic");
        WORKERS
            .run(1, Box::new(|| panic!("a job fails")))
            .unwrap_or_else(|_| panic!("a worker runs"));
        let (sender, receiver) = mpsc::channel();
        WORKERS
            .run(1, Box::new(move || sender.send(()).unwrap()))
            .unwrap_or_else(|_| panic!("a worker runs"));
        receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the next job runs");
    }

    #[test]
    fn more_threads_start_as_callers_ask_for_them() {
        static WORKERS: Workers = Workers::new("test-grow");
        WORKERS.run(1, Box::new(|| {})).unwrap_or_else(|_| panic!());
        WORKERS.run(3, Box::new(|| {})).unwrap_or_else(|_| panic!());
        WORKERS.run(2, Box::new(|| {})).unwrap_or_else(|_| panic!());
        assert_eq!(WORKERS.state.lock().unwrap().started, 3);
    }

    #[test]
    fn a_job_comes_back_when_no_thread_starts() {
        static WORKERS: Workers =
            Workers::with_spawn("test-none", |_, _| Err(io::Error::other("no threads")));
        let (sender, receiver) = mpsc::channel();
        let job = WORKERS
            .run(2, Box::new(move || sender.send(()).unwrap()))
            .expect_err("no thread runs it");
        job();
        receiver.recv().expect("the caller ran it");
    }
}

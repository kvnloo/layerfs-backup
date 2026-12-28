//! Reversible plain detach, then bounded connection and request finish.
use super::state::{Drained, KernelSession, PendingCleanup};
use crate::{mount, MountWork};
use fuser::SessionPhase;
use nix::errno::Errno;
use std::{fs, sync::atomic::Ordering, time::Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Detach {
    /// The kernel acknowledged the detach; kernel admission is now terminal.
    Detached,
    /// The kernel's reversible answer. Nothing changed: requests were and
    /// remain serviced normally and no terminal error was injected.
    Busy,
}

impl KernelSession {
    /// One plain detach attempt while ordinary request service continues.
    /// `EBUSY` leaves everything unchanged; any other errno is returned as-is.
    pub fn detach(&mut self) -> Result<Detach, Errno> {
        if self.is_detached() || self.forced_attempted || self.aborted.get().is_some() {
            return Err(Errno::EINVAL);
        }
        match mount::detach(self.mounting, &self.directory) {
            Ok(()) => {
                self.detached.store(true, Ordering::Release);
                // Known detach is the fence: later receives are refused and
                // drain waiters wake. A running request keeps its disposition.
                let _ = self.queue.stop_receive();
                Ok(Detach::Detached)
            }
            Err(Errno::EBUSY) => Ok(Detach::Busy),
            Err(errno) => Err(errno),
        }
    }

    /// Bounded finish after a verified plain detach, with one abort+stop
    /// fallback for copied mount namespaces and [`Drained::pending`] handoff.
    pub fn drain_detached(mut self) -> Box<Drained> {
        self.invalidator = None;
        if self.removed.is_none() {
            self.removed = Some(self.remove_directory());
        }
        let mut quiesced = self.quiesce_until(Instant::now() + self.drain_wait);
        if quiesced.is_none() {
            self.abort_and_stop();
            quiesced = self.quiesce_until(Instant::now() + self.drain_wait);
        }
        self.finish_drained(quiesced)
    }

    /// Waits up to `deadline` for active requests to reach zero and every
    /// receive loop to reach `SessionPhase::Joined`.
    pub(super) fn quiesce_until(&self, deadline: Instant) -> Option<MountWork> {
        match self.queue.wait_quiescent(deadline) {
            Ok(work) if work.active == 0 => {}
            _ => return None,
        }
        if let (Some(monitor), true) = (&self.monitor, self.owner.is_some()) {
            let mut loops = monitor.snapshot();
            while loops.phase != SessionPhase::Joined {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return None;
                }
                loops = monitor.wait_for_change(loops.revision, remaining);
            }
        }
        match self.queue.wait_quiescent(deadline) {
            Ok(work) if work.active == 0 => Some(work),
            _ => None,
        }
    }

    /// Completes a detached session synchronously when `quiesced` is `Some`,
    /// or hands remaining join/lane handles to [`PendingCleanup`] when a
    /// worker stayed blocked past `drain_wait`.
    pub(super) fn finish_drained(mut self, quiesced: Option<MountWork>) -> Box<Drained> {
        let removed = self
            .removed
            .take()
            .unwrap_or_else(|| self.remove_directory());
        let forced = self.forced();
        let failed_demands = self.fence.failed_demands();
        if let Some(work) = quiesced {
            if let Some(owner) = self.owner.take() {
                if let Ok(outcome) = owner.join() {
                    self.outcome = Some(outcome);
                }
            }
            if let Some(watcher) = self.watcher.take() {
                let _ = watcher.join();
            }
            let _ = self.queue.finish();
            return Box::new(Drained {
                mount: self.mount,
                directory: self.directory,
                outcome: self.outcome,
                work,
                opcodes: self.accounting.observe(),
                removed,
                forced,
                failed_demands,
                pending: None,
            });
        }
        let work = self.queue.work().unwrap_or_default();
        let opcodes = self.accounting.observe();
        let pending = PendingCleanup {
            owner: self.owner.take(),
            watcher: self.watcher.take(),
            queue: self.queue,
            directory: self.directory.clone(),
            adopted: self.adopted,
            removed_ok: removed.is_ok(),
        };
        Box::new(Drained {
            mount: self.mount,
            directory: self.directory,
            outcome: None,
            work,
            opcodes,
            removed,
            forced,
            failed_demands,
            pending: Some(pending),
        })
    }

    /// The one removal of a directory this session created; an adopted one
    /// is kept.
    pub(super) fn remove_directory(&self) -> std::io::Result<()> {
        if self.adopted {
            return Ok(());
        }
        fs::remove_dir(&self.directory)
    }
}

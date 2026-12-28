//! Single-path forced teardown: abort (when bound) + `stop_service`,
//! immediate lazy detach (`MNT_DETACH` / `fusermount3 -uz`), mountinfo check,
//! and bounded local cleanup.
use super::state::{Drained, KernelSession, StillMounted};
use crate::mount;
use std::{sync::atomic::Ordering, time::Instant};

impl KernelSession {
    /// The abort control bound at attach is still held, unused.
    pub fn abort_bound(&self) -> bool {
        self.abort.is_some()
    }

    /// Performs the connection's single abort write (when a `fusectl` control
    /// is bound) and unconditionally stops request service.
    pub(super) fn abort_and_stop(&mut self) {
        self.forced_attempted = true;
        if let Some(control) = self.abort.take() {
            let written = mount::abort(&control);
            drop(control);
            let _ = self.aborted.set(written);
        }
        let _ = self.queue.stop_service();
    }

    /// Single-path forced teardown: abort (if bound) + `stop_service`, immediate
    /// lazy detach, `/proc/self/mountinfo` verification (`StillMounted` if still
    /// present), then drop invalidator and bounded local cleanup.
    pub fn force_unmount(mut self) -> Result<Box<Drained>, Box<StillMounted>> {
        self.abort_and_stop();
        let detach_error = mount::detach_lazy(self.mounting, &self.directory).err();
        let still_mounted = match mount::is_ours_mounted(&self.directory) {
            Ok(mounted) => mounted,
            Err(_) => detach_error.is_some(),
        };
        if still_mounted {
            let forced = self.forced();
            let mounting = self.mounting;
            let directory = self.directory.clone();
            let reason = format!(
                "forced unmount aborted connection; mount point {} is still mounted",
                directory.display()
            );
            let _ = self.queue.mark_stopped(reason);
            return Err(Box::new(StillMounted {
                session: self,
                mounting,
                directory,
                detach_error,
                forced,
            }));
        }
        self.detached.store(true, Ordering::Release);
        self.invalidator = None;
        if self.removed.is_none() {
            self.removed = Some(self.remove_directory());
        }
        let quiesced = self.quiesce_until(Instant::now() + self.drain_wait);
        Ok(self.finish_drained(quiesced))
    }
}

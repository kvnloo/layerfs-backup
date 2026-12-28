//! Linux half of FUSE unmount: plain detach once for normal unmount, then
//! bounded drain, Revoke and Close. No FUSE `Retained` state exists: a mount
//! is either gone, refused unchanged, or reported `unmount:still_mounted`.
use super::super::{
    fuse::dispatcher::{Attached, Leaving},
    kernel::Kernel,
    receipts::KernelFailure,
    registry::bound_mut,
    Failure, Service, Success,
};
use layerfs_fuse::{
    mount::{AbortWrite, Mounting},
    session::{Detach, Forced, PendingCleanup},
};
use layerfs_overlay::KernelMount;
use layerfs_protocol::daemon::{
    AbortDisposition, Activity, CommitKnowledge, ControlCode, DetachDisposition, ForcedFacts,
    MountPhase, Reply, WorkspaceToken,
};
use layerfs_store_service::store::BoundWorkspace;
use std::sync::Arc;

/// Phase returned when a FUSE mount still appears in `/proc/self/mountinfo`
/// after detach was attempted.
pub(super) const STILL_MOUNTED: &str = "unmount:still_mounted";

pub(super) fn still_mounted_refusal(detail: String) -> Failure {
    Failure::Kernel(Box::new(KernelFailure {
        code: ControlCode::Failed,
        phase: STILL_MOUNTED,
        detail,
        evidence: None,
    }))
}

pub(super) fn abort_disposition(abort: Option<AbortWrite>) -> AbortDisposition {
    match abort {
        Some(AbortWrite::Written) => AbortDisposition::Written,
        Some(AbortWrite::Short(_)) => AbortDisposition::Short,
        Some(AbortWrite::Failed(_)) | None => AbortDisposition::Failed,
    }
}

/// A discard may carry a broken Workspace's original Commit outcome even
/// when the abort only happened after the plain detach.
fn detached_abort_facts(forced: Option<Forced>, commit: &CommitKnowledge) -> Option<ForcedFacts> {
    forced.map(|forced| ForcedFacts {
        abort: abort_disposition(forced.abort),
        detach: DetachDisposition::Detached,
        commit: commit.clone(),
        fenced: forced.terminal_replies,
    })
}

/// Terminal admission over a connection-owning entry. No daemon-side request
/// count refuses here: the kernel's own reversible answer is the fence for
/// normal unmount, and forced unmount proceeds straight to abort + lazy detach.
pub(super) fn take(kernel: &mut Kernel, phase: MountPhase) -> Result<Box<Attached>, Failure> {
    match kernel {
        Kernel::Ready(_) => {}
        Kernel::Leaving(_) => {
            return Err(Failure::kernel(
                ControlCode::Busy,
                "unmount:admission",
                "terminal unmount already admitted",
            ))
        }
        Kernel::Unattached
        | Kernel::Attaching
        | Kernel::Exported(_)
        | Kernel::ExportLeaving(_)
        | Kernel::ExportKept(_) => {
            unreachable!("handled by terminal admission")
        }
    }
    let Kernel::Ready(attached) = std::mem::replace(kernel, Kernel::Attaching) else {
        unreachable!("checked serving connection")
    };
    *kernel = Kernel::Leaving(Box::new(Leaving {
        ready: attached.ready.clone(),
        observer: attached.session.observer(),
        phase,
    }));
    Ok(attached)
}

/// Restores a live `Attached` kernel session if teardown unwinds before
/// `detach()` or `force_unmount()` consumes it, so a later forced unmount can
/// still abort and detach it without entering a permanent retained state.
pub(super) struct SessionGuard<'a> {
    service: &'a Service,
    token: WorkspaceToken,
    attached: Option<Box<Attached>>,
    detach_attempted: bool,
}

impl<'a> SessionGuard<'a> {
    pub(super) fn new(
        service: &'a Service,
        token: WorkspaceToken,
        attached: Box<Attached>,
    ) -> Self {
        Self {
            service,
            token,
            attached: Some(attached),
            detach_attempted: false,
        }
    }

    pub(super) fn attached_mut(&mut self) -> &mut Attached {
        self.attached.as_mut().expect("session still guarded")
    }

    pub(super) fn mark_detach_attempted(&mut self) {
        self.detach_attempted = true;
    }

    pub(super) fn disarm(&mut self) -> Box<Attached> {
        self.attached.take().expect("session already disarmed")
    }
}

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        if let Some(attached) = self.attached.take() {
            let mut entries = self
                .service
                .entries
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Ok(binding) = bound_mut(&mut entries, self.token) else {
                return;
            };
            let activity = if binding.published.is_some() {
                Activity::LocalFailure
            } else {
                Activity::Uncertain
            };
            if !self.detach_attempted && !attached.session.facts().detached {
                binding.kernel = Kernel::Ready(attached);
            } else {
                binding.kernel = Kernel::Unattached;
                binding.target = None;
            }
            binding.enter(activity);
            binding.epoch = binding.epoch.saturating_add(1);
        }
    }
}

impl Service {
    /// Hands residual blocked worker join and reader-pool close to a background
    /// thread after synchronous revoke, Close, `gc_intent` release and retire;
    /// if spawning fails, completes both synchronously on the calling thread.
    pub(super) fn spawn_pending_cleanup(
        &self,
        workspace: Option<Arc<BoundWorkspace>>,
        mount: KernelMount,
        pending: PendingCleanup,
    ) {
        let name = format!("layerfs-cleanup-{}", mount.owner_id());
        let slot = Arc::new(std::sync::Mutex::new(Some((pending, workspace))));
        let bg = Arc::clone(&slot);
        let spawned = std::thread::Builder::new().name(name).spawn(move || {
            let item = bg.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some((pending, workspace)) = item {
                pending.finish();
                if let Some(workspace) = workspace {
                    let _ = workspace.finish_reader_close();
                }
            }
        });
        if spawned.is_err() {
            let item = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some((pending, workspace)) = item {
                pending.finish();
                if let Some(workspace) = workspace {
                    let _ = workspace.finish_reader_close();
                }
            }
        }
    }

    /// The session is serviced normally throughout the plain detach probe.
    /// `Busy` leaves everything unchanged; a verified detach drains boundedly
    /// and closes the Workspace.
    pub(super) fn unmount_kernel(
        &self,
        token: WorkspaceToken,
        workspace: Arc<BoundWorkspace>,
        mut session_guard: SessionGuard<'_>,
        prior: Activity,
        commit: CommitKnowledge,
    ) -> Result<Success, Failure> {
        session_guard.mark_detach_attempted();
        let detached = session_guard.attached_mut().session.detach();
        let attached = session_guard.disarm();
        let Attached { session, ready } = *attached;
        let mount = session.mount();
        match detached {
            Ok(Detach::Detached) => {}
            Ok(Detach::Busy) => {
                // Reversible: the same connection returns to the registry with
                // the activity it had.
                self.settle(
                    token,
                    Kernel::Ready(Box::new(Attached { session, ready })),
                    prior,
                );
                return Err(Failure::kernel(
                    ControlCode::Busy,
                    "unmount:kernel",
                    "kernel reported the mount busy; no terminal effect",
                ));
            }
            Err(errno) => {
                if !matches!(session.is_ours_mounted(), Ok(false)) {
                    let hint = match session.mounting() {
                        Mounting::Direct => format!("umount -l {}", session.directory().display()),
                        Mounting::User => {
                            format!("fusermount3 -uz {}", session.directory().display())
                        }
                    };
                    let detail = format!(
                        "mount point {} is still mounted after plain detach ({errno}); \
                         retry with `--force` or detach manually with `{hint}`",
                        session.directory().display()
                    );
                    self.settle(
                        token,
                        Kernel::Ready(Box::new(Attached { session, ready })),
                        prior,
                    );
                    return Err(still_mounted_refusal(detail));
                }
            }
        }
        self.leaving(token, MountPhase::Draining);
        let mut drained = session.drain_detached();
        let facts = detached_abort_facts(drained.forced, &commit);
        let pending = drained.pending.take();
        let _ = self.revoke_kernel(&workspace, mount);
        let kernel = match pending {
            Some(pending) => {
                match self.closed_detached(token, &workspace, Some(drained), facts, true, &commit) {
                    Ok(kernel) => {
                        self.spawn_pending_cleanup(Some(workspace), mount, pending);
                        Ok(kernel)
                    }
                    Err(error) => {
                        self.spawn_pending_cleanup(None, mount, pending);
                        Err(error)
                    }
                }
            }
            None => self.closed(token, &workspace, Some(drained), facts, true, &commit),
        }?;
        let reply = match commit {
            CommitKnowledge::Absent => Reply::Unmounted(token),
            _ => Reply::UnmountedWithCommit(token, commit),
        };
        self.depart(
            token,
            Success {
                reply,
                commit: None,
                observation_failure: None,
                kernel,
            },
            true,
        )
    }

    pub(super) fn leaving(&self, token: WorkspaceToken, phase: MountPhase) {
        if let Ok(mut entries) = self.entries.lock() {
            if let Ok(binding) = bound_mut(&mut entries, token) {
                if let Kernel::Leaving(leaving) = &mut binding.kernel {
                    leaving.phase = phase;
                }
            }
        }
    }
}

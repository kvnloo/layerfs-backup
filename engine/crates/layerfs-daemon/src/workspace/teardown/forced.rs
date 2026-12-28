//! Forced terminal unmount: short admission under the registry lock, then
//! single-path FUSE abort + lazy detach + bounded local finish, Revoke and Close.
//! NFS retains its separate `ExportKept` path unchanged.
use super::super::{
    kernel::Kernel,
    receipts::KernelFailure,
    registry::{bound_mut, Binding, CustodyGuard},
    Failure, Service, Success,
};
#[cfg(target_os = "linux")]
use super::{
    super::fuse::dispatcher::{work, Attached},
    kernel_detach::{abort_disposition, still_mounted_refusal},
};
#[cfg(target_os = "linux")]
use crate::store::BoundWorkspace;
#[cfg(target_os = "linux")]
use layerfs_fuse::session::SessionFacts;
#[cfg(target_os = "linux")]
use layerfs_overlay::CleanupState;
use layerfs_protocol::daemon::{
    Activity, CommitKnowledge, ControlCode, ForcedFacts, WorkspaceToken,
};
#[cfg(target_os = "linux")]
use layerfs_protocol::daemon::{
    DetachDisposition, ForceUnmounted, ForcedCleanup, ForcedOutcome, MountPhase, Reply,
};
#[cfg(target_os = "linux")]
use std::sync::Arc;

const ADMISSION: &str = "force:admission";

fn refused(code: ControlCode, phase: &'static str, detail: &'static str) -> Failure {
    Failure::Kernel(Box::new(KernelFailure {
        code,
        phase,
        detail: detail.into(),
        evidence: None,
    }))
}

/// Before-effect admission decision under the registry lock; copies Commit
/// knowledge without refusing `force:custody`.
pub(crate) fn guard(
    value: &Binding,
    token: WorkspaceToken,
    _relinquish_unknown: bool,
) -> Result<(CommitKnowledge, Option<ForcedFacts>), Failure> {
    // NFS retained custody stays intact for Wave 3 PR 7.
    if let Kernel::ExportKept(kept) = &value.kernel {
        if kept.forceable() {
            return Ok((CommitKnowledge::Absent, None));
        }
        if kept.restartable() {
            let prior = kept
                .forced
                .clone()
                .expect("restartable custody carries its facts");
            return Ok((prior.commit.clone(), Some(prior)));
        }
        return Err(Failure::Retained(Box::new(kept.custody(token))));
    }
    if matches!(
        value.activity,
        Activity::Committing | Activity::Attaching | Activity::Closing
    ) {
        return Err(refused(
            ControlCode::Busy,
            ADMISSION,
            "Workspace control operation active",
        ));
    }
    connection(&value.kernel)?;
    let commit = match (value.activity, &value.published) {
        (Activity::Idle, _) => CommitKnowledge::Absent,
        (Activity::LocalFailure, Some(published)) => {
            CommitKnowledge::Published(Box::new(published.clone()))
        }
        (Activity::Uncertain | Activity::LocalFailure, _) => CommitKnowledge::Unknown,
        _ => unreachable!("checked active control operations above"),
    };
    Ok((commit, None))
}

/// Only a serving connection (FUSE `Ready` or NFS `Exported`) can be forced.
fn connection(kernel: &Kernel) -> Result<(), Failure> {
    match kernel {
        Kernel::Unattached => Err(refused(
            ControlCode::Invalid,
            ADMISSION,
            "Workspace owns no kernel connection",
        )),
        Kernel::Attaching => Err(refused(
            ControlCode::Unknown,
            ADMISSION,
            "original Attach outcome retained",
        )),
        #[cfg(target_os = "linux")]
        Kernel::Leaving(_) => Err(refused(
            ControlCode::Busy,
            ADMISSION,
            "terminal unmount already admitted",
        )),
        #[cfg(target_os = "linux")]
        Kernel::Ready(_) => Ok(()),
        Kernel::Exported(_) => Ok(()),
        Kernel::ExportLeaving(_) | Kernel::ExportKept(_) => Err(refused(
            ControlCode::Busy,
            ADMISSION,
            "terminal unmount already admitted",
        )),
    }
}

impl Service {
    /// Close a logical binding without inventing abort or detach facts.
    /// An active kernel connection must instead pass the full force guard.
    pub(crate) fn close_unattached(
        &self,
        token: WorkspaceToken,
    ) -> Result<Option<Success>, Failure> {
        let mut entries = self.entries.lock().map_err(|_| Failure::Poisoned)?;
        let value = bound_mut(&mut entries, token)?;
        if !matches!(value.kernel, Kernel::Unattached) {
            return Ok(None);
        }
        if matches!(
            value.activity,
            Activity::Committing | Activity::Attaching | Activity::Closing
        ) {
            return Err(refused(
                ControlCode::Busy,
                ADMISSION,
                "Workspace control operation active",
            ));
        }
        let workspace = value.workspace.clone();
        let commit = value.closing_commit();
        value.enter(Activity::Closing);
        value.epoch = value.epoch.saturating_add(1);
        drop(entries);
        let mut custody = CustodyGuard::arm(self, token);
        let outcome = self.close(token, &workspace, None, None, false, commit);
        custody.disarm();
        outcome.map(Some)
    }
}

#[cfg(not(target_os = "linux"))]
impl Service {
    /// The same guard as on Linux; no FUSE entry exists here.
    pub(crate) fn force_unmount(
        &self,
        token: WorkspaceToken,
        relinquish_unknown: bool,
    ) -> Result<Success, Failure> {
        if self.export.is_some() {
            return self.force_export(token, relinquish_unknown);
        }
        if let Some(done) = self.close_unattached(token)? {
            return Ok(done);
        }
        let mut entries = self.entries.lock().map_err(|_| Failure::Poisoned)?;
        let _ = guard(bound_mut(&mut entries, token)?, token, relinquish_unknown)?;
        Err(refused(
            ControlCode::Invalid,
            ADMISSION,
            "kernel serving requires Linux",
        ))
    }
}

/// What forced admission took out of the registry entry on Linux.
#[cfg(target_os = "linux")]
struct Admitted {
    workspace: Arc<BoundWorkspace>,
    attached: Box<Attached>,
    /// Restored if lazy detach leaves the mount still in `/proc/self/mountinfo`.
    prior: Activity,
    commit: CommitKnowledge,
}

#[cfg(target_os = "linux")]
impl Service {
    pub(crate) fn force_unmount(
        &self,
        token: WorkspaceToken,
        relinquish_unknown: bool,
    ) -> Result<Success, Failure> {
        if self.export.is_some() {
            return self.force_export(token, relinquish_unknown);
        }
        if let Some(done) = self.close_unattached(token)? {
            return Ok(done);
        }
        let admitted = self.admit_force(token, relinquish_unknown)?;
        let mut custody = CustodyGuard::arm(self, token);
        let outcome = self.force_admitted(token, admitted);
        custody.disarm();
        outcome
    }

    /// One short registry step. Admission is the first effect: the entry is
    /// `Stopping` and closing before the lock is released.
    fn admit_force(
        &self,
        token: WorkspaceToken,
        relinquish_unknown: bool,
    ) -> Result<Admitted, Failure> {
        let mut entries = self.entries.lock().map_err(|_| Failure::Poisoned)?;
        let value = bound_mut(&mut entries, token)?;
        let (commit, _) = guard(value, token, relinquish_unknown)?;
        let attached = super::kernel_detach::take(&mut value.kernel, MountPhase::Stopping)?;
        let prior = value.activity;
        value.enter(Activity::Closing);
        value.epoch = value.epoch.saturating_add(1);
        Ok(Admitted {
            workspace: value.workspace.clone(),
            attached,
            prior,
            commit,
        })
    }

    /// Single-path forced teardown: abort + lazy detach immediately, verify
    /// mountinfo, then bounded local cleanup, Revoke and Close.
    fn force_admitted(
        &self,
        token: WorkspaceToken,
        admitted: Admitted,
    ) -> Result<Success, Failure> {
        let Admitted {
            workspace,
            attached,
            prior,
            commit,
        } = admitted;
        let mount = attached.session.mount();
        let observer = attached.session.observer();
        let mut session_guard = super::kernel_detach::SessionGuard::new(self, token, attached);
        session_guard.mark_detach_attempted();
        let Attached { session, ready } = *session_guard.disarm();
        let mut drained = match session.force_unmount() {
            Ok(drained) => drained,
            Err(still_mounted) => {
                let detail = still_mounted.to_string();
                let restored = Box::new(Attached {
                    session: still_mounted.session,
                    ready,
                });
                self.settle(token, Kernel::Ready(restored), prior);
                return Err(still_mounted_refusal(detail));
            }
        };
        let facts = ForcedFacts {
            abort: abort_disposition(drained.forced.and_then(|forced| forced.abort)),
            detach: DetachDisposition::Detached,
            commit,
            fenced: drained.forced.map_or(0, |forced| forced.terminal_replies),
        };
        let work = work(&SessionFacts {
            work: Ok(drained.work),
            opcodes: drained.opcodes,
            ..observer.facts()
        });
        let pending = drained.pending.take();
        self.leaving(token, MountPhase::Draining);
        let _ = self.revoke_kernel(&workspace, mount);
        let kernel = match pending {
            Some(pending) => match self.closed_detached(
                token,
                &workspace,
                Some(drained),
                Some(facts.clone()),
                true,
                &facts.commit,
            ) {
                Ok(kernel) => {
                    self.spawn_pending_cleanup(Some(workspace), mount, pending);
                    Ok(kernel)
                }
                Err(error) => {
                    self.spawn_pending_cleanup(None, mount, pending);
                    Err(error)
                }
            },
            None => self.closed(
                token,
                &workspace,
                Some(drained),
                Some(facts.clone()),
                true,
                &facts.commit,
            ),
        }?;
        let (cleanup, observation_failure) = match self
            .owner
            .observe_cleanup(None, token.namespace, token.workspace.to_bytes())
            .map_err(Failure::Owner)
        {
            Ok(CleanupState::Held) => (ForcedCleanup::Held, None),
            Ok(CleanupState::Queued) => (ForcedCleanup::Queued, None),
            Ok(CleanupState::Gone) => (ForcedCleanup::Gone, None),
            Ok(CleanupState::Live) => (
                ForcedCleanup::Unobserved,
                Some(Box::new(Failure::Rejected(
                    ControlCode::Unknown,
                    "closed Workspace remains live",
                ))),
            ),
            Err(error) => (ForcedCleanup::Unobserved, Some(Box::new(error))),
        };
        self.depart(
            token,
            Success {
                reply: Reply::ForceUnmounted(Box::new(ForceUnmounted {
                    token,
                    outcome: ForcedOutcome {
                        facts,
                        work,
                        cleanup,
                    },
                })),
                commit: None,
                observation_failure,
                kernel,
            },
            true,
        )
    }
}

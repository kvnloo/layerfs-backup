//! Workspace unmount: normal and forced teardown on a Sandbox's daemon.
use super::serve::{changed, reclaim_if_gone, Listing};
use super::values;
use layerfs_home::lock::mutex::lock;
use layerfs_home::reply::outcome::{failed, shell_word, with_next, Outcome};
use layerfs_home::reply::values::required;
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use layerfs_sandbox::internal::workspace;
use layerfs_sandbox::lifecycle::registry::sandbox;
use layerfs_sandbox::route::daemon::refusal;
use layerfs_sandbox::route::machine::Host;
use layerfs_sandbox::{OperationCause, Unmounted};
use layerfs_store::data::project::record::discovery::Guard;

/// How long unmount's Workspace status probe waits for the daemon.
const UNMOUNT_STATUS_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Normal and forced Workspace unmount on `path`, or orphan cleanup when no
/// daemon of its Store runs. Forced unmount detaches in the daemon before
/// cancelling residual exec commands.
pub fn unmount(host: &Host, path: Option<&str>, discard: bool, force: bool) -> Outcome {
    unmount_inner(host, path, discard, force, None)
}

/// [`unmount`] under a Sandbox close's discovery turn.
pub(crate) fn unmount_held(host: &Host, path: &str, turn: &Guard) -> Outcome {
    unmount_inner(host, Some(path), true, true, Some(turn))
}

fn unmount_inner(
    host: &Host,
    path: Option<&str>,
    discard: bool,
    force: bool,
    held: Option<&Guard>,
) -> Outcome {
    let path = required(path, "path")?;
    let take_turn = |dir: &std::path::Path| {
        held.is_none()
            .then(|| layerfs_sandbox::record::discovery::guard(dir))
            .transpose()
    };
    // Reclaim a definitively gone daemon with its Workspaces first.
    let directory = layerfs_sandbox::record::discovery::sandbox_dir(host).ok();
    if let Some(directory) = directory.filter(|directory| directory.is_dir()) {
        let _guard = take_turn(&directory)?;
        if let Some((store, handed)) = reclaim_if_gone(host, &directory, |record| {
            record.store() == Some(host.store.as_str()) && record.path() == Some(path)
        })? {
            return values::unmounted_reclaimed(&store, &handed);
        }
    }
    let opened = if force {
        layerfs_sandbox::lifecycle::registry::sandbox_unrefreshed(host)
    } else {
        sandbox(host)
    };
    let state = match opened {
        Ok(state) => state,
        // No daemon of its Store runs here: it ended or crashed, and the
        // Workspace with it. The records it left are forgotten with its
        // overlay, so the Workspace leaves `workspace list`.
        Err(refusal) if orphaned(host, &refusal) => {
            let forgotten = match held {
                Some(turn) => layerfs_sandbox::record::discovery::forget_orphan_held(
                    host,
                    path,
                    force,
                    &layerfs_sandbox::record::discovery::sandbox_dir(host)?,
                    turn,
                ),
                None => layerfs_sandbox::record::discovery::forget_orphan(host, path, force),
            }?;
            return match forgotten {
                true => values::unmounted(&Unmounted::Closed),
                false => Err(refusal),
            };
        }
        Err(refusal) => return Err(refusal),
    };
    if force {
        if let Some(value) = layerfs_sandbox::record::unmount_guard::find(&state, path)? {
            if layerfs_sandbox::record::unmount_guard::commands_pending(&value) {
                return retry_pending_commands(&state, path, held);
            }
        }
    }
    // Normal unmount refreshes before checking existing records; forced unmount
    // skips the eager refresh unless an existing record would block admission.
    let needs_refresh = !force
        || layerfs_sandbox::record::unmount_guard::find(&state, path)?
            .is_some_and(|value| !layerfs_sandbox::record::unmount_guard::admits(&value, force));
    if needs_refresh {
        let presence =
            layerfs_sandbox::record::discovery::refresh_within(&state, UNMOUNT_STATUS_WAIT)?;
        let entry_missing = presence.get(path).copied()
            != Some(layerfs_sandbox::record::discovery::EntryPresence::Present);
        if entry_missing {
            // Write the terminal record under its lease when absent from daemon.
            layerfs_sandbox::record::unmount_guard::terminalize_missing(&state, path)?;
        }
    }
    if let Some(value) = layerfs_sandbox::record::unmount_guard::find(&state, path)? {
        if !layerfs_sandbox::record::unmount_guard::admits(&value, force) {
            return layerfs_sandbox::record::unmount_guard::repeat(&value);
        }
    }
    let guard = take_turn(&state.directory)?;
    // Another process may have registered while this call waited for the
    // short admission section. Check again before sending anything.
    if let Some(value) = layerfs_sandbox::record::unmount_guard::find(&state, path)? {
        if !layerfs_sandbox::record::unmount_guard::admits(&value, force) {
            return layerfs_sandbox::record::unmount_guard::repeat(&value);
        }
    }
    // Forced unmount reads the token from disk first to avoid triggering an
    // eager status refresh; normal unmount consults the refreshed mount table.
    let token = if force {
        match layerfs_sandbox::record::discovery::workspace_token(&state, path)? {
            Some(token) => token,
            None => state.unmount_token(path)?,
        }
    } else {
        match state.unmount_token(path) {
            Ok(token) => token,
            Err(error) if error.code == "NotMounted" => {
                match layerfs_sandbox::record::discovery::workspace_token(&state, path)? {
                    Some(token) => token,
                    None => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
    };
    let wsid = layerfs_protocol::sdk::hex(&token.workspace.to_bytes());
    if !force {
        // Normal unmount refuses `Busy` while a command of the Workspace runs
        // without touching any command, then refreshes before sending.
        layerfs_sandbox::exec::settle::settle(&state.directory, &state.id, Some(&wsid), false)?;
        layerfs_sandbox::record::discovery::refresh_within(&state, UNMOUNT_STATUS_WAIT)?;
    }
    // the daemon's kernel probe answers Busy for a process still holding it
    let attempt = layerfs_sandbox::record::unmount_guard::begin(&state, token, path, force)?;
    drop(guard);
    // Only this Workspace's lease remains held. Other Workspaces and
    // processes can take Sandbox ownership while the daemon helper waits.
    let mut sent = false;
    let mut unanswered = false;
    let outcome = (|| {
        let mut control = state.controls.lend()?;
        sent = true;
        let mut api = workspace(&mut control);
        // Undo the record when nothing was sent; mark unanswered if attempted.
        let answered = |failure: Box<layerfs_sandbox::OperationFailure>| {
            if let OperationCause::Exchange(exchange) = &failure.cause {
                if exchange.attempted {
                    unanswered = true;
                } else {
                    sent = false;
                }
            }
            refusal::failure(failure)
        };
        // Forced: abort + lazy detach first in the daemon; uncommitted changes
        // are dropped. If the daemon refuses (e.g. Busy during Commit), no
        // running command is killed.
        let result = if force {
            api.unmount(token, true)
        } else {
            api.unmount_checked(token, discard)
        };
        values::unmounted(&result.map_err(answered)?)
    })();
    let outcome = match outcome {
        // Fold admission `Missing` (already gone) into settled `Unmounted`.
        Err(error)
            if error.code == "Missing" && error.detail.get_text("phase") == Some("admission") =>
        {
            Ok(SdkValue::map([("kind", SdkValue::text("Unmounted"))]))
        }
        other => other,
    };
    // Distinguish post-depart from pre-depart loss after an unanswered send.
    let detached = if unanswered {
        layerfs_sandbox::record::discovery::refresh_within(&state, UNMOUNT_STATUS_WAIT)
            .map(|presence| {
                presence.get(path).copied()
                    != Some(layerfs_sandbox::record::discovery::EntryPresence::Present)
            })
            .unwrap_or(false)
    } else {
        false
    };
    let post_detach = outcome.is_ok()
        || matches!(
            &outcome,
            Err(error) if error.detail.get_text("phase") == Some("force:detached")
        )
        || (unanswered && detached);
    if force && sent && post_detach {
        // Cancel residual exec commands only after daemon abort + detach; if
        // unconfirmed, record `unmount:commands` and return `Err(Unknown)`.
        if let Err(error) =
            layerfs_sandbox::exec::settle::settle(&state.directory, &state.id, Some(&wsid), true)
        {
            let refusal = commands_unconfirmed(&state, path, &wsid, &outcome, error);
            let _ = layerfs_sandbox::record::unmount_guard::record_commands_pending(
                &attempt, path, &refusal,
            );
            return Err(refusal);
        }
    }
    // Preserve the daemon's known outcome before any discovery-lock wait.
    // A file/cleanup failure is separate from an already successful detach.
    let publication = if !sent {
        layerfs_sandbox::record::unmount_guard::cancel(&attempt).map(|()| false)
    } else {
        layerfs_sandbox::record::unmount_guard::finish(
            &attempt, path, &outcome, unanswered, detached,
        )
    };
    let terminal = match publication {
        Ok(terminal) => terminal,
        Err(error) => {
            return layerfs_sandbox::record::unmount_guard::cleanup_failure(outcome, error)
        }
    };
    let outcome = match outcome {
        Err(refusal) if refusal.code == "Dirty" => Err(dirty(&state, path, refusal)),
        other => other,
    };
    if outcome.is_ok() || terminal {
        if let Err(error) = cleanup_workspace_records(&state, token, path, &wsid, held) {
            return layerfs_sandbox::record::unmount_guard::cleanup_failure(outcome, error);
        }
    }
    outcome
}

/// Retries post-detach exec cancellation for a Workspace whose daemon detach
/// already succeeded in a prior `--force` call (`stage == "Commands"`), without
/// re-dialling the daemon.
fn retry_pending_commands(
    state: &layerfs_sandbox::lifecycle::registry::SandboxState,
    path: &str,
    held: Option<&Guard>,
) -> Outcome {
    let guard = held
        .is_none()
        .then(|| layerfs_sandbox::record::discovery::guard(&state.directory))
        .transpose()?;
    let Some(value) = layerfs_sandbox::record::unmount_guard::find(state, path)? else {
        return Err(layerfs_home::reply::outcome::refused(
            "NotMounted",
            "Workspace already unmounted",
        ));
    };
    if !layerfs_sandbox::record::unmount_guard::commands_pending(&value) {
        return layerfs_sandbox::record::unmount_guard::repeat(&value);
    }
    let token = match layerfs_sandbox::record::discovery::workspace_token(state, path)? {
        Some(token) => token,
        None => state.unmount_token(path)?,
    };
    let wsid = layerfs_protocol::sdk::hex(&token.workspace.to_bytes());
    let attempt = layerfs_sandbox::record::unmount_guard::begin(state, token, path, true)?;
    drop(guard);
    let daemon_outcome = match value.get("detail").and_then(|detail| detail.get("daemon")) {
        Some(daemon) if daemon.get_text("kind").is_some() => Ok(daemon.clone()),
        Some(daemon) if daemon.get_text("code").is_some() => Err(SdkRefusal {
            code: daemon
                .get_text("code")
                .filter(|code| !code.is_empty())
                .unwrap_or("Unknown")
                .to_owned(),
            message: daemon.get_text("message").unwrap_or_default().to_owned(),
            detail: daemon.get("detail").cloned().unwrap_or(SdkValue::Null),
        }),
        _ => Err(SdkRefusal {
            code: "Unknown".to_owned(),
            message: "stored daemon unmount outcome is missing or unreadable".to_owned(),
            detail: SdkValue::map([(
                "phase",
                SdkValue::text(layerfs_sandbox::record::unmount_guard::COMMANDS_PHASE),
            )]),
        }),
    };
    if let Err(error) =
        layerfs_sandbox::exec::settle::settle(&state.directory, &state.id, Some(&wsid), true)
    {
        let refusal = commands_unconfirmed(state, path, &wsid, &daemon_outcome, error);
        let _ = layerfs_sandbox::record::unmount_guard::record_commands_pending(
            &attempt, path, &refusal,
        );
        return Err(refusal);
    }
    if let Err(error) =
        layerfs_sandbox::record::unmount_guard::finish_commands_cleaned(&attempt, path)
    {
        return layerfs_sandbox::record::unmount_guard::cleanup_failure(daemon_outcome, error);
    }
    if let Err(error) = cleanup_workspace_records(state, token, path, &wsid, held) {
        return layerfs_sandbox::record::unmount_guard::cleanup_failure(daemon_outcome, error);
    }
    daemon_outcome
}

/// Removes local Sandbox records, exec directory, command output files,
/// in-memory mount table entry and cgroup for an unmounted Workspace.
fn cleanup_workspace_records(
    state: &layerfs_sandbox::lifecycle::registry::SandboxState,
    token: layerfs_protocol::daemon::WorkspaceToken,
    path: &str,
    wsid: &str,
    held: Option<&Guard>,
) -> Result<(), SdkRefusal> {
    let group = state.runtime().ok();
    let cleanup = (|| {
        let _guard = held
            .is_none()
            .then(|| layerfs_sandbox::record::discovery::guard(&state.directory))
            .transpose()?;
        let _sandbox = layerfs_sandbox::record::lock_in(&state.directory, &state.id)?;
        let record = layerfs_sandbox::record::discovery::workspace_file(state, token);
        match std::fs::remove_file(&record) {
            Ok(()) => layerfs_home::record::generation::moved_above(&record),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(failed(error)),
        }
        // its folder, with any command record left in it
        let folder = layerfs_sandbox::record::exec::workspace_dir(&state.directory, wsid);
        match std::fs::remove_dir_all(folder) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(failed(error))
            }
            _ => {}
        }
        // its commands' output files, beside the daemon's log
        if let Some(runtime) = &group {
            layerfs_sandbox::exec::output::remove(
                &layerfs_sandbox::backend::select::scratch(runtime),
                wsid,
            )?;
        }
        lock(&state.mounts)?.remove(path);
        Ok(())
    })();
    cleanup?;
    // Its command group goes after the guards above are dropped: removing a
    // cgroup waits on the kernel's one cgroup lock (N1); best effort.
    let _ = group.as_ref().map(|rt| rt.forget_workspace(wsid));
    Ok(())
}

/// Builds the `Unknown` refusal returned when post-detach `settle(..., true)`
/// fails or cannot confirm command cancellation, preserving `running`, `cause`,
/// and the daemon's detach/commit outcome.
fn commands_unconfirmed(
    state: &layerfs_sandbox::lifecycle::registry::SandboxState,
    path: &str,
    wsid: &str,
    daemon: &Outcome,
    error: SdkRefusal,
) -> SdkRefusal {
    let running: Vec<SdkValue> =
        layerfs_sandbox::record::exec::listed(&state.directory, Some(wsid))
            .unwrap_or_default()
            .into_iter()
            .map(|(_, record)| SdkValue::text(record.id))
            .collect();
    let daemon_fact = match daemon {
        Ok(value) => value.clone(),
        Err(refusal) => SdkValue::map([
            ("code", SdkValue::text(&refusal.code)),
            ("message", SdkValue::text(&refusal.message)),
            ("detail", refusal.detail.clone()),
        ]),
    };
    let refusal = SdkRefusal {
        code: "Unknown".to_owned(),
        message: format!(
            "Workspace was detached by the daemon, but cancelling residual command(s) was not \
             confirmed ({}); command(s) may still be running",
            error.message
        ),
        detail: SdkValue::map([
            (
                "phase",
                SdkValue::text(layerfs_sandbox::record::unmount_guard::COMMANDS_PHASE),
            ),
            ("detached", SdkValue::Bool(true)),
            ("running", SdkValue::List(running.clone())),
            (
                "next",
                SdkValue::map([("running", SdkValue::List(running))]),
            ),
            ("cause", SdkValue::text(&error.message)),
            ("daemon", daemon_fact),
        ]),
    };
    layerfs_home::reply::outcome::with_fix(
        refusal,
        format!(
            "layerfs workspace unmount {}:{} --discard --force",
            shell_word(&state.id),
            shell_word(&path_name(state, path))
        ),
    )
}

/// True when no daemon of the call's Store runs in a still-running Sandbox
/// environment (none recorded, or recorded daemon gone).
fn orphaned(host: &Host, refusal: &SdkRefusal) -> bool {
    match refusal.code.as_str() {
        "NotMounted" => true,
        _ if refusal.detail.get_bool("containerGone") => {
            layerfs_sandbox::lifecycle::registry::environment(host).is_ok()
        }
        _ => false,
    }
}

/// Formats a Dirty refusal with one bounded overlay read and commit remedy.
fn dirty(
    state: &layerfs_sandbox::lifecycle::registry::SandboxState,
    path: &str,
    refusal: SdkRefusal,
) -> SdkRefusal {
    let read = state
        .controls
        .lend()
        .and_then(|mut control| changed(&mut control, path, Listing::default()));
    layerfs_home::reply::outcome::with_fix(
        dirty_fields(refusal, read.ok().as_ref()),
        format!(
            "layerfs workspace commit {}:{}",
            shell_word(&state.id),
            shell_word(&path_name(state, path))
        ),
    )
}

/// Attaches `changes`, optional `changes_count`, and `pending_merge` to a
/// Dirty refusal from one bounded overlay read (falling back to daemon paths).
pub fn dirty_fields(mut refusal: SdkRefusal, read: Option<&SdkValue>) -> SdkRefusal {
    let omitted = refusal.detail.get_bool("truncated");
    let (entries, cut): (Vec<SdkValue>, bool) = match read.and_then(|found| found.get("entries")) {
        Some(SdkValue::List(entries)) => (
            entries.iter().map(status_entry).collect(),
            omitted || read.is_some_and(|found| found.get_bool("partial")),
        ),
        _ => match refusal.detail.get("changed") {
            Some(SdkValue::List(paths)) => (
                (paths.iter())
                    .map(|path| SdkValue::map([("path", path.clone())]))
                    .collect(),
                omitted,
            ),
            _ => (Vec::new(), omitted),
        },
    };
    let pending = refusal.detail.get_bool("pendingMerge");
    refusal.message = values::uncommitted(entries.len(), cut);
    let (shown, count) = layerfs_home::reply::values::shown(entries, 0, cut);
    let mut refusal = with_next(refusal, "changes", shown);
    // a cut list with nothing in it has no number to give
    if !matches!(count, SdkValue::Null | SdkValue::Int(0)) {
        refusal = with_next(refusal, "changes_count", count);
    }
    with_next(refusal, "pending_merge", SdkValue::Bool(pending))
}

/// One change as `workspace status`'s short form shows it: `type` left
/// out when it is `file`, the usual type.
fn status_entry(entry: &SdkValue) -> SdkValue {
    match entry {
        SdkValue::Map(fields) => SdkValue::Map(
            (fields.iter())
                .filter(|(name, value)| !(name == "type" && *value == SdkValue::text("file")))
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The name of the Workspace at `path` in its Sandbox's records, else its
/// path.
fn path_name(state: &layerfs_sandbox::lifecycle::registry::SandboxState, path: &str) -> String {
    (layerfs_sandbox::record::discovery::workspaces(&state.directory)
        .ok()
        .into_iter()
        .flatten())
    .find(|(_, record)| record.path() == Some(path))
    .and_then(|(_, record)| record.name().map(str::to_owned))
    .unwrap_or_else(|| path.to_owned())
}

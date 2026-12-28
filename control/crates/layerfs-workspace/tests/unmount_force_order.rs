//! #469 PR4 control-plane contracts:
//! 1. `--force` during an active Commit (`Busy` at `force:admission`) returns
//!    `Busy` immediately without calling `Status`/`refresh_within` and leaves
//!    running Sandbox exec commands alive.
//! 2. `--force` with a running exec command (no Commit) sends `ForceUnmount`
//!    to the daemon BEFORE cancelling the running command, then kills it once
//!    the daemon finishes abort + lazy detach.
//! 3. Q9(e): SQLite `Op::Unmount` skips eager `cache::hold` (`admit_open` →
//!    `flock(LOCK_EX)`), so an external writer holding `flock(LOCK_EX)` on the
//!    Store directory never blocks unmount before reaching the daemon.
//! 4. `refresh_within` bounds the `status(token)` RPC itself, not only
//!    `lend_within(remaining)`.
use layerfs_history::WorkspaceId;
use layerfs_home::{disk::paths, reply::events::Events, secret::keys};
use layerfs_protocol::daemon::{
    AbortDisposition, Answer, Call as ControlCall, CommitKnowledge, ControlCode, ControlRefusal,
    DaemonBuild, DaemonPhase, DaemonStatus, DetachDisposition, ForceUnmounted, ForcedCleanup,
    ForcedFacts, ForcedOutcome, MountWork, Reply, Request, WorkspaceToken,
};
use layerfs_protocol::duplex;
use layerfs_protocol::sdk::SdkValue;
use layerfs_sandbox::exec::id::ExecId;
use layerfs_sandbox::lifecycle::registry::{SandboxState, SANDBOXES};
use layerfs_sandbox::record::exec::{self, ExecRecord};
use layerfs_sandbox::record::{discovery, SandboxRecord, WorkspaceRecord};
use layerfs_sandbox::route::daemon::channel::pool::{Controls, Dial};
use layerfs_sandbox::route::machine::send::{on_machine, Asked};
use layerfs_sandbox::route::machine::{Call, Host, Message};
use layerfs_store::admin::record::store::StoreRecord;
use layerfs_store::data::project::record::discovery as records;
use layerfs_workspace::route::dispatch;
use std::fs::OpenOptions;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc, Mutex,
};
use std::time::{Duration, Instant};

const CLIENT_PRIVATE: [u8; 32] = [12; 32];
const DAEMON_PRIVATE: [u8; 32] = [11; 32];
const DAEMON_INSTANCE: [u8; 32] = [13; 32];
const MOUNT: &str = "/workspaces/force-order";

fn token() -> WorkspaceToken {
    WorkspaceToken {
        workspace: WorkspaceId::from_authority([14; 32]).unwrap(),
        namespace: 9,
    }
}

fn wsid() -> String {
    layerfs_protocol::sdk::hex(&token().workspace.to_bytes())
}

fn unique_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "layerfs-pr4-{tag}-{}-{}",
        std::process::id(),
        layerfs_home::disk::now_ms()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    layerfs_home::disk::layout::ensure(&dir).unwrap();
    dir
}

fn host(home: &Path) -> Host {
    Host {
        home: home.to_path_buf(),
        store: "s".to_owned(),
        project: "p".to_owned(),
        sandbox: Some("box".to_owned()),
        store_record: None,
        store_path: None,
        deploy: None,
        postgresql: None,
        message: Message::Absent,
        reach_hint: None,
        others: Vec::new(),
    }
}

fn proc_stat_start_and_alive(pid: u32) -> Option<(u64, u32, bool)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = stat.rsplit_once(')')?.1.trim_start();
    let mut fields = after.split_whitespace();
    let state = fields.next()?;
    let alive = state != "Z" && state != "X";
    // After ')', index 0=state, 1=ppid, 2=pgrp, ..., 19=starttime.
    let _ppid = fields.next()?;
    let pgrp = fields.next()?.parse::<u32>().ok()?;
    let start = fields.nth(16)?.parse::<u64>().ok()?;
    Some((start, pgrp, alive))
}

fn boot_id_hex() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .expect("read /proc/sys/kernel/random/boot_id")
        .trim()
        .replace('-', "")
        .to_ascii_lowercase()
}

/// Spawns a `sleep 60` process in its own session/process group so
/// `settle(..., true)` can signal its group without touching the test runner.
struct RunningCmd {
    child: Child,
    pgid: u32,
}

impl RunningCmd {
    fn spawn() -> Self {
        let child = Command::new("setsid")
            .args(["sleep", "60"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn setsid sleep 60");
        let pgid = child.id();
        // Wait until `setsid` has called setsid(2) so pgrp == pid.
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Some((_, pgrp, true)) = proc_stat_start_and_alive(pgid) {
                if pgrp == pgid {
                    break;
                }
            }
            std::thread::yield_now();
        }
        Self { child, pgid }
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn record_in(&self, sandbox_dir: &Path) {
        let (start, pgrp, alive) =
            proc_stat_start_and_alive(self.pgid).expect("read child /proc stat");
        assert!(alive, "spawned child should be alive");
        assert_eq!(pgrp, self.pgid, "child must lead its own process group");
        let id = ExecId::parse("e1").unwrap();
        let mut record = ExecRecord::new(&id, &wsid(), (MOUNT, Some("w")));
        record.stop = exec::stop_of(&SdkValue::map([(
            "group",
            SdkValue::map([
                ("pgid", SdkValue::Int(i64::from(self.pgid))),
                ("pid", SdkValue::Int(i64::from(self.pgid))),
                ("pid_start", SdkValue::text(start.to_string())),
                ("pid_boot", SdkValue::text(boot_id_hex())),
            ]),
        )]));
        assert!(record.stop.is_some(), "decode Stop::Group");
        let path = exec::file(sandbox_dir, &wsid(), "e1");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        layerfs_home::disk::write_entity(&path, &record.encode()).unwrap();
    }
}

impl Drop for RunningCmd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn seed_sandbox(home: &Path, endpoint: std::net::SocketAddr) -> (PathBuf, Arc<SandboxState>) {
    let dir = paths::sandbox_dir(home, "box");
    std::fs::create_dir_all(dir.join("workspace")).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let ddir = discovery::daemon_dir(&dir, "s");
    std::fs::create_dir_all(&ddir).unwrap();
    keys::save_daemon_keys(
        &ddir,
        &SdkValue::map([
            ("endpoint", SdkValue::text(&endpoint.to_string())),
            ("secret", SdkValue::Bytes(CLIENT_PRIVATE.to_vec())),
            (
                "peer",
                SdkValue::Bytes(duplex::public_key(&DAEMON_PRIVATE).unwrap().to_vec()),
            ),
            ("instance", SdkValue::Bytes(DAEMON_INSTANCE.to_vec())),
        ]),
    )
    .unwrap();
    records::save(
        &dir.join("sandbox.json"),
        SdkValue::map([
            ("v", SdkValue::Int(4)),
            ("id", SdkValue::text("box")),
            ("name", SdkValue::text("box")),
            ("state", SdkValue::text("running")),
        ]),
    )
    .unwrap();
    let ws = WorkspaceRecord::mounted(
        wsid(),
        Some("w"),
        ("p", "s"),
        ("main", MOUNT),
        token().namespace,
    );
    ws.write(&dir.join("workspace").join(format!("{}.json", wsid())))
        .unwrap();
    let dial = Dial {
        endpoint,
        secret: CLIENT_PRIVATE,
        peer: duplex::public_key(&DAEMON_PRIVATE).unwrap(),
        instance: DAEMON_INSTANCE,
    };
    let control = dial.open().expect("connect to stand-in daemon");
    let state = Arc::new(SandboxState {
        id: "box".to_owned(),
        store: "s".to_owned(),
        name: "box".to_owned(),
        directory: dir.clone(),
        runtime: None,
        daemon: None,
        workspaces: 8,
        identity: layerfs_sandbox::CommandIdentity { uid: 501, gid: 20 },
        controls: Controls::new(control, dial),
        mounts: Default::default(),
    });
    SANDBOXES
        .lock()
        .unwrap()
        .insert((dir.clone(), "s".to_owned()), state.clone());
    (dir, state)
}

fn hello_reply() -> Reply {
    Reply::Hello(DaemonStatus {
        instance: DAEMON_INSTANCE,
        phase: DaemonPhase::ControlReady,
        overlay_sqlite: Some("3.51.0".into()),
        store_sqlite: Some("3.51.0".into()),
        store_session: layerfs_protocol::daemon::StoreSession::Open,
        build: DaemonBuild {
            stamp: "unknown".to_owned(),
            sha256: [0; 32],
        },
    })
}

fn serve_once(stream: TcpStream, on_request: Arc<dyn Fn(Request) -> Option<Reply> + Send + Sync>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(mut channel) = duplex::accept(
        stream,
        &DAEMON_PRIVATE,
        duplex::public_key(&CLIENT_PRIVATE).unwrap(),
    ) else {
        return;
    };
    while let Ok(bytes) = channel.receive.receive() {
        let Ok(call) = ControlCall::decode(bytes) else {
            break;
        };
        let reply = match call.request {
            Request::Hello(_) => hello_reply(),
            Request::EndSession => Reply::SessionEnded,
            other => match on_request(other) {
                Some(reply) => reply,
                None => return,
            },
        };
        let answer = Answer { id: call.id, reply }.encode().unwrap();
        if channel.send.send(&answer).is_err() {
            break;
        }
    }
}

#[test]
fn force_unmount_during_active_commit_returns_busy_without_killing_running_command() {
    let home = unique_home("busy-commit");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let saw_status = Arc::new(AtomicBool::new(false));
    let saw_force = Arc::new(AtomicBool::new(false));
    let status_flag = saw_status.clone();
    let force_flag = saw_force.clone();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        serve_once(
            stream,
            Arc::new(move |req| match req {
                Request::Status(_) => {
                    status_flag.store(true, Ordering::SeqCst);
                    Some(Reply::Refused(ControlRefusal {
                        code: ControlCode::Busy,
                        phase: "status".into(),
                        moved: None,
                        published: None,
                        detail: "unexpected status call".into(),
                    }))
                }
                Request::ForceUnmount { .. } => {
                    force_flag.store(true, Ordering::SeqCst);
                    Some(Reply::Refused(ControlRefusal {
                        code: ControlCode::Busy,
                        phase: "force:admission".into(),
                        moved: None,
                        published: None,
                        detail: "Workspace control operation active".into(),
                    }))
                }
                _ => None,
            }),
        );
    });

    let (dir, _) = seed_sandbox(&home, endpoint);
    let mut cmd = RunningCmd::spawn();
    cmd.record_in(&dir);

    let started = Instant::now();
    let result = dispatch::call(
        host(&home),
        Call::Unmount {
            path: Some(MOUNT.to_owned()),
            discard: Some(true),
            force: Some(true),
        },
    );
    let elapsed = started.elapsed();

    let err = result.expect_err("force unmount during Commit must return Busy");
    assert_eq!(err.code, "Busy", "{err:?}");
    assert!(
        elapsed < Duration::from_secs(2),
        "force unmount during Commit must return quickly, took {elapsed:?}"
    );
    assert!(
        !saw_status.load(Ordering::SeqCst),
        "force unmount must not call Status/refresh_within before daemon ForceUnmount"
    );
    assert!(
        saw_force.load(Ordering::SeqCst),
        "force unmount must reach daemon ForceUnmount"
    );
    assert!(
        cmd.is_alive(),
        "running exec command must remain alive when daemon refuses ForceUnmount with Busy"
    );

    SANDBOXES
        .lock()
        .unwrap()
        .retain(|(directory, _), _| !directory.starts_with(&home));
    drop(cmd);
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn force_unmount_sends_daemon_abort_before_killing_running_command() {
    let home = unique_home("daemon-before-kill");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut cmd = RunningCmd::spawn();
    let child_pid = cmd.pgid;
    let alive_at_force = Arc::new(AtomicBool::new(false));
    let alive_flag = alive_at_force.clone();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        serve_once(
            stream,
            Arc::new(move |req| match req {
                Request::ForceUnmount { token, .. } => {
                    // Verify the command is STILL ALIVE when ForceUnmount reaches the daemon.
                    let alive = proc_stat_start_and_alive(child_pid).is_some_and(|(_, _, a)| a);
                    alive_flag.store(alive, Ordering::SeqCst);
                    Some(Reply::ForceUnmounted(Box::new(ForceUnmounted {
                        token,
                        outcome: ForcedOutcome {
                            facts: ForcedFacts {
                                abort: AbortDisposition::Written,
                                detach: DetachDisposition::Detached,
                                commit: CommitKnowledge::Absent,
                                fenced: 0,
                            },
                            work: MountWork::default(),
                            cleanup: ForcedCleanup::Gone,
                        },
                    })))
                }
                _ => None,
            }),
        );
    });

    let (dir, _) = seed_sandbox(&home, endpoint);
    cmd.record_in(&dir);

    let result = dispatch::call(
        host(&home),
        Call::Unmount {
            path: Some(MOUNT.to_owned()),
            discard: Some(true),
            force: Some(true),
        },
    );
    assert!(
        result.is_ok(),
        "force unmount must succeed when daemon accepts: {result:?}"
    );
    assert!(
        alive_at_force.load(Ordering::SeqCst),
        "running exec command must still be alive when daemon receives ForceUnmount"
    );
    // After daemon ForceUnmounted reply, settle(..., true) must have killed the command.
    let deadline = Instant::now() + Duration::from_secs(3);
    while cmd.is_alive() && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(
        !cmd.is_alive(),
        "running exec command must be killed after daemon completes ForceUnmount"
    );

    SANDBOXES
        .lock()
        .unwrap()
        .retain(|(directory, _), _| !directory.starts_with(&home));
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn sqlite_op_unmount_skips_eager_store_open_while_store_dir_flock_is_held() {
    let home = unique_home("q9e-flock");
    let build_root = home.join("build");
    let bundle_dir = build_root
        .join("bundle")
        .join(format!("linux-{}", std::env::consts::ARCH));
    std::fs::create_dir_all(&bundle_dir).unwrap();
    std::fs::write(bundle_dir.join("layerfs-daemon"), b"stub").unwrap();
    let prev_build = std::env::var_os("LAYERFS_BUILD");
    std::env::set_var("LAYERFS_BUILD", &build_root);
    let store_dir = paths::store_dir(&home, "s");
    std::fs::create_dir_all(&store_dir).unwrap();
    // Create an empty file at the sqlite Store path; if `cache::hold` ran it
    // would block forever on our exclusive `flock(LOCK_EX)` on `store_dir`
    // (or fail trying to open an invalid sqlite file).
    let store_file = paths::store_file(&home, "s");
    std::fs::write(&store_file, b"").unwrap();
    let host_machine = layerfs_home::names::HOST_MACHINE;
    let store_record = StoreRecord::from_record(
        "s",
        SdkValue::map([
            ("v", SdkValue::Int(1)),
            ("name", SdkValue::text("s")),
            ("kind", SdkValue::text("sqlite")),
            ("machine", SdkValue::text(host_machine)),
        ]),
    );
    store_record.write(&home).unwrap();
    let sandbox_record = SandboxRecord::from_record(
        "box",
        SdkValue::map([
            ("v", SdkValue::Int(4)),
            ("name", SdkValue::text("box")),
            ("id", SdkValue::text("box")),
            ("machine", SdkValue::text(host_machine)),
            ("state", SdkValue::text("running")),
            (
                "daemons",
                SdkValue::List(vec![SdkValue::map([
                    ("store", SdkValue::text("s")),
                    ("state", SdkValue::text("started")),
                    ("workspaces", SdkValue::Int(8)),
                ])]),
            ),
        ]),
    );
    sandbox_record.write(&home).unwrap();

    // Hold an exclusive flock on the Store's parent directory — the exact lock
    // taken by `writer_admission.rs:68` during `cache::hold` → `admit_open`.
    let lock_fd = OpenOptions::new().read(true).open(&store_dir).unwrap();
    assert!(
        layerfs_home::lock::flock::try_lock(&lock_fd, true).unwrap(),
        "acquire exclusive flock on store dir"
    );

    static REACHED: AtomicBool = AtomicBool::new(false);
    REACHED.store(false, Ordering::SeqCst);
    fn local_runner(_host: Host, _call: Call) -> layerfs_home::reply::outcome::Outcome {
        REACHED.store(true, Ordering::SeqCst);
        Ok(SdkValue::map([("kind", SdkValue::text("Unmounted"))]))
    }

    let mut sink = |_| {};
    let mut events = Events::new(&mut sink);
    let started = Instant::now();
    let out = on_machine(
        &home,
        &mut events,
        &sandbox_record,
        Asked::from(Call::Unmount {
            path: Some(MOUNT.to_owned()),
            discard: Some(true),
            force: Some(true),
        }),
        local_runner,
    );
    let elapsed = started.elapsed();
    assert!(
        out.is_ok(),
        "Op::Unmount must not fail or block on flock(LOCK_EX): {out:?}"
    );
    assert!(
        REACHED.load(Ordering::SeqCst),
        "Op::Unmount must reach the local runner immediately"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "Op::Unmount took {elapsed:?} while flock(LOCK_EX) was held"
    );

    layerfs_home::lock::flock::unlock(&lock_fd);
    drop(lock_fd);
    match prev_build {
        Some(val) => std::env::set_var("LAYERFS_BUILD", val),
        None => std::env::remove_var("LAYERFS_BUILD"),
    }
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn refresh_within_bounds_stalled_status_rpc() {
    let home = unique_home("refresh-bound");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let rx = release_rx.clone();
        serve_once(
            stream,
            Arc::new(move |req| match req {
                Request::Status(_) => {
                    // Stall Status RPC indefinitely until the test finishes.
                    let _ = rx.lock().unwrap().recv_timeout(Duration::from_secs(10));
                    None
                }
                _ => None,
            }),
        );
    });

    let (_dir, state) = seed_sandbox(&home, endpoint);
    let started = Instant::now();
    let result = discovery::refresh_within(&state, Duration::from_millis(250));
    let elapsed = started.elapsed();

    assert!(
        result.is_err(),
        "stalled status(token) RPC must fail when refresh_within deadline expires"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "refresh_within must bound stalled status(token) RPC, took {elapsed:?}"
    );

    let _ = release_tx.send(());
    SANDBOXES
        .lock()
        .unwrap()
        .retain(|(directory, _), _| !directory.starts_with(&home));
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&home);
}

/// R0-F3: when post-detach `settle(..., true)` fails, `workspace unmount --force`
/// must return `Err(Unknown)` at phase `unmount:commands` with `running`, `cause`,
/// preserved daemon detach/commit facts and a `--discard --force` fix (never
/// swallowing the failure into `ok: true`); a second `--force` while command
/// cleanup still fails must not re-dial the daemon or return `Unavailable`; once
/// the command ends, a later `--force` finishes cleanup and returns the preserved
/// daemon outcome.
#[test]
fn force_unmount_post_detach_settle_failure_returns_unknown_and_retries_cleanly() {
    let home = unique_home("post-detach-settle-err");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let force_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let force_calls_srv = force_calls.clone();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        serve_once(
            stream,
            Arc::new(move |req| match req {
                Request::ForceUnmount { token, .. } => {
                    force_calls_srv.fetch_add(1, Ordering::SeqCst);
                    Some(Reply::ForceUnmounted(Box::new(ForceUnmounted {
                        token,
                        outcome: ForcedOutcome {
                            facts: ForcedFacts {
                                abort: AbortDisposition::Written,
                                detach: DetachDisposition::Detached,
                                commit: CommitKnowledge::Unknown,
                                fenced: 0,
                            },
                            work: MountWork::default(),
                            cleanup: ForcedCleanup::Gone,
                        },
                    })))
                }
                _ => None,
            }),
        );
    });

    let (dir, state) = seed_sandbox(&home, endpoint);
    // A regular file where a cgroup directory is expected causes `ExecGroup::running`
    // to return ENOTDIR deterministically without needing elevated privileges.
    let bad_cgroup = home.join("not-a-cgroup-dir");
    std::fs::write(&bad_cgroup, b"block").unwrap();
    let id = ExecId::parse("e1").unwrap();
    let mut record = ExecRecord::new(&id, &wsid(), (MOUNT, Some("w")));
    record.stop = exec::stop_of(&SdkValue::map([(
        "cgroup",
        SdkValue::map([(
            "path",
            SdkValue::text(bad_cgroup.to_string_lossy().as_ref()),
        )]),
    )]));
    assert!(record.stop.is_some());
    let exec_path = exec::file(&dir, &wsid(), "e1");
    std::fs::create_dir_all(exec_path.parent().unwrap()).unwrap();
    layerfs_home::disk::write_entity(&exec_path, &record.encode()).unwrap();

    let call_force = || {
        dispatch::call(
            host(&home),
            Call::Unmount {
                path: Some(MOUNT.to_owned()),
                discard: Some(true),
                force: Some(true),
            },
        )
    };

    // Call 1: daemon detaches, post-detach settle fails -> Err(Unknown, unmount:commands).
    let first = call_force().expect_err("post-detach settle failure must not return Ok");
    assert_eq!(first.code, "Unknown", "{first:?}");
    assert_eq!(
        first.detail.get_text("phase"),
        Some("unmount:commands"),
        "{first:?}"
    );
    assert!(first.detail.get_bool("detached"), "{first:?}");
    assert_eq!(
        first.detail.get("running"),
        Some(&SdkValue::List(vec![SdkValue::text("e1")])),
        "{first:?}"
    );
    assert!(
        first
            .detail
            .get_text("cause")
            .is_some_and(|c| !c.is_empty()),
        "{first:?}"
    );
    assert_eq!(
        first
            .detail
            .get("daemon")
            .and_then(|d| d.get_text("commit")),
        Some("unknown"),
        "{first:?}"
    );
    assert!(
        first
            .detail
            .get_text("fix")
            .is_some_and(|f| f.contains("--discard --force")),
        "{first:?}"
    );
    assert_eq!(force_calls.load(Ordering::SeqCst), 1);
    assert!(dir
        .join("workspace")
        .join(format!("{}.json", wsid()))
        .exists());
    assert!(exec_path.exists());

    // Call 2 (still failing): retries settle directly without re-dialling the daemon.
    let second = call_force().expect_err("second retry while still failing must return Unknown");
    assert_eq!(second.code, "Unknown", "{second:?}");
    assert_eq!(
        second.detail.get_text("phase"),
        Some("unmount:commands"),
        "{second:?}"
    );
    assert_eq!(
        force_calls.load(Ordering::SeqCst),
        1,
        "second retry must not re-dial ForceUnmount"
    );

    // Call 3: remove blocking file (simulating command ended); retry finishes cleanly
    // and returns the preserved ForceUnmounted + commit=unknown outcome.
    std::fs::remove_file(&bad_cgroup).unwrap();
    let third = call_force().expect("third retry after command ends must succeed");
    assert_eq!(third.get_text("kind"), Some("ForceUnmounted"), "{third:?}");
    assert_eq!(third.get_text("commit"), Some("unknown"), "{third:?}");
    let public_view = layerfs_workspace::answers::unmounted(&third);
    assert_eq!(public_view.get("ok"), Some(&SdkValue::Bool(true)));
    assert_eq!(public_view.get_text("outcome"), Some("force_unmounted"));
    assert!(
        public_view
            .get_text("warning")
            .is_some_and(|w| w.contains("Commit outcome unknown")),
        "{public_view:?}"
    );
    assert!(!dir
        .join("workspace")
        .join(format!("{}.json", wsid()))
        .exists());
    assert!(!exec_path.exists());
    assert_eq!(force_calls.load(Ordering::SeqCst), 1);

    SANDBOXES
        .lock()
        .unwrap()
        .retain(|(directory, _), _| !directory.starts_with(&home));
    drop(state);
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn force_unmount_post_detach_settle_retry_preserves_daemon_error() {
    let home = unique_home("post-detach-err-retry");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let force_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let force_calls_srv = force_calls.clone();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        serve_once(
            stream,
            Arc::new(move |req| match req {
                Request::ForceUnmount { .. } => {
                    force_calls_srv.fetch_add(1, Ordering::SeqCst);
                    Some(Reply::Refused(ControlRefusal {
                        code: ControlCode::Unknown,
                        phase: "force:detached".into(),
                        moved: None,
                        published: None,
                        detail: "post-detach close failed".into(),
                    }))
                }
                _ => None,
            }),
        );
    });

    let (dir, state) = seed_sandbox(&home, endpoint);
    let bad_cgroup = home.join("not-a-cgroup-dir");
    std::fs::write(&bad_cgroup, b"block").unwrap();
    let id = ExecId::parse("e1").unwrap();
    let mut record = ExecRecord::new(&id, &wsid(), (MOUNT, Some("w")));
    record.stop = exec::stop_of(&SdkValue::map([(
        "cgroup",
        SdkValue::map([(
            "path",
            SdkValue::text(bad_cgroup.to_string_lossy().as_ref()),
        )]),
    )]));
    assert!(record.stop.is_some());
    let exec_path = exec::file(&dir, &wsid(), "e1");
    std::fs::create_dir_all(exec_path.parent().unwrap()).unwrap();
    layerfs_home::disk::write_entity(&exec_path, &record.encode()).unwrap();

    let call_force = || {
        dispatch::call(
            host(&home),
            Call::Unmount {
                path: Some(MOUNT.to_owned()),
                discard: Some(true),
                force: Some(true),
            },
        )
    };

    let first = call_force().expect_err("post-detach settle failure must return Unknown");
    assert_eq!(first.code, "Unknown", "{first:?}");
    assert_eq!(
        first.detail.get_text("phase"),
        Some("unmount:commands"),
        "{first:?}"
    );
    let daemon = first
        .detail
        .get("daemon")
        .expect("detail.daemon must preserve daemon error");
    assert_eq!(daemon.get_text("code"), Some("Unknown"), "{first:?}");
    assert_eq!(
        daemon.get("detail").and_then(|d| d.get_text("phase")),
        Some("force:detached"),
        "{first:?}"
    );
    assert_eq!(
        daemon.get_text("message"),
        Some("post-detach close failed"),
        "{first:?}"
    );
    assert_eq!(force_calls.load(Ordering::SeqCst), 1);

    std::fs::remove_file(&bad_cgroup).unwrap();
    let second = call_force()
        .expect_err("retry after command ends must preserve daemon error, not return Ok Unmounted");
    assert_eq!(second.code, "Unknown", "{second:?}");
    assert_eq!(
        second.detail.get_text("phase"),
        Some("force:detached"),
        "{second:?}"
    );
    assert_eq!(second.message, "post-detach close failed", "{second:?}");
    assert_eq!(force_calls.load(Ordering::SeqCst), 1);
    assert!(!dir
        .join("workspace")
        .join(format!("{}.json", wsid()))
        .exists());
    assert!(!exec_path.exists());

    SANDBOXES
        .lock()
        .unwrap()
        .retain(|(directory, _), _| !directory.starts_with(&home));
    drop(state);
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&home);
}

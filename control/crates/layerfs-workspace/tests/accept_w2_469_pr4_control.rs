//! Acceptance checks for W2-469 PR4, control side (standards 2-6).
//!
//! Stand-in daemons speak the public control protocol over loopback; the
//! Workspace calls go through the public machine dispatch or `on_machine`
//! paths. Real child processes and a real `flock(LOCK_EX)` stand for the
//! running command and the external SQLite Store writer.
use layerfs_content::ObjectId;
use layerfs_history::{
    BranchId, BranchRecord, BranchSnapshot, CommitId, HistoryName, LayerId, LayerStackId,
    WorkspaceId,
};
use layerfs_home::{disk::paths, reply::events::Events, secret::keys};
use layerfs_protocol::daemon::{
    AbortDisposition, Activity, Answer, Call as ControlCall, CommitKnowledge, ControlCode,
    ControlRefusal, DaemonBuild, DaemonPhase, DaemonStatus, DetachDisposition, ForceUnmounted,
    ForcedCleanup, ForcedFacts, ForcedOutcome, MountPhase, MountReceipt, MountStatus, MountWork,
    ReadyMount, Reply, Request, WorkspaceStatus, WorkspaceToken,
};
use layerfs_protocol::duplex;
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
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
use layerfs_workspace::route::send::unmount_fix;
use std::fs::OpenOptions;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const CLIENT_PRIVATE: [u8; 32] = [12; 32];
const DAEMON_PRIVATE: [u8; 32] = [11; 32];
const DAEMON_INSTANCE: [u8; 32] = [13; 32];
const MOUNT: &str = "/workspaces/accept469";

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
        "layerfs-accept469-{tag}-{}-{}",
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

fn status_reply() -> WorkspaceStatus {
    let root = ObjectId::for_bytes(b"accept469 root");
    let receipt = MountReceipt {
        mount: 1,
        root: 1,
        mount_id: 1,
        device_major: 0,
        device_minor: 1,
        abi_major: 7,
        abi_minor: 31,
        offered: u64::MAX,
        selected: 0,
        max_write: 1 << 17,
        max_readahead: 1 << 17,
        max_background: 1,
        congestion_threshold: 1,
        page_size: 4096,
        loops: 1,
        abort_bound: true,
    };
    WorkspaceStatus {
        token: token(),
        binding: BranchSnapshot {
            branch: BranchRecord {
                forked_from: None,
                id: BranchId::from_authority([1; 16]),
                stack: LayerStackId::from_authority([2; 16]),
                name: HistoryName::new("agent").unwrap(),
                base_layer: LayerId::from_bytes([0x32; 33]).unwrap(),
                head_commit: Some(CommitId::from_bytes([0x12; 33]).unwrap()),
            },
            head_root: Some(root),
            base_root: root,
            effective_root: root,
            scope: ObjectId::for_bytes(b"accept469 scope"),
            profile: layerfs_content::filesystem::profile_id(),
        },
        activity: Activity::Idle,
        epoch: 1,
        epoch_saturated: false,
        published: None,
        local: None,
        local_failure: Some(ControlRefusal {
            code: ControlCode::Failed,
            phase: "observe".to_owned(),
            moved: None,
            published: None,
            detail: "stand-in engine observation".to_owned(),
        }),
        broken: None,
        kernel: Some(MountStatus {
            phase: MountPhase::Ready,
            ready: Some(ReadyMount {
                token: token(),
                directory: MOUNT.to_owned(),
                receipt,
            }),
            detached: false,
            work: None,
        }),
    }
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

fn proc_stat_start_and_alive(pid: u32) -> Option<(u64, u32, bool)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = stat.rsplit_once(')')?.1.trim_start();
    let mut fields = after.split_whitespace();
    let state = fields.next()?;
    let alive = state != "Z" && state != "X";
    let _ppid = fields.next()?;
    let pgrp = fields.next()?.parse::<u32>().ok()?;
    let start = fields.nth(16)?.parse::<u64>().ok()?;
    Some((start, pgrp, alive))
}

fn boot_id_hex() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .expect("read boot_id")
        .trim()
        .replace('-', "")
        .to_ascii_lowercase()
}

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
        assert!(alive, "spawned command should be alive");
        assert_eq!(pgrp, self.pgid, "command must lead its own process group");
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

fn cleanup_home(home: &Path, state: Option<Arc<SandboxState>>) {
    SANDBOXES
        .lock()
        .unwrap()
        .retain(|(directory, _), _| !directory.starts_with(home));
    drop(state);
    let _ = std::fs::remove_dir_all(home);
}

fn force_call(home: &Path, discard: bool) -> Result<SdkValue, SdkRefusal> {
    dispatch::call(
        host(home),
        Call::Unmount {
            path: Some(MOUNT.to_owned()),
            discard: Some(discard),
            force: Some(true),
        },
    )
}

fn refused(code: ControlCode, phase: &str, detail: impl Into<String>) -> Reply {
    Reply::Refused(ControlRefusal {
        code,
        phase: phase.to_owned(),
        moved: None,
        published: None,
        detail: detail.into(),
    })
}

fn force_ok(token: WorkspaceToken) -> Reply {
    Reply::ForceUnmounted(Box::new(ForceUnmounted {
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
    }))
}

/// Standard 3: during an active Commit, `unmount --force` returns Busy
/// quickly, skips the Status refresh, and leaves the running command alive.
#[test]
fn force_unmount_during_active_commit_returns_busy_fast_and_keeps_command() {
    let home = unique_home("std3");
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
                    Some(Reply::Status(Box::new(status_reply())))
                }
                Request::ForceUnmount { .. } => {
                    force_flag.store(true, Ordering::SeqCst);
                    Some(refused(
                        ControlCode::Busy,
                        "force:admission",
                        "Workspace control operation active",
                    ))
                }
                _ => None,
            }),
        );
    });

    let (dir, state) = seed_sandbox(&home, endpoint);
    let mut cmd = RunningCmd::spawn();
    cmd.record_in(&dir);

    let started = Instant::now();
    let result = force_call(&home, true);
    let elapsed = started.elapsed();
    let code = result.as_ref().err().map(|error| error.code.clone());
    let alive = cmd.is_alive();
    let status_seen = saw_status.load(Ordering::SeqCst);
    let force_seen = saw_force.load(Ordering::SeqCst);

    drop(cmd);
    cleanup_home(&home, Some(state));
    let _ = server.join();

    assert_eq!(code.as_deref(), Some("Busy"), "{result:?}");
    assert!(
        elapsed < Duration::from_secs(2),
        "force unmount during Commit took {elapsed:?}"
    );
    assert!(
        !status_seen,
        "force unmount must not call Status before daemon ForceUnmount"
    );
    assert!(
        force_seen,
        "force unmount did not reach daemon ForceUnmount"
    );
    assert!(
        alive,
        "running command was killed when daemon refused ForceUnmount with Busy"
    );
}

/// Standard 4: with an ordinary running command, `unmount --force` sends
/// ForceUnmount to the daemon while the command is alive, then kills it.
#[test]
fn force_unmount_sends_daemon_before_killing_running_command() {
    let home = unique_home("std4");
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
                Request::Status(_) => Some(Reply::Status(Box::new(status_reply()))),
                Request::ForceUnmount { token: tok, .. } => {
                    let alive = proc_stat_start_and_alive(child_pid).is_some_and(|(_, _, up)| up);
                    alive_flag.store(alive, Ordering::SeqCst);
                    Some(force_ok(tok))
                }
                _ => None,
            }),
        );
    });

    let (dir, state) = seed_sandbox(&home, endpoint);
    cmd.record_in(&dir);

    let result = force_call(&home, true);
    let alive = alive_at_force.load(Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(3);
    while cmd.is_alive() && Instant::now() < deadline {
        std::thread::yield_now();
    }
    let killed_after = !cmd.is_alive();

    drop(cmd);
    cleanup_home(&home, Some(state));
    let _ = server.join();

    assert!(result.is_ok(), "forced unmount failed: {result:?}");
    assert!(
        alive,
        "daemon received ForceUnmount after the running command was already killed"
    );
    assert!(
        killed_after,
        "running command must be killed after daemon ForceUnmount completes"
    );
}

/// Standard 5 (Q9(e), part 1): an external process holding `flock(LOCK_EX)`
/// on the SQLite Store directory must not block `Op::Unmount` in cache::hold.
#[test]
fn sqlite_unmount_skips_eager_store_open_while_dir_flock_is_held() {
    static REACHED: AtomicBool = AtomicBool::new(false);
    REACHED.store(false, Ordering::SeqCst);
    fn local_runner(_host: Host, _call: Call) -> layerfs_home::reply::outcome::Outcome {
        REACHED.store(true, Ordering::SeqCst);
        Ok(SdkValue::map([("kind", SdkValue::text("Unmounted"))]))
    }

    let home = unique_home("std5a");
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

    let lock_fd = OpenOptions::new().read(true).open(&store_dir).unwrap();
    assert!(
        layerfs_home::lock::flock::try_lock(&lock_fd, true).unwrap(),
        "acquire exclusive flock on Store dir"
    );

    let (tx, rx) = mpsc::channel();
    let h2 = home.clone();
    let record2 = sandbox_record.clone();
    let handle = std::thread::spawn(move || {
        let mut sink = |_| {};
        let mut events = Events::new(&mut sink);
        let out = on_machine(
            &h2,
            &mut events,
            &record2,
            Asked::from(Call::Unmount {
                path: Some(MOUNT.to_owned()),
                discard: Some(true),
                force: Some(true),
            }),
            local_runner,
        );
        let _ = tx.send(out);
    });

    let started = Instant::now();
    let received = rx.recv_timeout(Duration::from_secs(2));
    let elapsed = started.elapsed();
    let timed_out = received.is_err();
    if timed_out {
        let _ = layerfs_home::lock::flock::unlock(&lock_fd);
        drop(lock_fd);
        let _ = handle.join();
    } else {
        let _ = handle.join();
        let _ = layerfs_home::lock::flock::unlock(&lock_fd);
        drop(lock_fd);
    }
    let returned_ok = matches!(&received, Ok(Ok(_)));
    let reached = REACHED.load(Ordering::SeqCst);

    match prev_build {
        Some(value) => std::env::set_var("LAYERFS_BUILD", value),
        None => std::env::remove_var("LAYERFS_BUILD"),
    }
    let _ = std::fs::remove_dir_all(&home);

    assert!(
        !timed_out,
        "Op::Unmount blocked in cache::hold while flock(LOCK_EX) was held ({elapsed:?})"
    );
    assert!(returned_ok, "Op::Unmount failed: {received:?}");
    assert!(reached, "Op::Unmount did not reach its local runner");
    assert!(
        elapsed < Duration::from_secs(2),
        "Op::Unmount took {elapsed:?} while flock(LOCK_EX) was held"
    );
}

/// Standard 5 (Q9(e), part 2): `refresh_within` bounds a stalled Status RPC.
#[test]
fn refresh_within_returns_bounded_when_daemon_stalls_status() {
    let home = unique_home("std5b");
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
                    let _ = rx.lock().unwrap().recv_timeout(Duration::from_secs(8));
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
    let refused = result.is_err();
    let _ = release_tx.send(());

    cleanup_home(&home, Some(state));
    let _ = server.join();

    assert!(
        refused,
        "stalled status(token) RPC must fail when refresh_within expires"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "refresh_within must bound stalled status(token) RPC, took {elapsed:?}"
    );
}

/// Standard 2 (result shape): a forced unmount of an unknown Commit returns
/// `force_unmounted`, preserves `commit: unknown`, and carries its warning.
#[test]
fn unknown_commit_force_unmount_result_keeps_unknown_and_warning() {
    let home = unique_home("std2-result");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        serve_once(
            stream,
            Arc::new(move |req| match req {
                // A forced unmount of an unknown Commit must not need Status.
                Request::Status(_) => Some(refused(
                    ControlCode::Failed,
                    "status:probe",
                    "eager status refresh was called",
                )),
                Request::ForceUnmount { token: tok, .. } => {
                    Some(Reply::ForceUnmounted(Box::new(ForceUnmounted {
                        token: tok,
                        outcome: ForcedOutcome {
                            facts: ForcedFacts {
                                abort: AbortDisposition::Written,
                                detach: DetachDisposition::Detached,
                                commit: CommitKnowledge::Unknown,
                                fenced: 0,
                            },
                            work: MountWork::default(),
                            cleanup: ForcedCleanup::Held,
                        },
                    })))
                }
                _ => None,
            }),
        );
    });

    let (_dir, state) = seed_sandbox(&home, endpoint);
    let result = force_call(&home, true);

    let shaped = result.as_ref().ok().map(|answer| {
        (
            answer.get_text("kind").map(str::to_owned),
            answer.get_text("commit").map(str::to_owned),
            answer.get_text("warning").map(str::to_owned),
        )
    });
    cleanup_home(&home, Some(state));
    let _ = server.join();

    let answer = result
        .as_ref()
        .expect("force unmount of unknown Commit failed");
    assert_eq!(
        answer.get_text("kind"),
        Some("ForceUnmounted"),
        "{answer:?}"
    );
    assert_eq!(answer.get_text("commit"), Some("unknown"), "{answer:?}");
    let shown = layerfs_workspace::answers::unmounted(answer);
    assert_eq!(
        shown.get_text("outcome"),
        Some("force_unmounted"),
        "{shown:?}"
    );
    let warning = shown.get_text("warning").unwrap_or("");
    assert!(
        warning.contains("Commit outcome unknown"),
        "warning missing from rendered result: {shaped:?} / {shown:?}"
    );
}

/// Standard 6 (hint): Linux FUSE `Busy (unmount:kernel)` names
/// `--discard --force` and no longer claims `--force` cannot end the Workspace.
#[test]
fn linux_fuse_busy_hint_names_discard_force() {
    let held = SdkRefusal {
        code: "Busy".to_owned(),
        message: "kernel reported the mount busy; no terminal effect".to_owned(),
        detail: SdkValue::map([("phase", SdkValue::text("unmount:kernel"))]),
    };
    let kept = unmount_fix(held.clone(), "box:w", false, false);
    let discarded = unmount_fix(held, "box:w", true, false);
    let kept_fix = kept.detail.get_text("fix").unwrap_or("").to_owned();
    let discarded_fix = discarded.detail.get_text("fix").unwrap_or("").to_owned();
    let claims_cannot = kept
        .message
        .contains("a forced unmount cannot end the Workspace");
    let names_force = kept.message.contains("a forced unmount ends the Workspace");

    assert!(
        kept_fix.contains("--discard --force"),
        "kept fix must name --discard --force: {kept_fix:?}"
    );
    assert!(
        discarded_fix.contains("--discard --force"),
        "discard fix must name --discard --force: {discarded_fix:?}"
    );
    assert!(!claims_cannot, "old Linux claim remains: {}", kept.message);
    assert!(
        names_force,
        "hint must say forced unmount ends it: {}",
        kept.message
    );
}

/// Standard 6 (`unmount:still_mounted`): the refusal carries "still mounted"
/// and manual detach advice, and does not block the next `--force` attempt.
#[test]
fn still_mounted_refusal_has_manual_hint_and_allows_next_force() {
    let home = unique_home("std6-still");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let force_count = Arc::new(AtomicUsize::new(0));
    let count_flag = force_count.clone();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        serve_once(
            stream,
            Arc::new(move |req| match req {
                Request::Status(_) => Some(Reply::Status(Box::new(status_reply()))),
                Request::ForceUnmount { token: tok, .. } => {
                    let n = count_flag.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Some(refused(
                            ControlCode::Failed,
                            "unmount:still_mounted",
                            format!(
                                "mount point {MOUNT} is still mounted after forced abort and \
                                 lazy detach; detach manually with `umount -l {MOUNT}` or \
                                 `fusermount3 -uz {MOUNT}`"
                            ),
                        ))
                    } else {
                        Some(force_ok(tok))
                    }
                }
                _ => None,
            }),
        );
    });

    let (_dir, state) = seed_sandbox(&home, endpoint);
    let first = force_call(&home, true);
    let first_error = first.as_ref().err().cloned();
    let second = force_call(&home, true);
    let count = force_count.load(Ordering::SeqCst);

    cleanup_home(&home, Some(state));
    let _ = server.join();

    let error = first_error.expect("first force unmount must be refused");
    assert_eq!(error.code, "Failed", "{error:?}");
    assert_eq!(
        error.detail.get_text("phase"),
        Some("unmount:still_mounted"),
        "{error:?}"
    );
    assert!(
        error.message.contains("still mounted"),
        "still_mounted refusal lacks message: {}",
        error.message
    );
    assert!(
        error.message.contains("umount -l") || error.message.contains("fusermount3 -uz"),
        "still_mounted refusal lacks manual advice: {}",
        error.message
    );
    let fixed = unmount_fix(error, "box:w", true, false);
    let fix = fixed.detail.get_text("fix").unwrap_or("");
    assert!(
        fix.contains("layerfs workspace unmount box:w --discard --force"),
        "still_mounted fix: {fix:?}"
    );
    assert!(
        fix.contains("umount -l") && fix.contains("fusermount3 -uz"),
        "still_mounted fix lacks manual detach commands: {fix:?}"
    );
    assert!(
        second.is_ok(),
        "the refusal must not block the next --force: {second:?}"
    );
    assert_eq!(count, 2, "both --force calls must reach the daemon");
}

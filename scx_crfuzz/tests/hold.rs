//! The hold: seccomp parks a thread, the tree gate stops its siblings. Needs
//! root, a running `scx_crfuzz gated`, and `go`:
//!   sudo env PATH=$PATH <test-binary> --ignored --test-threads=1 --nocapture

mod common;
use common::{go_bin, trigger_file};

use scx_crfuzz::backend::{Event, GateBackend, Poll};
use scx_crfuzz::oracle::Alice;
use scx_crfuzz::pos::Key;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, Instant};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Spawn the SUT with stdout counted byte-by-byte.
fn spawn_counted(mut cmd: Command) -> (GateBackend, Arc<AtomicU64>) {
    cmd.stdout(Stdio::piped());
    let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
    let mut out = be.child().stdout.take().unwrap();
    let bytes = Arc::new(AtomicU64::new(0));
    let b = bytes.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = out.read(&mut buf) {
            b.fetch_add(n as u64, Ordering::Relaxed);
        }
    });
    (be, bytes)
}

/// Release every held syscall until one opens `trigger`; return that one, held.
fn next_trigger(be: &mut GateBackend, trigger: &Path) -> Event {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline, "trigger never trapped");
        match be.poll(ms(1)).unwrap() {
            Poll::Events(evs) => {
                let mut hit = None;
                for ev in evs {
                    if ev.path.as_deref() == Some(trigger) && hit.is_none() {
                        hit = Some(ev);
                    } else {
                        be.release(&ev).unwrap();
                    }
                }
                if let Some(ev) = hit {
                    return ev;
                }
            }
            Poll::Idle => {
                let _ = be.advance_clock(ms(1), Duration::MAX).unwrap();
            }
            Poll::Closed => panic!("SUT exited"),
        }
    }
}

fn bytes_over(bytes: &AtomicU64, d: Duration) -> u64 {
    let a = bytes.load(Ordering::Relaxed);
    sleep(d);
    bytes.load(Ordering::Relaxed) - a
}

/// Run free for `d`, releasing every held syscall; returns bytes written.
fn pump(be: &mut GateBackend, bytes: &AtomicU64, d: Duration) -> u64 {
    let a = bytes.load(Ordering::Relaxed);
    let end = Instant::now() + d;
    while Instant::now() < end {
        match be.poll(ms(10)).unwrap() {
            Poll::Events(evs) => evs.iter().for_each(|ev| be.release(ev).unwrap()),
            Poll::Idle => {
                let _ = be.advance_clock(ms(1), Duration::MAX).unwrap();
            }
            Poll::Closed => break,
        }
    }
    bytes.load(Ordering::Relaxed) - a
}

struct Hold {
    /// Bytes from notification receipt to tree gate + settle (the residual window).
    residual: u64,
    leak: u64,
}

/// Hold the trigger for 300 ms, with or without the tree gate, then release.
fn hold(be: &mut GateBackend, bytes: &AtomicU64, trigger: &Path, tree: bool) -> Hold {
    let ev = next_trigger(be, trigger);
    let at_recv = bytes.load(Ordering::Relaxed);
    if tree {
        be.gate_tree().unwrap();
    }
    let mut run = |d| if tree { bytes_over(bytes, d) } else { pump(be, bytes, d) };
    run(ms(50));
    let residual = bytes.load(Ordering::Relaxed) - at_recv;
    let leak = run(ms(300));
    be.release(&ev).unwrap();
    if tree {
        be.ungate_tree().unwrap();
    }
    Hold { residual, leak }
}

fn check(be: &mut GateBackend, bytes: &AtomicU64, trigger: &Path, label: &str) {
    pump(be, bytes, ms(300)); // past runtime / loader startup opens
    let free = pump(be, bytes, ms(300));
    let control = hold(be, bytes, trigger, false);
    let gated: Vec<Hold> = (0..5).map(|_| hold(be, bytes, trigger, true)).collect();
    let after = pump(be, bytes, ms(300));
    eprintln!(
        "{label}: bytes/300ms free {free}; seccomp-only hold leak {}; tree hold leaks {:?} \
         (residual window {:?}); after {after}",
        control.leak,
        gated.iter().map(|h| h.leak).collect::<Vec<_>>(),
        gated.iter().map(|h| h.residual).collect::<Vec<_>>(),
    );
    assert!(control.leak > 0, "control: siblings should run under a seccomp-only hold");
    assert!(gated.iter().all(|h| h.leak == 0), "sibling bytes leaked during a tree hold");
    assert!(after > 0, "SUT did not resume after release");
}

/// Zero sibling bytes during a hold on the Go fixture.
#[test]
#[ignore]
fn tree_hold_stops_go_siblings() {
    let trigger = trigger_file("crfuzz_go_trigger");
    let mut cmd = Command::new(go_bin("go_hold"));
    cmd.arg(&trigger);
    let (mut be, bytes) = spawn_counted(cmd);
    check(&mut be, &bytes, &trigger, "go");
}

/// The tree is every process forked below the root: here the trapping `cat` and a
/// forked subshell writing to stdout are different tgids. The subshell loop is
/// builtins only: an exec would trap on the loader's openat.
#[test]
#[ignore]
fn tree_hold_stops_sibling_processes() {
    let trigger = trigger_file("crfuzz_sh_trigger");
    let script = format!(
        "(while :; do printf x; done) & while :; do cat {} >/dev/null; sleep 0.1; done",
        trigger.display()
    );
    let mut cmd = Command::new("sh");
    cmd.args(["-c", &script]);
    let (mut be, bytes) = spawn_counted(cmd);
    check(&mut be, &bytes, &trigger, "sh tree");
}

/// A CMD that can't be executed is an error, not a wait for ever: its child's
/// `exit_group` traps before anyone serves the listener.
#[test]
#[ignore]
fn failed_exec_is_an_error() {
    use std::os::unix::fs::PermissionsExt;
    let script = trigger_file("crfuzz_no_interpreter");
    std::fs::write(&script, "#!/nonexistent\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    for cmd in [Path::new("/nonexistent"), &script] {
        let (tx, rx) = std::sync::mpsc::channel();
        let sut = Command::new(cmd);
        std::thread::spawn(move || tx.send(GateBackend::spawn(sut, &[], None).err().map(|e| format!("{e:#}"))));
        let err = rx.recv_timeout(ms(5000)).expect("spawn never returned");
        assert!(err.as_ref().is_some_and(|e| e.contains("No such file")), "{err:?}");
    }
    std::fs::remove_file(script).unwrap();
}

/// runc moves `runc init` into the container's cgroup, wherever the runtime
/// puts it. Here a subshell moves itself into another cgroup and writes; the
/// tree hold must still stop it, and Drop must kill it there.
#[test]
#[ignore]
fn tree_hold_follows_a_process_to_another_cgroup() {
    let trigger = trigger_file("crfuzz_cg_trigger");
    let cg = Path::new("/sys/fs/cgroup/crfuzz-test-moved");
    let _ = std::fs::create_dir(cg);
    let script = format!(
        "(echo 0 > {}/cgroup.procs; while :; do printf x; done) & while :; do cat {} >/dev/null; sleep 0.1; done",
        cg.display(),
        trigger.display()
    );
    let mut cmd = Command::new("sh");
    cmd.args(["-c", &script]);
    let (mut be, bytes) = spawn_counted(cmd);
    check(&mut be, &bytes, &trigger, "moved cgroup");
    let procs = || std::fs::read_to_string(cg.join("cgroup.procs")).unwrap();
    assert!(!procs().is_empty(), "the subshell never moved");
    drop(be);
    assert!(procs().is_empty(), "Drop left a process of the tree alive: {}", procs());
    std::fs::remove_dir(cg).unwrap();
}

/// The root waits in the kernel for a FUSE server of its own tree, held at a
/// syscall nobody will answer: Drop must kill both, not wait for the root first.
#[test]
#[ignore]
fn drop_ends_a_root_that_waits_for_its_own_fuse_server() {
    let (file, sut) = (trigger_file("crfuzz_fuse_file"), std::env::temp_dir().join("crfuzz_fuse"));
    let mnt = std::env::temp_dir().join("crfuzz_fuse_mnt");
    let _ = std::fs::create_dir(&mnt);
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fuse.c");
    assert!(Command::new("cc").arg("-o").arg(&sut).arg(src).status().unwrap().success(), "cc failed");
    let (tx, rx) = std::sync::mpsc::channel();
    let (cmd, m) = (Command::new(sut), mnt.clone());
    std::thread::spawn(move || {
        let mut cmd = cmd;
        cmd.args([&m, &file]);
        let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
        next_trigger(&mut be, &file);
        drop(be);
        tx.send(()).unwrap();
    });
    let ended = rx.recv_timeout(ms(10_000));
    Command::new("umount").arg("-l").arg(&mnt).status().unwrap();
    ended.expect("Drop never returned");
}

/// At startup the tree of a crfuzz that died (here by SIGKILL, so no Drop
/// ran, and still a zombie) is killed; a live owner's (ours) is left alone.
#[test]
#[ignore]
fn sweep_kills_only_dead_owners_runs() {
    let d = Path::new("/tmp/crfuzz_sweep");
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir(d).unwrap();
    let pidfile = d.join("pid");
    let fifo = d.join("fifo");
    let script = format!("mkfifo {f}; exec 3<>{f}; echo $$ > {p}; exec cat <&3", f = fifo.display(), p = pidfile.display());
    let mut owner = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz"))
        .args(["run", d.join("out").to_str().unwrap(), "--seeds", "1", "--attacker", "65534:65534", "--", "sh", "-c", &script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    let sut = loop {
        assert!(Instant::now() < end, "the SUT never started");
        if let Some(pid) = std::fs::read_to_string(&pidfile).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
            break pid;
        }
        sleep(ms(50));
    };
    // Into its sleep: a syscall held when the listener closes fails, and
    // `sleep` would die of it on its own.
    sleep(ms(500));
    owner.kill().unwrap();
    // Dead, not reaped.
    assert_eq!(unsafe { libc::waitid(libc::P_PID, owner.id(), &mut std::mem::zeroed(), libc::WEXITED | libc::WNOWAIT) }, 0);
    let alive = |pid: u32| Path::new(&format!("/proc/{pid}")).exists();
    assert!(alive(sut), "the SUT died with its owner: nothing to sweep");
    let mut cmd = Command::new("sleep");
    cmd.arg("60");
    let mut live = GateBackend::spawn(cmd, &[], None).unwrap();
    scx_crfuzz::backend::sweep();
    assert!(!alive(sut), "a dead owner's SUT survived the sweep");
    assert!(live.child().try_wait().unwrap().is_none(), "a live owner's SUT was swept");
    owner.wait().unwrap();
    for e in std::fs::read_dir("/var/lib/crfuzz").unwrap().flatten() {
        if e.file_name().to_string_lossy().starts_with(&format!("canary-{}-", owner.id())) {
            std::fs::remove_dir_all(e.path()).unwrap();
        }
    }
    std::fs::remove_dir_all(d).unwrap();
}

/// `/proc/thread-self` is the held task's, also when it runs in a pid namespace
/// of its own: with our /proc (`runc init` before its pivot) or one of its own.
#[test]
#[ignore]
fn proc_self_from_a_pid_namespace() {
    let path = Path::new("/proc/thread-self/comm");
    for own in [false, true] {
        let mut cmd = Command::new("unshare");
        cmd.args(["-p", "-f"]).args(own.then_some("--mount-proc")).arg("cat").arg(path).stdout(Stdio::null());
        let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
        let ev = next_trigger(&mut be, path);
        let entry = if own { "root/proc/1/task/1".into() } else { format!("task/{}", ev.tid) };
        let m = std::fs::metadata(format!("/proc/{}/{entry}/comm", ev.tgid)).unwrap();
        assert!(ev.keys.reads.contains(&Key::Ino(m.dev(), m.ino())), "own /proc: {own}: {:?}", ev.keys);
        be.release(&ev).unwrap();
    }
}

/// A name of alice's behind a descriptor of the task is one she can rebind,
/// also in a container's own /proc, and in the scope of a directory above it.
#[test]
#[ignore]
fn holds_a_name_behind_proc_self_fd() {
    let d = std::env::temp_dir().join("crfuzz_fd_behind");
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("a")).unwrap();
    std::fs::write(d.join("a/f"), "").unwrap();
    std::os::unix::fs::chown(d.join("a"), Some(65534), None).unwrap();
    let alice = Alice { uid: 65534, gid: 65534, groups: vec![], cap_eff: 0 };
    for (own, path) in [(false, "self/fd/5"), (true, "self/fd/5"), (true, "thread-self/fd/5"), (true, "self/task/1/fd/5")] {
        let path = format!("/proc/{path}/f");
        let mut cmd = Command::new("unshare");
        cmd.args(["-p", "-f"]).args(own.then_some("--mount-proc")).args(["sh", "-c", &format!("exec 5<{}/a; exec cat {path}", d.display())]);
        let mut be = GateBackend::spawn(cmd, std::slice::from_ref(&d), Some(&alice)).unwrap();
        let ev = next_trigger(&mut be, Path::new(&path));
        be.release(&ev).unwrap();
    }
    std::fs::remove_dir_all(d).unwrap();
}

/// `/proc/self` in a sibling pid namespace does not match that namespace's pid 1.
#[test]
#[ignore]
fn proc_self_in_sibling_pid_namespace() {
    let d = std::env::temp_dir().join("crfuzz_sibling_pidns");
    let proc_b = d.join("proc_b");
    let _ = Command::new("umount").arg(&proc_b).stderr(Stdio::null()).status();
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&proc_b).unwrap();
    let mut sibling = Command::new("unshare")
        .args(["-p", "-f", "--kill-child", "sh", "-c", &format!("mount -t proc proc {}; exec sleep 30", proc_b.display())])
        .spawn()
        .unwrap();
    let comm_b = proc_b.join("1/comm");
    for _ in 0..200 {
        if comm_b.exists() {
            break;
        }
        std::thread::sleep(ms(10));
    }
    let m_pid1 = std::fs::metadata(proc_b.join("1")).unwrap();
    let m_comm = std::fs::metadata(&comm_b).unwrap();
    let target = proc_b.join("self/comm");
    let mut cmd = Command::new("unshare");
    cmd.args(["-p", "-f", "--mount-proc", "cat"]).arg(&target).stdout(Stdio::null()).stderr(Stdio::null());
    let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
    let ev = next_trigger(&mut be, &target);
    assert!(!ev.keys.reads.contains(&Key::Ino(m_pid1.dev(), m_pid1.ino())), "matched sibling pid 1: {:?}", ev.keys);
    assert!(!ev.keys.reads.contains(&Key::Ino(m_comm.dev(), m_comm.ino())), "matched sibling pid 1 comm: {:?}", ev.keys);
    be.release(&ev).unwrap();
    drop(be);
    let _ = sibling.kill();
    let _ = sibling.wait();
    assert!(Command::new("umount").arg(&proc_b).status().unwrap().success());
    std::fs::remove_dir_all(&d).unwrap();
}

/// A mount point in a directory of alice's: she can't rename it, so what is
/// below it is held only for a name of hers there.
#[test]
#[ignore]
fn a_mount_point_is_no_window() {
    let d = std::env::temp_dir().join("crfuzz_mount_point");
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("a/m")).unwrap();
    std::fs::create_dir_all(d.join("ro/sub")).unwrap();
    for f in ["a/f", "ro/f", "ro/sub/f"] {
        std::fs::write(d.join(f), "").unwrap();
    }
    std::os::unix::fs::chown(d.join("a"), Some(65534), None).unwrap();
    std::os::unix::fs::chown(d.join("ro/sub"), Some(65534), None).unwrap();
    let alice = Alice { uid: 65534, gid: 65534, groups: vec![], cap_eff: 0 };
    let mut cmd = Command::new("unshare");
    cmd.args(["-m", "sh", "-c", "mount --bind ro a/m; cat a/m/f a/m/sub/f a/f"]).current_dir(&d);
    let mut be = GateBackend::spawn(cmd, &[], Some(&alice)).unwrap();
    let mut held = Vec::new();
    loop {
        match be.poll(ms(1)).unwrap() {
            Poll::Events(evs) => {
                for ev in evs {
                    be.release(&ev).unwrap();
                    held.extend(ev.path);
                }
            }
            Poll::Idle => {}
            Poll::Closed => break,
        }
    }
    let was = |p: &str| held.iter().any(|h| h == Path::new(p));
    assert!(was("a/f") && was("a/m/sub/f") && !was("a/m/f"), "{held:?}");
    std::fs::remove_dir_all(d).unwrap();
}

//! The mutator runs at a hold in the held task's view, as the task or, judged,
//! as alice. Needs root, a running `scx_crfuzz gated`, `unshare` and `setpriv`:
//!   sudo env PATH=$PATH <test-binary> --ignored --test-threads=1 --nocapture

use scx_crfuzz::backend::{GateBackend, Poll};
use scx_crfuzz::engine::{run, Decision, End, Judge};
use scx_crfuzz::name::EventId;
use scx_crfuzz::oracle::{Alice, Canary};
use scx_crfuzz::pos::Pos;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

/// One run of `cmd`, the mutator firing at `target`: how it ended, and its log.
fn once(cmd: Command, m: Option<&Path>, target: Option<&EventId>, judge: Option<&mut Judge>) -> (End, Vec<Decision>) {
    let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
    let mut log = Vec::new();
    let end = run(&mut be, &mut Pos::new(1), &[], m, target, None, judge, Instant::now() + Duration::from_secs(30), &mut log).unwrap();
    (end, log)
}

/// The name of `cmd`'s first `nr` on `path`, from an unmutated run: the
/// mutator fires at one named hold, never at every one.
fn target(cmd: Command, path: &Path, nr: i64) -> EventId {
    let log = once(cmd, None, None, None).1;
    log.iter().find(|d| d.id.path.as_deref() == Some(path.as_os_str()) && d.id.nr == nr).unwrap_or_else(|| panic!("no hold on {path:?}: {log:?}")).id.clone()
}

/// The SUT drops to nobody in its own mount namespace, then opens a relative
/// path from its cwd: the mutator at that hold must see the same uid, gid,
/// namespace, cwd and path, and run with no seccomp filter.
#[test]
#[ignore]
fn mutator_runs_as_held_task() {
    let d = Path::new("/tmp/crfuzz_mut");
    let _ = fs::remove_dir_all(d);
    fs::create_dir(d).unwrap();
    fs::set_permissions(d, fs::Permissions::from_mode(0o777)).unwrap();
    fs::write(d.join("f"), "").unwrap();
    fs::write(d.join("log"), "").unwrap();
    fs::set_permissions(d.join("log"), fs::Permissions::from_mode(0o666)).unwrap();
    let m = d.join("m.sh");
    fs::write(&m, "#!/bin/sh\necho \"$1 $(id -u) $(id -g) $(pwd) $(readlink /proc/self/ns/mnt) $(awk '/^Seccomp:/ {print $2}' /proc/self/status) $CRFUZZ_SEED\" >> /tmp/crfuzz_mut/log\n").unwrap();
    fs::set_permissions(&m, fs::Permissions::from_mode(0o755)).unwrap();

    let sut = || {
        let mut cmd = Command::new("unshare");
        cmd.args(["-m", "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "sh", "-c"])
            .arg("readlink /proc/self/ns/mnt > /tmp/crfuzz_mut/ns; cd /tmp/crfuzz_mut && cat f");
        cmd
    };
    let f = target(sut(), Path::new("f"), libc::SYS_openat);
    let (end, log) = once(sut(), Some(&m), Some(&f), None);
    assert!(matches!(end, End::Exited), "{end:?}");

    let fired: Vec<_> = log.iter().filter(|d| d.mutation.is_some()).collect();
    assert_eq!(fired.len(), 1, "once, at the target: {fired:?}");
    assert!(fired[0].id == f && fired[0].mutation.as_ref().is_some_and(|r| r.as_ref().is_ok_and(|s| s.success())), "{fired:?}");
    let lines = fs::read_to_string(d.join("log")).unwrap();
    assert_eq!(lines.lines().count(), 1, "one mutator run");
    let line = lines.lines().find(|l| l.starts_with("f ")).expect("mutator ran on f");
    let f: Vec<&str> = line.split(' ').collect();
    let ns = fs::read_to_string(d.join("ns")).unwrap();
    assert_eq!(&f[1..5], ["65534", "65534", "/tmp/crfuzz_mut", ns.trim()], "{line}");
    // Unfiltered: the SUT's seccomp filter must not reach the mutator.
    assert!(lines.lines().all(|l| l.split(' ').nth(5) == Some("0")), "mutator under seccomp:\n{lines}");
    assert_ne!(ns.trim(), fs::read_link("/proc/self/ns/mnt").unwrap().to_str().unwrap(), "SUT in its own namespace");
    fs::remove_dir_all(d).unwrap();
}

/// A mutator that outlives the timeout is killed and reported, and the call
/// returns on time, so the tree hold around it ends.
#[test]
#[ignore]
fn mutator_timeout_returns() {
    let d = Path::new("/tmp/crfuzz_mut_timeout");
    let _ = fs::remove_dir_all(d);
    fs::create_dir(d).unwrap();
    let (f, m) = (d.join("f"), d.join("m.sh"));
    fs::write(&f, "").unwrap();
    fs::write(&m, "#!/bin/sh\nexec sleep 30\n").unwrap();
    fs::set_permissions(&m, fs::Permissions::from_mode(0o755)).unwrap();
    let mut cmd = Command::new("cat");
    cmd.arg(&f);
    let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    let ev = loop {
        assert!(Instant::now() < end, "open of f never trapped");
        let Poll::Events(evs) = be.poll(Duration::from_millis(100)).unwrap() else { continue };
        let mut hit = None;
        for ev in evs {
            if ev.path.as_deref() == Some(f.as_path()) && hit.is_none() {
                hit = Some(ev);
            } else {
                be.release(&ev).unwrap();
            }
        }
        if let Some(ev) = hit {
            break ev;
        }
    };
    let t = Instant::now();
    let err = be.mutate(&ev, &m, None, 0, Duration::from_millis(300)).unwrap_err();
    eprintln!("{err:#} after {:?}", t.elapsed());
    assert!(t.elapsed() < Duration::from_secs(1), "mutate outlived its timeout");
    // "not started" if the exec itself outlived the timeout (a loaded VM).
    assert!(["still running", "not started"].iter().any(|m| format!("{err:#}").contains(m)), "{err:#}");
    // mutate gated the tree; ungated after the answer, as the engine does.
    be.release(&ev).unwrap();
    be.ungate_tree().unwrap();
    // Its exit_group is held too.
    loop {
        match be.poll(Duration::from_millis(100)).unwrap() {
            Poll::Events(evs) => evs.iter().for_each(|e| be.release(e).unwrap()),
            Poll::Idle => {}
            Poll::Closed => break,
        }
    }
    assert!(be.child().wait().unwrap().success());
    fs::remove_dir_all(d).unwrap();
}

/// The observe-only mutator of `mutator_runs_as_held_task`, plus its
/// NoNewPrivs, CapPrm, CapEff, CapAmb and group count, logging to `<d>/log`
/// in a fresh world-writable `d` holding `f`.
fn observer(d: &Path) -> std::path::PathBuf {
    let _ = fs::remove_dir_all(d);
    fs::create_dir(d).unwrap();
    fs::set_permissions(d, fs::Permissions::from_mode(0o777)).unwrap();
    fs::write(d.join("f"), "").unwrap();
    fs::write(d.join("log"), "").unwrap();
    fs::set_permissions(d.join("log"), fs::Permissions::from_mode(0o666)).unwrap();
    let m = d.join("m.sh");
    let status = |k: &str| format!("$(awk '/^{k}:/ {{print $2}}' /proc/self/status)");
    let line = format!("$1 $(id -u) $(id -g) $(pwd) $(readlink /proc/self/ns/mnt) {} $CRFUZZ_SEED {} {} {} {} $(awk '/^Groups:/ {{print NF-1}}' /proc/self/status)", status("Seccomp"), status("NoNewPrivs"), status("CapPrm"), status("CapEff"), status("CapAmb"));
    fs::write(&m, format!("#!/bin/sh\necho \"{line}\" >> {0}/log\necho \"$CRFUZZ_CANARY\" > {0}/canary\n", d.display())).unwrap();
    fs::set_permissions(&m, fs::Permissions::from_mode(0o755)).unwrap();
    m
}

/// Run `sut()` judged against `alice` with `canary`, the mutator `m` firing
/// at its `nr` on `<d>/f` (recreated after the unmutated run that names it).
fn judged_run(sut: &dyn Fn() -> Command, d: &Path, nr: i64, m: &Path, canary: &Canary, alice: &str) -> End {
    let at = target(sut(), &d.join("f"), nr);
    fs::write(d.join("f"), "").unwrap();
    let mut j = Judge { canary, alice: Alice::parse(alice).unwrap(), oracle: None, known: None, reached: None, task: None, probed: false, timed_out: false };
    once(sut(), Some(m), Some(&at), Some(&mut j)).0
}

fn sh(script: String) -> impl Fn() -> Command {
    move || {
        let mut cmd = Command::new("unshare");
        cmd.args(["-m", "sh", "-c", &script]);
        cmd
    }
}

fn cat(d: &Path) -> impl Fn() -> Command {
    let f = d.join("f");
    move || {
        let mut cmd = Command::new("cat");
        cmd.arg(&f);
        cmd
    }
}

/// The self-check aborts: alice as uid 0 (no caps) owns the gate, so it
/// doesn't stop her: the run ends with `SelfCheck` before the mutator starts.
#[test]
#[ignore]
fn self_check_aborts_root() {
    let d = Path::new("/tmp/crfuzz_mut_abort");
    let m = observer(d);
    let c = Canary::create(300).unwrap();
    let end = judged_run(&cat(d), d, libc::SYS_openat, &m, &c, "0:0");
    assert!(matches!(end, End::SelfCheck), "{end:?}");
    assert_eq!(fs::read_to_string(d.join("log")).unwrap(), "", "the mutator never started");
    fs::remove_dir_all(d).unwrap();
}

/// The self-check's ENOENT passes: with a tmpfs over /var/lib/crfuzz in the
/// SUT's namespace, root's look finds no canary either, so the mutator runs.
#[test]
#[ignore]
fn self_check_enoent_passes() {
    let d = Path::new("/tmp/crfuzz_mut_enoent");
    let m = observer(d);
    let c = Canary::create(301).unwrap();
    let sut = sh(format!("mount -t tmpfs none /var/lib/crfuzz && rm {}/f", d.display()));
    let end = judged_run(&sut, d, libc::SYS_unlinkat, &m, &c, "65534:65534");
    assert!(matches!(end, End::Exited), "{end:?}");
    let log = fs::read_to_string(d.join("log")).unwrap();
    assert!(log.lines().any(|l| l.starts_with(&format!("{}/f ", d.display()))), "mutator ran: {log:?}");
    assert_eq!(fs::read_to_string(d.join("canary")).unwrap(), "\n", "no canary in this view to name");
    fs::remove_dir_all(d).unwrap();
}

/// The self-check passes with another directory at the canary's path in the
/// SUT's view: the mutator runs, and CRFUZZ_CANARY doesn't name it.
#[test]
#[ignore]
fn self_check_other_dir_passes() {
    let d = Path::new("/tmp/crfuzz_mut_other");
    let m = observer(d);
    let c = Canary::create(304).unwrap();
    let sut = sh(format!("mount -t tmpfs none /var/lib/crfuzz && mkdir -p {} && rm {}/f", c.dir.display(), d.display()));
    let end = judged_run(&sut, d, libc::SYS_unlinkat, &m, &c, "65534:65534");
    assert!(matches!(end, End::Exited), "{end:?}");
    let log = fs::read_to_string(d.join("log")).unwrap();
    assert!(log.lines().any(|l| l.starts_with(&format!("{}/f ", d.display()))), "mutator ran: {log:?}");
    assert_eq!(fs::read_to_string(d.join("canary")).unwrap(), "\n", "not the canary there to name");
    fs::remove_dir_all(d).unwrap();
}

/// Judged, the mutator runs as alice even where the SUT is root, with
/// NO_NEW_PRIVS, and the gate stops her (EACCES): the run is valid.
#[test]
#[ignore]
fn mutator_runs_as_alice() {
    let d = Path::new("/tmp/crfuzz_mut_alice");
    let m = observer(d);
    let c = Canary::create(302).unwrap();
    let end = judged_run(&cat(d), d, libc::SYS_openat, &m, &c, "65534:65534");
    assert!(matches!(end, End::Exited), "{end:?}");
    let log = fs::read_to_string(d.join("log")).unwrap();
    let line = log.lines().find(|l| l.starts_with(&format!("{}/f ", d.display()))).expect("mutator ran on f, a root hold");
    let f: Vec<&str> = line.split(' ').collect();
    let none = "0000000000000000";
    assert_eq!(f[1..3], ["65534", "65534"], "{line}");
    assert_eq!(f[7..], ["1", none, none, none, "0"], "NoNewPrivs, no caps, no groups: {line}");
    assert!(log.lines().all(|l| l.split(' ').nth(1) == Some("65534") && l.ends_with(&format!(" 1 {none} {none} {none} 0"))), "{log}");
    assert_eq!(fs::read_to_string(d.join("canary")).unwrap(), format!("{}\n", c.dir.display()));
    fs::remove_dir_all(d).unwrap();
}

/// The SUT's user namespace is inside the one its mount namespace belongs to:
/// the mutator still gets into both.
#[test]
#[ignore]
fn mutator_enters_inner_user_namespace() {
    let d = Path::new("/tmp/crfuzz_mut_userns");
    let m = observer(d);
    let c = Canary::create(305).unwrap();
    let sut = || {
        let mut cmd = Command::new("unshare");
        cmd.args(["-m", "unshare", "-U", "--map-users=0:0:65536", "--map-groups=0:0:65536", "cat"]).arg(d.join("f"));
        cmd
    };
    let end = judged_run(&sut, d, libc::SYS_openat, &m, &c, "65534:65534");
    assert!(matches!(end, End::Exited), "{end:?}");
    let log = fs::read_to_string(d.join("log")).unwrap();
    assert!(log.starts_with(&format!("{}/f 65534 65534 ", d.display())), "the mutator never ran: {log:?}");
    fs::remove_dir_all(d).unwrap();
}

/// Unscoped, the containerd mutator's pivot climbs only the ancestors alice
/// can swap: `alice/a` at the seed's top level, never `alice` itself (its
/// parent is root's).
#[test]
#[ignore]
fn unscoped_pivot_stays_writable() {
    use std::os::unix::fs::MetadataExt;
    let d = Path::new("/tmp/crfuzz_pivot");
    let _ = fs::remove_dir_all(d);
    fs::create_dir_all(d.join("canary")).unwrap();
    fs::set_permissions(d.join("canary"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(d.join("canary/file"), "").unwrap();
    let m = d.join("m");
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/targets/containerd/mutator_all.c");
    assert!(Command::new("cc").arg("-o").arg(&m).arg(src).status().unwrap().success(), "cc failed");
    let ino = |p: &str| fs::symlink_metadata(d.join(p)).unwrap().ino();
    for seed in [0u64, 1 << 32] {
        let _ = fs::remove_dir_all(d.join("alice"));
        fs::create_dir_all(d.join("alice/a/b/c")).unwrap();
        assert!(Command::new("chown").args(["-R", "65534:65534"]).arg(d.join("alice")).status().unwrap().success());
        let (alice, a) = (ino("alice"), ino("alice/a"));
        let st = Command::new("setpriv")
            .args(["--reuid=65534", "--regid=65534", "--clear-groups"])
            .arg(&m)
            .arg(d.join("alice/a/b/c"))
            .env_remove("CRFUZZ_SCOPE")
            .env("CRFUZZ_PRIMITIVE", "pivot")
            .env("CRFUZZ_CANARY", d.join("canary"))
            .env("CRFUZZ_SEED", seed.to_string())
            .status()
            .unwrap();
        assert!(st.success());
        assert_eq!(ino("alice"), alice, "seed {seed}: alice's parent is root's");
        assert_eq!(ino("alice/a") != a, (seed >> 32) % 2 == 1, "seed {seed}: climbs to alice/a at level 1 only");
    }
    fs::remove_dir_all(d).unwrap();
}

/// A script `<d>/<name>` that anyone may run.
fn script(d: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let m = d.join(name);
    fs::write(&m, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&m, fs::Permissions::from_mode(0o755)).unwrap();
    m
}

/// Hold `cat <d>/f` at its open, mutate there, and let it end.
fn mutated(d: &Path, m: &Path, timeout: Duration) -> (anyhow::Result<bool>, GateBackend) {
    let mut be = GateBackend::spawn(cat(d)(), &[], None).unwrap();
    let mut r = None;
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        assert!(Instant::now() < end, "cat never ended");
        match be.poll(Duration::from_millis(100)).unwrap() {
            Poll::Events(evs) => {
                for ev in evs {
                    if r.is_none() && ev.path.as_deref() == Some(&d.join("f")) {
                        r = Some(be.mutate(&ev, m, None, 0, timeout).map(|s| s.unwrap().success()));
                    }
                    be.release(&ev).unwrap();
                    if be.gated() {
                        be.ungate_tree().unwrap();
                    }
                }
            }
            Poll::Idle => {}
            Poll::Closed => return (r.expect("open of f trapped"), be),
        }
    }
}

/// Gone, or a zombie, within a second.
fn ends(pid: &str) -> bool {
    let exe = format!("/proc/{}/exe", pid.trim());
    (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(10));
        fs::read_link(&exe).is_err()
    })
}

/// What a mutator started ends with it, and with one that is killed.
#[test]
#[ignore]
fn mutators_children_end_with_it() {
    let d = Path::new("/tmp/crfuzz_mut_group");
    observer(d);
    for (rest, timeout) in [("exit 0", 10_000), ("wait", 300)] {
        let m = script(d, "m.sh", &format!("sleep 300 & echo $! > {}/pid; {rest}", d.display()));
        let r = mutated(d, &m, Duration::from_millis(timeout)).0;
        assert_eq!(r.is_ok(), rest == "exit 0", "{r:?}");
        let pid = fs::read_to_string(d.join("pid")).unwrap();
        assert!(ends(&pid), "{rest}: sleep {pid} lives on");
    }
    fs::remove_dir_all(d).unwrap();
}

/// A crfuzz that is killed takes its mutator with it, though that changed its ids.
#[test]
#[ignore]
fn mutator_dies_with_crfuzz() {
    let d = Path::new("/tmp/crfuzz_mut_killed");
    observer(d);
    let m = script(d, "m.sh", &format!("echo $$ > {0}/pid.new; mv {0}/pid.new {0}/pid; exec sleep 300", d.display()));
    let mut crfuzz = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz"))
        .args(["run", "/tmp/crfuzz_mut_killed/out", "--attacker", "65534:65534", "--seeds", "1", "--mutator"])
        .args([m.as_os_str(), "--".as_ref(), "cat".as_ref(), d.join("f").as_os_str()])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(20);
    while !d.join("pid").exists() {
        assert!(Instant::now() < end, "no mutation");
        std::thread::sleep(Duration::from_millis(10));
    }
    crfuzz.kill().unwrap();
    crfuzz.wait().unwrap();
    let pid = fs::read_to_string(d.join("pid")).unwrap();
    for c in fs::read_dir("/var/lib/crfuzz").unwrap().map(|e| e.unwrap()) {
        if c.file_name().to_str().unwrap().starts_with(&format!("canary-{}-", crfuzz.id())) {
            fs::remove_dir_all(c.path()).unwrap();
        }
    }
    assert!(ends(&pid), "mutator {pid} lives on");
    fs::remove_dir_all(d).unwrap();
}

/// A gated task that moves processes between cgroups can hold the lock that every
/// fork and exit of the machine needs: a mutation and a probe still end in time.
#[test]
#[ignore]
fn gated_cgroup_lock_does_not_hang_us() {
    let d = Path::new("/tmp/crfuzz_mut_cgroup");
    observer(d);
    let bin = d.join("churn");
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/cgroup_churn.c");
    assert!(Command::new("cc").arg("-o").arg(&bin).arg(src).status().unwrap().success(), "cc failed");
    let cgs = ["a", "b"].map(|x| format!("/sys/fs/cgroup/crfuzz_mut_{x}"));
    cgs.iter().for_each(|c| fs::create_dir(c).unwrap());
    let mut cmd = Command::new(bin);
    cmd.args(cgs.iter().map(|c| format!("{c}/cgroup.procs"))).arg(d.join("f"));
    let (c, alice) = (Canary::create(306).unwrap(), Alice::parse("65534:65534").unwrap());
    let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
    let (mut n, mut worst) = (0, Duration::ZERO);
    while n < 40 && worst < Duration::from_secs(2) {
        match be.poll(Duration::from_millis(5)).unwrap() {
            Poll::Events(evs) => {
                for ev in evs {
                    if ev.path.as_deref() == Some(&d.join("f")) {
                        let (t, timeout) = (Instant::now(), Duration::from_millis(300));
                        // Running out of time is fine.
                        match n % 2 {
                            0 => drop(be.mutate(&ev, Path::new("/bin/true"), None, 0, timeout)),
                            _ => drop(be.probe(Some(&ev), &alice, &c, None, timeout)),
                        }
                        (n, worst) = (n + 1, worst.max(t.elapsed()));
                    }
                    be.release(&ev).unwrap();
                    if be.gated() {
                        be.ungate_tree().unwrap();
                    }
                }
            }
            Poll::Idle => drop(be.advance_clock(Duration::MAX, Duration::MAX)),
            Poll::Closed => break,
        }
    }
    drop(be);
    cgs.iter().for_each(|c| fs::remove_dir(c).unwrap());
    assert!(n == 40 && worst < Duration::from_secs(2), "{n} of 40, {worst:?}");
    fs::remove_dir_all(d).unwrap();
}

/// `/f` with RESOLVE_IN_ROOT and no dirfd is `f` in the task's cwd.
#[test]
#[ignore]
fn in_root_of_the_cwd() {
    let d = Path::new("/tmp/crfuzz_mut_in_root");
    let m = observer(d);
    let sut = d.join("in_root");
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/in_root.c");
    assert!(Command::new("cc").arg("-o").arg(&sut).arg(src).status().unwrap().success(), "cc failed");
    let sut = || {
        let mut cmd = Command::new(&sut);
        cmd.current_dir(d).stdin(std::process::Stdio::null());
        cmd
    };
    let f = target(sut(), Path::new("/f"), libc::SYS_openat2);
    let (end, _) = once(sut(), Some(&m), Some(&f), None);
    assert!(matches!(end, End::Exited), "{end:?}");
    let log = fs::read_to_string(d.join("log")).unwrap();
    assert!(log.starts_with(&format!("f 0 0 {} ", d.display())), "{log:?}");
    fs::remove_dir_all(d).unwrap();
}

/// `kill 0` in a target is for the target alone.
#[test]
#[ignore]
fn kill_0_spares_crfuzz() {
    use std::os::unix::process::CommandExt;
    let d = "/tmp/crfuzz_mut_kill0";
    let _ = fs::remove_dir_all(d);
    let out = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz"))
        .args(["run", d, "--attacker", "65534:65534", "--seeds", "1", "--", "sh", "-c", "trap '' TERM; kill 0"])
        // Nor the test.
        .process_group(0)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    fs::remove_dir_all(d).unwrap();
}

/// A mutation that leaves the path as it was is told from one that does not.
#[test]
#[ignore]
fn idle_mutation_told() {
    let d = Path::new("/tmp/crfuzz_mut_idle");
    let p = d.display();
    for (body, idle) in [
        ("exit 0".into(), true),
        // Tried, and undone.
        (format!("ln -s /etc/passwd {p}/t; rm {p}/t"), true),
        (format!("echo x > {p}/f"), false),
        // The link may get the file's inode number.
        (format!("rm {p}/f; ln -s /etc/passwd {p}/f"), false),
        (format!("ln -sfn /etc/passwd {p}/t; mv {p}/t {p}/f"), false),
        (format!("rm {p}/f"), false),
        // The same file at the end of another way.
        (format!("mv {p}/f {p}/g; ln -s g {p}/f"), false),
        // Another directory with the same file in it.
        (format!("mkdir {p}.new; ln {p}/f {p}/m.sh {p}.new; mv {p} {p}.old; mv {p}.new {p}"), false),
    ] {
        observer(d);
        let m = script(d, "m.sh", &body);
        let (r, be) = mutated(d, &m, Duration::from_secs(10));
        r.unwrap();
        assert_eq!(be.idle_mutation(), idle, "{body}");
        let _ = fs::remove_dir_all(format!("{p}.old"));
    }
    fs::remove_dir_all(d).unwrap();
}

//! A run that outlives its gate scheduler counts for nothing, and a target that
//! outlives its crfuzz is killed. Needs pkill, root, cc and sched_ext disabled, so run
//! it on its own, without `scx_crfuzz gated`:
//!   sudo env PATH=$PATH <test-binary> --ignored --test-threads=1

use scx_crfuzz::gate::sched_ext_state;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_scx_crfuzz");
const D: &str = "/tmp/crfuzz_eject";

fn wait(what: &str, done: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < end, "never {what}");
        sleep(Duration::from_millis(10));
    }
}

fn disabled() -> bool {
    sched_ext_state().unwrap() == "disabled"
}

/// `gated`, once attached, also if the one before it is still on its way out.
fn gated() -> Child {
    let mut c = Command::new(BIN).arg("gated").stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(c.stdout.as_mut().unwrap()).read_line(&mut line).unwrap();
    assert!(line.contains("attached"), "gated never attached");
    c
}

/// Runs `opts -- cmd`, ejects the scheduler (SysRq-S) once `pause` in it
/// blocks in the last run, and expects crfuzz to void that run. `restart`:
/// start another scheduler, then unblock `pause`.
fn eject(opts: &[&str], cmd: &str, restart: bool) {
    assert!(disabled(), "stop the running scheduler first");
    let mut c = Command::new(BIN)
        .args([&["run", &format!("{D}/out"), "--seeds", "1", "--timeout", "30", "--attacker", "65534:65534"], opts, &["--", cmd]].concat())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait("paused", || Path::new(D).join("paused").exists());
    fs::write("/proc/sysrq-trigger", "S").unwrap();
    wait("ejected", disabled);
    let new = restart.then(gated);
    if restart {
        fs::write(format!("{D}/fifo"), "\n").unwrap();
    }
    let end = Instant::now() + Duration::from_secs(10);
    while c.try_wait().unwrap().is_none() && Instant::now() < end {
        sleep(Duration::from_millis(10));
    }
    let late = c.try_wait().unwrap().is_none();
    let out = c.wait_with_output().unwrap();
    if let Some(mut c) = new {
        unsafe { libc::kill(c.id() as i32, libc::SIGTERM) };
        c.wait().unwrap();
    }
    let (stdout, err) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(!late, "went on without its scheduler: {stdout}{err}");
    assert_eq!(out.status.code(), Some(1), "{stdout}{err}");
    assert!(stdout.contains("scheduler lost: 0 seeds complete") && stdout.contains("campaign: 1 seeds, 0 runs"), "{stdout}{err}");
    fs::remove_dir_all(D).unwrap();
}

/// A script that exits at once in the baseline and blocks in the run after it.
fn pause() -> String {
    let _ = fs::remove_dir_all(D);
    fs::create_dir(D).unwrap();
    assert!(Command::new("mkfifo").arg(format!("{D}/fifo")).status().unwrap().success());
    let p = format!("{D}/pause.sh");
    fs::write(&p, format!("#!/bin/sh\nif [ -e {D}/base ]; then : > {D}/paused; read x < {D}/fifo; fi\n: > {D}/base\n")).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// The SUT never exits: only the gate's mark on the run can end it early.
#[test]
#[ignore]
fn ejected_run_stops() {
    eject(&[], &pause(), false);
}

/// Restarted before the last run spawns, which then goes well under the new
/// scheduler: only the check after the run can tell.
#[test]
#[ignore]
fn restart_voids_a_clean_run() {
    eject(&["--layout", &pause()], "/bin/true", true);
}

/// Live processes of the `orphan` fixture, as `(pid, uid)`.
fn targets() -> Vec<(i32, u32)> {
    let exe = Path::new(D).join("orphan");
    let pids = fs::read_dir("/proc").unwrap().filter_map(|e| e.unwrap().file_name().to_str()?.parse().ok());
    pids.filter(|p| fs::read_link(format!("/proc/{p}/exe")).is_ok_and(|e| e == exe)).filter_map(|p: i32| Some((p, fs::metadata(format!("/proc/{p}")).ok()?.uid()))).collect()
}

fn kill(pid: i32) {
    unsafe { libc::kill(pid, libc::SIGKILL) };
}

/// Killed when dropped, with the fixture: a failed test leaves nothing running.
struct Killed(Child);
impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        targets().iter().for_each(|t| kill(t.0));
    }
}

/// SIGKILLs a crfuzz whose gate is closed on its target (`orphan.c`), after
/// stopping `gate` and, without `reaper`, its child: each would end the target.
fn abandon(gate: Option<&Killed>, reaper: bool) -> Killed {
    let _ = fs::remove_dir_all(D);
    let alice = format!("{D}/alice");
    fs::create_dir_all(&alice).unwrap();
    fs::write(format!("{alice}/p"), "").unwrap();
    chown(&alice, Some(65534), Some(65534)).unwrap();
    let (sut, mutator) = (format!("{D}/orphan"), format!("{D}/mutator.sh"));
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/orphan.c");
    assert!(Command::new("cc").args(["-o", &sut, src]).status().unwrap().success(), "cc failed");
    fs::write(&mutator, format!("#!/bin/sh\n: > {alice}/gated\nexec sleep 5\n")).unwrap();
    fs::set_permissions(&mutator, fs::Permissions::from_mode(0o755)).unwrap();
    let c = Command::new(BIN)
        .args(["run", &format!("{D}/out"), "--seeds", "1", "--timeout", "2", "--attacker", "65534:65534", "--mutator", &mutator, "--", &sut, &format!("{alice}/p")])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut c = Killed(c);
    wait("gated", || Path::new(&alice).join("gated").exists());
    if let Some(g) = gate {
        unsafe { libc::kill(g.0.id() as i32, libc::SIGSTOP) };
    }
    if !reaper {
        assert!(Command::new("pkill").args(["-KILL", "-x", "crfuzz-reaper", "-P", &c.0.id().to_string()]).status().unwrap().success());
    }
    c.0.kill().unwrap();
    c.0.wait().unwrap();
    for e in fs::read_dir("/var/lib/crfuzz").unwrap().flatten() {
        if e.file_name().to_string_lossy().starts_with(&format!("canary-{}-", c.0.id())) {
            fs::remove_dir_all(e.path()).unwrap();
        }
    }
    c
}

/// A process with a pid that was `pid`'s.
fn reuse(pid: i32) -> Child {
    wait("free", || !Path::new(&format!("/proc/{pid}")).exists());
    // `freed` runs an RCU grace period later, long before pids can wrap around.
    sleep(Duration::from_millis(500));
    for _ in 0..100 {
        fs::write("/proc/sys/kernel/ns_last_pid", (pid - 1).to_string()).unwrap();
        let mut c = Command::new("sleep").arg("60").spawn().unwrap();
        if c.id() == pid as u32 {
            return c;
        }
        c.kill().unwrap();
        c.wait().unwrap();
    }
    panic!("pid {pid} never came back");
}

/// crfuzz and its scheduler are both gone, killed. The next crfuzz ends the
/// target, forks after the crash included, but not a process that has since
/// got the pid of one.
#[test]
#[ignore]
fn next_start_kills_the_target() {
    for own in [true, false] {
        assert!(disabled(), "stop the running scheduler first");
        let gate = (!own).then(|| Killed(gated()));
        let _crfuzz = abandon(gate.as_ref(), false);
        if let Some(mut g) = gate {
            g.0.kill().unwrap();
            g.0.wait().unwrap();
            std::mem::forget(g);
        }
        wait("ejected", disabled);
        wait("forked", || targets().iter().filter(|t| t.1 == 65534).count() == 2);
        let spinner = targets().iter().find(|t| t.1 == 0).expect("the spinner").0;
        kill(spinner);
        let mut other = Killed(reuse(spinner));
        let st = Command::new(BIN).args(["run", &format!("{D}/next"), "--seeds", "1", "--attacker", "65534:65534", "--", "/bin/true"]).stdout(Stdio::null()).status().unwrap();
        let (left, spared) = (targets(), other.0.try_wait().unwrap().is_none());
        assert!(st.success() && left.is_empty() && spared, "own scheduler {own}: {left:?} outlived the next crfuzz; other process spared: {spared}");
        wait("detached", disabled);
    }
    fs::remove_dir_all(D).unwrap();
}

/// `gated` outlives crfuzz: it ends the target, and is not ejected over it.
#[test]
#[ignore]
fn gated_ends_the_run_of_a_dead_crfuzz() {
    assert!(disabled(), "stop the running scheduler first");
    let _g = Killed(gated());
    let _crfuzz = abandon(None, false);
    wait("ended", || targets().is_empty());
    assert_eq!(sched_ext_state().unwrap(), "enabled");
    fs::remove_dir_all(D).unwrap();
}

/// A killed crfuzz that ran the scheduler itself leaves a child behind that ends the target.
#[test]
#[ignore]
fn a_killed_crfuzz_takes_its_target_along() {
    assert!(disabled(), "stop the running scheduler first");
    let _crfuzz = abandon(None, true);
    wait("ended", || targets().is_empty());
    wait("ejected", disabled);
    fs::remove_dir_all(D).unwrap();
}

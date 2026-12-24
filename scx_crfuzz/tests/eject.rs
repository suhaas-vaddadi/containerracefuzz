//! A run that outlives its gate scheduler counts for nothing. Needs root and
//! sched_ext disabled, so run it on its own, without `scx_crfuzz gated`:
//!   sudo env PATH=$PATH <test-binary> --ignored --test-threads=1

use scx_crfuzz::gate::sched_ext_state;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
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

/// `gated`, once attached: it is refused until the ejected one lets go of the lock.
fn gated() -> Child {
    for _ in 0..100 {
        let mut c = Command::new(BIN).arg("gated").stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        let mut line = String::new();
        BufReader::new(c.stdout.as_mut().unwrap()).read_line(&mut line).unwrap();
        if line.contains("attached") {
            return c;
        }
        c.wait().unwrap();
        sleep(Duration::from_millis(50));
    }
    panic!("gated never attached");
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

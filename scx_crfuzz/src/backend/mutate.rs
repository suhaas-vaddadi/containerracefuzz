//! Mutator execution in a held task's `View` under a deadline watchdog.

use super::view::{View, SELF_CHECK};
use crate::oracle::{Alice, Canary};
use anyhow::{bail, Context, Result};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// Exec `prog` inside `view` with `path`, syscall `nr` and `seed`, killing it
/// after `timeout`. None: the self-check failed.
// ponytail: `prog` must exist inside the task's root; kill() reaches only `prog`.
pub(crate) fn run(
    path: &Path,
    nr: i64,
    view: View,
    prog: &Path,
    judge: Option<(&Alice, &Canary)>,
    seed: u64,
    timeout: Duration,
) -> Result<Option<ExitStatus>> {
    let mut cmd = Command::new(prog);
    cmd.arg(path)
        .env("CRFUZZ_PATH", path)
        .env("CRFUZZ_SYSCALL", nr.to_string())
        .env("CRFUZZ_SEED", seed.to_string())
        // Not our output: alice could forge a verdict line.
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Only where that path is the canary in the task's view.
    if let Some((_, canary)) = judge.filter(|_| view.canary_visible()) {
        cmd.env("CRFUZZ_CANARY", &canary.dir);
    }
    unsafe {
        cmd.pre_exec(move || view.enter());
    }
    let end = Instant::now() + timeout;
    // The exec can block on a gated task's lock: spawn on a thread under the deadline.
    let (tx, rx) = mpsc::channel();
    let abandoned = Arc::new(Mutex::new(false));
    let flag = abandoned.clone();
    std::thread::spawn(move || {
        let r = cmd.spawn();
        drop(cmd);
        let gone = flag.lock().unwrap();
        match r {
            Ok(mut c) if *gone => {
                let _ = c.kill();
                let _ = c.wait();
            }
            r => {
                let _ = tx.send(r);
            }
        }
    });
    let mut child = match rx.recv_timeout(timeout) {
        Ok(Err(e)) if e.raw_os_error() == Some(SELF_CHECK) => return Ok(None),
        Ok(r) => r.with_context(|| format!("spawn mutator {}", prog.display()))?,
        Err(_) => {
            *abandoned.lock().unwrap() = true;
            if let Ok(Ok(mut c)) = rx.try_recv() {
                let _ = c.kill();
                std::thread::spawn(move || c.wait());
            }
            bail!("mutator not started after {timeout:?}; killed once it starts");
        }
    };
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(Some(st));
        }
        if Instant::now() >= end {
            let _ = child.kill();
            // Don't wait: it may be stuck on a gated task's lock.
            std::thread::spawn(move || child.wait());
            bail!("mutator still running after {timeout:?}; killed");
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

//! Mutator execution in a held task's `View` under a deadline.

use super::view::{View, SELF_CHECK};
use super::GateBackend;
use crate::engine;
use crate::oracle::{Alice, Canary};
use anyhow::{bail, ensure, Context, Result};
use std::fs::File;
use std::io::{Error, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Until `fd` can be read. An error at `end`, or once crfuzz is to stop.
pub(super) fn wait(fd: RawFd, end: Instant) -> Result<()> {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    while Instant::now() < end {
        // 100 ms at a time, as the signal may have come to another thread. Looked for only then: a child
        // killed at once could still close the gate after we have opened it again, for good.
        let ms = end.saturating_duration_since(Instant::now()).as_millis().min(100) as i32;
        if unsafe { libc::poll(&mut p, 1, ms) } > 0 {
            return Ok(());
        }
        ensure!(!engine::stopped(), "interrupted");
    }
    bail!("still running at its deadline; killed")
}

/// Gate the tree, then exec `prog` inside `view` with `path`, syscall `nr` and `seed`. Its process
/// group is killed when it ends, or after `timeout`. None: the self-check failed.
// ponytail: `prog` must exist inside the task's root; what it puts in another process group lives on.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run(
    be: &GateBackend,
    path: &Path,
    nr: i64,
    view: Arc<View>,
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
        .stderr(Stdio::null())
        .process_group(0);
    // Only where that path is the canary in the task's view.
    if let Some((_, canary)) = judge.filter(|_| view.canary_visible()) {
        cmd.env("CRFUZZ_CANARY", &canary.dir);
    }
    unsafe {
        cmd.pre_exec(move || view.enter());
    }
    let end = Instant::now() + timeout;
    // Why there was no exec. Non-blocking: another worker's child may have a copy of `wr`.
    let mut fds = [0; 2];
    ensure!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } == 0, "pipe: {}", Error::last_os_error());
    let [mut rd, mut wr] = fds.map(|fd| unsafe { File::from_raw_fd(fd) });
    // Not `cmd.spawn`: a gated task may hold a lock that a fork, or the exec it waits for, needs.
    // So the child closes the gate, and all we do until it is open again ends in time.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // `exec` allocates: glibc's malloc works after a fork.
        let e = be.gate.set_gate(true).ok().and_then(|()| cmd.exec().raw_os_error()).unwrap_or(libc::EINVAL);
        let _ = wr.write(&e.to_ne_bytes());
        unsafe { libc::_exit(1) };
    }
    ensure!(pid > 0, "fork: {}", Error::last_os_error());
    let ended = match unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } {
        fd @ 0.. => wait(unsafe { OwnedFd::from_raw_fd(fd as RawFd) }.as_raw_fd(), end),
        _ => Err(Error::last_os_error()).context("pidfd_open"),
    };
    // Before it is reaped: until then its group's number is taken.
    unsafe { libc::kill(-pid, libc::SIGKILL) };
    if let Err(e) = ended {
        unsafe { libc::kill(pid, libc::SIGKILL) };
        be.watch.later(move || unsafe {
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        });
        return Err(e).context("mutator");
    }
    let mut status = 0;
    ensure!(unsafe { libc::waitpid(pid, &mut status, 0) } == pid, "waitpid: {}", Error::last_os_error());
    let mut e = [0; 4];
    match rd.read(&mut e).map(|n| (n, i32::from_ne_bytes(e))) {
        Ok((4, SELF_CHECK)) => Ok(None),
        Ok((4, e)) => Err(Error::from_raw_os_error(e)).with_context(|| format!("spawn mutator {}", prog.display())),
        _ => Ok(Some(ExitStatus::from_raw(status))),
    }
}

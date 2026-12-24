//! Oracle read-half probe at the final hold: forked alice stat/token scan plus
//! handle check under a single deadline. The scan alone also looks into a mount
//! namespace that has ended.

use super::mutate::wait;
use super::view::{cached_id, View, SELF_CHECK};
use super::{threads, GateBackend};
use crate::oracle::{self, Alice, Canary, Finding};
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeSet;
use std::ffi::{CString, OsString};
use std::fs::{self, File};
use std::io::{Error, Read};
use std::os::fd::FromRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

/// Is it at a path of the target, not of a mount alone; the `(dev, ino)`; what it is.
pub(crate) type Hit = (bool, (u64, u64), Finding);

/// Gate the tree if `be` says so, stat its footprint and `mounts` as alice in
/// each of `views` and scan regular files for `canary.token`. None: the
/// self-check failed.
pub(crate) fn look(be: &GateBackend, views: &[View], mounts: BTreeSet<PathBuf>, canary: &Canary, end: Instant) -> Result<Option<Vec<Hit>>> {
    let footprint = &be.footprint;
    // `leak/` equals `leak` in the set but is no path to a file.
    let paths = footprint.iter().map(|p| CString::new(p.components().as_path().as_os_str().as_bytes()));
    let paths = paths.chain(mounts.into_iter().map(|p| CString::new(p.into_os_string().into_vec()))).collect::<Result<Vec<_>, _>>()?;
    let at = |i: usize| PathBuf::from(OsString::from_vec(paths[i].as_bytes().to_vec()));
    let (ids, gate) = (canary.ids(), &canary.before[Path::new("")]);
    let token = canary.token.as_bytes();
    let mut buf = vec![0u8; 1 << 20];
    let mut fds = [0; 2];
    ensure!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } == 0, "pipe: {}", Error::last_os_error());
    // One child gates the tree and forks alice for each view: no fork of ours can wait for a
    // lock that a gated task holds.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // Async-signal-safe only. Records: [kind << 63 | path index, dev, ino]; kind 1: the token.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
            if be.gated && be.gate.set_gate(true).is_err() {
                libc::_exit(1);
            }
            for view in views {
                let child = libc::fork();
                if child != 0 {
                    let mut status = 0;
                    if child < 0 || libc::waitpid(child, &mut status, 0) != child || status != 0 {
                        libc::_exit(if status == 2 << 8 { 2 } else { 1 });
                    }
                    continue;
                }
                if let Err(e) = view.enter() {
                    libc::_exit(if e.raw_os_error() == Some(SELF_CHECK) { 2 } else { 1 });
                }
                // Close every fd but the pipe: root's fds would be alice's via /proc/self/fd.
                let w = fds[1] as u32;
                if (w > 0 && libc::syscall(libc::SYS_close_range, 0u32, w - 1, 0u32) != 0)
                    || libc::syscall(libc::SYS_close_range, w + 1, u32::MAX, 0u32) != 0
                {
                    libc::_exit(1);
                }
                let rec = |kind: u64, i: usize, dev: u64, ino: u64| {
                    let r = [kind << 63 | i as u64, dev, ino];
                    libc::write(fds[1], r.as_ptr().cast(), 24);
                };
                for (i, p) in paths.iter().enumerate() {
                    let mut st: libc::stat = std::mem::zeroed();
                    // A mount point's server may be gone for good (FUSE, NFS): its id is known without.
                    let sync = if i < footprint.len() { 0 } else { libc::AT_STATX_DONT_SYNC };
                    if libc::fstatat(libc::AT_FDCWD, p.as_ptr(), &mut st, sync) != 0 {
                        continue;
                    }
                    // Alice may stat the gate itself; its mode is 0700, so reading it is being its owner.
                    let id = (st.st_dev, st.st_ino);
                    if ids.contains_key(&id) && (id != gate.id || libc::access(p.as_ptr(), libc::R_OK) == 0) {
                        rec(0, i, id.0, id.1);
                    }
                    if st.st_mode & libc::S_IFMT != libc::S_IFREG || view.until.is_some_and(|t| UNIX_EPOCH + Duration::new(st.st_ctime as u64, st.st_ctime_nsec as u32) > t) {
                        continue;
                    }
                    let fd = libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC);
                    if fd >= 0 {
                        let mut kept = 0;
                        loop {
                            let n = libc::read(fd, buf[kept..].as_mut_ptr().cast(), buf.len() - kept);
                            if n <= 0 {
                                break;
                            }
                            let len = kept + n as usize;
                            if !libc::memmem(buf.as_ptr().cast(), len, token.as_ptr().cast(), token.len()).is_null() {
                                rec(1, i, id.0, id.1);
                                break;
                            }
                            // On past the first MiB only if written since the token was made
                            // (a second's slack: ctime may come from a coarser clock).
                            if st.st_size <= buf.len() as i64 || st.st_ctime < gate.state.ctime.0 - 1 {
                                break;
                            }
                            // The token may lie across two reads.
                            kept = len.min(token.len() - 1);
                            buf.copy_within(len - kept..len, 0);
                        }
                        libc::close(fd);
                    }
                }
                libc::_exit(0);
            }
            libc::_exit(0);
        }
    }
    let forked = (pid > 0).then_some(()).ok_or_else(Error::last_os_error);
    unsafe { libc::close(fds[1]) };
    if let Err(e) = forked {
        unsafe { libc::close(fds[0]) };
        bail!("fork: {e}");
    }
    let mut rd = unsafe { File::from_raw_fd(fds[0]) };
    let mut out = Vec::new();
    // Its children end with it. A child stuck on a gated task's lock exits only once ungated.
    let reap = || {
        unsafe { libc::kill(pid, libc::SIGKILL) };
        be.watch.later(move || unsafe {
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        });
    };
    loop {
        if let Err(e) = wait(fds[0], end) {
            reap();
            return Err(e).context("probe");
        }
        let mut chunk = [0u8; 4096];
        match rd.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(e) => {
                reap();
                return Err(e).context("probe pipe");
            }
        }
    }
    let mut status = 0;
    ensure!(unsafe { libc::waitpid(pid, &mut status, 0) } == pid, "waitpid: {}", Error::last_os_error());
    match libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status)) {
        Some(0) => {}
        Some(2) => return Ok(None),
        _ => bail!("probe could not enter the view (status {status:#x})"),
    }

    let hit = |r: &[u8]| {
        let w = |k: usize| u64::from_ne_bytes(r[k * 8..k * 8 + 8].try_into().unwrap());
        let (kind, i) = (w(0) >> 63, (w(0) & !(1 << 63)) as usize);
        let id = (w(1), w(2));
        (i < footprint.len(), id, if kind == 0 { Finding::Reached { entry: ids[&id].clone(), at: at(i) } } else { Finding::Copy { at: at(i) } })
    };
    Ok(Some(out.chunks_exact(24).map(hit).collect()))
}

/// What `hits` say, and the handles of each thread that runs as alice.
pub(crate) fn findings(be: &GateBackend, hits: Vec<Hit>, alice: &Alice, canary: &Canary, end: Instant) -> Result<Vec<Finding>> {
    let ids = canary.ids();
    // Where a mount shows it only if no path of the target does: a mount point may have another name in every run.
    let named: BTreeSet<_> = hits.iter().filter(|h| h.0).map(|h| h.1).collect();
    let mut found: Vec<_> = hits.into_iter().filter(|h| h.0 || !named.contains(&h.1)).map(|h| h.2).collect();
    for (tid, tgid) in be.gate.members().into_iter().flat_map(|p| threads(p).into_iter().map(move |t| (t, p))) {
        let handles = || -> Result<Vec<OsString>> {
            if oracle::euid(tid)? != alice.uid {
                return Ok(vec![]);
            }
            let fds = fs::read_dir(format!("/proc/{tid}/fd"))?.filter_map(|e| Some(Path::new("fd").join(e.ok()?.file_name()).into()));
            Ok(["cwd", "root"].map(OsString::from).into_iter().chain(fds).collect())
        };
        let handles = match handles() {
            // A zombie its parent outside the tree has just reaped.
            Err(_) if !Path::new(&format!("/proc/{tid}")).exists() => continue,
            r => r?,
        };
        ensure!(Instant::now() < end, "probe still running at its deadline");
        for h in handles {
            // O_PATH and cached: a gated FUSE server can't answer.
            let at = Path::new(&format!("/proc/{tid}")).join(&h);
            let id = File::options().read(true).custom_flags(libc::O_PATH).open(at).ok().and_then(|f| cached_id(&f));
            if let Some(e) = id.and_then(|id| ids.get(&id)) {
                // Named after the process: which thread has it may differ from run to run.
                found.push(Finding::Reached { entry: e.clone(), at: Path::new(&format!("/proc/{tgid}")).join(&h) });
            }
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

//! Oracle read-half probe at the final hold: forked alice stat/token scan plus
//! optional custom `--oracle` execution and handle check under a single
//! deadline. The scan alone also looks into a mount namespace that has ended.

use super::mutate::wait;
use super::view::{cached_id, View, SELF_CHECK};
use super::{threads, GateBackend};
use crate::engine;
use crate::oracle::{self, Alice, Canary, Finding};
use anyhow::{anyhow, bail, ensure, Context, Result};
use std::collections::BTreeSet;
use std::ffi::{CString, OsString};
use std::fs::{self, File};
use std::io::{Error, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, UNIX_EPOCH};

/// Is it at a path of the target, not of a mount alone; the `(dev, ino)`; what it is.
pub(crate) type Hit = (bool, (u64, u64), Finding);

/// Canary `views` hits, plus custom `--oracle` findings (or why the custom oracle failed).
pub(crate) type Look = (Vec<Hit>, Result<Vec<Finding>>);

const ORACLE_OUT_LIMIT: usize = 64 << 10;
const ORACLE_ERR_LIMIT: usize = 4 << 10;

fn pipe(flags: i32) -> Result<[OwnedFd; 2]> {
    let mut fds = [0; 2];
    ensure!(unsafe { libc::pipe2(fds.as_mut_ptr(), flags) } == 0, "pipe: {}", Error::last_os_error());
    Ok(fds.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn nonblock(fd: RawFd) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    ensure!(flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0, "fcntl: {}", Error::last_os_error());
    Ok(())
}

/// One bounded non-blocking read: `(eof, overflow)`.
fn drain_once(rd: &mut File, buf: &mut Vec<u8>, cap: usize) -> std::io::Result<(bool, bool)> {
    let mut chunk = [0u8; 4096];
    loop {
        match rd.read(&mut chunk) {
            Ok(0) => return Ok((true, false)),
            Ok(n) => {
                let take = cap.saturating_sub(buf.len()).min(n);
                buf.extend_from_slice(&chunk[..take]);
                return Ok((false, take < n));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok((false, false)),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Drain remaining bytes once the child's process group has been killed.
/// Stops at EOF, `WouldBlock`, or once `cap` bytes are exceeded. Returns `overflow`.
fn drain_all(rd: &mut File, buf: &mut Vec<u8>, cap: usize) -> std::io::Result<bool> {
    let mut overflow = false;
    loop {
        let mut chunk = [0u8; 4096];
        match rd.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = cap.saturating_sub(buf.len()).min(n);
                buf.extend_from_slice(&chunk[..take]);
                if take < n {
                    overflow = true;
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(overflow)
}

/// Pre-gate snapshot of `/proc/<tid>/mountinfo` keyed by mount-namespace inode,
/// written to an inherited `memfd` so custom oracles never contend on the kernel
/// mount lock under a closed gate. Format per namespace: `NS <ino>\n<mountinfo>\nEND\n`.
fn snapshot_mountinfo(pids: &BTreeSet<u32>, root_pid: u32) -> Result<OwnedFd> {
    let fd = unsafe { libc::memfd_create(c"mountinfo".as_ptr(), libc::MFD_CLOEXEC) };
    ensure!(fd >= 0, "memfd_create: {}", Error::last_os_error());
    let mut f = unsafe { File::from_raw_fd(fd) };
    // Prefer non-chrooted threads so a mount namespace's table is not narrowed to a chroot subtree.
    let (mut unchrooted, mut chrooted) = (Vec::new(), Vec::new());
    for tid in std::iter::once(root_pid).chain(pids.iter().copied()).flat_map(threads) {
        if fs::read_link(format!("/proc/{tid}/root")).is_ok_and(|r| r == Path::new("/")) {
            unchrooted.push(tid);
        } else {
            chrooted.push(tid);
        }
    }
    let mut seen = BTreeSet::new();
    for tid in unchrooted.into_iter().chain(chrooted) {
        let Ok(ns) = fs::read_link(format!("/proc/{tid}/ns/mnt")) else { continue };
        if seen.contains(&ns) {
            continue;
        }
        let Ok(body) = fs::read(format!("/proc/{tid}/mountinfo")) else { continue };
        seen.insert(ns.clone());
        let ns_s = ns.to_string_lossy();
        let id = ns_s.strip_prefix("mnt:[").and_then(|s| s.strip_suffix(']')).unwrap_or(&ns_s);
        writeln!(f, "NS {id}")?;
        f.write_all(&body)?;
        if !body.ends_with(b"\n") {
            f.write_all(b"\n")?;
        }
        writeln!(f, "END")?;
    }
    f.rewind()?;
    Ok(OwnedFd::from(f))
}

fn parse_custom(out: &[u8]) -> Vec<Finding> {
    String::from_utf8_lossy(out)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| Finding::Custom { tag: l.to_string() })
        .collect()
}

/// Gate the tree if `be` says so, stat its `footprint` and `mounts` as alice in
/// each of `views` and scan regular files for `canary.token`, then optionally
/// exec `oracle` as root inside the same child. None: the self-check failed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn look(
    be: &GateBackend,
    views: &[View],
    footprint: &BTreeSet<PathBuf>,
    mounts: BTreeSet<PathBuf>,
    alice: &Alice,
    canary: &Canary,
    oracle: Option<(&Path, &str)>,
    end: Instant,
) -> Result<Option<Look>> {
    // `leak/` equals `leak` in the set but is no path to a file.
    let paths = footprint.iter().map(|p| CString::new(p.components().as_path().as_os_str().as_bytes()));
    let paths = paths.chain(mounts.into_iter().map(|p| CString::new(p.into_os_string().into_vec()))).collect::<Result<Vec<_>, _>>()?;
    let at = |i: usize| PathBuf::from(OsString::from_vec(paths[i].as_bytes().to_vec()));
    let (ids, gate) = (canary.ids(), &canary.before[Path::new("")]);
    let token = canary.token.as_bytes();
    let mut buf = vec![0u8; 1 << 20];
    let [hits_rd, hits_wr] = pipe(libc::O_CLOEXEC)?;
    let mut oracle_state = match oracle {
        Some((prog, phase)) => {
            let [out_rd, out_wr] = pipe(libc::O_CLOEXEC)?;
            let [err_rd, err_wr] = pipe(libc::O_CLOEXEC)?;
            let [status_rd, status_wr] = pipe(libc::O_CLOEXEC | libc::O_NONBLOCK)?;
            // Snapshot before gating (reading BPF maps and mountinfo allocates/locks, so stay before `fork`).
            let members = be.gate.members();
            let mountinfo = snapshot_mountinfo(&members, be.root_pid())?;
            let pids = members.into_iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
            let mut cmd = Command::new(prog);
            cmd.stdin(Stdio::null())
                .stdout(Stdio::from(out_wr))
                .stderr(Stdio::from(err_wr))
                .env("CRFUZZ_ROOT_PID", be.root_pid().to_string())
                .env("CRFUZZ_PIDS", pids)
                .env("CRFUZZ_ATTACKER", format!("{}:{}", alice.uid, alice.gid))
                .env("CRFUZZ_ATTACKER_UID", alice.uid.to_string())
                .env("CRFUZZ_ATTACKER_GID", alice.gid.to_string())
                .env("CRFUZZ_CANARY", &canary.dir)
                .env("CRFUZZ_MOUNTINFO", format!("/proc/self/fd/{}", mountinfo.as_raw_fd()))
                .env("CRFUZZ_PHASE", phase);
            Some((prog, cmd, out_rd, err_rd, status_rd, status_wr, mountinfo))
        }
        None => None,
    };
    // One child gates the tree, forks alice for each view, and then execs any
    // custom oracle: no fork of ours can wait for a lock that a gated task holds.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // Async-signal-safe until `cmd.exec()`. Records: [kind << 63 | path index, dev, ino]; kind 1: the token.
        unsafe {
            libc::setpgid(0, 0);
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
            libc::close(hits_rd.as_raw_fd());
            if let Some((_, _, ref out_rd, ref err_rd, ref status_rd, _, _)) = oracle_state {
                libc::close(out_rd.as_raw_fd());
                libc::close(err_rd.as_raw_fd());
                libc::close(status_rd.as_raw_fd());
            }
            if be.gated && be.gate.set_gate(true).is_err() {
                libc::_exit(1);
            }
            let hits_w = hits_wr.as_raw_fd();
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
                let w = hits_w as u32;
                if (w > 0 && libc::syscall(libc::SYS_close_range, 0u32, w - 1, 0u32) != 0)
                    || libc::syscall(libc::SYS_close_range, w + 1, u32::MAX, 0u32) != 0
                {
                    libc::_exit(1);
                }
                let rec = |kind: u64, i: usize, dev: u64, ino: u64| {
                    let r = [kind << 63 | i as u64, dev, ino];
                    libc::write(hits_w, r.as_ptr().cast(), 24);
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
            libc::close(hits_w);
            if let Some((_, ref mut cmd, _, _, _, ref status_wr, ref mountinfo)) = oracle_state {
                // Keep mountinfo CLOEXEC in the parent (other --jobs workers spawn there),
                // and clear CLOEXEC only in this child right before exec.
                libc::fcntl(mountinfo.as_raw_fd(), libc::F_SETFD, 0);
                // Signals views succeeded; 4 more bytes follow if `exec` fails.
                let sw = status_wr.as_raw_fd();
                let _ = libc::write(sw, b"OK".as_ptr().cast(), 2);
                let e = cmd.exec().raw_os_error().unwrap_or(libc::EINVAL);
                let _ = libc::write(sw, e.to_ne_bytes().as_ptr().cast(), 4);
                libc::_exit(127);
            }
            libc::_exit(0);
        }
    }
    ensure!(pid > 0, "fork: {}", Error::last_os_error());
    unsafe { libc::setpgid(pid, pid) };
    drop(hits_wr);
    let oracle_parent = oracle_state.map(|(prog, cmd, out_rd, err_rd, status_rd, status_wr, mountinfo)| {
        drop(cmd);
        drop(status_wr);
        drop(mountinfo);
        (prog, out_rd, err_rd, status_rd)
    });
    let mut rd = File::from(hits_rd);
    let mut out = Vec::new();
    // Its process group ends with it. A child stuck on a gated task's lock exits only once ungated.
    let reap = || {
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
            libc::kill(pid, libc::SIGKILL);
        }
        be.watch.later(move || unsafe {
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        });
    };
    loop {
        if let Err(e) = wait(rd.as_raw_fd(), end) {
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
    let hit = |r: &[u8; 24]| {
        let w = |k: usize| u64::from_ne_bytes(r[k * 8..k * 8 + 8].try_into().unwrap());
        let (kind, i) = (w(0) >> 63, (w(0) & !(1 << 63)) as usize);
        let id = (w(1), w(2));
        (i < footprint.len(), id, if kind == 0 { Finding::Reached { entry: ids[&id].clone(), at: at(i) } } else { Finding::Copy { at: at(i) } })
    };
    let hits: Vec<Hit> = out.as_chunks::<24>().0.iter().map(hit).collect();

    let Some((prog, out_rd, err_rd, status_rd)) = oracle_parent else {
        let mut status = 0;
        ensure!(unsafe { libc::waitpid(pid, &mut status, 0) } == pid, "waitpid: {}", Error::last_os_error());
        return match libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status)) {
            Some(0) => Ok(Some((hits, Ok(vec![])))),
            Some(2) => Ok(None),
            _ => bail!("probe could not enter the view (status {status:#x})"),
        };
    };

    let pidfd = match unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } {
        fd @ 0.. => unsafe { OwnedFd::from_raw_fd(fd as RawFd) },
        _ => {
            let e = Error::last_os_error();
            reap();
            return Err(e).context("pidfd_open");
        }
    };
    if let Err(e) = nonblock(out_rd.as_raw_fd()).and_then(|()| nonblock(err_rd.as_raw_fd())) {
        reap();
        return Err(e);
    }
    let (mut out_file, mut err_file) = (File::from(out_rd), File::from(err_rd));
    let (mut oracle_out, mut oracle_err) = (Vec::new(), Vec::new());
    let (mut out_eof, mut err_eof, mut out_overflow) = (false, false, false);
    // Always reserve 1 s for the handle scan in `findings()` so a hanging oracle never hides handle leaks.
    let oracle_end = end.checked_sub(Duration::from_secs(1)).unwrap_or(end);
    let waited: Result<()> = loop {
        if engine::stopped() {
            reap();
            bail!("oracle {}: interrupted", prog.display());
        }
        let left = oracle_end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break Err(anyhow!("still running at its deadline; killed"));
        }
        let ms = left.as_millis().min(100) as i32;
        let mut pfds = [
            libc::pollfd { fd: if out_eof { -1 } else { out_file.as_raw_fd() }, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: if err_eof { -1 } else { err_file.as_raw_fd() }, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        let n = unsafe { libc::poll(pfds.as_mut_ptr(), 3, ms) };
        if n < 0 {
            let e = Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break Err(e.into());
        }
        if !out_eof && pfds[0].revents != 0 {
            match drain_once(&mut out_file, &mut oracle_out, ORACLE_OUT_LIMIT) {
                Ok((eof, ovf)) => {
                    out_eof = eof;
                    out_overflow |= ovf;
                }
                Err(e) => break Err(e).context("oracle stdout"),
            }
        }
        if !err_eof && pfds[1].revents != 0 {
            match drain_once(&mut err_file, &mut oracle_err, ORACLE_ERR_LIMIT) {
                Ok((eof, _)) => err_eof = eof,
                Err(e) => break Err(e).context("oracle stderr"),
            }
        }
        if pfds[2].revents != 0 {
            // Kill leftover children in the oracle's process group before draining so a background writer cannot hold the tree gated.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
            if !out_eof {
                match drain_all(&mut out_file, &mut oracle_out, ORACLE_OUT_LIMIT) {
                    Ok(ovf) => out_overflow |= ovf,
                    Err(e) => break Err(e).context("oracle stdout"),
                }
            }
            if !err_eof {
                let _ = drain_all(&mut err_file, &mut oracle_err, ORACLE_ERR_LIMIT);
            }
            break Ok(());
        }
    };
    if let Err(e) = waited {
        reap();
        return Ok(Some((hits, Err(e.context(format!("oracle {}", prog.display()))))));
    }
    // Ensure the process group is gone before reaping its leader.
    unsafe { libc::kill(-pid, libc::SIGKILL) };
    let mut status = 0;
    ensure!(unsafe { libc::waitpid(pid, &mut status, 0) } == pid, "waitpid: {}", Error::last_os_error());
    let mut sbuf = [0u8; 6];
    let sn = match File::from(status_rd).read(&mut sbuf) {
        Ok(n) => n,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => 0,
        Err(e) => return Err(e).context("oracle status pipe"),
    };
    if sn < 2 || &sbuf[..2] != b"OK" {
        return match libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status)) {
            Some(2) => Ok(None),
            _ => bail!("probe could not enter the view (status {status:#x})"),
        };
    }
    if sn == 6 {
        let code = i32::from_ne_bytes(sbuf[2..6].try_into().unwrap());
        return Ok(Some((hits, Err(Error::from_raw_os_error(code)).with_context(|| format!("spawn oracle {}", prog.display())))));
    }
    let st = ExitStatus::from_raw(status);
    let custom = if st.success() {
        if out_overflow {
            Err(anyhow!("oracle {} stdout exceeded {} bytes", prog.display(), ORACLE_OUT_LIMIT))
        } else {
            Ok(parse_custom(&oracle_out))
        }
    } else {
        let msg = String::from_utf8_lossy(&oracle_err);
        let msg = msg.trim().replace(['\r', '\n'], " ");
        if msg.is_empty() {
            Err(anyhow!("oracle {} failed: {st}", prog.display()))
        } else {
            Err(anyhow!("oracle {} failed: {st}: {msg}", prog.display()))
        }
    };
    Ok(Some((hits, custom)))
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
        if Instant::now() >= end {
            if !found.is_empty() {
                break;
            }
            bail!("probe still running at its deadline");
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_output_lines_trimmed_and_filtered() {
        let got = parse_custom(b"\n  tag-one  \r\n   \n\ttag two\t\n");
        assert_eq!(got, [Finding::Custom { tag: "tag-one".into() }, Finding::Custom { tag: "tag two".into() }]);
        assert!(parse_custom(b"  \n\t\r\n").is_empty());
    }
}

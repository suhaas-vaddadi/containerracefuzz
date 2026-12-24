//! Held-task namespace/credential `View`, canary self-check and `read_before`.

use crate::oracle::{Alice, Canary};
use anyhow::{bail, ensure, Context, Result};
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::Error;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::mpsc;
use std::time::SystemTime;

// No other step of `View::enter` returns this errno: it means the self-check failed.
pub(crate) const SELF_CHECK: i32 = libc::ENOTRECOVERABLE;

pub enum As<'a> {
    /// The held task's own ids (unjudged).
    Held,
    /// Alice's, mapped into the task's user namespace, with NO_NEW_PRIVS.
    Alice(&'a Alice),
    /// Alice from outside the task's user namespace, which may not map her:
    /// what she may read does not depend on it.
    Probe(&'a Alice),
}

/// The held task's view and the ids to take in it; `enter` applies them after fork.
pub(crate) struct View {
    user: Option<File>,
    mnt: Option<File>,
    root: File,
    cwd: File,
    uid: Vec<u32>,
    gid: Vec<u32>,
    groups: Vec<u32>,
    caps: Option<u64>,
    /// The self-check: canary path, absent for root too, is the gate itself there, gate `(dev, ino)`.
    gate: Option<(CString, bool, bool, (u64, u64))>,
    /// The canary's `(dev, ino)`s.
    ids: Vec<(u64, u64)>,
    /// The probe reads no file changed later.
    pub(crate) until: Option<SystemTime>,
}

impl View {
    /// Capture `tid`'s namespaces, root, cwd and credentials. None: the task's
    /// root is inside the canary, so alice has no view to start from.
    pub(crate) fn open(
        tid: u32,
        dirfd: Option<i32>,
        path: Option<&Path>,
        canary: Option<&Canary>,
        who: As,
        still_held: impl FnOnce() -> bool,
    ) -> Result<Option<Self>> {
        // None: already ours (this thread's: `--private` gives each worker its own).
        let ns = |n: &str| -> Result<Option<File>> {
            let theirs = format!("/proc/{tid}/ns/{n}");
            Ok((fs::metadata(&theirs)?.ino() != fs::metadata(format!("/proc/thread-self/ns/{n}"))?.ino()).then(|| File::open(theirs)).transpose()?)
        };
        let user = if matches!(who, As::Probe(_)) { None } else { ns("user")? };
        let mnt = ns("mnt")?;
        // O_PATH: no FS open callback (a FUSE server may be gated).
        let dir = |p: String| File::options().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY).open(p);
        let root = dir(format!("/proc/{tid}/root"))?;
        let cwd = dir(match dirfd {
            Some(fd) if path.is_some_and(Path::is_relative) => format!("/proc/{tid}/fd/{fd}"),
            _ => format!("/proc/{tid}/cwd"),
        })?;
        let (mut uid, mut gid, mut groups, caps) = match who {
            As::Held => {
                let status = fs::read_to_string(format!("/proc/{tid}/status"))?;
                let ids = |key: &str| -> Result<Vec<u32>> {
                    let line = status.lines().find_map(|l| l.strip_prefix(key)).with_context(|| format!("no {key}"))?;
                    Ok(line.split_whitespace().map(str::parse).collect::<Result<_, _>>()?)
                };
                (ids("Uid:")?, ids("Gid:")?, ids("Groups:")?, None)
            }
            As::Alice(a) | As::Probe(a) => (vec![a.uid; 3], vec![a.gid; 3], a.groups.clone(), Some(a.cap_eff)),
        };
        if user.is_some() {
            // Map host ids into the task's user namespace.
            let map = |file: &str, v: &mut [u32]| -> Result<()> {
                let m = fs::read_to_string(format!("/proc/{tid}/{file}"))?;
                for id in v {
                    *id = m
                        .lines()
                        .find_map(|l| match l.split_whitespace().filter_map(|x| x.parse().ok()).collect::<Vec<u32>>()[..] {
                            [inside, outside, n] if (outside..outside.saturating_add(n)).contains(id) => Some(inside + (*id - outside)),
                            _ => None,
                        })
                        .with_context(|| format!("id {id} unmapped in {file}"))?;
                }
                Ok(())
            };
            map("uid_map", &mut uid)?;
            map("gid_map", &mut gid)?;
            map("gid_map", &mut groups)?;
        }
        // Alice's not finding the canary passes only if root can't find it in this view either.
        let gate = match canary {
            Some(c) => {
                let gate = CString::new(c.dir.as_os_str().as_bytes())?;
                let id = c.before[Path::new("")].id;
                let at = open_at(&root, &gate, 0, libc::RESOLVE_IN_ROOT);
                let gone = at.is_err();
                Some((gate, gone, at.is_ok_and(|f| cached_id(&f) == Some(id)), id))
            }
            None => None,
        };
        // A valid id proves the /proc reads were the held task's.
        if !still_held() {
            bail!("held task gone");
        }
        let view = View { user, mnt, root, cwd, uid, gid, groups, caps, gate, ids: canary.map(ids).unwrap_or_default(), until: None };
        Ok((canary.is_none() || !unsafe { view.inside(&view.root) }).then_some(view))
    }

    pub(crate) fn canary_visible(&self) -> bool {
        matches!(self.gate, Some((_, _, true, _)))
    }

    /// `path`'s directory, `path` and what it leads to, or why there is none. `resolve`: of
    /// `openat2`; with `RESOLVE_CACHED` it never waits, but may not know.
    pub(crate) fn leads(&self, path: &Path, resolve: u64) -> [Result<Id, Option<i32>>; 3] {
        // What is outside `cwd` depends on the task's root, and a magic link on who follows it.
        let (dir, scope) = if path.is_absolute() { (&self.root, libc::RESOLVE_IN_ROOT) } else { (&self.cwd, libc::RESOLVE_BENEATH) };
        let id = |p: &Path, flags| {
            let p = CString::new(Path::new(".").join(p).into_os_string().into_vec()).map_err(|_| None)?;
            let f = open_at(dir, &p, flags, resolve | scope | libc::RESOLVE_NO_MAGICLINKS).map_err(|e| e.raw_os_error())?;
            cached(&f).ok_or(None)
        };
        // A try that failed can touch the directory too.
        let parent = id(path.parent().unwrap_or(path), 0).map(|i| Id { ctime: (0, 0), ..i });
        [parent, id(path, libc::O_NOFOLLOW), id(path, 0)]
    }

    /// Between fork and exec: raw syscalls only, no allocation. The self-check is last.
    pub(crate) unsafe fn enter(&self) -> std::io::Result<()> {
        let ok = |r: i32| if r < 0 { Err(Error::last_os_error()) } else { Ok(()) };
        // CLOEXEC, not close: std's spawn reports exec errors over an fd.
        ok(libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) as i32)?;
        if let Some(f) = &self.mnt {
            ok(libc::setns(f.as_raw_fd(), libc::CLONE_NEWNS))?;
        }
        ok(libc::fchdir(self.root.as_raw_fd()))?;
        ok(libc::chroot(b".\0".as_ptr().cast()))?;
        // A cwd inside the canary is the task's way in, not alice's: stay at the root.
        // ponytail: alice may start in a cwd she couldn't reach by path.
        if !self.inside(&self.cwd) {
            ok(libc::fchdir(self.cwd.as_raw_fd()))?;
        }
        // Before setns: a user namespace may deny setgroups.
        ok(libc::setgroups(0, std::ptr::null()))?;
        // After the mount namespace, which may belong to an outer user namespace.
        if let Some(f) = &self.user {
            ok(libc::setns(f.as_raw_fd(), libc::CLONE_NEWUSER))?;
        }
        if !self.groups.is_empty() {
            ok(libc::setgroups(self.groups.len(), self.groups.as_ptr()))?;
        }
        ok(libc::setresgid(self.gid[0], self.gid[1], self.gid[2]))?;
        if let Some(c) = self.caps {
            ok(libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0))?;
            ok(libc::setresuid(self.uid[0], self.uid[1], self.uid[2]))?;
            let hdr = CapHeader { version: CAP_V3, pid: 0 };
            let half = |v: u32| CapData { effective: v, permitted: v, inheritable: 0 };
            let data = [half(c as u32), half((c >> 32) as u32)];
            ok(libc::syscall(libc::SYS_capset, &hdr, data.as_ptr()) as i32)?;
            ok(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        } else {
            ok(libc::setresuid(self.uid[0], self.uid[1], self.uid[2]))?;
        }
        // Die with the crfuzz thread that forked us. Here, as a change of credentials clears it.
        ok(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))?;
        let Some((gate, gone, _, id)) = &self.gate else { return Ok(()) };
        // The self-check: with the final credentials the gate must stop us.
        let fd = libc::open(gate.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC);
        if fd >= 0 {
            // Something else at the gate's path is the probe's to judge.
            let mut st: libc::stat = std::mem::zeroed();
            let gate = libc::fstat(fd, &mut st) != 0 || (st.st_dev, st.st_ino) == *id;
            libc::close(fd);
            return if gate { Err(Error::from_raw_os_error(SELF_CHECK)) } else { Ok(()) };
        }
        match Error::last_os_error().raw_os_error() {
            Some(libc::EACCES) => Ok(()),
            _ if *gone => Ok(()),
            _ => Err(Error::from_raw_os_error(SELF_CHECK)),
        }
    }

    /// Async-signal-safe; fails closed.
    unsafe fn inside(&self, f: &File) -> bool {
        let mut st: libc::stat = std::mem::zeroed();
        libc::fstat(f.as_raw_fd(), &mut st) != 0 || self.ids.contains(&(st.st_dev, st.st_ino))
    }
}

/// `f` of the tid of a thread of ours at the root of the mount namespace `ns`,
/// which may have no other task.
pub(crate) fn within<T>(ns: &File, f: impl FnOnce(u32) -> Result<T>) -> Result<T> {
    let ((tell, told), (stay, leave)) = (mpsc::channel(), mpsc::channel::<()>());
    std::thread::scope(|s| {
        s.spawn(move || {
            // A thread that shares its cwd and root can't change namespace.
            let entered = unsafe { libc::unshare(libc::CLONE_FS) == 0 && libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNS) == 0 };
            let _ = tell.send(entered.then(|| unsafe { libc::gettid() } as u32).ok_or_else(Error::last_os_error));
            let _ = leave.recv();
        });
        let _stay = stay;
        f(told.recv()?.context("enter a mount namespace of the target")?)
    })
}

/// `path` opened O_PATH as root, from `dir`.
fn open_at(dir: &File, path: &CStr, flags: i32, resolve: u64) -> std::io::Result<File> {
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC | flags) as u64;
    how.resolve = resolve;
    let fd = unsafe { libc::syscall(libc::SYS_openat2, dir.as_raw_fd(), path.as_ptr(), &how, std::mem::size_of::<libc::open_how>()) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

/// `ctime`: an inode number may be used again at once.
#[derive(PartialEq)]
pub(crate) struct Id {
    id: (u64, u64),
    ctime: (i64, u32),
}

/// `f`'s `(dev, ino)` without an FS callback.
pub(crate) fn cached_id(f: &File) -> Option<(u64, u64)> {
    cached(f).map(|i| i.id)
}

fn cached(f: &File) -> Option<Id> {
    let mut st: libc::statx = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::statx(f.as_raw_fd(), c"".as_ptr(), libc::AT_EMPTY_PATH | libc::AT_STATX_DONT_SYNC, libc::STATX_INO | libc::STATX_CTIME, &mut st) };
    (r == 0).then(|| Id { id: (libc::makedev(st.stx_dev_major, st.stx_dev_minor), st.stx_ino), ctime: (st.stx_ctime.tv_sec, st.stx_ctime.tv_nsec) })
}

fn ids(canary: &Canary) -> Vec<(u64, u64)> {
    canary.before.values().map(|e| e.id).collect()
}

/// Before the SUT: the gate must keep alice from listing it (the self-check)
/// and from searching it, which every path to a canary entry has to do.
/// False: she is not stopped.
pub fn read_before(canary: &Canary, alice: &Alice) -> Result<bool> {
    let dir = |p: &str| File::options().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY).open(p);
    let gate = CString::new(canary.dir.as_os_str().as_bytes())?;
    let path = gate.as_ptr();
    let view = View {
        user: None,
        mnt: None,
        root: dir("/")?,
        cwd: dir(".")?,
        uid: vec![alice.uid; 3],
        gid: vec![alice.gid; 3],
        groups: alice.groups.clone(),
        caps: Some(alice.cap_eff),
        gate: Some((gate, false, false, canary.before[Path::new("")].id)),
        ids: ids(canary),
        until: None,
    };
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            if let Err(e) = view.enter() {
                libc::_exit(if e.raw_os_error() == Some(SELF_CHECK) { 2 } else { 1 });
            }
            let stopped = libc::chdir(path) != 0 && Error::last_os_error().raw_os_error() == Some(libc::EACCES);
            libc::_exit(if stopped { 0 } else { 2 });
        }
    }
    ensure!(pid > 0, "fork: {}", Error::last_os_error());
    let mut status = 0;
    // ponytail: no deadline; add one if /var/lib can be NFS.
    ensure!(unsafe { libc::waitpid(pid, &mut status, 0) } == pid, "waitpid: {}", Error::last_os_error());
    match libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status)) {
        Some(0) => Ok(true),
        Some(2) => Ok(false),
        _ => bail!("read before: could not become alice (status {status:#x})"),
    }
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const CAP_V3: u32 = 0x2008_0522;

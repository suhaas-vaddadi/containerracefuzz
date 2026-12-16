//! GateBackend: park SUT threads at watched syscalls (seccomp user-notify),
//! let out-of-scope ones go, and stop the whole tree while the mutator runs.

use crate::gate::GateMap;
use crate::name::{self, Maps};
use crate::oracle::{self, Alice, Canary, Finding};
use crate::pos::{Key, Keys};
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString, OsString};
use std::fs::{self, File};
use std::io::{Error, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const SCHED_EXT: i32 = 7;

#[cfg(not(target_arch = "aarch64"))]
compile_error!("scx_crfuzz holds only the *at path syscalls, which is all of them on aarch64 alone: add the legacy ones to WATCHED and path_args before building for another architecture");

const AUDIT_ARCH: u32 = 0xC000_00B7;

/// The path syscalls `observe` decodes, and `exit_group` (the probe's hold).
// ponytail: not held: execve(at), mount, open_tree, move_mount, fchmodat2,
// utimensat, truncate, xattrs. Add them here and to `path_args` when a target races there.
pub const WATCHED: &[i64] = &[
    libc::SYS_openat,
    libc::SYS_openat2,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_readlinkat,
    libc::SYS_fchmodat,
    libc::SYS_fchownat,
    libc::SYS_unlinkat,
    libc::SYS_mkdirat,
    libc::SYS_mknodat,
    libc::SYS_renameat2,
    libc::SYS_linkat,
    libc::SYS_symlinkat,
    libc::SYS_chdir,
    libc::SYS_exit_group,
];

/// One syscall held by seccomp-notify.
#[derive(Debug, Clone)]
pub struct Event {
    pub id: u64,
    pub tid: u32,
    pub tgid: u32,
    /// `GateMap::name` of its process; `?<tgid>` if it has none.
    pub process: String,
    /// `name::callsite`, and the frames that went into it.
    pub callsite: u64,
    pub frames: u32,
    pub nr: i64,
    pub path: Option<PathBuf>,
    /// The dirfd a relative `path` resolves from; None: the cwd.
    pub dirfd: Option<i32>,
    pub keys: Keys,
    pub args: [u64; 6],
}

#[derive(Debug)]
pub enum Poll {
    Events(Vec<Event>),
    Idle,
    Closed,
}

pub struct GateBackend {
    gate: GateMap,
    child: Child,
    notify: OwnedFd,
    /// `--scope` directories as walk keys; empty: everything is in scope.
    scope: Vec<Key>,
    /// Only the events whose walk alice could rebind are held; None: all.
    alice: Option<Alice>,
    gated: bool,
    /// Every path the tree issued: what the probe stats.
    footprint: BTreeSet<PathBuf>,
}

impl GateBackend {
    /// Spawn `cmd` as the root of a new run in the gate scheduler, enrolled in
    /// SCHED_EXT, its `WATCHED` syscalls trapping to us. With `alice`, holds
    /// only walks she could rebind; `--scope` narrows further. Fails without the gate.
    pub fn spawn(mut cmd: Command, scope: &[PathBuf], alice: Option<&Alice>) -> Result<Self> {
        let gate = GateMap::open()?;
        // By inode: matches however the SUT spells the path, and under `--private` it is this worker's copy.
        let scope = scope
            .iter()
            .map(|d| fs::metadata(d).map(|m| Key::Ino(m.dev(), m.ino())).with_context(|| format!("--scope {}", d.display())))
            .collect::<Result<Vec<_>>>()?;
        let filter = notify_filter(WATCHED);
        let join = gate.joiner();

        let mut socks = [0; 2];
        let flags = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
        if unsafe { libc::socketpair(libc::AF_UNIX, flags, 0, socks.as_mut_ptr()) } < 0 {
            return Err(Error::last_os_error().into());
        }
        let (ours, theirs) = unsafe { (OwnedFd::from_raw_fd(socks[0]), OwnedFd::from_raw_fd(socks[1])) };
        let sock_fd = theirs.as_raw_fd();

        // Between fork and exec: raw syscalls only, no allocation.
        unsafe {
            cmd.pre_exec(move || {
                // Join the run before SCHED_EXT so every transition is counted.
                // No NO_NEW_PRIVS: root doesn't need it, and it would change how the SUT execs.
                join()?;
                let param = libc::sched_param { sched_priority: 0 };
                if libc::sched_setscheduler(0, SCHED_EXT, &param) != 0 {
                    return Err(Error::last_os_error());
                }
                let prog = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr() as *mut _ };
                // WAIT_KILLABLE_RECV: a signal can't restart a received notification under a fresh id.
                let fd = libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_SET_MODE_FILTER,
                    libc::SECCOMP_FILTER_FLAG_NEW_LISTENER | libc::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
                    &prog,
                );
                if fd < 0 {
                    return Err(Error::last_os_error());
                }
                send_fd(sock_fd, fd as RawFd)?;
                libc::close(fd as RawFd);
                Ok(())
            });
        }
        let child = cmd.spawn();
        drop(theirs);
        let child = child.context("spawn SUT")?;
        let notify = recv_fd(ours.as_raw_fd()).context("receive seccomp listener")?;
        Ok(Self { gate, child, notify, scope, alice: alice.cloned(), gated: false, footprint: BTreeSet::new() })
    }

    pub fn child(&mut self) -> &mut Child {
        &mut self.child
    }

    pub fn gated(&self) -> bool {
        self.gated
    }

    pub fn quiet(&self) -> Result<bool> {
        self.gate.quiet()
    }

    /// Wait up to `timeout` for held syscalls.
    pub fn poll(&mut self, timeout: Duration) -> Result<Poll> {
        let mut events = Vec::new();
        let mut wait = timeout.as_millis() as i32;
        loop {
            let mut pfd = libc::pollfd { fd: self.notify.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            if unsafe { libc::poll(&mut pfd, 1, wait) } < 0 {
                let e = Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(e.into());
            }
            if pfd.revents & libc::POLLIN != 0 {
                match self.recv() {
                    Ok(ev) => events.extend(ev),
                    // Return what was received, or those threads stay parked; the error recurs next call.
                    Err(_) if !events.is_empty() => break,
                    Err(e) => return Err(e),
                }
                wait = 0;
                continue;
            }
            if pfd.revents & libc::POLLHUP != 0 && events.is_empty() {
                return Ok(Poll::Closed);
            }
            break;
        }
        Ok(if events.is_empty() { Poll::Idle } else { Poll::Events(events) })
    }

    /// The next trapped syscall. None: its task is gone, or it is out of scope
    /// (not rebindable by alice, or outside `--scope`) and was let go. The
    /// root's `exit_group` is always held.
    fn recv(&mut self) -> Result<Option<Event>> {
        let req = match notif_recv(self.notify.as_raw_fd()) {
            Ok(req) => req,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::EINTR)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        // No `?` until the syscall is let go, or its thread stays parked.
        let (tid, nr, args) = (req.pid, req.data.nr as i64, req.data.args);
        // No registers: it trapped outside SCHED_EXT; `quiet` will fail the run.
        let Some((regs, tgid)) = self.gate.sys_regs(tid) else { return self.resume(req.id).map(|()| None) };
        let (path, keys, rebindable) = observe(tid, nr, &args, self.alice.as_ref());
        let dirfd = path_args(nr).first().and_then(|a| a.0).map(|d| args[d] as i32).filter(|&fd| fd != libc::AT_FDCWD);
        if let Some(p) = &path {
            // Absolute, as the probe will stat it.
            let base = dirfd.map_or(format!("/proc/{tid}/cwd"), |fd| format!("/proc/{tid}/fd/{fd}"));
            self.footprint.extend(if p.is_absolute() { Some(p.clone()) } else { fs::read_link(base).ok().map(|d| d.join(p)) });
        }
        let final_hold = nr == libc::SYS_exit_group && tgid == self.child.id();
        let in_scope = (self.alice.is_none() || rebindable) && (self.scope.is_empty() || self.scope.iter().any(|k| keys.reads.contains(k)));
        if !final_hold && !in_scope {
            return self.resume(req.id).map(|()| None);
        }
        let maps = Maps::parse(&fs::read_to_string(format!("/proc/{tid}/maps")).unwrap_or_default());
        let (callsite, frames) = name::callsite(&unwind(tid, regs, &maps), &maps);
        let process = self.gate.name(tgid).unwrap_or_else(|| format!("?{tgid}"));
        // A valid id proves the /proc reads were the notifying task's.
        if !self.id_valid(req.id) {
            return Ok(None);
        }
        Ok(Some(Event { id: req.id, tid, tgid, process, callsite, frames, nr, path, dirfd, keys, args }))
    }

    /// Re-walk a held event's keys after a mutation.
    pub fn rekey(&self, ev: &mut Event) {
        let keys = observe(ev.tid, ev.nr, &ev.args, None).1;
        if self.id_valid(ev.id) {
            ev.keys = keys;
        }
    }

    fn id_valid(&self, id: u64) -> bool {
        unsafe { libc::ioctl(self.notify.as_raw_fd(), libc::SECCOMP_IOCTL_NOTIF_ID_VALID as _, &id) == 0 }
    }

    /// Let a held syscall run as issued.
    pub fn release(&mut self, ev: &Event) -> Result<()> {
        self.resume(ev.id)
    }

    fn resume(&self, id: u64) -> Result<()> {
        match notif_continue(self.notify.as_raw_fd(), id) {
            Err(e) if e.raw_os_error() != Some(libc::ENOENT) => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Stop every task of the SUT tree, including what it forks from here on.
    // ponytail: an on-CPU task runs until the preempting IPI lands (after the
    // userspace round trip and view lookups); an in-kernel gate would close both.
    pub fn gate_tree(&mut self) -> Result<()> {
        self.gated = true;
        self.gate.set_gate(true)
    }

    pub fn ungate_tree(&mut self) -> Result<()> {
        self.gate.set_gate(false)?;
        self.gated = false;
        Ok(())
    }

    /// Threads of the tree, `held` aside, asleep on a timer: they wake on their own.
    pub fn sleepers(&self, held: &[Event]) -> u32 {
        let tasks = |tgid: u32| fs::read_dir(format!("/proc/{tgid}/task")).into_iter().flatten().flatten();
        let tids = self.gate.members().into_iter().flat_map(tasks).filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok());
        tids.filter(|t| !held.iter().any(|e| e.tid == *t) && fs::read_to_string(format!("/proc/{t}/syscall")).is_ok_and(|s| timed(&s))).count() as u32
    }
}

/// `/proc/<tid>/syscall` is a sleep with a timeout (nanosleep, ppoll, epoll, futex).
fn timed(syscall: &str) -> bool {
    let mut f = syscall.split_whitespace();
    let Some(nr) = f.next().and_then(|n| n.parse::<i64>().ok()) else { return false };
    let a: Vec<u64> = f.take(6).filter_map(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).ok()).collect();
    let arg = |i: usize| a.get(i).copied().unwrap_or(0);
    match nr {
        libc::SYS_nanosleep | libc::SYS_clock_nanosleep => true,
        libc::SYS_ppoll => arg(2) != 0,
        // A timeout in ms; -1 waits forever.
        libc::SYS_epoll_pwait => arg(3) as i32 >= 0,
        libc::SYS_epoll_pwait2 => arg(3) != 0,
        // FUTEX_WAIT (0) or FUTEX_WAIT_BITSET (9), under the PRIVATE and
        // CLOCK_REALTIME flags.
        libc::SYS_futex => matches!(arg(1) & 0x7f, 0 | 9) && arg(3) != 0,
        _ => false,
    }
}

impl Drop for GateBackend {
    fn drop(&mut self) {
        let _ = self.gate.set_gate(false);
        let _ = self.child.kill();
        let _ = self.child.wait();
        if !self.gate.kill() {
            eprintln!("run {}: tasks of the SUT tree are still alive", self.gate.run);
        }
    }
}

/// `<prefix><pid>-<n>` whose pid is gone: left by a crfuzz that died.
fn stale(name: &str, prefix: &str) -> bool {
    let pid = name.strip_prefix(prefix).and_then(|r| r.split_once('-')?.0.parse::<u32>().ok());
    pid.is_some_and(|p| !Path::new(&format!("/proc/{p}")).exists())
}

/// At startup: end dead crfuzz processes' runs and private copies; count,
/// never remove, their canaries.
pub fn sweep() {
    let names = |dir: &str| fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok());
    if let Ok(left @ 1..) = crate::gate::sweep() {
        eprintln!("{left} stale runs still have tasks alive");
    }
    let work = format!("{}/work", oracle::ROOT);
    for n in names(&work).filter(|n| n.parse::<u32>().is_ok_and(|p| !Path::new(&format!("/proc/{p}")).exists())) {
        let _ = fs::remove_dir_all(Path::new(&work).join(n));
    }
    let canaries = names(oracle::ROOT).filter(|n| stale(n, "canary-")).count();
    if canaries > 0 {
        eprintln!("{canaries} canaries from earlier runs in {}", oracle::ROOT);
    }
}

// No other step of `View::enter` returns this errno: it means the self-check failed.
const SELF_CHECK: i32 = libc::ENOTRECOVERABLE;

pub enum As<'a> {
    /// The held task's own ids (unjudged).
    Held,
    /// Alice's, mapped into the task's user namespace, with NO_NEW_PRIVS.
    Alice(&'a Alice),
}

/// The held task's view and the ids to take in it; `enter` applies them after fork.
struct View {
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
}

impl GateBackend {
    /// None: the task's root is inside the canary, so alice has no view to start from.
    fn view(&self, ev: &Event, canary: Option<&Canary>, who: As) -> Result<Option<View>> {
        let tid = ev.tid;
        // None: already ours.
        let ns = |n: &str| -> Result<Option<File>> {
            let theirs = format!("/proc/{tid}/ns/{n}");
            Ok((fs::metadata(&theirs)?.ino() != fs::metadata(format!("/proc/self/ns/{n}"))?.ino()).then(|| File::open(theirs)).transpose()?)
        };
        let (user, mnt) = (ns("user")?, ns("mnt")?);
        // O_PATH: no FS open callback (a FUSE server may be gated).
        let dir = |p: String| File::options().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY).open(p);
        let root = dir(format!("/proc/{tid}/root"))?;
        let cwd = dir(match ev.dirfd {
            Some(fd) if ev.path.as_ref().is_some_and(|p| p.is_relative()) => format!("/proc/{tid}/fd/{fd}"),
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
            As::Alice(a) => (vec![a.uid; 3], vec![a.gid; 3], a.groups.clone(), Some(a.cap_eff)),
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
        // Alice's ENOENT passes only if root can't find the canary in this view either.
        let gate = match canary {
            Some(c) => {
                let gate = CString::new(c.dir.as_os_str().as_bytes())?;
                let id = c.before[Path::new("")].id;
                let at = open_in(&root, &gate, 0);
                let gone = matches!(&at, Err(e) if e.raw_os_error() == Some(libc::ENOENT));
                Some((gate, gone, at.is_ok_and(|f| cached_id(&f) == Some(id)), id))
            }
            None => None,
        };
        // A valid id proves the /proc reads were the held task's.
        if !self.id_valid(ev.id) {
            bail!("held task gone");
        }
        let view = View { user, mnt, root, cwd, uid, gid, groups, caps, gate, ids: canary.map(|c| c.ids().into_keys().collect()).unwrap_or_default() };
        Ok((canary.is_none() || !unsafe { view.inside(&view.root) }).then_some(view))
    }

    /// Run the mutator `prog` at `ev` in the held task's view: judged, as alice
    /// and self-checked (None: the self-check failed); unjudged, as the task.
    /// Killed after `timeout`. Mutators must derive choices from CRFUZZ_SEED,
    /// never CRFUZZ_CANARY's name. Leaves the tree gated until the caller
    /// ungates it after answering `ev`.
    // ponytail: `prog` must exist inside the task's root; kill() reaches only `prog`.
    pub fn mutate(&mut self, ev: &Event, prog: &Path, judge: Option<(&Alice, &Canary)>, seed: u64, timeout: Duration) -> Result<Option<ExitStatus>> {
        let path = ev.path.as_ref().context("event has no path")?;
        let view = match judge {
            Some((alice, canary)) => self.view(ev, Some(canary), As::Alice(alice))?,
            None => self.view(ev, None, As::Held)?,
        };
        // Gated only now: the view's lookups (the canary, through the task's
        // root) can block on a lock a gated task holds, and nothing would end
        // that gate before sched_ext's 30 s watchdog. The mutator has a timeout.
        self.gate_tree()?;
        let view = view.context("the held task's root is inside the canary")?;
        let mut cmd = Command::new(prog);
        cmd.arg(path)
            .env("CRFUZZ_PATH", path)
            .env("CRFUZZ_SYSCALL", ev.nr.to_string())
            .env("CRFUZZ_SEED", seed.to_string())
            // Not our output: alice could forge a verdict line.
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Only where that path is the canary in the task's view.
        if let (Some((_, canary)), Some((_, _, true, _))) = (judge, &view.gate) {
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

    /// The read half at the final hold: as alice in the task's view, stat the
    /// footprint and mount points and look for the token; then, if the task
    /// runs as alice, its own handles. None: the self-check failed. Leaves the
    /// tree gated, as `mutate` does.
    pub fn probe(&mut self, ev: &Event, alice: &Alice, canary: &Canary, timeout: Duration) -> Result<Option<Vec<Finding>>> {
        let view = self.view(ev, Some(canary), As::Alice(alice))?;
        // Before the gate, as in `mutate` (mountinfo waits on the mount lock).
        let mounts = fs::read(format!("/proc/{}/mountinfo", ev.tid))?;
        self.gate_tree()?;
        // One deadline for the whole probe: the tree is gated throughout.
        let end = Instant::now() + timeout;
        let mut found = 'view: {
            let Some(view) = view else { break 'view Vec::new() };
            let mut paths: Vec<PathBuf> = self.footprint.iter().cloned().collect();
            paths.extend(oracle::mount_points(&mounts));
            let cpaths = paths.iter().map(|p| CString::new(p.as_os_str().as_bytes())).collect::<Result<Vec<_>, _>>()?;
            let token = canary.token.as_bytes();
            let mut buf = vec![0u8; 1 << 20];
            let mut fds = [0; 2];
            ensure!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } == 0, "pipe: {}", Error::last_os_error());
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                // Async-signal-safe only. Records: [kind << 63 | path index, dev, ino]; kind 1: the token.
                unsafe {
                    libc::close(fds[0]);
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
                    for (i, p) in cpaths.iter().enumerate() {
                        let mut st: libc::stat = std::mem::zeroed();
                        if libc::stat(p.as_ptr(), &mut st) != 0 {
                            continue;
                        }
                        rec(0, i, st.st_dev, st.st_ino);
                        if st.st_mode & libc::S_IFMT != libc::S_IFREG {
                            continue;
                        }
                        let fd = libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC);
                        if fd >= 0 {
                            let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
                            if n > 0 && buf[..n as usize].windows(token.len()).any(|w| w == token) {
                                rec(1, i, 0, 0);
                            }
                            libc::close(fd);
                        }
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
            // Don't wait here: a child stuck on a gated task's lock exits only once ungated.
            let reap = || {
                unsafe { libc::kill(pid, libc::SIGKILL) };
                std::thread::spawn(move || unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) });
            };
            loop {
                let mut p = libc::pollfd { fd: fds[0], events: libc::POLLIN, revents: 0 };
                let left = end.saturating_duration_since(Instant::now()).as_millis() as i32;
                let n = if left == 0 { 0 } else { unsafe { libc::poll(&mut p, 1, left) } };
                if n == 0 {
                    reap();
                    bail!("probe still running after {timeout:?}; killed");
                }
                if n < 0 {
                    continue; // EINTR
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

            // Alice may stat the gate itself.
            let mut ids = canary.ids();
            ids.retain(|_, k| !k.as_os_str().is_empty());
            let mut found = Vec::new();
            for r in out.chunks_exact(24) {
                let w = |k: usize| u64::from_ne_bytes(r[k * 8..k * 8 + 8].try_into().unwrap());
                let (kind, i) = (w(0) >> 63, (w(0) & !(1 << 63)) as usize);
                match kind {
                    0 => found.extend(ids.get(&(w(1), w(2))).map(|e| Finding::Reached { entry: e.clone(), at: paths[i].clone() })),
                    _ => found.push(Finding::Copy { at: paths[i].clone() }),
                }
            }
            found
        };
        let ids = canary.ids();
        if oracle::euid(ev.tid)? == alice.uid {
            // On a thread: a stat on a gated FUSE mount blocks. ponytail: leaked if it does.
            let (tid, tgid) = (ev.tid, ev.tgid);
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let handles = || -> Result<Vec<(PathBuf, (u64, u64))>> {
                    let fd_dir = fs::read_dir(format!("/proc/{tgid}/fd"))?.filter_map(|e| e.ok().map(|e| e.path()));
                    let all = ["cwd", "root"].map(|h| PathBuf::from(format!("/proc/{tid}/{h}"))).into_iter().chain(fd_dir);
                    Ok(all.filter_map(|at| fs::metadata(&at).ok().map(|m| (at, (m.dev(), m.ino())))).collect())
                };
                let _ = tx.send(handles());
            });
            let handles = rx.recv_timeout(end.saturating_duration_since(Instant::now())).map_err(|_| anyhow::anyhow!("probe: a handle still blocked after {timeout:?}"))??;
            for (at, id) in handles {
                if let Some(e) = ids.get(&id) {
                    found.push(Finding::Reached { entry: e.clone(), at });
                }
            }
        }
        found.sort();
        found.dedup();
        Ok(Some(found))
    }
}

/// `path` opened O_PATH as root, resolved inside `root`.
fn open_in(root: &File, path: &CStr, flags: i32) -> std::io::Result<File> {
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC | flags) as u64;
    how.resolve = libc::RESOLVE_IN_ROOT;
    let fd = unsafe { libc::syscall(libc::SYS_openat2, root.as_raw_fd(), path.as_ptr(), &how, std::mem::size_of::<libc::open_how>()) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

/// `f`'s `(dev, ino)` without an FS callback.
fn cached_id(f: &File) -> Option<(u64, u64)> {
    let mut st: libc::statx = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::statx(f.as_raw_fd(), c"".as_ptr(), libc::AT_EMPTY_PATH | libc::AT_STATX_DONT_SYNC, libc::STATX_INO, &mut st) };
    (r == 0).then(|| (libc::makedev(st.stx_dev_major, st.stx_dev_minor), st.stx_ino))
}

/// `path` is not in the view rooted at `root` (ENOENT for root too).
fn absent(root: &File, path: &CStr, flags: i32) -> bool {
    matches!(open_in(root, path, flags), Err(e) if e.raw_os_error() == Some(libc::ENOENT))
}

/// Before the SUT: alice must get EACCES (or a genuine ENOENT) at every
/// canary entry. False: she is not stopped.
pub fn read_before(canary: &Canary, alice: &Alice) -> Result<bool> {
    let dir = |p: &str| File::options().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY).open(p);
    let root = dir("/")?;
    let entries = canary
        .before
        .keys()
        .filter(|k| !k.as_os_str().is_empty())
        .map(|k| {
            let p = CString::new(canary.dir.join(k).as_os_str().as_bytes())?;
            let gone = absent(&root, &p, libc::O_NOFOLLOW);
            Ok((p, gone))
        })
        .collect::<Result<Vec<_>>>()?;
    let gate = CString::new(canary.dir.as_os_str().as_bytes())?;
    let gate_gone = absent(&root, &gate, 0);
    let view = View {
        user: None,
        mnt: None,
        cwd: dir(".")?,
        root,
        uid: vec![alice.uid; 3],
        gid: vec![alice.gid; 3],
        groups: alice.groups.clone(),
        caps: Some(alice.cap_eff),
        gate: Some((gate, gate_gone, false, canary.before[Path::new("")].id)),
        ids: canary.ids().into_keys().collect(),
    };
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            if let Err(e) = view.enter() {
                libc::_exit(if e.raw_os_error() == Some(SELF_CHECK) { 2 } else { 1 });
            }
            for (p, gone) in &entries {
                let mut st: libc::stat = std::mem::zeroed();
                let stopped = libc::lstat(p.as_ptr(), &mut st) != 0
                    && match Error::last_os_error().raw_os_error() {
                        Some(libc::EACCES) => true,
                        Some(libc::ENOENT) => *gone,
                        _ => false,
                    };
                if !stopped {
                    libc::_exit(2);
                }
            }
            libc::_exit(0);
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

impl View {
    /// Between fork and exec: raw syscalls only, no allocation. The self-check is last.
    unsafe fn enter(&self) -> std::io::Result<()> {
        let ok = |r: i32| if r < 0 { Err(Error::last_os_error()) } else { Ok(()) };
        // CLOEXEC, not close: std's spawn reports exec errors over an fd.
        ok(libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) as i32)?;
        // Before setns: a user namespace may deny setgroups.
        ok(libc::setgroups(0, std::ptr::null()))?;
        if let Some(f) = &self.user {
            ok(libc::setns(f.as_raw_fd(), libc::CLONE_NEWUSER))?;
        }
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
        let Some((gate, gone, _, id)) = &self.gate else { return Ok(()) };
        if self.inside(&self.root) {
            return Err(Error::from_raw_os_error(SELF_CHECK));
        }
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
            Some(libc::ENOENT) if *gone => Ok(()),
            _ => Err(Error::from_raw_os_error(SELF_CHECK)),
        }
    }

    /// Async-signal-safe; fails closed.
    unsafe fn inside(&self, f: &File) -> bool {
        let mut st: libc::stat = std::mem::zeroed();
        libc::fstat(f.as_raw_fd(), &mut st) != 0 || self.ids.contains(&(st.st_dev, st.st_ino))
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

fn notif_recv(fd: RawFd) -> std::io::Result<libc::seccomp_notif> {
    let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_RECV as _, &mut req) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(req)
}

fn notif_continue(fd: RawFd, id: u64) -> std::io::Result<()> {
    let mut resp: libc::seccomp_notif_resp = unsafe { std::mem::zeroed() };
    resp.id = id;
    resp.flags = libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32;
    if unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_SEND as _, &mut resp) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

/// `tid`'s user stack, innermost first, from `[pc, sp, fp]` by the frame-pointer
/// chain. Go only (its arm64 frame record sits at sp-8, which no C ABI does);
/// elsewhere x29 may not be a frame pointer, so other code is its pc alone.
fn unwind(tid: u32, [pc, sp, mut fp]: [u64; 3], maps: &Maps) -> Vec<u64> {
    let mut ips = vec![pc];
    if fp != sp.wrapping_sub(8) {
        return ips;
    }
    let (Ok(mem), Some(stack)) = (File::open(format!("/proc/{tid}/mem")), maps.find(sp)) else { return ips };
    let (bottom, top) = (stack.start, stack.end);
    let mut rec = [0u8; 16];
    while ips.len() < 32 && bottom <= fp && fp <= top - 16 && fp % 8 == 0 && mem.read_exact_at(&mut rec, fp).is_ok() {
        let (next, ret) = (u64::from_ne_bytes(rec[..8].try_into().unwrap()), u64::from_ne_bytes(rec[8..].try_into().unwrap()));
        // Strip the PAC bits. ponytail: assumes 48-bit user VAs.
        let ret = ret & ((1 << 48) - 1);
        if !maps.find(ret).is_some_and(|m| m.exec) {
            break;
        }
        ips.push(ret);
        if next <= fp {
            break;
        }
        fp = next;
    }
    ips
}

/// Classic BPF: USER_NOTIF for `watched` syscalls on our arch, ALLOW otherwise.
fn notify_filter(watched: &[i64]) -> Vec<libc::sock_filter> {
    assert!(watched.len() < 255, "jump offsets are u8");
    let n = watched.len() as u8;
    let stmt = |code: u32, k: u32| libc::sock_filter { code: code as u16, jt: 0, jf: 0, k };
    let jeq = |k: u32, jt: u8, jf: u8| libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt,
        jf,
        k,
    };
    let ld = |off| stmt(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, off);
    let ret = |k| stmt(libc::BPF_RET | libc::BPF_K, k);

    // seccomp_data: nr at 0, arch at 4.
    let mut f = vec![ld(4), jeq(AUDIT_ARCH, 0, n + 1), ld(0)];
    for (i, &nr) in watched.iter().enumerate() {
        f.push(jeq(nr as u32, n - i as u8, 0));
    }
    f.push(ret(libc::SECCOMP_RET_ALLOW));
    f.push(ret(libc::SECCOMP_RET_USER_NOTIF));
    f
}

/// (dirfd arg, path arg, writes it) for syscall `nr`; the first is the event's path.
fn path_args(nr: i64) -> &'static [(Option<usize>, usize, bool)] {
    match nr {
        libc::SYS_openat
        | libc::SYS_openat2
        | libc::SYS_newfstatat
        | libc::SYS_statx
        | libc::SYS_faccessat
        | libc::SYS_faccessat2
        | libc::SYS_readlinkat => &[(Some(0), 1, false)],
        libc::SYS_fchmodat | libc::SYS_fchownat => &[(Some(0), 1, true)],
        libc::SYS_unlinkat | libc::SYS_mkdirat | libc::SYS_mknodat => &[(Some(0), 1, true)],
        libc::SYS_renameat2 => &[(Some(0), 1, true), (Some(2), 3, true)],
        libc::SYS_linkat => &[(Some(0), 1, false), (Some(2), 3, true)],
        // The target string (arg 0) is stored, not resolved.
        libc::SYS_symlinkat => &[(Some(1), 2, true)],
        libc::SYS_chdir => &[(None, 0, false)],
        _ => &[],
    }
}

/// The event's path and conflict keys: a walk reads every key it passes; a
/// rebind writes the final name and object. The bool: `alice` could rebind
/// some component walked (false when `alice` is None).
fn observe(tid: u32, nr: i64, args: &[u64; 6], alice: Option<&Alice>) -> (Option<PathBuf>, Keys, bool) {
    let mut k = Keys::default();
    // chdir moves every relative path in the process: ordered against everything.
    k.all = nr == libc::SYS_chdir || path_args(nr).is_empty();
    let (mut first, mut rebindable) = (None, false);
    for (i, &(dirfd, arg, rebind)) in path_args(nr).iter().enumerate() {
        let Some(path) = read_cstr(tid, args[arg]) else {
            k.all = true;
            continue;
        };
        let rebind = rebind
            || match nr {
                libc::SYS_openat => args[2] as i32 & libc::O_CREAT != 0,
                // ponytail: openat2's flags are behind a pointer; assume O_CREAT.
                libc::SYS_openat2 => true,
                _ => false,
            };
        // openat2 RESOLVE_IN_ROOT (runc's mount destinations): an absolute
        // path resolves from the dirfd.
        // ponytail: an absolute symlink met on the way still resolves from
        // tid's root, and `..` isn't clamped at the dirfd: only such a walk's
        // keys are off; pass the root through walk_at if a target races there.
        let in_root = nr == libc::SYS_openat2 && read_u64(tid, args[2] + 16).is_some_and(|r| r & libc::RESOLVE_IN_ROOT != 0);
        let walked = if in_root { path.strip_prefix("/").unwrap_or(&path) } else { &path };
        match walk(tid, dirfd.map(|d| args[d] as i32), walked, &mut k.reads, alice, &mut rebindable) {
            Some(tail) if rebind => k.writes.extend(tail),
            Some(_) => {}
            None => k.all = true,
        }
        if i == 0 {
            first = Some(path);
        }
    }
    (first, k, rebindable)
}

/// Resolve `path` as `tid` would, adding every key walked to `reads`. Returns
/// the final name and object of the link and each target it chains to; None
/// at a procfs magic link. Sets `rebindable` if `alice` could rebind a name
/// walked (ancestors of a cwd or dirfd start don't count).
// ponytail: `..` above tid's root isn't clamped.
fn walk(tid: u32, dirfd: Option<i32>, path: &Path, reads: &mut BTreeSet<Key>, alice: Option<&Alice>, rebindable: &mut bool) -> Option<Vec<Key>> {
    let at = PathBuf::from(match dirfd {
        _ if path.is_absolute() => format!("/proc/{tid}/root"),
        Some(fd) if fd != libc::AT_FDCWD => format!("/proc/{tid}/fd/{fd}"),
        _ => format!("/proc/{tid}/cwd"),
    });
    // A relative walk is below every ancestor of its base, so `--scope` can match one.
    if !path.is_absolute() {
        let id = |p: &Path| fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
        let root = id(Path::new(&format!("/proc/{tid}/root")));
        let (mut up, mut last) = (at.clone(), None);
        while let Some(d) = id(&up).filter(|&d| Some(d) != last) {
            reads.insert(Key::Ino(d.0, d.1));
            if Some(d) == root {
                break;
            }
            last = Some(d);
            up.push("..");
        }
    }
    let mut links = 0;
    let tail = walk_at(tid, at, path, reads, alice, rebindable, &mut links)?.1;
    reads.extend(tail.iter().cloned());
    Some(tail)
}

/// Walk `path` from `at`, following symlinks by walking their targets. Returns
/// where it ended (None: missing or a loop) and the tail.
fn walk_at(
    tid: u32,
    mut at: PathBuf,
    path: &Path,
    reads: &mut BTreeSet<Key>,
    alice: Option<&Alice>,
    rebindable: &mut bool,
    links: &mut u32,
) -> Option<(Option<PathBuf>, Vec<Key>)> {
    let Ok(mut dm) = fs::metadata(&at) else { return Some((None, Vec::new())) };
    let mut dir = (dm.dev(), dm.ino());
    reads.insert(Key::Ino(dir.0, dir.1));
    let names: Vec<_> = path.components().filter(|c| !matches!(c, Component::RootDir | Component::CurDir)).collect();
    let mut tail = Vec::new();
    for (i, c) in names.iter().enumerate() {
        let last = i + 1 == names.len();
        let name = Key::Name(dir.0, dir.1, c.as_os_str().to_os_string());
        reads.insert(name.clone());
        if last {
            tail.push(name);
        }
        at.push(c);
        let Ok(m) = fs::symlink_metadata(&at) else {
            *rebindable |= alice.is_some_and(|a| can_rebind(a, &dm, None));
            return Some((None, tail));
        };
        *rebindable |= alice.is_some_and(|a| can_rebind(a, &dm, Some(&m)));
        if last {
            tail.push(Key::Ino(m.dev(), m.ino()));
        }
        if !m.file_type().is_symlink() {
            dir = (m.dev(), m.ino());
            reads.insert(Key::Ino(dir.0, dir.1));
            dm = m;
            continue;
        }
        // MAXSYMLINKS
        *links += 1;
        let target = match fs::read_link(&at) {
            Ok(t) if *links <= 40 => proc_link(tid, &at, t)?,
            _ => return Some((None, tail)),
        };
        let from = if target.is_absolute() { PathBuf::from(format!("/proc/{tid}/root")) } else { at.parent().unwrap().into() };
        let (end, t) = walk_at(tid, from, &target, reads, alice, rebindable, links)?;
        if last {
            tail.extend(t);
        }
        let Some(end) = end else { return Some((None, tail)) };
        let Ok(m) = fs::metadata(&end) else { return Some((None, tail)) };
        dir = (m.dev(), m.ino());
        reads.insert(Key::Ino(dir.0, dir.1));
        (at, dm) = (end, m);
    }
    Some((Some(at), tail))
}

/// `alice` may create or delete a name in `dir` (the kernel's rule): w and x
/// in her class of `dir`'s bits (owner, else group, else other), and in a
/// sticky `dir` the existing `child` (None: missing) or `dir` must be hers.
// ponytail: mode bits only; ACLs and userns-mapped owners not modelled, add when a rootless target lands.
fn can_rebind(alice: &Alice, dir: &fs::Metadata, child: Option<&fs::Metadata>) -> bool {
    let mode = dir.mode();
    let class = if dir.uid() == alice.uid {
        mode >> 6
    } else if dir.gid() == alice.gid || alice.groups.contains(&dir.gid()) {
        mode >> 3
    } else {
        mode
    };
    let sticky_ok = mode & 0o1000 == 0 || dir.uid() == alice.uid || child.is_none_or(|c| c.uid() == alice.uid);
    class & 0o3 == 0o3 && sticky_ok
}

/// A symlink's target as tid would follow it: procfs `self`/`thread-self` are
/// rewritten to tid's; any other procfs link is magic (None).
// ponytail: wrong if tid's /proc belongs to another pid namespace.
fn proc_link(tid: u32, at: &Path, target: PathBuf) -> Option<PathBuf> {
    // statfs the directory: on the link it would follow it.
    let c = CString::new(at.parent()?.as_os_str().as_bytes()).ok()?;
    let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut sf) } != 0 || sf.f_type != libc::PROC_SUPER_MAGIC {
        return Some(target);
    }
    let ns = |key: &str| -> Option<String> {
        let status = fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
        status.lines().find_map(|l| l.strip_prefix(key))?.split_whitespace().last().map(String::from)
    };
    match at.file_name()?.to_str()? {
        "self" => Some(ns("NStgid:")?.into()),
        "thread-self" => Some(format!("{}/task/{}", ns("NStgid:")?, ns("NSpid:")?).into()),
        _ => None,
    }
}

/// NUL-terminated string at `addr` in `tid`'s memory.
fn read_cstr(tid: u32, addr: u64) -> Option<PathBuf> {
    const PAGE: u64 = 4096;
    let mem = File::open(format!("/proc/{tid}/mem")).ok()?;
    let mut out = Vec::new();
    let mut at = addr;
    while out.len() < libc::PATH_MAX as usize {
        let mut buf = [0u8; PAGE as usize];
        let room = (PAGE - at % PAGE) as usize;
        let n = mem.read_at(&mut buf[..room], at).ok()?;
        if n == 0 {
            return None;
        }
        if let Some(z) = buf[..n].iter().position(|&b| b == 0) {
            out.extend_from_slice(&buf[..z]);
            return Some(PathBuf::from(OsString::from_vec(out)));
        }
        out.extend_from_slice(&buf[..n]);
        at += n as u64;
    }
    None
}

/// The u64 at `addr` in `tid`'s memory.
fn read_u64(tid: u32, addr: u64) -> Option<u64> {
    let mut b = [0; 8];
    File::open(format!("/proc/{tid}/mem")).ok()?.read_exact_at(&mut b, addr).ok()?;
    Some(u64::from_ne_bytes(b))
}

/// Async-signal-safe.
fn send_fd(sock: RawFd, fd: RawFd) -> std::io::Result<()> {
    unsafe {
        let mut byte = 0u8;
        let mut iov = libc::iovec { iov_base: (&mut byte as *mut u8).cast(), iov_len: 1 };
        let mut cbuf = [0u64; 4]; // >= CMSG_SPACE(4), aligned
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(4) as _;
        (libc::CMSG_DATA(c) as *mut RawFd).write_unaligned(fd);
        if libc::sendmsg(sock, &msg, 0) < 0 {
            return Err(Error::last_os_error());
        }
    }
    Ok(())
}

fn recv_fd(sock: RawFd) -> Result<OwnedFd> {
    unsafe {
        let mut byte = 0u8;
        let mut iov = libc::iovec { iov_base: (&mut byte as *mut u8).cast(), iov_len: 1 };
        let mut cbuf = [0u64; 4];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&cbuf) as _;
        if libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) <= 0 {
            bail!("SUT exited before handing over its listener: {}", Error::last_os_error());
        }
        let c = libc::CMSG_FIRSTHDR(&msg);
        if c.is_null() || (*c).cmsg_type != libc::SCM_RIGHTS {
            bail!("no fd in SCM_RIGHTS message");
        }
        Ok(OwnedFd::from_raw_fd((libc::CMSG_DATA(c) as *const RawFd).read_unaligned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timed_sleeps() {
        let line = |nr: i64, args: [u64; 6]| format!("{nr} {} 0xffff0000 0xaaaa0000", args.map(|a| format!("{a:#x}")).join(" "));
        assert!(timed(&line(libc::SYS_nanosleep, [1, 0, 0, 0, 0, 0])));
        assert!(timed(&line(libc::SYS_ppoll, [1, 1, 0x1000, 0, 0, 0])) && !timed(&line(libc::SYS_ppoll, [1, 1, 0, 0, 0, 0])));
        assert!(timed(&line(libc::SYS_epoll_pwait, [3, 1, 8, 100, 0, 0])) && !timed(&line(libc::SYS_epoll_pwait, [3, 1, 8, 0xffff_ffff, 0, 0])));
        // FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG with and without a timeout; a wake.
        assert!(timed(&line(libc::SYS_futex, [1, 137, 0, 0x1000, 0, 0])) && !timed(&line(libc::SYS_futex, [1, 137, 0, 0, 0, 0])));
        assert!(!timed(&line(libc::SYS_futex, [1, 129, 1, 0x1000, 0, 0])));
        assert!(!timed(&line(libc::SYS_read, [0, 1, 1, 0, 0, 0])) && !timed("running") && !timed("-1 0xffff0000 0xaaaa0000"));
    }

    #[test]
    fn filter_jumps_land_on_ret() {
        let f = notify_filter(&[libc::SYS_openat, libc::SYS_unlinkat]);
        let notify = f.len() - 1;
        assert_eq!(f[notify].k, libc::SECCOMP_RET_USER_NOTIF);
        assert_eq!(f[notify - 1].k, libc::SECCOMP_RET_ALLOW);
        // Arch mismatch -> ALLOW.
        assert_eq!(2 + f[1].jf as usize, notify - 1);
        // Each watched nr -> NOTIFY; last miss falls through to ALLOW.
        for (i, ins) in f.iter().enumerate().take(notify - 1).skip(3) {
            assert_eq!(i + 1 + ins.jt as usize, notify);
        }
    }

    #[test]
    fn walk_keys() {
        let d = std::env::temp_dir().join(format!("crfuzz_walk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("a")).unwrap();
        fs::write(d.join("a/f"), "").unwrap();
        std::os::unix::fs::symlink("a", d.join("l")).unwrap();
        let tid = std::process::id();
        let ino = |p: &Path| {
            let m = fs::symlink_metadata(p).unwrap();
            Key::Ino(m.dev(), m.ino())
        };
        let name = |p: &Path, n: &str| {
            let m = fs::metadata(p).unwrap();
            Key::Name(m.dev(), m.ino(), n.into())
        };

        // Through a symlinked dir: the link's name, the dir it points at, the file.
        let mut r = BTreeSet::new();
        let tail = walk(tid, None, &d.join("l/f"), &mut r, None, &mut false).unwrap();
        assert!(r.contains(&name(&d, "l")) && r.contains(&ino(&d.join("a"))) && r.contains(&ino(&d.join("a/f"))));
        assert_eq!(tail, vec![name(&d.join("a"), "f"), ino(&d.join("a/f"))]);

        // A rename of `a` writes what the open above read.
        let mut ren = Keys::default();
        ren.writes.extend(walk(tid, None, &d.join("a"), &mut ren.reads, None, &mut false).unwrap());
        let open = Keys { reads: r, ..Keys::default() };
        assert!(ren.conflicts(&open));

        // Missing component: stops after its name; a create there writes it.
        let mut r = BTreeSet::new();
        let tail = walk(tid, None, &d.join("a/nope/x"), &mut r, None, &mut false).unwrap();
        assert!(r.contains(&name(&d.join("a"), "nope")));
        assert!(!r.iter().any(|k| matches!(k, Key::Name(_, _, n) if n == "x")));
        assert!(tail.is_empty());

        // O_CREAT through a dangling link creates the target's name: a create
        // there and an open of the target must conflict.
        std::os::unix::fs::symlink(d.join("a/new"), d.join("dangle")).unwrap();
        let mut create = Keys::default();
        create.writes.extend(walk(tid, None, &d.join("dangle"), &mut create.reads, None, &mut false).unwrap());
        assert!(create.writes.contains(&name(&d.join("a"), "new")));
        let mut open = Keys::default();
        walk(tid, None, &d.join("a/new"), &mut open.reads, None, &mut false);
        assert!(create.conflicts(&open));

        // A chain: every link on the way and the final target, from the link's
        // directory for a relative target.
        std::os::unix::fs::symlink("l/f", d.join("l2")).unwrap();
        let mut r = BTreeSet::new();
        let tail = walk(tid, None, &d.join("l2"), &mut r, None, &mut false).unwrap();
        assert!(r.contains(&name(&d, "l")) && r.contains(&name(&d, "a")));
        assert_eq!(tail, vec![name(&d, "l2"), ino(&d.join("l2")), name(&d.join("a"), "f"), ino(&d.join("a/f"))]);

        // A loop ends (the syscall would fail ELOOP).
        std::os::unix::fs::symlink("y", d.join("x")).unwrap();
        std::os::unix::fs::symlink("x", d.join("y")).unwrap();
        walk(tid, None, &d.join("x/f"), &mut BTreeSet::new(), None, &mut false);

        // Relative to a dirfd.
        let dirf = File::open(d.join("a")).unwrap();
        let mut r = BTreeSet::new();
        let tail = walk(tid, Some(dirf.as_raw_fd()), Path::new("f"), &mut r, None, &mut false).unwrap();
        assert_eq!(tail, vec![name(&d.join("a"), "f"), ino(&d.join("a/f"))]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rebind_rule() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("crfuzz_rebind_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("f"), "").unwrap();
        let child = fs::symlink_metadata(d.join("f")).unwrap();
        let dir = |mode| {
            fs::set_permissions(&d, fs::Permissions::from_mode(mode)).unwrap();
            fs::metadata(&d).unwrap()
        };
        let m = fs::metadata(&d).unwrap();
        let other = Alice { uid: 65534, gid: 65534, groups: vec![], cap_eff: 0 };
        let owner = Alice { uid: m.uid(), ..other.clone() };
        let group = Alice { gid: m.gid(), ..other.clone() };
        assert!(!can_rebind(&other, &dir(0o755), Some(&child)));
        assert!(can_rebind(&other, &dir(0o777), Some(&child)));
        assert!(!can_rebind(&other, &dir(0o1777), Some(&child)), "sticky: neither the entry nor the dir is hers");
        assert!(can_rebind(&other, &dir(0o1777), None), "sticky: she can create it");
        assert!(!can_rebind(&other, &dir(0o772), Some(&child)), "w without x");
        assert!(can_rebind(&group, &dir(0o770), Some(&child)));
        assert!(!can_rebind(&owner, &dir(0o577), Some(&child)), "owner bits win");
        assert!(can_rebind(&owner, &dir(0o700), Some(&child)));
        dir(0o755);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn walk_rebindable() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("crfuzz_walk_rb_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for s in ["ro", "rw"] {
            fs::create_dir_all(d.join(s)).unwrap();
            fs::write(d.join(s).join("f"), "").unwrap();
        }
        fs::set_permissions(d.join("ro"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(d.join("rw"), fs::Permissions::from_mode(0o777)).unwrap();
        std::os::unix::fs::symlink("../rw/f", d.join("ro/l")).unwrap();
        let alice = Alice { uid: 65534, gid: 65534, groups: vec![], cap_eff: 0 };
        let tid = std::process::id();
        let rb = |dirfd, p: &Path, a: Option<&Alice>| {
            let mut rb = false;
            walk(tid, dirfd, p, &mut BTreeSet::new(), a, &mut rb);
            rb
        };
        assert!(!rb(None, &d.join("ro/f"), Some(&alice)));
        assert!(rb(None, &d.join("rw/f"), Some(&alice)));
        assert!(rb(None, &d.join("ro/l"), Some(&alice)), "inside the followed link");
        assert!(rb(None, &d.join("rw/missing"), Some(&alice)));
        let ro = File::open(d.join("ro")).unwrap();
        assert!(!rb(Some(ro.as_raw_fd()), Path::new("f"), Some(&alice)), "the start's ancestors don't count");
        assert!(!rb(None, &d.join("rw/f"), None));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn walk_procfs() {
        let ino = |p: &str| {
            let m = fs::metadata(p).unwrap();
            Key::Ino(m.dev(), m.ino())
        };
        // /proc/self as another task resolves to its /proc entry, not ours.
        let mut child = std::process::Command::new("sleep").arg("5").spawn().unwrap();
        let mut r = BTreeSet::new();
        walk(child.id(), None, Path::new("/proc/self"), &mut r, None, &mut false).unwrap();
        assert!(r.contains(&ino(&format!("/proc/{}", child.id()))));
        assert!(!r.contains(&ino(&format!("/proc/{}", std::process::id()))));
        child.kill().unwrap();
        child.wait().unwrap();
        // /dev/stdin -> /proc/self/fd/0: a magic link, footprint unknown.
        assert!(walk(std::process::id(), None, Path::new("/dev/stdin"), &mut BTreeSet::new(), None, &mut false).is_none());
    }

    #[test]
    fn observe_keys() {
        let d = std::env::temp_dir().join(format!("crfuzz_observe_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("f"), "").unwrap();
        let tid = std::process::id();
        let cs = |p: &Path| CString::new(p.as_os_str().as_bytes()).unwrap();
        let (f, new, tgt) = (cs(&d.join("f")), cs(&d.join("new")), cs(Path::new("anything")));
        let at = libc::AT_FDCWD as u64;
        let name = |n: &str| {
            let m = fs::metadata(&d).unwrap();
            Key::Name(m.dev(), m.ino(), n.into())
        };

        let (path, k, _) = observe(tid, libc::SYS_chdir, &[f.as_ptr() as u64, 0, 0, 0, 0, 0], None);
        assert_eq!(path.as_deref(), Some(d.join("f").as_path()));
        assert!(k.all, "chdir orders against everything");
        assert!(observe(tid, libc::SYS_exit_group, &[0; 6], None).1.all, "undecoded");

        // symlinkat(target, dirfd, linkpath): writes the link's name, never resolves the target.
        let (path, k, _) = observe(tid, libc::SYS_symlinkat, &[tgt.as_ptr() as u64, at, new.as_ptr() as u64, 0, 0, 0], None);
        assert_eq!(path.as_deref(), Some(d.join("new").as_path()));
        assert!(!k.all && k.writes.contains(&name("new")));
        assert!(!k.reads.iter().any(|k| matches!(k, Key::Name(_, _, n) if n == "anything")));

        // linkat(olddirfd, old, newdirfd, new): reads old, writes new.
        let (_, k, _) = observe(tid, libc::SYS_linkat, &[at, f.as_ptr() as u64, at, new.as_ptr() as u64, 0, 0], None);
        assert!(k.reads.contains(&name("f")) && !k.writes.contains(&name("f")));
        assert!(k.writes.contains(&name("new")));

        // fchmodat writes its target: a walk through a chmod'd directory can change.
        let (_, k, _) = observe(tid, libc::SYS_fchmodat, &[at, f.as_ptr() as u64, 0o600, 0, 0, 0], None);
        assert!(!k.all && k.writes.contains(&name("f")));

        // openat2 RESOLVE_IN_ROOT (runc's mount destinations): "/f" from the dirfd.
        let dirf = File::open(&d).unwrap();
        let how: [u64; 3] = [0, 0, libc::RESOLVE_IN_ROOT]; // open_how: flags, mode, resolve
        let abs = cs(Path::new("/f"));
        let args = [dirf.as_raw_fd() as u64, abs.as_ptr() as u64, &how as *const _ as u64, 24, 0, 0];
        let (path, k, _) = observe(tid, libc::SYS_openat2, &args, None);
        assert_eq!(path.as_deref(), Some(Path::new("/f")), "identity as issued");
        assert!(k.reads.contains(&name("f")), "{k:?}");
        fs::remove_dir_all(&d).unwrap();
    }

    /// Frame records `[caller's fp, return address]` at a, a+16 and a+32 of a
    /// heap buffer, the last pointing back down to a.
    #[test]
    fn unwind_follows_frame_records() {
        // Allocated first: a heap grown after maps is read would leave it unmapped there.
        let mut s = vec![0u64; 6];
        let maps = Maps::parse(&fs::read_to_string("/proc/self/maps").unwrap());
        let (f, g) = (unwind_follows_frame_records as fn() as u64, reads_own_cstr as fn() as u64);
        let a = s.as_ptr() as u64;
        let mut walk = |i: usize, v: u64| {
            s.copy_from_slice(&[a + 16, f, a + 32, g, a, f]);
            s[i] = v;
            // sp = fp + 8: a Go stack.
            unwind(std::process::id(), [1, a + 8, a], &maps)
        };
        assert_eq!(walk(0, a + 16), [1, f, g, f], "followed, stopped where fp descends");
        assert_eq!(walk(2, a + 33), [1, f, g], "misaligned fp");
        assert_eq!(walk(3, a), [1, f], "return address not executable");
        assert_eq!(unwind(std::process::id(), [1, a, a], &maps), [1], "not a Go stack: its pc alone");
    }

    #[test]
    fn reads_own_cstr() {
        let s = b"/some/path\0";
        let got = read_cstr(std::process::id(), s.as_ptr() as u64).unwrap();
        assert_eq!(got, Path::new("/some/path"));
    }
}

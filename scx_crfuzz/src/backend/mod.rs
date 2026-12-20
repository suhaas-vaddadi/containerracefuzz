//! GateBackend: park SUT threads at watched syscalls (seccomp user-notify),
//! let out-of-scope ones go, and stop the whole tree while the mutator runs.

mod mutate;
mod probe;
mod seccomp;
mod unwind;
mod view;
mod walk;

pub use view::{read_before, As};

use crate::gate::GateMap;
use crate::name::{self, Maps};
use crate::oracle::{self, Alice, Canary, Finding};
use crate::pos::{Key, Keys};
use anyhow::{Context, Result};
use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs;
use std::io::Error;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::Duration;
use view::View;

const SCHED_EXT: i32 = 7;

#[cfg(not(target_arch = "aarch64"))]
compile_error!("scx_crfuzz holds only the *at path syscalls, which is all of them on aarch64 alone: add the legacy ones to WATCHED and path_args before building for another architecture");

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
    /// The dirfd a relative `path` (or `in_root` absolute path) resolves from; None: the cwd.
    pub dirfd: Option<i32>,
    /// `openat2(..., RESOLVE_IN_ROOT)`: an absolute `path` resolves below `dirfd`.
    pub in_root: bool,
    pub keys: Keys,
    pub args: [u64; 6],
}

#[derive(Debug)]
pub enum Poll {
    Events(Vec<Event>),
    Idle,
    Closed,
}

/// The engine's view of a SUT backend, separating the run/sensor state
/// machines from seccomp, `/proc` and BPF I/O.
pub trait Backend {
    fn root_pid(&self) -> u32;
    fn gated(&self) -> bool;
    fn quiet(&self) -> Result<bool>;
    fn poll(&mut self, timeout: Duration) -> Result<Poll>;
    fn release(&mut self, ev: &Event) -> Result<()>;
    fn ungate_tree(&mut self) -> Result<()>;
    fn rekey(&self, ev: &mut Event);
    fn sleepers(&self, held: &[Event]) -> u32;
    fn mutate(&mut self, ev: &Event, prog: &Path, judge: Option<(&Alice, &Canary)>, seed: u64, timeout: Duration) -> Result<Option<ExitStatus>>;
    fn probe(&mut self, ev: &Event, alice: &Alice, canary: &Canary, timeout: Duration) -> Result<Option<Vec<Finding>>>;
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
    /// A trapped syscall was let go since the last `quiet`.
    let_go: Cell<bool>,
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
        let filter = seccomp::notify_filter(WATCHED);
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
                seccomp::send_fd(sock_fd, fd as RawFd)?;
                libc::close(fd as RawFd);
                Ok(())
            });
        }
        let child = cmd.spawn();
        drop(theirs);
        let child = child.context("spawn SUT")?;
        let notify = seccomp::recv_fd(ours.as_raw_fd()).context("receive seccomp listener")?;
        Ok(Self { gate, child, notify, scope, alice: alice.cloned(), gated: false, footprint: BTreeSet::new(), let_go: Cell::new(false) })
    }

    pub fn child(&mut self) -> &mut Child {
        &mut self.child
    }

    pub fn root_pid(&self) -> u32 {
        self.child.id()
    }

    pub fn gated(&self) -> bool {
        self.gated
    }

    /// Not after a syscall was let go: its thread may have run, trapped
    /// again and slept since, its new trap not yet drained.
    pub fn quiet(&self) -> Result<bool> {
        let quiet = self.gate.quiet()?;
        Ok(!self.let_go.take() && quiet)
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
                    Ok(ev) => {
                        self.let_go.set(self.let_go.get() || ev.is_none());
                        events.extend(ev)
                    }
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
        let req = match seccomp::notif_recv(self.notify.as_raw_fd()) {
            Ok(req) => req,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::EINTR)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        // No `?` until the syscall is let go, or its thread stays parked.
        let (tid, nr, args) = (req.pid, req.data.nr as i64, req.data.args);
        // No registers: it trapped outside SCHED_EXT; `quiet` will fail the run.
        let Some((regs, tgid)) = self.gate.sys_regs(tid) else { return self.resume(req.id).map(|()| None) };
        let (path, keys, rebindable, in_root) = walk::observe(tid, nr, &args, self.alice.as_ref());
        let dirfd = walk::path_args(nr).first().and_then(|a| a.0).map(|d| args[d] as i32).filter(|&fd| fd != libc::AT_FDCWD);
        if let Some(p) = &path {
            // Absolute, as the probe will stat it.
            let base = dirfd.map_or(format!("/proc/{tid}/cwd"), |fd| format!("/proc/{tid}/fd/{fd}"));
            let resolved = if p.is_absolute() && !(in_root && dirfd.is_some()) {
                Some(p.clone())
            } else {
                let rel = if in_root { p.strip_prefix("/").unwrap_or(p) } else { p.as_path() };
                fs::read_link(base).ok().map(|d| d.join(rel))
            };
            self.footprint.extend(resolved);
        }
        let final_hold = nr == libc::SYS_exit_group && tgid == self.child.id();
        let in_scope = (self.alice.is_none() || rebindable) && (self.scope.is_empty() || self.scope.iter().any(|k| keys.reads.contains(k)));
        if !final_hold && !in_scope {
            return self.resume(req.id).map(|()| None);
        }
        let maps = Maps::parse(&fs::read_to_string(format!("/proc/{tid}/maps")).unwrap_or_default());
        let (callsite, frames) = name::callsite(&unwind::unwind(tid, regs, &maps), &maps);
        let process = self.gate.name(tgid).unwrap_or_else(|| format!("?{tgid}"));
        // A valid id proves the /proc reads were the notifying task's.
        if !self.id_valid(req.id) {
            return Ok(None);
        }
        Ok(Some(Event { id: req.id, tid, tgid, process, callsite, frames, nr, path, dirfd, in_root, keys, args }))
    }

    /// Re-walk a held event's keys after a mutation.
    pub fn rekey(&self, ev: &mut Event) {
        let keys = walk::observe(ev.tid, ev.nr, &ev.args, None).1;
        if self.id_valid(ev.id) {
            ev.keys = keys;
        }
    }

    fn id_valid(&self, id: u64) -> bool {
        seccomp::id_valid(self.notify.as_raw_fd(), id)
    }

    /// Let a held syscall run as issued.
    pub fn release(&mut self, ev: &Event) -> Result<()> {
        self.resume(ev.id)
    }

    fn resume(&self, id: u64) -> Result<()> {
        match seccomp::notif_continue(self.notify.as_raw_fd(), id) {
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

    /// Run the mutator `prog` at `ev` in the held task's view: judged, as alice
    /// and self-checked (None: the self-check failed); unjudged, as the task.
    /// Killed after `timeout`. Mutators must derive choices from CRFUZZ_SEED,
    /// never CRFUZZ_CANARY's name. Leaves the tree gated until the caller
    /// ungates it after answering `ev`.
    pub fn mutate(&mut self, ev: &Event, prog: &Path, judge: Option<(&Alice, &Canary)>, seed: u64, timeout: Duration) -> Result<Option<ExitStatus>> {
        let path = ev.path.as_ref().context("event has no path")?;
        // For openat2(RESOLVE_IN_ROOT), enter dirfd as cwd and pass the relative suffix.
        let mut_path = if ev.in_root && ev.dirfd.is_some() {
            let rel = path.strip_prefix("/").unwrap_or(path);
            if rel.as_os_str().is_empty() { Path::new(".") } else { rel }
        } else {
            path.as_path()
        };
        let view = match judge {
            Some((alice, canary)) => View::open(ev.tid, ev.dirfd, Some(mut_path), Some(canary), As::Alice(alice), || self.id_valid(ev.id))?,
            None => View::open(ev.tid, ev.dirfd, Some(mut_path), None, As::Held, || self.id_valid(ev.id))?,
        };
        let view = view.context("the held task's root is inside the canary")?;
        // Gated only now: the view's lookups (the canary, through the task's
        // root) can block on a lock a gated task holds, and nothing would end
        // that gate before sched_ext's 30 s watchdog. The mutator has a timeout.
        self.gate_tree()?;
        mutate::run(mut_path, ev.nr, view, prog, judge, seed, timeout)
    }

    /// The read half at the final hold: as alice in the task's view, stat the
    /// footprint and mount points and look for the token; then, if the task
    /// runs as alice, its own handles. None: the self-check failed. Leaves the
    /// tree gated, as `mutate` does.
    pub fn probe(&mut self, ev: &Event, alice: &Alice, canary: &Canary, timeout: Duration) -> Result<Option<Vec<Finding>>> {
        // Read before View::open so its `id_valid` check covers mountinfo too,
        // and before gating (mountinfo waits on the mount lock).
        let mounts = fs::read(format!("/proc/{}/mountinfo", ev.tid))?;
        let view = View::open(ev.tid, ev.dirfd, ev.path.as_deref(), Some(canary), As::Alice(alice), || self.id_valid(ev.id))?;
        self.gate_tree()?;
        probe::run(ev.tid, ev.tgid, view, &self.footprint, &mounts, alice, canary, timeout)
    }
}

impl Backend for GateBackend {
    fn root_pid(&self) -> u32 {
        self.root_pid()
    }
    fn gated(&self) -> bool {
        self.gated()
    }
    fn quiet(&self) -> Result<bool> {
        self.quiet()
    }
    fn poll(&mut self, timeout: Duration) -> Result<Poll> {
        self.poll(timeout)
    }
    fn release(&mut self, ev: &Event) -> Result<()> {
        self.release(ev)
    }
    fn ungate_tree(&mut self) -> Result<()> {
        self.ungate_tree()
    }
    fn rekey(&self, ev: &mut Event) {
        self.rekey(ev)
    }
    fn sleepers(&self, held: &[Event]) -> u32 {
        self.sleepers(held)
    }
    fn mutate(&mut self, ev: &Event, prog: &Path, judge: Option<(&Alice, &Canary)>, seed: u64, timeout: Duration) -> Result<Option<ExitStatus>> {
        self.mutate(ev, prog, judge, seed, timeout)
    }
    fn probe(&mut self, ev: &Event, alice: &Alice, canary: &Canary, timeout: Duration) -> Result<Option<Vec<Finding>>> {
        self.probe(ev, alice, canary, timeout)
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
}

//! GateBackend: park SUT threads at watched syscalls (seccomp user-notify),
//! let out-of-scope ones go, virtualize clocks/timed waits, and stop the whole
//! tree while the mutator runs.

mod clock;
mod mutate;
mod probe;
mod seccomp;
mod unwind;
mod view;
mod walk;

pub use clock::{Advance, DATE};
pub use view::{read_before, As};

use crate::gate::{self, GateMap};
use crate::name::{self, Maps};
use crate::oracle::{self, Alice, Canary, Finding};
use crate::pos::{Key, Keys};
use anyhow::{ensure, Context, Result};
use clock::VirtualClock;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Error;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime};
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
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_linkat,
    libc::SYS_symlinkat,
    libc::SYS_chdir,
    libc::SYS_exit_group,
];

/// Path-inspection syscalls whose resolved `tail` can precede a Check→Use race.
pub fn is_check(nr: i64) -> bool {
    matches!(
        nr,
        libc::SYS_newfstatat
            | libc::SYS_statx
            | libc::SYS_faccessat
            | libc::SYS_faccessat2
            | libc::SYS_readlinkat
    )
}

/// Path-acting syscalls that may consume a path previously checked.
pub fn is_use(nr: i64) -> bool {
    matches!(
        nr,
        libc::SYS_openat
            | libc::SYS_openat2
            | libc::SYS_fchmodat
            | libc::SYS_fchownat
            | libc::SYS_unlinkat
            | libc::SYS_mkdirat
            | libc::SYS_mknodat
            | libc::SYS_renameat
            | libc::SYS_renameat2
            | libc::SYS_linkat
            | libc::SYS_symlinkat
            | libc::SYS_chdir
    )
}

/// Ends the tree when one lookup of ours lasts `LOOKUP`: the target's path can lead
/// into a file system the target itself serves (FUSE), from a task that waits for us.
struct Watch {
    /// Odd: in a lookup.
    turn: Arc<AtomicU32>,
    hung: Arc<AtomicBool>,
    /// What waits for the ungated tree. Dropped with us: ends the thread.
    later: mpsc::Sender<Box<dyn FnOnce() + Send>>,
}

const LOOKUP: Duration = Duration::from_secs(5);

impl Watch {
    fn start(kill: impl Fn() -> bool + Send + 'static) -> Self {
        let (turn, hung, (later, jobs)) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicBool::new(false)), mpsc::channel::<Box<dyn FnOnce() + Send>>());
        let (t, h) = (turn.clone(), hung.clone());
        std::thread::spawn(move || {
            let mut last = 0;
            loop {
                match jobs.recv_timeout(LOOKUP) {
                    Ok(job) => {
                        job();
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                }
                let now = t.load(Relaxed);
                if now % 2 == 1 && now == last {
                    h.store(true, Relaxed);
                    kill();
                    return;
                }
                last = now;
            }
        });
        Self { turn, hung, later }
    }

    /// Run `job`, which may wait until the tree is ungated, on our thread. A new thread
    /// won't do: to make one waits for a kernel lock (cgroups) that a gated task may hold.
    fn later(&self, job: impl FnOnce() + Send + 'static) {
        let _ = self.later.send(Box::new(job));
    }

    fn check(&self) -> Result<()> {
        ensure!(!self.hung.load(Relaxed), "a path of the target leads into a file system that did not answer for {} s: the target serves it itself (FUSE), or it is too slow", LOOKUP.as_secs());
        Ok(())
    }

    fn lookup<T>(&self, f: impl FnOnce() -> T) -> T {
        self.turn.fetch_add(1, Relaxed);
        let r = f();
        self.turn.fetch_add(1, Relaxed);
        r
    }
}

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
    /// `exit_group` of a task whose root differs from host `/` (`chroot` / `pivot_root`).
    pub jailed: bool,
    pub keys: Keys,
    /// Resolved final name/inode keys of the syscall's path(s), from `walk::observe`.
    pub tail: Vec<Key>,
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
    fn quiet_epoch(&self) -> Result<Option<u64>>;
    fn poll(&mut self, timeout: Duration) -> Result<Poll>;
    fn advance_clock(&mut self, _step: Duration, _vbudget: Duration) -> Result<Advance> {
        Ok(Advance::None)
    }
    fn release(&mut self, ev: &Event) -> Result<()>;
    fn ungate_tree(&mut self) -> Result<()>;
    /// False: the target has killed the held thread.
    fn alive(&self, ev: &Event) -> bool;
    fn rekey(&self, ev: &mut Event);
    /// Is a thread asleep on a virtual timer?
    fn sleepers(&self) -> bool;
    fn mutate(&mut self, ev: &Event, prog: &Path, judge: Option<(&Alice, &Canary)>, seed: u64, timeout: Duration) -> Result<Option<ExitStatus>>;
    /// Whom and what to look for in a mount namespace that ends before the final hold.
    fn judge(&mut self, _alice: &Alice, _canary: &Canary, _has_oracle: bool) {}
    fn probe(&mut self, ev: &Event, alice: &Alice, canary: &Canary, oracle: Option<&Path>, timeout: Duration) -> Result<Option<Vec<Finding>>>;
    /// Run only the custom `--oracle` while the tree is gated at a jailed non-root `exit_group`.
    fn probe_oracle(&mut self, _ev: &Event, _alice: &Alice, _canary: &Canary, _oracle: &Path, _timeout: Duration) -> Result<Vec<Finding>> {
        Ok(vec![])
    }
    /// Once every task is gone, or at the deadline: as `probe`, for what was
    /// done after the final hold, or by a root that had none (killed, or its
    /// last thread ended by a raw `exit`).
    fn probe_rest(&mut self, _alice: &Alice, _canary: &Canary, _oracle: Option<&Path>, _timeout: Duration) -> Result<Option<Vec<Finding>>> {
        Ok(Some(vec![]))
    }
}

pub struct GateBackend {
    gate: GateMap,
    child: Child,
    notify: OwnedFd,
    clock: VirtualClock,
    /// `--scope` directories as walk keys; empty: everything is in scope.
    scope: Vec<Key>,
    /// Only the events whose walk alice could rebind are held; None: all.
    alice: Option<Alice>,
    gated: bool,
    /// Every path the tree issued: what the probe stats.
    footprint: BTreeSet<PathBuf>,
    /// A task may write after the final hold: others were alive then, or there was none.
    outlived: bool,
    /// `(old, new)` of every rename, in the order issued.
    renames: Vec<(PathBuf, PathBuf)>,
    /// The mount namespaces the tree's path syscalls came from, by their `/proc`
    /// link, a thread seen there, when it last was, and whether it was looked
    /// into since. Open: one that ends before the root still shows what it did.
    namespaces: BTreeMap<PathBuf, Namespace>,
    /// What to look for in one that has ended. None: nothing, or a look has failed.
    judge: Option<(Alice, Canary)>,
    /// Hold jailed non-root `exit_group` calls so custom `--oracle` inspects live containers.
    oracle_jail: bool,
    /// What was found there.
    hits: Vec<probe::Hit>,
    watch: Watch,
    idle: bool,
}

type Namespace = (Arc<File>, u32, SystemTime, bool);

/// Four descriptors each while a probe opens its views.
// ponytail: past it, one that ends before the root is not probed; raise RLIMIT_NOFILE too if a target needs more.
const NAMESPACES: usize = 32;

/// How long the tree waits for a look into a namespace that has ended. Longer: probed at the end alone.
const LOOK: Duration = Duration::from_secs(1);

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
        let mut clock = VirtualClock::new(&gate)?;
        let watch = Watch::start(gate.killer()?);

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
                // A session of its own: `kill 0` stops there, and the terminal, with its ^C, stays ours.
                if libc::setsid() < 0 {
                    return Err(Error::last_os_error());
                }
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
                let sent = seccomp::send_fd(sock_fd, fd as RawFd);
                // Also if it failed: our `exit_group` would wait for a listener only we hold.
                libc::close(fd as RawFd);
                sent
            });
        }
        // `cmd.spawn` waits for a child whose exec failed to end, but its
        // `exit_group` traps: let that go from here.
        let (child, notify) = std::thread::scope(|s| {
            let (ours, procs, run) = (&ours, &gate.procs, gate.run);
            let notify = s.spawn(move || {
                let notify = seccomp::recv_fd(ours.as_raw_fd()).context("receive seccomp listener")?;
                let mut fds = [&notify, ours].map(|f| libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                while unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {}
                let exe = |pid: &dyn std::fmt::Display| fs::read_link(format!("/proc/{pid}/exe")).ok();
                if fds[0].revents != 0 && gate::members(procs, run).first().is_some_and(|root| exe(root) == exe(&"self")) {
                    let req = seccomp::notif_recv(notify.as_raw_fd())?;
                    seccomp::notif_continue(notify.as_raw_fd(), req.id)?;
                }
                anyhow::Ok(notify)
            });
            // On this thread: a target's PR_SET_PDEATHSIG fires when the thread that forked it ends.
            let child = cmd.spawn();
            // Wake the other side: there is nothing left to watch.
            unsafe { libc::shutdown(ours.as_raw_fd(), libc::SHUT_RDWR) };
            (child, notify.join().unwrap())
        });
        let mut child = child.context("spawn SUT")?;
        match notify.and_then(|n| clock.listen(n.as_raw_fd()).map(|()| n)) {
            Ok(notify) => Ok(Self { gate, child, notify, clock, scope, alice: alice.cloned(), gated: false, footprint: BTreeSet::new(), renames: vec![], outlived: true, namespaces: BTreeMap::new(), judge: None, oracle_jail: false, hits: vec![], watch, idle: false }),
            Err(e) => {
                end(&gate, &mut child);
                Err(e)
            }
        }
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

    /// Every path the tree issued so far; forgets them.
    pub fn footprint(&mut self) -> BTreeSet<PathBuf> {
        std::mem::take(&mut self.footprint)
    }

    pub fn quiet(&self) -> Result<bool> {
        self.gate.quiet()
    }

    pub fn quiet_epoch(&self) -> Result<Option<u64>> {
        self.watch.check()?;
        self.gate.quiet_epoch()
    }

    /// Wait up to `timeout` for a held syscall, answering waits and
    /// wakeups meanwhile, then take whatever else is pending.
    pub fn poll(&mut self, timeout: Duration) -> Result<Poll> {
        let (mut events, start) = (Vec::new(), Instant::now());
        let mut wait = timeout.as_millis().min(i32::MAX as u128) as i32;
        let mut epevs = [unsafe { std::mem::zeroed::<libc::epoll_event>() }; 32];
        loop {
            let n = unsafe { libc::epoll_wait(self.clock.master_fd(), epevs.as_mut_ptr(), epevs.len() as i32, wait) };
            if n < 0 {
                let e = Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(e.into());
            }
            if n == 0 {
                break;
            }
            let mut hup = false;
            let mut got_notify = false;
            for ev in &epevs[..n as usize] {
                match ev.u64 {
                    clock::TOKEN_NOTIFY => {
                        if ev.events & libc::EPOLLIN as u32 != 0 {
                            got_notify = true;
                            events.extend(self.recv()?);
                        } else if ev.events & libc::EPOLLHUP as u32 != 0 {
                            hup = true;
                        }
                    }
                    clock::TOKEN_WAKE_RB => {
                        let wakes = self.gate.drain_wakes();
                        self.clock.on_wake_events(&self.gate, wakes)?;
                    }
                    seq => {
                        self.clock.on_io_ready(&self.gate, seq)?;
                    }
                }
            }
            if hup && !got_notify {
                self.gate.reads_ended()?;
                return Ok(if events.is_empty() { Poll::Closed } else { Poll::Events(events) });
            }
            // Threads that keep trapping never leave this empty; while they do, the tree is not quiet.
            if start.elapsed() > timeout + Duration::from_millis(100) && !self.gate.quiet()? {
                break;
            }
            // A thread just let go traps again soon: returning costs the caller a quiet check each time.
            if !events.is_empty() || start.elapsed() >= timeout {
                wait = 0;
            }
        }
        Ok(if events.is_empty() { Poll::Idle } else { Poll::Events(events) })
    }

    /// Advance the virtual clock to the earliest live deadline within `vbudget`,
    /// by `step` at most.
    pub fn advance_clock(&mut self, step: Duration, vbudget: Duration) -> Result<Advance> {
        self.clock.advance(&self.gate, step, vbudget)
    }

    /// The next trapped syscall. None: wait handled, task is gone,
    /// or out of scope and let go. The root's `exit_group` (and, with `--oracle`,
    /// any jailed task's `exit_group`) is always held.
    fn recv(&mut self) -> Result<Option<Event>> {
        let req = match seccomp::notif_recv(self.notify.as_raw_fd()) {
            Ok(req) => req,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::EINTR)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if self.clock.handle(&self.gate, &req)? {
            return Ok(None);
        }
        // No `?` until the syscall is let go, or its thread stays parked.
        let (tid, nr, args) = (req.pid, req.data.nr as i64, req.data.args);
        let walk::Observed { path, keys, tail, rebindable, in_root } = self.watch.lookup(|| walk::observe(tid, nr, &args, self.alice.as_ref()));
        let at = |arg: Option<usize>| arg.map(|d| args[d] as i32).filter(|&fd| fd != libc::AT_FDCWD);
        let paths = walk::path_args(nr);
        let dirfd = paths.first().and_then(|a| at(a.0));
        let root = fs::read_link(format!("/proc/{tid}/root")).unwrap_or_else(|_| "/".into());
        // Absolute, as the probe will stat it: from our root, also below a chroot.
        let absolute = |p: PathBuf, dirfd: Option<i32>, in_root: bool| {
            if p.is_absolute() && !in_root {
                return Some(root.join(p.strip_prefix("/").unwrap_or(&p)));
            }
            let mut d = fs::read_link(dirfd.map_or_else(|| format!("/proc/{tid}/cwd"), |fd| format!("/proc/{tid}/fd/{fd}"))).ok()?;
            d.push(if in_root { p.strip_prefix("/").unwrap_or(&p) } else { &p });
            Some(d)
        };
        // The new name of a rename or link too.
        let second = paths.get(1).and_then(|a| Some((walk::read_cstr(tid, args[a.1])?, at(a.0))));
        let new = second.clone().and_then(|(p, d)| absolute(p, d, false));
        let old = path.clone().and_then(|p| absolute(p, dirfd, in_root));
        let renamed = old.clone().zip(new.clone()).filter(|_| nr != libc::SYS_linkat);
        let back = renamed.clone().filter(|_| nr == libc::SYS_renameat2 && args[4] as u32 & libc::RENAME_EXCHANGE != 0).map(|(a, b)| (b, a));
        // From the task's own root too: alice may get to it there only, and its mount namespace may be another one.
        let below = |p: &PathBuf| Some(Path::new("/").join(p.strip_prefix(&root).ok()?));
        let renamed: Vec<_> = renamed.into_iter().chain(back).flat_map(|(a, b)| [below(&a).zip(below(&b)), Some((a, b))]).flatten().collect();
        let issued: Vec<_> = old.into_iter().chain(new).flat_map(|p| [below(&p), Some(p)]).flatten().collect();
        let mnt = format!("/proc/{tid}/ns/mnt");
        let namespace = fs::read_link(&mnt).ok().and_then(|l| {
            let kept = self.namespaces.get(&l).map(|ns| ns.0.clone());
            let ns = kept.or_else(|| (self.namespaces.len() < NAMESPACES).then(|| File::open(&mnt).ok().map(Arc::new))?)?;
            Some((l, (ns, tid, SystemTime::now(), false)))
        });
        let in_scope = (self.alice.is_none() || rebindable.is_some()) && (self.scope.is_empty() || self.scope.iter().any(|k| keys.reads.contains(k)));
        let jailed_exit = self.oracle_jail
            && nr == libc::SYS_exit_group
            && self.watch.lookup(|| {
                let open_id = |p: &str| File::options().read(true).custom_flags(libc::O_PATH).open(p).ok().and_then(|f| view::cached_id(&f));
                open_id(&format!("/proc/{tid}/root")).zip(open_id("/")).is_some_and(|(a, b)| a != b)
            });
        // Registers only for what may be held. None: it trapped outside SCHED_EXT; `quiet` will fail the run.
        let regs = if in_scope || nr == libc::SYS_exit_group { self.gate.sys_regs(tid) } else { None };
        self.follow();
        let Some((regs, tgid)) = regs.filter(|r| in_scope || r.1 == self.child.id() || jailed_exit) else {
            // A reply that lands proves the /proc reads were the notifying task's.
            if self.resume(req.id)? {
                self.footprint.extend(issued);
                self.renames.extend(renamed);
                self.seen_in(namespace);
            }
            return Ok(None);
        };
        let raw_maps = fs::read_to_string(format!("/proc/{tid}/maps")).unwrap_or_default();
        let maps = Maps::parse(&raw_maps);
        let (callsite, frames) = name::callsite(&unwind::unwind(tid, regs, &maps), &maps);
        let process = self.gate.name(tgid).unwrap_or_else(|| format!("?{tgid}"));
        // So does a valid id.
        if !self.id_valid(req.id) {
            return Ok(None);
        }
        self.footprint.extend(issued);
        self.renames.extend(renamed);
        self.seen_in(namespace);
        // The mutator gets the path alice can rebind.
        let (path, dirfd) = second.filter(|_| rebindable == Some(1)).map_or((path, dirfd), |(p, d)| (Some(p), d));
        Ok(Some(Event { id: req.id, tid, tgid, process, callsite, frames, nr, path, dirfd, in_root, jailed: jailed_exit, keys, tail, args }))
    }

    /// Before a syscall goes on. Whoever is in a namespace can read what was written so
    /// far, also if it only sleeps there. One that has ended is looked into now, not only
    /// at the end: what comes next may remove a mount point, which the kernel then
    /// detaches there too.
    fn follow(&mut self) {
        // A look waits on locks. Whoever closed the gate has been here before.
        if self.gated {
            return;
        }
        let now = SystemTime::now();
        for (l, (_, tid, last, _)) in &mut self.namespaces {
            let there = |t: &u32| fs::read_link(format!("/proc/{t}/ns/mnt")).is_ok_and(|at| at == *l);
            if *tid != 0 && !there(tid) {
                // It ended or left: follow another. 0: there is none.
                *tid = self.gate.members().into_iter().flat_map(threads).find(there).unwrap_or(0);
            }
            if *tid != 0 {
                *last = now;
            }
        }
        if !self.namespaces.values().any(|n| n.1 == 0 && !n.3) {
            return;
        }
        let Some((alice, canary)) = self.judge.take() else { return };
        // One that can't be looked into now (a FUSE server of the tree waits for us) is left to the end, as are all after it.
        if let Ok(Some((hits, _))) = self.look(None, true, &alice, &canary, None, Instant::now() + LOOK) {
            self.hits.extend(hits);
            self.namespaces.values_mut().for_each(|n| n.3 = n.1 == 0);
            self.judge = Some((alice, canary));
        }
    }

    /// A path syscall came from `namespace`.
    fn seen_in(&mut self, namespace: Option<(PathBuf, Namespace)>) {
        // A thread that is still there stays: a container's first outlives those that visit it.
        self.namespaces.extend(namespace.filter(|(l, _)| self.namespaces.get(l).is_none_or(|n| n.1 == 0)));
    }

    /// Re-walk a held event's keys after a mutation.
    pub fn rekey(&self, ev: &mut Event) {
        let obs = self.watch.lookup(|| walk::observe(ev.tid, ev.nr, &ev.args, None));
        if self.id_valid(ev.id) {
            ev.keys = obs.keys;
            ev.tail = obs.tail;
        }
    }

    fn id_valid(&self, id: u64) -> bool {
        seccomp::id_valid(self.notify.as_raw_fd(), id)
    }

    /// Let a held syscall run as issued.
    pub fn release(&mut self, ev: &Event) -> Result<()> {
        self.follow();
        self.clock.on_decision();
        self.resume(ev.id).map(drop)
    }

    /// False: the task is gone.
    fn resume(&self, id: u64) -> Result<bool> {
        match seccomp::notif_continue(self.notify.as_raw_fd(), id) {
            Err(e) if e.raw_os_error() != Some(libc::ENOENT) => Err(e.into()),
            r => Ok(r.is_ok()),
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

    pub fn sleepers(&self) -> bool {
        self.clock.sleepers()
    }

    /// Run the mutator `prog` at `ev` in the held task's view: judged, as alice
    /// and self-checked (None: the self-check failed); unjudged, as the task.
    /// Killed after `timeout`. Mutators must derive choices from CRFUZZ_SEED,
    /// never CRFUZZ_CANARY's name. Leaves the tree gated until the caller
    /// ungates it after answering `ev`.
    pub fn mutate(&mut self, ev: &Event, prog: &Path, judge: Option<(&Alice, &Canary)>, seed: u64, timeout: Duration) -> Result<Option<ExitStatus>> {
        self.idle = false;
        self.follow();
        let path = ev.path.as_ref().context("event has no path")?;
        // For openat2(RESOLVE_IN_ROOT), enter dirfd (or stay in the cwd) and pass the relative suffix.
        let mut_path = if ev.in_root {
            let rel = path.strip_prefix("/").unwrap_or(path);
            if rel.as_os_str().is_empty() { Path::new(".") } else { rel }
        } else {
            path.as_path()
        };
        let view = self.watch.lookup(|| match judge {
            Some((alice, canary)) => View::open(ev.tid, ev.dirfd, Some(mut_path), Some(canary), As::Alice(alice), || self.id_valid(ev.id)),
            None => View::open(ev.tid, ev.dirfd, Some(mut_path), None, As::Held, || self.id_valid(ev.id)),
        })?;
        let view = Arc::new(view.context("the held task's root is inside the canary")?);
        let before = self.watch.lookup(|| view.leads(mut_path, 0));
        // Gated only now: the view's lookups (the canary, through the task's
        // root) can block on a lock a gated task holds, and nothing would end
        // that gate before sched_ext's 30 s watchdog. The mutator, which closes it, has a timeout.
        self.gated = true;
        let r = mutate::run(self, mut_path, ev.nr, view.clone(), prog, judge, seed, timeout)?;
        // From the cache alone: a lookup can block as above.
        let after = view.leads(mut_path, libc::RESOLVE_CACHED);
        self.idle = before == after && after[0].is_ok() && after.iter().all(|i| matches!(i, Ok(_) | Err(Some(libc::ENOENT))));
        Ok(r)
    }

    /// The last mutation left the path it was given as it was: in the same
    /// directory, the same object (or none), leading to the same one, neither
    /// of them touched. False also where that can't be told.
    pub fn idle_mutation(&self) -> bool {
        self.idle
    }

    /// The read half at the final hold: as alice in each root and mount
    /// namespace of the tree, also in one no task is left in, and of ours, stat
    /// the footprint and mount points and look for the token; then the handles
    /// of every process of the tree that runs as alice, and any custom `oracle`
    /// program as root. None: the self-check failed. Leaves the tree gated, as
    /// `mutate` does; without `ev`, at the end of a run, never gates it.
    pub fn probe(&mut self, ev: Option<&Event>, alice: &Alice, canary: &Canary, oracle: Option<&Path>, timeout: Duration) -> Result<Option<Vec<Finding>>> {
        // One deadline for the whole probe: the tree is gated throughout.
        let end = Instant::now() + timeout;
        let phase = if ev.is_some() { "final_hold" } else { "post_exit" };
        let looked = self.look(ev, false, alice, canary, oracle.map(|p| (p, phase)), end);
        let found = match looked {
            Err(e) => Err(e),
            Ok(None) => Ok(None),
            Ok(Some((hits, custom))) => {
                let all = self.hits.iter().cloned().chain(hits).collect();
                match (probe::findings(self, all, alice, canary, end), custom) {
                    (Ok(mut found), Ok(more)) => {
                        found.extend(more);
                        found.sort();
                        found.dedup();
                        Ok(Some(found))
                    }
                    // What the canary already found still counts if the custom oracle errored.
                    (Ok(found), Err(e)) if !found.is_empty() => {
                        eprintln!("{e:#}");
                        Ok(Some(found))
                    }
                    (_, Err(e)) => Err(e),
                    (Err(e), Ok(_)) => Err(e),
                }
            }
        };
        self.outlived = self.gate.members().len() > 1;
        found
    }

    /// Run only the custom `oracle` as root while the tree is gated at a jailed
    /// non-root `exit_group`, with `CRFUZZ_PHASE=jail_exit`. Leaves the tree gated.
    pub fn probe_oracle(&mut self, alice: &Alice, canary: &Canary, oracle: &Path, timeout: Duration) -> Result<Vec<Finding>> {
        let end = Instant::now() + timeout;
        self.gated = true;
        match probe::look(self, &[], &BTreeSet::new(), BTreeSet::new(), alice, canary, Some((oracle, "jail_exit")), end)? {
            Some((_, custom)) => custom,
            None => Ok(vec![]),
        }
    }

    /// The part of `probe` that is done as alice (plus any custom `oracle` as
    /// root inside the same forked child). `ended`: only in the namespaces
    /// that have ended since the last look.
    fn look(&mut self, ev: Option<&Event>, ended: bool, alice: &Alice, canary: &Canary, oracle: Option<(&Path, &str)>, end: Instant) -> Result<Option<probe::Look>> {
        // A mount may show, or a path lead somewhere, in one root or mount
        // namespace alone. All opened before gating: they wait on locks.
        let place = |t: u32| -> Result<[PathBuf; 2]> { Ok([fs::read_link(format!("/proc/{t}/root"))?, fs::read_link(format!("/proc/{t}/ns/mnt"))?]) };
        let ours = unsafe { libc::gettid() } as u32;
        let (mut views, mut mounts, mut seen) = (vec![], vec![], BTreeSet::new());
        let footprint = self.renamed();
        let held = ev.map(|e| e.tid);
        let mut view = |t: u32, last: Option<SystemTime>, look: bool| -> Result<Option<View>> {
            let at = place(t)?;
            if seen.contains(&at) {
                return Ok(None);
            }
            // No task left in it: what was written later, nobody there could read.
            let until = last.filter(|_| !seen.iter().any(|s: &[PathBuf; 2]| s[1] == at[1]));
            mounts.push(oracle::mounts(&fs::read(format!("/proc/{t}/mountinfo"))?));
            if !look {
                // Its mounts alone: they tell where else a path is shown.
                seen.insert(at);
                return Ok(None);
            }
            let view = self.watch.lookup(|| View::open(t, None, None, Some(canary), As::Probe(alice), || ev.is_none_or(|e| t != e.tid || self.id_valid(e.id))));
            self.watch.check()?;
            let mut view = view?;
            view.iter_mut().for_each(|v| v.until = until);
            seen.insert(at);
            Ok(view)
        };
        for t in held.into_iter().chain([ours]).chain(self.gate.members().into_iter().flat_map(threads)) {
            match view(t, None, !ended) {
                // Dead, or it has just died.
                Err(_) if Some(t) != held && place(t).is_err() => {}
                r => views.extend(r?),
            }
        }
        for (ns, _, last, looked) in self.namespaces.values().filter(|n| !ended || n.1 == 0) {
            views.extend(view::within(ns, |t| view(t, Some(*last), !ended || !looked))?);
        }
        let shown = oracle::elsewhere(&footprint, &mounts);
        // A task still exiting must get to its end: the root is waited for.
        self.gated = ev.is_some();
        let hits = probe::look(self, &views, &footprint, shown, alice, canary, oracle, end);
        // Closing the last handle on a mount namespace waits for a kernel lock that a gated task may hold.
        self.watch.later(move || drop(views));
        hits
    }

    /// The footprint; what was below a renamed directory is below its new name too.
    // ponytail: doubles each time a target nests two directories into each other again; cap it if one does.
    fn renamed(&self) -> BTreeSet<PathBuf> {
        let mut all = self.footprint.clone();
        for (old, new) in &self.renames {
            let below: Vec<_> = all.range(old.clone()..).take_while(|p| p.starts_with(old)).map(|p| new.join(p.strip_prefix(old).expect("below"))).collect();
            all.extend(below);
        }
        all
    }
}

impl Backend for GateBackend {
    fn root_pid(&self) -> u32 {
        self.root_pid()
    }
    fn gated(&self) -> bool {
        self.gated()
    }
    fn quiet_epoch(&self) -> Result<Option<u64>> {
        self.quiet_epoch()
    }
    fn poll(&mut self, timeout: Duration) -> Result<Poll> {
        self.poll(timeout)
    }
    fn advance_clock(&mut self, step: Duration, vbudget: Duration) -> Result<Advance> {
        self.advance_clock(step, vbudget)
    }
    fn release(&mut self, ev: &Event) -> Result<()> {
        self.release(ev)
    }
    fn ungate_tree(&mut self) -> Result<()> {
        self.ungate_tree()
    }
    fn alive(&self, ev: &Event) -> bool {
        self.id_valid(ev.id)
    }
    fn rekey(&self, ev: &mut Event) {
        self.rekey(ev)
    }
    fn sleepers(&self) -> bool {
        self.sleepers()
    }
    fn mutate(&mut self, ev: &Event, prog: &Path, judge: Option<(&Alice, &Canary)>, seed: u64, timeout: Duration) -> Result<Option<ExitStatus>> {
        self.mutate(ev, prog, judge, seed, timeout)
    }
    fn judge(&mut self, alice: &Alice, canary: &Canary, has_oracle: bool) {
        self.judge = Some((alice.clone(), canary.share()));
        self.oracle_jail = has_oracle;
    }
    fn probe(&mut self, ev: &Event, alice: &Alice, canary: &Canary, oracle: Option<&Path>, timeout: Duration) -> Result<Option<Vec<Finding>>> {
        self.probe(Some(ev), alice, canary, oracle, timeout)
    }
    fn probe_oracle(&mut self, _ev: &Event, alice: &Alice, canary: &Canary, oracle: &Path, timeout: Duration) -> Result<Vec<Finding>> {
        self.probe_oracle(alice, canary, oracle, timeout)
    }
    fn probe_rest(&mut self, alice: &Alice, canary: &Canary, oracle: Option<&Path>, timeout: Duration) -> Result<Option<Vec<Finding>>> {
        if !self.outlived {
            return Ok(Some(vec![]));
        }
        self.probe(None, alice, canary, oracle, timeout)
    }
}

impl GateBackend {
    /// Kill the tree. False: some of it is left, and may yet finish the syscall it is in.
    pub fn end(&mut self) -> bool {
        // A gated task can't die.
        if self.gated {
            let _ = self.ungate_tree();
        }
        end(&self.gate, &mut self.child)
    }
}

impl Drop for GateBackend {
    fn drop(&mut self) {
        if !self.gate.members().is_empty() {
            self.end();
        }
    }
}

/// Kill the ungated tree; the root leaves it only once reaped, and may die only
/// after the rest: it can wait in the kernel for a FUSE server of the tree.
fn end(gate: &GateMap, child: &mut Child) -> bool {
    let killed = std::thread::scope(|s| {
        s.spawn(|| {
            let _ = child.kill();
            let _ = child.wait();
        });
        gate.kill()
    });
    // Its second is over before a root that is slow to die.
    let killed = killed || gate.kill();
    if !killed {
        eprintln!("run {}: tasks of the SUT tree are still alive", gate.run);
    }
    killed
}

/// Each may have a root, a mount namespace and ids of its own, and outlive the first.
fn threads(tgid: u32) -> Vec<u32> {
    fs::read_dir(format!("/proc/{tgid}/task")).into_iter().flatten().filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect()
}

/// `<prefix><pid>-<n>` whose pid is gone: left by a crfuzz that died.
fn stale(name: &str, prefix: &str) -> bool {
    let pid = name.strip_prefix(prefix).and_then(|r| r.split_once('-')?.0.parse::<u32>().ok());
    pid.is_some_and(gate::dead)
}

/// At startup: end dead crfuzz processes' runs and private copies; count,
/// never remove, their canaries.
pub fn sweep() {
    let names = |dir: &str| fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok());
    if let Ok(left @ 1..) = gate::sweep() {
        eprintln!("{left} stale runs still have tasks alive");
    }
    let work = format!("{}/work", oracle::ROOT);
    for n in names(&work).filter(|n| n.parse().is_ok_and(gate::dead)) {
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
    fn watched_syscalls_classified_exhaustively() {
        let (mut checks, mut uses, mut other) = (0, 0, 0);
        for &nr in WATCHED {
            let (c, u) = (is_check(nr), is_use(nr));
            assert!(!(c && u), "syscall {nr} classified as both check and use");
            if c {
                checks += 1;
                assert!(!walk::path_args(nr).is_empty(), "check syscall {nr} has no path_args");
            } else if u {
                uses += 1;
                assert!(!walk::path_args(nr).is_empty(), "use syscall {nr} has no path_args");
            } else {
                assert_eq!(nr, libc::SYS_exit_group, "unclassified watched syscall {nr}");
                assert!(walk::path_args(nr).is_empty());
                other += 1;
            }
        }
        assert_eq!((checks, uses, other), (5, 12, 1));
    }
}

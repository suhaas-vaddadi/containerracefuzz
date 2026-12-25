//! Per-run deterministic virtual clock and virtualization of timed waits
//! (`nanosleep`, `epoll_pwait`, `ppoll`, `pselect6`, timed `futex`). Clock reads
//! get its time in the kernel: `clock_read` in `main.bpf.c`.

use super::seccomp;
use crate::gate::{dead, GateMap, WakeEvent, WAKE_FUTEX, WAKE_SIGNAL};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Error;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

/// Starting virtual `CLOCK_MONOTONIC` (1000 s: avoids underflow on subtractions).
const VCLOCK_MONO_EPOCH: u64 = 1_000_000_000_000;
/// Starting virtual `CLOCK_REALTIME`, in Unix seconds, unless `DATE` is set.
const VCLOCK_REAL_EPOCH: u64 = 1_700_000_000;
/// Set for a campaign to when it began: files have the real date.
pub const DATE: &str = "CRFUZZ_DATE";

/// Master epoll tokens: 0 = seccomp notify, 1 = BPF wake ringbuf, >=2 = waiter seq.
pub(super) const TOKEN_NOTIFY: u64 = 0;
pub(super) const TOKEN_WAKE_RB: u64 = 1;
const TOKEN_WAITER_BASE: u64 = 2;

/// Sub-10 µs sleeps (Go `stealWork` `usleep(3)`) act as yields rather than
/// parking a Go P on `g0` (which would block STW), capped to prevent spin-livelocks.
const MICRO_BACKOFF_NS: u64 = 10_000;
const MICRO_BACKOFF_LIMIT: u32 = 64;

const NS_PER_SEC: u64 = 1_000_000_000;

/// The most real time that a process outside the tree (systemd, say) has to answer before a jump.
// ponytail: a slower answer still comes too late; make it a flag if a target has one.
const GRACE: Duration = Duration::from_millis(200);
/// Shorter waits than this get no such time. Less than 1 s: of a `sleep 1` a bit may be over.
const FAR: Duration = Duration::from_millis(500);
/// How exactly we know when a kernel timer fires.
const ABOUT: Duration = Duration::from_millis(10);
const FUTEX_CMD_MASK: u32 = !0x180;
const FUTEX_WAIT: u32 = 0;
const FUTEX_WAIT_BITSET: u32 = 9;
const FUTEX_CLOCK_REALTIME: u32 = 256;
/// The kernel starts the syscall again once it has handled what waits for the thread, or fails it
/// with EINTR if a handler ran.
const ERESTARTNOHAND: i32 = 514;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Advance {
    /// No live virtual timers are parked.
    None,
    /// Earliest live deadline exceeds the run's virtual timeout budget.
    PastDeadline,
    /// Advanced `vnow` to the earliest deadline and woke at least one sleeper.
    Woke,
}

/// What becomes of a call; `Err`: it fails with this `-errno`.
type Handled = Result<Answer, i32>;

enum Answer {
    Val(i64),
    /// The kernel runs it.
    Go,
    /// Parked: it is answered later.
    Later,
    /// We can't: the run says nothing.
    Unsupported(String),
}

enum WaitKind {
    Sleep { rmtp: u64, abs: bool },
    /// The target's epoll, or a new one over what it polls.
    Fds { ep: OwnedFd },
    /// `key`: see `futex_watch_key` in `main.bpf.c`.
    Futex { key: (u32, u64), bitset: u32 },
    /// `sigtimedwait`: until a signal its mask lets in.
    Signal,
}

/// Its number, address and arguments.
type Call = (i32, u64, [u64; 6]);

struct Waiter {
    req: libc::seccomp_notif,
    tgid: u32,
    deadline: u64,
    /// The signals it blocks for the wait alone.
    mask: Option<u64>,
    kind: WaitKind,
}

pub(super) struct VirtualClock {
    vnow: u64,
    /// `CLOCK_REALTIME` when the run starts.
    real_epoch: u64,
    notify: RawFd,
    master_epfd: OwnedFd,
    next_seq: u64,
    /// By token: in the order they came.
    waiters: BTreeMap<u64, Waiter>,
    deadlines: BTreeSet<(u64, u64)>,
    micro_budget: HashMap<u32, u32>,
    /// By tid: the call that the kernel starts again, and its deadline.
    restarts: HashMap<u32, (Call, u64)>,
    /// The kernel's own timers, by process, syscall and id: when they are due in virtual time, and in real time.
    timers: HashMap<(u32, i64, u64), (u64, Instant)>,
    /// The gate's epoch when a far jump was first asked for, and when that was.
    far: Option<(u64, Instant)>,
}

impl VirtualClock {
    /// Before the target runs: it may read the clock at once.
    pub(super) fn new(gate: &GateMap) -> Result<Self> {
        let master_epfd = epoll_create().map_err(|e| Error::from_raw_os_error(-e)).context("epoll_create1")?;
        epoll_ctl(&master_epfd, libc::EPOLL_CTL_ADD, gate.wake_epoll_fd(), libc::EPOLLIN as u32, TOKEN_WAKE_RB).context("epoll_ctl add wake_rb_fd")?;
        let date = std::env::var(DATE).map_or(Ok(VCLOCK_REAL_EPOCH), |d| d.parse()).with_context(|| format!("{DATE}: not Unix seconds"))?;
        let mut clock = Self {
            vnow: 0,
            real_epoch: date.saturating_mul(NS_PER_SEC),
            notify: -1,
            master_epfd,
            next_seq: TOKEN_WAITER_BASE,
            waiters: BTreeMap::new(),
            deadlines: BTreeSet::new(),
            micro_budget: HashMap::new(),
            restarts: HashMap::new(),
            timers: HashMap::new(),
            far: None,
        };
        clock.set_now(gate, VCLOCK_MONO_EPOCH)?;
        Ok(clock)
    }

    /// The waits come from the seccomp listener `notify`.
    pub(super) fn listen(&mut self, notify: RawFd) -> Result<()> {
        self.notify = notify;
        epoll_ctl(&self.master_epfd, libc::EPOLL_CTL_ADD, notify, libc::EPOLLIN as u32, TOKEN_NOTIFY).context("epoll_ctl add notify_fd")
    }

    pub(super) fn master_fd(&self) -> RawFd {
        self.master_epfd.as_raw_fd()
    }

    pub(super) fn on_decision(&mut self) {
        self.micro_budget.clear();
    }

    /// Is a thread parked that still lives?
    pub(super) fn sleepers(&self) -> bool {
        self.waiters.values().any(|w| self.alive(w))
    }

    fn alive(&self, w: &Waiter) -> bool {
        seccomp::id_valid(self.notify, w.req.id)
    }

    /// Handle a timed wait. False: `req` is none.
    pub(super) fn handle(&mut self, gate: &GateMap, req: &libc::seccomp_notif) -> Result<bool> {
        let a = req.data.args;
        let handled = match req.data.nr as i64 {
            libc::SYS_nanosleep => self.nanosleep(gate, req, libc::CLOCK_MONOTONIC, 0, a[0], a[1]),
            libc::SYS_clock_nanosleep => self.nanosleep(gate, req, a[0] as i32, a[1] as i32, a[2], a[3]),
            libc::SYS_epoll_pwait | libc::SYS_epoll_pwait2 => self.epoll(gate, req),
            libc::SYS_ppoll | libc::SYS_pselect6 => self.poll(gate, req),
            libc::SYS_rt_sigtimedwait => self.sigtimedwait(gate, req),
            libc::SYS_setitimer | libc::SYS_timer_settime | libc::SYS_timerfd_settime | libc::SYS_timer_delete => self.timer(gate, req),
            libc::SYS_futex => {
                let handled = self.futex(gate, req);
                if !matches!(handled, Ok(Answer::Later)) {
                    gate.unwatch_futex(req.pid);
                }
                handled
            }
            seccomp::SYS_FUTEX_WAIT | seccomp::SYS_FUTEX_WAITV => Err(-libc::ENOSYS),
            _ => return Ok(false),
        };
        self.answer(req.id, handled)?;
        Ok(true)
    }

    /// False: the task was already gone.
    fn answer(&self, id: u64, handled: Handled) -> Result<bool> {
        let sent = match handled {
            Ok(Answer::Val(v)) => seccomp::notif_reply(self.notify, id, v, 0),
            Err(e) => seccomp::notif_reply(self.notify, id, 0, e),
            Ok(Answer::Go) => seccomp::notif_continue(self.notify, id),
            Ok(Answer::Later) => return Ok(true),
            Ok(Answer::Unsupported(why)) => bail!("virtual clock: {why}"),
        };
        match sent {
            Err(e) if e.raw_os_error() != Some(libc::ENOENT) => Err(e.into()),
            r => Ok(r.is_ok()),
        }
    }

    fn set_now(&mut self, gate: &GateMap, now: u64) -> Result<()> {
        self.vnow = now;
        let elapsed = now - VCLOCK_MONO_EPOCH;
        gate.set_clock([now, self.real_epoch.saturating_add(elapsed), elapsed])
    }

    fn nanosleep(&mut self, gate: &GateMap, req: &libc::seccomp_notif, clk_id: i32, flags: i32, rqtp: u64, rmtp: u64) -> Handled {
        let Some((_, tgid)) = gate.sys_regs(req.pid) else { return Ok(Answer::Go) };
        // CPU time stays real; the rest are errors.
        if !matches!(clk_id, libc::CLOCK_MONOTONIC | libc::CLOCK_BOOTTIME | libc::CLOCK_BOOTTIME_ALARM | libc::CLOCK_REALTIME | libc::CLOCK_REALTIME_ALARM | libc::CLOCK_TAI) {
            return Ok(Answer::Go);
        }
        let ns = read_timespec(req.pid, rqtp)?;
        let abs = flags & libc::TIMER_ABSTIME != 0;
        let deadline = if abs { self.at(clk_id, ns) } else { self.deadline(req, ns) };
        if deadline <= self.vnow {
            return Ok(Answer::Val(0));
        }
        // Bounded pass-through for sub-10us spin-backoffs (Go stealWork usleep(3)).
        if !abs && ns <= MICRO_BACKOFF_NS {
            let used = self.micro_budget.entry(req.pid).or_default();
            if *used < MICRO_BACKOFF_LIMIT {
                *used += 1;
                return Ok(Answer::Val(0));
            }
        }
        self.park(gate, Waiter { req: *req, tgid, deadline, mask: None, kind: WaitKind::Sleep { rmtp, abs } })
    }

    fn epoll(&mut self, gate: &GateMap, req: &libc::seccomp_notif) -> Handled {
        let a = req.data.args;
        let Some((_, tgid)) = gate.sys_regs(req.pid) else { return Ok(Answer::Go) };
        let ns = if req.data.nr as i64 == libc::SYS_epoll_pwait2 { read_timespec(req.pid, a[3])? } else { (a[3] as i32).max(0) as u64 * 1_000_000 };
        if ns == 0 {
            return Ok(Answer::Go);
        }
        let mask = read_mask(req.pid, a[4], a[5])?;
        if a[2] as i32 <= 0 {
            return Err(-libc::EINVAL);
        }
        let ep = getfd(&pidfd(req.pid)?, a[0] as i32)?;
        let deadline = self.deadline(req, ns);
        if let Some(n) = self.ready(req, &ep, vec![], deadline)? {
            return Ok(Answer::Val(n));
        }
        self.park(gate, Waiter { req: *req, tgid, deadline, mask, kind: WaitKind::Fds { ep } })
    }

    fn poll(&mut self, gate: &GateMap, req: &libc::seccomp_notif) -> Handled {
        let a = req.data.args;
        let select = req.data.nr as i64 == libc::SYS_pselect6;
        let (n, timeout, mask) = if select { (a[0] as i32, a[4], read_pair(req.pid, a[5])?) } else { (a[1] as i32, a[2], [a[3], a[4]]) };
        let Some((_, tgid)) = gate.sys_regs(req.pid) else { return Ok(Answer::Go) };
        let ns = read_timespec(req.pid, timeout)?;
        if ns == 0 || n < 0 {
            return Ok(Answer::Go);
        }
        let mask = read_mask(req.pid, mask[0], mask[1])?;
        if n > 1024 {
            return Ok(Answer::Unsupported(format!("a poll or select of {n} > 1024 fds")));
        }
        let asked: Vec<(i32, u32)> = if select {
            let sets = read_fd_sets(req, n as usize)?;
            (0..n).map(|fd| (fd, (0..3).filter(|&i| sets[i].get(fd as usize / 8).is_some_and(|b| b & 1 << (fd % 8) != 0)).fold(0, |ev, i| ev | SELECT[i]))).filter(|f| f.1 != 0).collect()
        } else {
            read_pollfds(req, n as usize)?.iter().map(|p| (p.fd, p.events as u16 as u32)).collect()
        };
        let Ok(ep) = epoll_create() else { return Ok(Answer::Unsupported("no fd left for an epoll".into())) };
        let target = pidfd(req.pid)?;
        // Our copies hold what they are of open (a pipe's end, a port, a FUSE server): only until all are added,
        // as an epoll tells a file twice from its fd.
        let (mut copies, mut hits) = (vec![], vec![]);
        for (i, &(fd, events)) in asked.iter().enumerate().filter(|(_, f)| f.0 >= 0) {
            let i = if select { fd as u64 } else { i as u64 };
            let copy = match getfd(&target, fd) {
                Ok(copy) => copy,
                Err(e) if e == -libc::EBADF && !select => {
                    hits.push((i, libc::POLLNVAL as u32));
                    continue;
                }
                Err(e) if e == -libc::EBADF => return Err(e),
                Err(e) => return Ok(Answer::Unsupported(format!("copy fd {fd} of {}: errno {}", req.pid, -e))),
            };
            match epoll_ctl(&ep, libc::EPOLL_CTL_ADD, copy.as_raw_fd(), events, i) {
                Ok(()) => copies.push(copy),
                // A regular file: always ready.
                Err(e) if e.raw_os_error() == Some(libc::EPERM) => hits.extend(Some((i, events & (SELECT[0] | SELECT[1]))).filter(|h| h.1 != 0)),
                Err(e) => return Ok(Answer::Unsupported(format!("epoll_ctl for fd {fd} of {}: {e}", req.pid))),
            }
        }
        drop(copies);
        let deadline = self.deadline(req, ns);
        if let Some(n) = self.ready(req, &ep, hits, deadline)? {
            return Ok(Answer::Val(n));
        }
        self.park(gate, Waiter { req: *req, tgid, deadline, mask, kind: WaitKind::Fds { ep } })
    }

    fn sigtimedwait(&mut self, gate: &GateMap, req: &libc::seccomp_notif) -> Handled {
        let a = req.data.args;
        let Some((_, tgid)) = gate.sys_regs(req.pid) else { return Ok(Answer::Go) };
        let Some(set) = read_mask(req.pid, a[0], a[3])? else { return Err(-libc::EFAULT) };
        let ns = read_timespec(req.pid, a[2])?;
        if ns == 0 {
            return Ok(Answer::Go);
        }
        let deadline = self.deadline(req, ns);
        self.park(gate, Waiter { req: *req, tgid, deadline, mask: Some(!set), kind: WaitKind::Signal })
    }

    /// A timer runs in real time, as what it guards may wait for something outside. The clock does not jump over it.
    // ponytail: only its first expiry, or a periodic one would hold every sleep to real time.
    fn timer(&mut self, gate: &GateMap, req: &libc::seccomp_notif) -> Handled {
        let (a, nr) = (req.data.args, req.data.nr as i64);
        let Some((_, tgid)) = gate.sys_regs(req.pid) else { return Ok(Answer::Go) };
        self.timers.remove(&(tgid, nr, a[0]));
        let (new, unit) = match nr {
            libc::SYS_setitimer if a[0] as i32 == libc::ITIMER_REAL => (a[1], 1000),
            libc::SYS_timer_settime | libc::SYS_timerfd_settime => (a[2], 1),
            libc::SYS_timer_delete => {
                self.timers.remove(&(tgid, libc::SYS_timer_settime, a[0]));
                return Ok(Answer::Go);
            }
            _ => return Ok(Answer::Go),
        };
        // What the kernel refuses it refuses itself.
        let Ok([sec, sub]) = read_pair(req.pid, new.saturating_add(16)) else { return Ok(Answer::Go) };
        let sub = sub.saturating_mul(unit);
        let mut ns = sec.saturating_mul(NS_PER_SEC).saturating_add(sub);
        if new == 0 || ns == 0 || sub >= NS_PER_SEC || (sec as i64) < 0 {
            return Ok(Answer::Go);
        }
        let mut answer = Answer::Go;
        if unit == 1 && a[1] as i32 & libc::TIMER_ABSTIME != 0 {
            // The kernel's clock says another time: the timer needs one that is as far off. No clock near 0 says a time near the date.
            let clk = if ns < self.real_epoch / 2 { libc::CLOCK_MONOTONIC } else { libc::CLOCK_REALTIME };
            ns = self.at(clk, ns).saturating_sub(self.vnow).max(1);
            if nr == libc::SYS_timerfd_settime {
                let every = read_pair(req.pid, new)?;
                answer = Answer::Val(self.set_timerfd(req, every, ns)?);
            } else {
                // ponytail: only the process itself can set its POSIX timer, from its own memory: the time there changes.
                let mut now: libc::timespec = unsafe { std::mem::zeroed() };
                unsafe { libc::clock_gettime(clk, &mut now) };
                let real = (now.tv_sec as u64 * NS_PER_SEC + now.tv_nsec as u64).saturating_add(ns);
                vm_write(req.pid, new + 16, &ns_to_timespec(real))?;
            }
        }
        if let Some(due) = Instant::now().checked_add(Duration::from_nanos(ns)) {
            self.timers.insert((tgid, nr, a[0]), (self.vnow.saturating_add(ns), due));
        }
        Ok(answer)
    }

    /// `timerfd_settime` of a timer due `ns` from now, by us: the target's memory stays as it is.
    fn set_timerfd(&self, req: &libc::seccomp_notif, every: [u64; 2], ns: u64) -> Result<i64, i32> {
        let a = req.data.args;
        let ts = |sec: u64, nsec: u64| libc::timespec { tv_sec: sec as i64, tv_nsec: nsec as i64 };
        let new = libc::itimerspec { it_interval: ts(every[0], every[1]), it_value: ts(ns / NS_PER_SEC, ns % NS_PER_SEC) };
        let mut old = [new];
        let fd = getfd(&pidfd(req.pid)?, a[0] as i32)?;
        if unsafe { libc::timerfd_settime(fd.as_raw_fd(), a[1] as i32 & !libc::TFD_TIMER_ABSTIME, &new, old.as_mut_ptr()) } < 0 {
            return Err(-Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL));
        }
        if a[3] != 0 {
            vm_write(req.pid, a[3], bytes(&old))?;
        }
        Ok(0)
    }

    /// The clock may jump to `target`: no timer is due before. When one fires the clock already says so.
    fn no_timer_before(&mut self, gate: &GateMap, target: u64) -> Result<bool> {
        self.timers.retain(|&(tgid, nr, id), _| match nr {
            libc::SYS_timerfd_settime => fs::read_link(format!("/proc/{tgid}/fd/{id}")).is_ok_and(|l| l.as_os_str() == "anon_inode:[timerfd]"),
            _ => !dead(tgid),
        });
        let Some((&key, &(due, real))) = self.timers.iter().filter(|t| t.1 .0 < target).min_by_key(|t| t.1 .0) else { return Ok(true) };
        if Instant::now() + ABOUT >= real {
            self.set_now(gate, self.vnow.max(due))?;
        }
        if real.elapsed() >= ABOUT {
            self.timers.remove(&key);
        }
        Ok(false)
    }

    /// When a wait of `ns` from now ends: one that a signal or a freeze broke off keeps its end.
    fn deadline(&mut self, req: &libc::seccomp_notif, ns: u64) -> u64 {
        self.restarts.remove(&req.pid).filter(|r| r.0 == call(req)).map_or(self.vnow.saturating_add(ns), |r| r.1)
    }

    /// `ns` of a clock on ours.
    fn at(&self, clk_id: i32, ns: u64) -> u64 {
        abs_to_mono(self.real_epoch, clk_id, ns)
    }

    /// Tell `req` of `hits` and what else is ready on `ep`. None: nothing is.
    fn ready(&self, req: &libc::seccomp_notif, ep: &OwnedFd, mut hits: Vec<(u64, u32)>, deadline: u64) -> Result<Option<i64>, i32> {
        let a = req.data.args;
        let own = !matches!(req.data.nr as i64, libc::SYS_ppoll | libc::SYS_pselect6);
        let mut buf = vec![unsafe { std::mem::zeroed::<libc::epoll_event>() }; if own { a[2].min(4096) as usize } else { 1024 }];
        let n = unsafe { libc::epoll_wait(ep.as_raw_fd(), buf.as_mut_ptr(), buf.len() as i32, 0) };
        if n < 0 {
            return Err(-Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL));
        }
        let buf = &buf[..n as usize];
        if own {
            if n > 0 && seccomp::id_valid(self.notify, req.id) {
                vm_write(req.pid, a[1], bytes(buf))?;
            }
            return Ok((n > 0).then_some(n as i64));
        }
        hits.extend(buf.iter().map(|e| (e.u64, e.events)));
        if hits.is_empty() {
            return Ok(None);
        }
        self.tell(req, &hits, deadline).map(Some)
    }

    /// End a poll or select with `hits`: what it writes and returns.
    fn tell(&self, req: &libc::seccomp_notif, hits: &[(u64, u32)], deadline: u64) -> Result<i64, i32> {
        let a = req.data.args;
        if !seccomp::id_valid(self.notify, req.id) {
            return Ok(0);
        }
        let left = ns_to_timespec(deadline.saturating_sub(self.vnow));
        if req.data.nr as i64 == libc::SYS_ppoll {
            let mut pfds = read_pollfds(req, a[1] as usize)?;
            pfds.iter_mut().for_each(|p| p.revents = 0);
            hits.iter().for_each(|h| pfds[h.0 as usize].revents = h.1 as i16);
            if !pfds.is_empty() {
                vm_write(req.pid, a[0], bytes(&pfds))?;
            }
            let _ = vm_write(req.pid, a[2], &left);
            return Ok(hits.len() as i64);
        }
        let (err, hup) = (libc::EPOLLERR as u32, libc::EPOLLHUP as u32);
        let asked = read_fd_sets(req, a[0] as usize)?;
        let (mut n, mut out) = (0, asked.clone());
        // Where nobody asked for its error or hang-up the kernel waits on; an epoll can't: tell of it then.
        for or in [[err | hup, err, 0], [err | hup; 3]] {
            for (i, set) in out.iter_mut().enumerate() {
                set.fill(0);
                for &(fd, _) in hits.iter().filter(|h| h.1 & (SELECT[i] | or[i]) != 0) {
                    let Some(b) = set.get_mut(fd as usize / 8) else { continue };
                    let bit = asked[i][fd as usize / 8] & 1 << (fd % 8);
                    *b |= bit;
                    n += (bit != 0) as i64;
                }
            }
            if n > 0 {
                break;
            }
        }
        for (i, set) in out.iter().enumerate().filter(|(_, s)| !s.is_empty()) {
            vm_write(req.pid, a[1 + i], set)?;
        }
        let _ = vm_write(req.pid, a[4], &left);
        Ok(n)
    }

    /// `save_regs` watches the futex since before the trap: what wakes it from then on counts.
    fn futex(&mut self, gate: &GateMap, req: &libc::seccomp_notif) -> Handled {
        let (a, op) = (req.data.args, req.data.args[1] as u32);
        // It could not: that has already failed the run.
        let Some((offset, owner, start_seq)) = gate.futex_entry(req.pid) else { return Ok(Answer::Go) };
        let Some((_, tgid)) = gate.sys_regs(req.pid) else { return Ok(Answer::Go) };
        let (uaddr, key) = (a[0], (owner, offset));
        if uaddr & 3 != 0 {
            return Err(-libc::EINVAL);
        }
        let ns = read_timespec(req.pid, a[3])?;
        let realtime = op & FUTEX_CLOCK_REALTIME != 0;
        let (deadline, bitset) = match op & FUTEX_CMD_MASK {
            FUTEX_WAIT if realtime => return Err(-libc::ENOSYS),
            FUTEX_WAIT => (self.deadline(req, ns), !0),
            FUTEX_WAIT_BITSET if a[5] as u32 == 0 => return Err(-libc::EINVAL),
            FUTEX_WAIT_BITSET => {
                let clk = if realtime { libc::CLOCK_REALTIME } else { libc::CLOCK_MONOTONIC };
                (self.at(clk, ns), a[5] as u32)
            }
            _ => return Ok(Answer::Go),
        };
        // The word first, then `wake_seq`.
        let mut word = [0u8; 4];
        vm_read(req.pid, uaddr, &mut word)?;
        if u32::from_ne_bytes(word) != a[2] as u32 {
            return Err(-libc::EAGAIN);
        }
        if gate.futex_wake_seq(key.0, key.1) != Some(start_seq) {
            return Ok(Answer::Val(0));
        }
        if deadline <= self.vnow {
            return Err(-libc::ETIMEDOUT);
        }
        self.park(gate, Waiter { req: *req, tgid, deadline, mask: None, kind: WaitKind::Futex { key, bitset } })
    }

    /// Park `w`, unless a signal is there for it.
    fn park(&mut self, gate: &GateMap, w: Waiter) -> Handled {
        let seq = self.next_seq;
        self.next_seq += 1;
        if let WaitKind::Fds { ep } = &w.kind {
            if let Err(e) = epoll_ctl(&self.master_epfd, libc::EPOLL_CTL_ADD, ep.as_raw_fd(), (libc::EPOLLIN | libc::EPOLLONESHOT) as u32, seq) {
                return Ok(Answer::Unsupported(format!("nested epoll_ctl failed (tid={}): {e}", w.req.pid)));
            }
        }
        let hit = gate.set_vsleep(w.tgid, w.req.pid, 1);
        if hit || w.lets_in_pending() {
            gate.set_vsleep(w.tgid, w.req.pid, -1);
            self.detach_waiter_resources(gate, &w);
            return self.interrupted(&w, hit);
        }
        self.deadlines.insert((w.deadline, seq));
        self.waiters.insert(seq, w);
        Ok(Answer::Later)
    }

    fn detach_waiter_resources(&self, gate: &GateMap, w: &Waiter) {
        match &w.kind {
            WaitKind::Fds { ep } => {
                let _ = epoll_ctl(&self.master_epfd, libc::EPOLL_CTL_DEL, ep.as_raw_fd(), 0, 0);
            }
            WaitKind::Futex { .. } => gate.unwatch_futex(w.req.pid),
            WaitKind::Sleep { .. } | WaitKind::Signal => {}
        }
    }

    /// `hit`: a signal waits for `w`. Else for its mask, which only the kernel can put on.
    fn interrupted(&mut self, w: &Waiter, hit: bool) -> Handled {
        let a = w.req.data.args;
        let left = match (&w.kind, w.req.data.nr as i64) {
            (WaitKind::Sleep { rmtp, abs: false }, _) => *rmtp,
            (_, libc::SYS_ppoll) => a[2],
            (_, libc::SYS_pselect6) => a[4],
            _ => 0,
        };
        if left != 0 && self.alive(w) {
            let _ = vm_write(w.req.pid, left, &ns_to_timespec(w.deadline.saturating_sub(self.vnow)));
        }
        // With a handler, or the signal that a sigtimedwait takes, the call ends, and an equal one is a new one.
        let [thread, process, blocked, caught] = signals(w.req.pid);
        let blocked = if hit { blocked } else { w.mask.unwrap_or(blocked) };
        if (hit || !matches!(w.kind, WaitKind::Signal)) && (thread | process) & !blocked & caught == 0 {
            self.restarts.insert(w.req.pid, (call(&w.req), w.deadline));
        }
        if hit { Err(-ERESTARTNOHAND) } else { Ok(Answer::Go) }
    }

    /// The tokens of the waiters that `which` picks, in the order they came.
    fn parked(&self, which: impl Fn(&Waiter) -> bool) -> Vec<u64> {
        self.waiters.iter().filter(|(_, w)| which(w)).map(|(&seq, _)| seq).collect()
    }

    fn unpark(&mut self, gate: &GateMap, seq: u64) -> Waiter {
        let w = self.waiters.remove(&seq).expect("parked");
        self.deadlines.remove(&(w.deadline, seq));
        self.detach_waiter_resources(gate, &w);
        gate.set_vsleep(w.tgid, w.req.pid, -1);
        w
    }

    /// Waiter `seq` may have something to read.
    pub(super) fn on_io_ready(&mut self, gate: &GateMap, seq: u64) -> Result<()> {
        let Some(w) = self.waiters.get(&seq) else { return Ok(()) };
        let WaitKind::Fds { ep } = &w.kind else { return Ok(()) };
        let handled = match self.ready(&w.req, ep, vec![], w.deadline) {
            Ok(None) => {
                // Another thread was faster: re-arm EPOLLONESHOT.
                let _ = epoll_ctl(&self.master_epfd, libc::EPOLL_CTL_MOD, ep.as_raw_fd(), (libc::EPOLLIN | libc::EPOLLONESHOT) as u32, seq);
                return Ok(());
            }
            r => r.map(|n| Answer::Val(n.unwrap_or(0))),
        };
        let id = w.req.id;
        self.unpark(gate, seq);
        self.answer(id, handled).map(drop)
    }

    /// Process wake events drained from BPF `wake_rb`.
    pub(super) fn on_wake_events(&mut self, gate: &GateMap, events: Vec<WakeEvent>) -> Result<()> {
        for ev in events {
            match ev.kind {
                WAKE_FUTEX => {
                    let on = |w: &Waiter| matches!(w.kind, WaitKind::Futex { key, bitset } if key == (ev.tgid, ev.uaddr) && bitset & ev.bitset != 0);
                    let mut left = ev.nr;
                    for seq in self.parked(on) {
                        if left == 0 {
                            break;
                        }
                        let w = self.unpark(gate, seq);
                        left -= self.answer(w.req.id, Ok(Answer::Val(0)))? as u32;
                    }
                }
                WAKE_SIGNAL => {
                    for seq in self.parked(|w| w.tgid == ev.tgid) {
                        let w = &self.waiters[&seq];
                        let hit = gate.set_vsleep(w.tgid, w.req.pid, 0);
                        if hit || w.lets_in_pending() {
                            let w = self.unpark(gate, seq);
                            let handled = self.interrupted(&w, hit);
                            self.answer(w.req.id, handled)?;
                            // One signal is for one of those that let it in.
                            if !hit {
                                break;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// With a finite `step`, move `vnow` by it; else jump to the earliest live
    /// deadline (within `vbudget`). Then wake all sleepers that are due.
    pub(super) fn advance(&mut self, gate: &GateMap, step: Duration, vbudget: Duration) -> Result<Advance> {
        self.prune_dead(gate);
        let now = if step != Duration::MAX {
            self.far = None;
            // Also with nobody asleep: what runs may be polling the clock.
            self.vnow.saturating_add(step.as_nanos() as u64)
        } else {
            let first = self.deadlines.first().copied();
            if !self.no_timer_before(gate, first.map_or(u64::MAX, |d| d.0))? {
                return Ok(Advance::None);
            }
            let Some((target, seq)) = first else { return Ok(Advance::None) };
            // An answer may come to what is polled here, and before a far jump to what the others wait for.
            let gap = Duration::from_nanos(target.saturating_sub(self.vnow));
            let real = if gap >= FAR || matches!(self.waiters[&seq].kind, WaitKind::Fds { .. }) { gap.min(GRACE) } else { Duration::ZERO };
            if !real.is_zero() {
                let Some(epoch) = gate.quiet_epoch()? else { return Ok(Advance::None) };
                let (asked, since) = *self.far.get_or_insert_with(|| (epoch, Instant::now()));
                if asked != epoch {
                    // Woken from outside: the wait took real time, or one that is woken often never times out.
                    self.set_now(gate, self.vnow.saturating_add(since.elapsed().as_nanos() as u64))?;
                    self.far = Some((epoch, Instant::now()));
                }
                if asked != epoch || since.elapsed() < real {
                    return Ok(Advance::None);
                }
            }
            self.far = None;
            let limit = VCLOCK_MONO_EPOCH.saturating_add(vbudget.as_nanos().min(u64::MAX as u128) as u64);
            if target > limit {
                return Ok(Advance::PastDeadline);
            }
            self.vnow.max(target)
        };
        if now != self.vnow {
            self.set_now(gate, now)?;
        }
        let due: Vec<u64> = self.deadlines.iter().take_while(|d| d.0 <= self.vnow).map(|d| d.1).collect();
        let mut woke = false;
        for seq in due {
            let w = self.unpark(gate, seq);
            let handled = match w.kind {
                WaitKind::Futex { .. } => Err(-libc::ETIMEDOUT),
                WaitKind::Signal => Err(-libc::EAGAIN),
                WaitKind::Fds { .. } if matches!(w.req.data.nr as i64, libc::SYS_ppoll | libc::SYS_pselect6) => self.tell(&w.req, &[], w.deadline).map(Answer::Val),
                WaitKind::Sleep { .. } | WaitKind::Fds { .. } => Ok(Answer::Val(0)),
            };
            woke |= self.answer(w.req.id, handled)?;
        }
        Ok(if woke { Advance::Woke } else { Advance::None })
    }

    fn prune_dead(&mut self, gate: &GateMap) {
        for seq in self.parked(|w| !self.alive(w)) {
            self.unpark(gate, seq);
        }
    }
}

fn abs_to_mono(real_epoch: u64, clk_id: i32, abs_ns: u64) -> u64 {
    match clk_id {
        libc::CLOCK_REALTIME | libc::CLOCK_REALTIME_ALARM | libc::CLOCK_TAI => VCLOCK_MONO_EPOCH.saturating_add(abs_ns.saturating_sub(real_epoch)),
        _ => abs_ns,
    }
}

fn call(req: &libc::seccomp_notif) -> Call {
    (req.data.nr, req.data.instruction_pointer, req.data.args)
}

impl Waiter {
    /// A signal is pending that only the mask of the wait lets in.
    fn lets_in_pending(&self) -> bool {
        self.mask.is_some_and(|mask| {
            let [thread, process, ..] = signals(self.req.pid);
            (thread | process) & !mask != 0
        })
    }
}

fn read_pollfds(req: &libc::seccomp_notif, n: usize) -> Result<Vec<libc::pollfd>, i32> {
    let mut raw = vec![0u8; 8 * n];
    if n > 0 {
        vm_read(req.pid, req.data.args[0], &mut raw)?;
    }
    let pollfd = |&[a, b, c, d, e, f, g, h]: &[u8; 8]| libc::pollfd { fd: i32::from_ne_bytes([a, b, c, d]), events: i16::from_ne_bytes([e, f]), revents: i16::from_ne_bytes([g, h]) };
    Ok(raw.as_chunks().0.iter().map(pollfd).collect())
}

/// What a select waits for on an fd of each of its sets, see `POLLIN_SET` in the kernel's fs/select.c.
const SELECT: [u32; 3] = [
    (libc::EPOLLIN | libc::EPOLLRDNORM | libc::EPOLLRDBAND) as u32,
    (libc::EPOLLOUT | libc::EPOLLWRNORM | libc::EPOLLWRBAND) as u32,
    libc::EPOLLPRI as u32,
];

/// The sets of a select of `n` fds; one it has not given is empty.
fn read_fd_sets(req: &libc::seccomp_notif, n: usize) -> Result<[Vec<u8>; 3], i32> {
    let mut sets = [vec![], vec![], vec![]];
    for (set, &addr) in sets.iter_mut().zip(&req.data.args[1..4]).filter(|(_, &addr)| addr != 0 && n > 0) {
        set.resize(n.div_ceil(64) * 8, 0);
        vm_read(req.pid, addr, set)?;
    }
    Ok(sets)
}

/// The memory of plain kernel structs.
fn bytes<T>(v: &[T]) -> &[u8] {
    unsafe { std::slice::from_raw_parts(v.as_ptr().cast(), std::mem::size_of_val(v)) }
}

fn ns_to_timespec(ns: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&((ns / NS_PER_SEC) as i64).to_ne_bytes());
    b[8..16].copy_from_slice(&((ns % NS_PER_SEC) as i64).to_ne_bytes());
    b
}

fn read_timespec(tid: u32, addr: u64) -> Result<u64, i32> {
    if addr == 0 {
        return Err(-libc::EFAULT);
    }
    let mut b = [0u8; 16];
    vm_read(tid, addr, &mut b)?;
    let sec = i64::from_ne_bytes(b[0..8].try_into().unwrap());
    let nsec = i64::from_ne_bytes(b[8..16].try_into().unwrap());
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(-libc::EINVAL);
    }
    Ok((sec as u64).saturating_mul(NS_PER_SEC).saturating_add(nsec as u64))
}

fn read_pair(tid: u32, addr: u64) -> Result<[u64; 2], i32> {
    let mut b = [0u8; 16];
    if addr != 0 {
        vm_read(tid, addr, &mut b)?;
    }
    Ok([0, 8].map(|i| u64::from_ne_bytes(b[i..i + 8].try_into().unwrap())))
}

/// A signal mask that a wait may have.
fn read_mask(tid: u32, addr: u64, size: u64) -> Result<Option<u64>, i32> {
    if addr == 0 {
        return Ok(None);
    }
    if size != 8 {
        return Err(-libc::EINVAL);
    }
    let mut b = [0u8; 8];
    vm_read(tid, addr, &mut b)?;
    Ok(Some(u64::from_ne_bytes(b)))
}

pub(super) fn vm_read(tid: u32, addr: u64, buf: &mut [u8]) -> Result<(), i32> {
    let local = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    let remote = libc::iovec { iov_base: addr as *mut _, iov_len: buf.len() };
    let n = unsafe { libc::process_vm_readv(tid as libc::pid_t, &local, 1, &remote, 1, 0) };
    if n < 0 {
        Err(-Error::last_os_error().raw_os_error().unwrap_or(libc::EFAULT))
    } else if n as usize == buf.len() {
        Ok(())
    } else {
        Err(-libc::EFAULT)
    }
}

fn vm_write(tid: u32, addr: u64, buf: &[u8]) -> Result<(), i32> {
    let local = libc::iovec { iov_base: buf.as_ptr() as *mut _, iov_len: buf.len() };
    let remote = libc::iovec { iov_base: addr as *mut _, iov_len: buf.len() };
    let n = unsafe { libc::process_vm_writev(tid as libc::pid_t, &local, 1, &remote, 1, 0) };
    if n < 0 {
        Err(-Error::last_os_error().raw_os_error().unwrap_or(libc::EFAULT))
    } else if n as usize == buf.len() {
        Ok(())
    } else {
        Err(-libc::EFAULT)
    }
}

/// Of the thread that waits: its process's leader may have ended, or the thread have its own table.
fn pidfd(tid: u32) -> Result<OwnedFd, i32> {
    owned(unsafe { libc::syscall(libc::SYS_pidfd_open, tid as libc::pid_t, libc::O_EXCL) }) // PIDFD_THREAD
}

fn getfd(pidfd: &OwnedFd, fd: i32) -> Result<OwnedFd, i32> {
    owned(unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), fd, 0u32) })
}

fn epoll_create() -> Result<OwnedFd, i32> {
    owned(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) } as i64)
}

fn owned(fd: i64) -> Result<OwnedFd, i32> {
    if fd < 0 {
        return Err(-Error::last_os_error().raw_os_error().unwrap_or(libc::EBADF));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn epoll_ctl(ep: &OwnedFd, op: i32, fd: RawFd, events: u32, token: u64) -> std::io::Result<()> {
    let mut ev = libc::epoll_event { events, u64: token };
    if unsafe { libc::epoll_ctl(ep.as_raw_fd(), op, fd, &mut ev) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

/// The signals pending for thread `tid` and for its process, and those it blocks and catches.
fn signals(tid: u32) -> [u64; 4] {
    parse_signals(&fs::read_to_string(format!("/proc/{tid}/status")).unwrap_or_default())
}

fn parse_signals(status: &str) -> [u64; 4] {
    ["SigPnd:", "ShdPnd:", "SigBlk:", "SigCgt:"].map(|f| status.lines().find_map(|l| u64::from_str_radix(l.strip_prefix(f)?.trim(), 16).ok()).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_conversions() {
        const REAL: u64 = VCLOCK_REAL_EPOCH * NS_PER_SEC;
        assert_eq!(abs_to_mono(REAL, libc::CLOCK_MONOTONIC, VCLOCK_MONO_EPOCH + 500), VCLOCK_MONO_EPOCH + 500);
        assert_eq!(abs_to_mono(REAL, libc::CLOCK_REALTIME, REAL + 500), VCLOCK_MONO_EPOCH + 500);
        assert_eq!(abs_to_mono(REAL, libc::CLOCK_REALTIME, 123), VCLOCK_MONO_EPOCH);

        let ts = ns_to_timespec(3 * NS_PER_SEC + 123_456);
        assert_eq!(i64::from_ne_bytes(ts[0..8].try_into().unwrap()), 3);
        assert_eq!(i64::from_ne_bytes(ts[8..16].try_into().unwrap()), 123_456);
    }

    #[test]
    fn signal_parsing() {
        let status = "Name:\tfoo\nSigPnd:\t0000000000000001\nSigBlk:\t0000000000000200\n";
        assert_eq!(parse_signals(status), [1, 0, 0x200, 0]);
    }
}

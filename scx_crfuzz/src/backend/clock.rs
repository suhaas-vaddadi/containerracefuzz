//! Per-run deterministic virtual clock and virtualization of timed waits
//! (`clock_gettime`, `nanosleep`, `epoll_pwait`, `ppoll`, `pselect6`, timed `futex`).

use super::seccomp;
use crate::gate::{GateMap, WakeEvent, WAKE_FUTEX, WAKE_SIGNAL};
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

/// The real time a process outside the tree (systemd, say) has to answer before a jump of `FAR_NS` or more.
// ponytail: a slower answer still comes too late; make it a flag if a target has one.
const GRACE: Duration = Duration::from_millis(200);
const FAR_NS: u64 = NS_PER_SEC;
const FUTEX_CMD_MASK: u32 = !0x180;
const FUTEX_WAIT: u32 = 0;
const FUTEX_WAIT_BITSET: u32 = 9;
const FUTEX_CLOCK_REALTIME: u32 = 256;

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
    Epoll { duped: OwnedFd, maxevents: usize },
    Ppoll { duped: Vec<(OwnedFd, i16, usize, bool)> },
    Futex { uaddr: u64, bitset: u32 },
}

struct Waiter {
    req: libc::seccomp_notif,
    tgid: u32,
    deadline: u64,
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
    /// The gate's epoch when a far jump was first asked for, and when that was.
    far: Option<(u64, Instant)>,
}

impl VirtualClock {
    pub(super) fn new(notify_fd: RawFd, wake_rb_fd: RawFd) -> Result<Self> {
        let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if ep < 0 {
            return Err(Error::last_os_error()).context("epoll_create1");
        }
        let master_epfd = unsafe { OwnedFd::from_raw_fd(ep) };
        epoll_add(master_epfd.as_raw_fd(), notify_fd, libc::EPOLLIN as u32, TOKEN_NOTIFY)
            .context("epoll_ctl add notify_fd")?;
        epoll_add(master_epfd.as_raw_fd(), wake_rb_fd, libc::EPOLLIN as u32, TOKEN_WAKE_RB)
            .context("epoll_ctl add wake_rb_fd")?;
        let date = std::env::var(DATE).map_or(Ok(VCLOCK_REAL_EPOCH), |d| d.parse()).with_context(|| format!("{DATE}: not Unix seconds"))?;
        Ok(Self {
            vnow: VCLOCK_MONO_EPOCH,
            real_epoch: date.saturating_mul(NS_PER_SEC),
            notify: notify_fd,
            master_epfd,
            next_seq: TOKEN_WAITER_BASE,
            waiters: BTreeMap::new(),
            deadlines: BTreeSet::new(),
            micro_budget: HashMap::new(),
            far: None,
        })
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

    /// Handle a clock read or a timed wait. False: `req` is neither.
    pub(super) fn handle(&mut self, gate: &GateMap, req: &libc::seccomp_notif) -> Result<bool> {
        let a = req.data.args;
        let handled = match req.data.nr as i64 {
            libc::SYS_clock_gettime => self.clock_gettime(req.pid, a[0] as i32, a[1]),
            libc::SYS_gettimeofday => self.gettimeofday(req.pid, a[0], a[1]),
            libc::SYS_clock_getres => self.clock_getres(req.pid, a[0] as i32, a[1]),
            libc::SYS_nanosleep => self.nanosleep(gate, req, libc::CLOCK_MONOTONIC, 0, a[0], a[1]),
            libc::SYS_clock_nanosleep => self.nanosleep(gate, req, a[0] as i32, a[1] as i32, a[2], a[3]),
            libc::SYS_epoll_pwait | libc::SYS_epoll_pwait2 => self.epoll(gate, req),
            libc::SYS_ppoll => self.ppoll(gate, req),
            libc::SYS_pselect6 => self.pselect6(gate, req),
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

    fn realtime_ns(&self) -> u64 {
        self.real_epoch.saturating_add(self.vnow.saturating_sub(VCLOCK_MONO_EPOCH))
    }

    fn clock_ns(&self, clk_id: i32) -> Result<u64, i32> {
        clock_ns_at(self.vnow, self.real_epoch, clk_id)
    }

    // The three clock reads write without ID_VALID: RECV has just proved `tid`
    // is the caller, and no syscall comes between it and the write.
    fn clock_gettime(&self, tid: u32, clk_id: i32, tp: u64) -> Handled {
        let ns = self.clock_ns(clk_id)?;
        if tp == 0 {
            return Err(-libc::EFAULT);
        }
        vm_write(tid, tp, &ns_to_timespec(ns))?;
        Ok(Answer::Val(0))
    }

    fn gettimeofday(&self, tid: u32, tv: u64, tz: u64) -> Handled {
        if tv != 0 {
            let mut now = ns_to_timespec(self.realtime_ns());
            let us = i64::from_ne_bytes(now[8..].try_into().unwrap()) / 1000;
            now[8..].copy_from_slice(&us.to_ne_bytes());
            vm_write(tid, tv, &now)?;
        }
        if tz != 0 {
            vm_write(tid, tz, &[0u8; 8])?;
        }
        Ok(Answer::Val(0))
    }

    fn clock_getres(&self, tid: u32, clk_id: i32, res: u64) -> Handled {
        self.clock_ns(clk_id)?;
        if res != 0 {
            vm_write(tid, res, &ns_to_timespec(1))?;
        }
        Ok(Answer::Val(0))
    }

    fn nanosleep(&mut self, gate: &GateMap, req: &libc::seccomp_notif, clk_id: i32, flags: i32, rqtp: u64, rmtp: u64) -> Handled {
        let Some((_, tgid, sig_seq)) = gate.sys_regs(req.pid) else { return Ok(Answer::Val(0)) };
        if flags & !libc::TIMER_ABSTIME != 0 {
            return Err(-libc::EINVAL);
        }
        match clk_id {
            libc::CLOCK_MONOTONIC | libc::CLOCK_BOOTTIME | libc::CLOCK_REALTIME => {}
            libc::CLOCK_THREAD_CPUTIME_ID => return Err(-libc::ENOTSUP),
            _ => return Err(-libc::EINVAL),
        }
        let ns = read_timespec(req.pid, rqtp)?;
        let abs = flags & libc::TIMER_ABSTIME != 0;
        let deadline = if abs { abs_to_mono(self.real_epoch, clk_id, ns)? } else { self.vnow.saturating_add(ns) };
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
        self.park(gate, sig_seq, Waiter { req: *req, tgid, deadline, kind: WaitKind::Sleep { rmtp, abs } })
    }

    fn epoll(&mut self, gate: &GateMap, req: &libc::seccomp_notif) -> Handled {
        let a = req.data.args;
        let Some((_, tgid, sig_seq)) = gate.sys_regs(req.pid) else { return Ok(Answer::Go) };
        let ns = if req.data.nr as i64 == libc::SYS_epoll_pwait2 { read_timespec(req.pid, a[3])? } else { (a[3] as i32).max(0) as u64 * 1_000_000 };
        if ns == 0 {
            return Ok(Answer::Go);
        }
        if a[4] != 0 {
            return Ok(Answer::Unsupported(format!("epoll_pwait with non-NULL sigmask not supported (tid={})", req.pid)));
        }
        if a[2] as i32 <= 0 {
            return Err(-libc::EINVAL);
        }
        let duped = pidfd_getfd(req.pid, a[0] as i32)?;
        let maxevents = (a[2] as usize).min(4096);
        if let Some(n) = self.epoll_events(req, &duped, maxevents)? {
            return Ok(Answer::Val(n));
        }
        let deadline = self.vnow.saturating_add(ns);
        self.park(gate, sig_seq, Waiter { req: *req, tgid, deadline, kind: WaitKind::Epoll { duped, maxevents } })
    }

    /// Give `req` the events that are ready on `ep`, its epoll. None: there are none.
    fn epoll_events(&self, req: &libc::seccomp_notif, ep: &OwnedFd, maxevents: usize) -> Result<Option<i64>, i32> {
        let mut buf = vec![unsafe { std::mem::zeroed::<libc::epoll_event>() }; maxevents];
        let n = unsafe { libc::epoll_wait(ep.as_raw_fd(), buf.as_mut_ptr(), maxevents as i32, 0) };
        if n < 0 {
            return Err(-Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL));
        }
        if n > 0 && seccomp::id_valid(self.notify, req.id) {
            vm_write(req.pid, req.data.args[1], bytes(&buf[..n as usize]))?;
        }
        Ok((n > 0).then_some(n as i64))
    }

    fn ppoll(&mut self, gate: &GateMap, req: &libc::seccomp_notif) -> Handled {
        let (a, nfds) = (req.data.args, req.data.args[1] as usize);
        let Some((_, tgid, sig_seq)) = gate.sys_regs(req.pid) else { return Ok(Answer::Go) };
        let ns = read_timespec(req.pid, a[2])?;
        if ns == 0 {
            return Ok(Answer::Go);
        }
        if a[3] != 0 {
            return Ok(Answer::Unsupported(format!("ppoll with non-NULL sigmask not supported (tid={})", req.pid)));
        }
        if nfds > 1024 {
            return Ok(Answer::Unsupported(format!("ppoll nfds={nfds} > 1024")));
        }
        let deadline = self.vnow.saturating_add(ns);
        let mut pfds = read_pollfds(req.pid, a[0], nfds)?;
        let (mut duped, mut bad) = (Vec::new(), false);
        for (idx, p) in pfds.iter_mut().enumerate() {
            p.revents = 0;
            if p.fd >= 0 {
                match pidfd_getfd(req.pid, p.fd) {
                    Ok(fd) => duped.push((fd, p.events, idx, false)),
                    Err(_) => (p.revents, bad) = (libc::POLLNVAL, true),
                }
            }
        }
        // Also covers regular files, which can't be epoll'd.
        if poll_now(&duped, &mut pfds)? > 0 || bad {
            return self.poll_ready(req, &pfds);
        }
        let seq = self.next_seq;
        for (fd, ev, _, in_epoll) in &mut duped {
            let mask = poll_to_epoll(*ev) | libc::EPOLLONESHOT as u32;
            match epoll_add(self.master_epfd.as_raw_fd(), fd.as_raw_fd(), mask, seq) {
                Ok(()) => *in_epoll = true,
                // Regular files cannot be epoll'd; if events == 0 they can only time out.
                Err(e) if e.raw_os_error() == Some(libc::EPERM) && *ev == 0 => {}
                Err(e) => return Ok(Answer::Unsupported(format!("ppoll epoll_ctl failed (tid={}): {e}", req.pid))),
            }
        }
        self.park(gate, sig_seq, Waiter { req: *req, tgid, deadline, kind: WaitKind::Ppoll { duped } })
    }

    fn poll_ready(&self, req: &libc::seccomp_notif, pfds: &[libc::pollfd]) -> Handled {
        if seccomp::id_valid(self.notify, req.id) {
            vm_write(req.pid, req.data.args[0], bytes(pfds))?;
        }
        Ok(Answer::Val(pfds.iter().filter(|p| p.revents != 0).count() as i64))
    }

    fn pselect6(&mut self, gate: &GateMap, req: &libc::seccomp_notif) -> Handled {
        let (a, nfds) = (req.data.args, req.data.args[0] as i32);
        let Some((_, tgid, sig_seq)) = gate.sys_regs(req.pid) else { return Ok(Answer::Go) };
        if nfds < 0 {
            return Err(-libc::EINVAL);
        }
        let ns = read_timespec(req.pid, a[4])?;
        if ns == 0 {
            return Ok(Answer::Go);
        }
        if nfds > 0 {
            return Ok(Answer::Unsupported(format!("pselect6 with nfds={nfds} not yet supported (tid={})", req.pid)));
        }
        let deadline = self.vnow.saturating_add(ns);
        self.park(gate, sig_seq, Waiter { req: *req, tgid, deadline, kind: WaitKind::Sleep { rmtp: 0, abs: false } })
    }

    /// `save_regs` watches the futex since before the trap: what wakes it from then on counts.
    fn futex(&mut self, gate: &GateMap, req: &libc::seccomp_notif) -> Handled {
        let (a, op) = (req.data.args, req.data.args[1] as u32);
        // It did not: a shared futex has already failed the run.
        let Some((uaddr, tgid, start_seq)) = gate.futex_entry(req.pid) else { return Ok(Answer::Go) };
        let sig_seq = gate.sys_regs(req.pid).map_or(0, |r| r.2);
        if uaddr & 3 != 0 {
            return Err(-libc::EINVAL);
        }
        let ns = read_timespec(req.pid, a[3])?;
        let realtime = op & FUTEX_CLOCK_REALTIME != 0;
        let (deadline, bitset) = match op & FUTEX_CMD_MASK {
            FUTEX_WAIT if realtime => return Err(-libc::ENOSYS),
            FUTEX_WAIT => (self.vnow.saturating_add(ns), !0),
            FUTEX_WAIT_BITSET if a[5] as u32 == 0 => return Err(-libc::EINVAL),
            FUTEX_WAIT_BITSET => {
                let clk = if realtime { libc::CLOCK_REALTIME } else { libc::CLOCK_MONOTONIC };
                (abs_to_mono(self.real_epoch, clk, ns)?, a[5] as u32)
            }
            _ => return Ok(Answer::Go),
        };
        // The word first, then `wake_seq`.
        let mut word = [0u8; 4];
        vm_read(req.pid, uaddr, &mut word)?;
        if u32::from_ne_bytes(word) != a[2] as u32 {
            return Err(-libc::EAGAIN);
        }
        if gate.futex_wake_seq(tgid, uaddr) != Some(start_seq) {
            return Ok(Answer::Val(0));
        }
        if deadline <= self.vnow {
            return Err(-libc::ETIMEDOUT);
        }
        self.park(gate, sig_seq, Waiter { req: *req, tgid, deadline, kind: WaitKind::Futex { uaddr, bitset } })
    }

    /// Park `w`, unless a signal came between its entry (`sig_seq`) and `set_vsleep(+1)`: that one sent us no event.
    fn park(&mut self, gate: &GateMap, sig_seq: u32, w: Waiter) -> Handled {
        let seq = self.next_seq;
        self.next_seq += 1;
        if let WaitKind::Epoll { duped, .. } = &w.kind {
            if let Err(e) = epoll_add(self.master_epfd.as_raw_fd(), duped.as_raw_fd(), (libc::EPOLLIN | libc::EPOLLONESHOT) as u32, seq) {
                return Ok(Answer::Unsupported(format!("nested epoll_ctl failed (tid={}): {e}", w.req.pid)));
            }
        }
        gate.set_vsleep(w.tgid, 1);
        if gate.proc_sig_seq(w.tgid).is_some_and(|cur| cur != sig_seq) {
            gate.set_vsleep(w.tgid, -1);
            self.detach_waiter_resources(gate, &w);
            return self.interrupted(&w);
        }
        self.deadlines.insert((w.deadline, seq));
        self.waiters.insert(seq, w);
        Ok(Answer::Later)
    }

    fn detach_waiter_resources(&self, gate: &GateMap, w: &Waiter) {
        match &w.kind {
            WaitKind::Epoll { duped, .. } => {
                let _ = epoll_del(self.master_epfd.as_raw_fd(), duped.as_raw_fd());
            }
            WaitKind::Ppoll { duped, .. } => {
                for (fd, _, _, in_epoll) in duped {
                    if *in_epoll {
                        let _ = epoll_del(self.master_epfd.as_raw_fd(), fd.as_raw_fd());
                    }
                }
            }
            WaitKind::Futex { .. } => {
                gate.unwatch_futex(w.req.pid);
            }
            WaitKind::Sleep { .. } => {}
        }
    }

    fn interrupted(&self, w: &Waiter) -> Handled {
        if let WaitKind::Sleep { rmtp, abs } = w.kind {
            if rmtp != 0 && !abs && self.alive(w) {
                let _ = vm_write(w.req.pid, rmtp, &ns_to_timespec(w.deadline.saturating_sub(self.vnow)));
            }
        }
        Err(-libc::EINTR)
    }

    /// The tokens of the waiters that `which` picks, in the order they came.
    fn parked(&self, which: impl Fn(&Waiter) -> bool) -> Vec<u64> {
        self.waiters.iter().filter(|(_, w)| which(w)).map(|(&seq, _)| seq).collect()
    }

    fn unpark(&mut self, gate: &GateMap, seq: u64) -> Waiter {
        let w = self.waiters.remove(&seq).expect("parked");
        self.deadlines.remove(&(w.deadline, seq));
        self.detach_waiter_resources(gate, &w);
        gate.set_vsleep(w.tgid, -1);
        w
    }

    /// Waiter `seq` may have something to read.
    pub(super) fn on_io_ready(&mut self, gate: &GateMap, seq: u64) -> Result<()> {
        let Some(w) = self.waiters.get(&seq) else { return Ok(()) };
        let master = self.master_epfd.as_raw_fd();
        let handled = match &w.kind {
            WaitKind::Epoll { duped, maxevents } => match self.epoll_events(&w.req, duped, *maxevents) {
                Ok(None) => {
                    // Another thread was faster: re-arm EPOLLONESHOT.
                    let _ = epoll_mod(master, duped.as_raw_fd(), (libc::EPOLLIN | libc::EPOLLONESHOT) as u32, seq);
                    return Ok(());
                }
                r => r.map(|n| Answer::Val(n.unwrap_or(0))),
            },
            WaitKind::Ppoll { duped } => {
                let a = w.req.data.args;
                read_pollfds(w.req.pid, a[0], a[1] as usize).and_then(|mut pfds| {
                    pfds.iter_mut().for_each(|p| p.revents = 0);
                    if poll_now(duped, &mut pfds)? > 0 {
                        return self.poll_ready(&w.req, &pfds);
                    }
                    for (fd, ev, ..) in duped.iter().filter(|d| d.3) {
                        let _ = epoll_mod(master, fd.as_raw_fd(), poll_to_epoll(*ev) | libc::EPOLLONESHOT as u32, seq);
                    }
                    Ok(Answer::Later)
                })
            }
            _ => return Ok(()),
        };
        if matches!(handled, Ok(Answer::Later)) {
            return Ok(());
        }
        let id = w.req.id;
        self.unpark(gate, seq);
        self.answer(id, handled).map(drop)
    }

    /// Process wake events drained from BPF `wake_rb`.
    pub(super) fn on_wake_events(&mut self, gate: &GateMap, events: Vec<WakeEvent>) -> Result<()> {
        for ev in events {
            match ev.kind {
                WAKE_FUTEX => {
                    let on = |w: &Waiter| matches!(w.kind, WaitKind::Futex { uaddr, bitset } if (w.tgid, uaddr) == (ev.tgid, ev.uaddr) && bitset & ev.bitset != 0);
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
                    // All of a process's threads that don't block it: the kernel may have chosen any of
                    // them, and `WAIT_KILLABLE_RECV` keeps the signal from it until it is answered.
                    let takes = |w: &Waiter| w.tgid == ev.tgid && if ev.tid != 0 { w.req.pid == ev.tid } else { !thread_blocks_sig(w.tgid, w.req.pid, ev.nr) };
                    for seq in self.parked(takes) {
                        let w = self.unpark(gate, seq);
                        self.answer(w.req.id, self.interrupted(&w))?;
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
        self.vnow = if step != Duration::MAX {
            self.far = None;
            // Also with nobody asleep: what runs may be polling the clock.
            self.vnow.saturating_add(step.as_nanos() as u64)
        } else {
            let Some(&(target, _)) = self.deadlines.first() else { return Ok(Advance::None) };
            if target.saturating_sub(self.vnow) >= FAR_NS {
                let Some(epoch) = gate.quiet_epoch()? else { return Ok(Advance::None) };
                let (asked, since) = *self.far.get_or_insert_with(|| (epoch, Instant::now()));
                if asked != epoch {
                    // Woken from outside: the wait took real time, or one that is woken often never times out.
                    self.vnow = self.vnow.saturating_add(since.elapsed().as_nanos() as u64);
                    self.far = Some((epoch, Instant::now()));
                }
                if asked != epoch || since.elapsed() < GRACE {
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
        let due: Vec<u64> = self.deadlines.iter().take_while(|d| d.0 <= self.vnow).map(|d| d.1).collect();
        let mut woke = false;
        for seq in due {
            let w = self.unpark(gate, seq);
            let handled = match w.kind {
                WaitKind::Futex { .. } => Err(-libc::ETIMEDOUT),
                // On timeout `revents` is zeroed, see poll(2).
                WaitKind::Ppoll { .. } => {
                    let a = w.req.data.args;
                    let _ = read_pollfds(w.req.pid, a[0], a[1] as usize).and_then(|mut pfds| {
                        pfds.iter_mut().for_each(|p| p.revents = 0);
                        self.poll_ready(&w.req, &pfds)
                    });
                    Ok(Answer::Val(0))
                }
                WaitKind::Sleep { .. } | WaitKind::Epoll { .. } => Ok(Answer::Val(0)),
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

fn clock_ns_at(vnow: u64, real_epoch: u64, clk_id: i32) -> Result<u64, i32> {
    match clk_id {
        libc::CLOCK_MONOTONIC
        | libc::CLOCK_MONOTONIC_COARSE
        | libc::CLOCK_MONOTONIC_RAW
        | libc::CLOCK_BOOTTIME => Ok(vnow),
        libc::CLOCK_REALTIME | libc::CLOCK_REALTIME_COARSE => {
            Ok(real_epoch.saturating_add(vnow.saturating_sub(VCLOCK_MONO_EPOCH)))
        }
        libc::CLOCK_PROCESS_CPUTIME_ID | libc::CLOCK_THREAD_CPUTIME_ID => {
            Ok(vnow.saturating_sub(VCLOCK_MONO_EPOCH))
        }
        _ => Err(-libc::EINVAL),
    }
}

fn abs_to_mono(real_epoch: u64, clk_id: i32, abs_ns: u64) -> Result<u64, i32> {
    match clk_id {
        libc::CLOCK_MONOTONIC | libc::CLOCK_BOOTTIME => Ok(abs_ns),
        libc::CLOCK_REALTIME => {
            if abs_ns <= real_epoch {
                Ok(VCLOCK_MONO_EPOCH)
            } else {
                Ok(VCLOCK_MONO_EPOCH.saturating_add(abs_ns - real_epoch))
            }
        }
        _ => Err(-libc::EINVAL),
    }
}

fn read_pollfds(tid: u32, addr: u64, n: usize) -> Result<Vec<libc::pollfd>, i32> {
    let mut raw = vec![0u8; n * std::mem::size_of::<libc::pollfd>()];
    if n > 0 {
        vm_read(tid, addr, &mut raw)?;
    }
    Ok(raw
        .as_chunks::<{ std::mem::size_of::<libc::pollfd>() }>()
        .0
        .iter()
        .map(|c| unsafe { std::ptr::read_unaligned(c.as_ptr().cast::<libc::pollfd>()) })
        .collect())
}

/// Sets the `revents` that are ready now on our copies `duped`; how many.
fn poll_now(duped: &[(OwnedFd, i16, usize, bool)], pfds: &mut [libc::pollfd]) -> Result<i32, i32> {
    let mut local: Vec<_> = duped.iter().map(|d| libc::pollfd { fd: d.0.as_raw_fd(), events: d.1, revents: 0 }).collect();
    let n = unsafe { libc::poll(local.as_mut_ptr(), local.len() as libc::nfds_t, 0) };
    if n < 0 {
        return Err(-Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL));
    }
    for (d, l) in duped.iter().zip(local) {
        pfds[d.2].revents = l.revents;
    }
    Ok(n)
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

/// From the thread that waits: its process's leader may have ended, or the thread have its own table.
fn pidfd_getfd(tid: u32, target_fd: i32) -> Result<OwnedFd, i32> {
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, tid as libc::pid_t, libc::O_EXCL) }; // PIDFD_THREAD
    if pidfd < 0 {
        return Err(-Error::last_os_error().raw_os_error().unwrap_or(libc::ESRCH));
    }
    let _pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as RawFd) };
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd as RawFd, target_fd, 0u32) };
    if fd < 0 {
        return Err(-Error::last_os_error().raw_os_error().unwrap_or(libc::EBADF));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn epoll_add(epfd: RawFd, fd: RawFd, events: u32, token: u64) -> std::io::Result<()> {
    let mut ev = libc::epoll_event { events, u64: token };
    if unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, &mut ev) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

fn epoll_mod(epfd: RawFd, fd: RawFd, events: u32, token: u64) -> std::io::Result<()> {
    let mut ev = libc::epoll_event { events, u64: token };
    if unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_MOD, fd, &mut ev) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

fn epoll_del(epfd: RawFd, fd: RawFd) -> std::io::Result<()> {
    if unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_DEL, fd, std::ptr::null_mut()) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

fn poll_to_epoll(events: i16) -> u32 {
    let mut m = 0u32;
    if events & (libc::POLLIN | libc::POLLRDNORM) != 0 {
        m |= libc::EPOLLIN as u32;
    }
    if events & (libc::POLLOUT | libc::POLLWRNORM) != 0 {
        m |= libc::EPOLLOUT as u32;
    }
    if events & (libc::POLLPRI | libc::POLLRDBAND) != 0 {
        m |= libc::EPOLLPRI as u32;
    }
    if events & libc::POLLWRBAND != 0 {
        m |= libc::EPOLLWRBAND as u32;
    }
    if events & libc::POLLRDHUP != 0 {
        m |= libc::EPOLLRDHUP as u32;
    }
    m
}

fn sig_blocked_in_status(status: &str, sig: u32) -> bool {
    if sig == 0 || sig > 64 {
        return false;
    }
    let Some(hex) = status.lines().find_map(|l| l.strip_prefix("SigBlk:")) else {
        return false;
    };
    u64::from_str_radix(hex.trim(), 16).is_ok_and(|mask| mask & (1u64 << (sig - 1)) != 0)
}

fn thread_blocks_sig(tgid: u32, tid: u32, sig: u32) -> bool {
    fs::read_to_string(format!("/proc/{tgid}/task/{tid}/status")).is_ok_and(|s| sig_blocked_in_status(&s, sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_conversions() {
        const REAL: u64 = VCLOCK_REAL_EPOCH * NS_PER_SEC;
        assert_eq!(clock_ns_at(VCLOCK_MONO_EPOCH + 42, REAL, libc::CLOCK_MONOTONIC), Ok(VCLOCK_MONO_EPOCH + 42));
        assert_eq!(clock_ns_at(VCLOCK_MONO_EPOCH + 42, REAL, libc::CLOCK_REALTIME), Ok(REAL + 42));
        assert_eq!(clock_ns_at(VCLOCK_MONO_EPOCH + 42, REAL, libc::CLOCK_THREAD_CPUTIME_ID), Ok(42));
        assert_eq!(clock_ns_at(VCLOCK_MONO_EPOCH, REAL, 999), Err(-libc::EINVAL));

        assert_eq!(abs_to_mono(REAL, libc::CLOCK_MONOTONIC, VCLOCK_MONO_EPOCH + 500), Ok(VCLOCK_MONO_EPOCH + 500));
        assert_eq!(abs_to_mono(REAL, libc::CLOCK_REALTIME, REAL + 500), Ok(VCLOCK_MONO_EPOCH + 500));
        assert_eq!(abs_to_mono(REAL, libc::CLOCK_REALTIME, 123), Ok(VCLOCK_MONO_EPOCH));
        assert_eq!(abs_to_mono(REAL, libc::CLOCK_THREAD_CPUTIME_ID, 0), Err(-libc::EINVAL));

        let ts = ns_to_timespec(3 * NS_PER_SEC + 123_456);
        assert_eq!(i64::from_ne_bytes(ts[0..8].try_into().unwrap()), 3);
        assert_eq!(i64::from_ne_bytes(ts[8..16].try_into().unwrap()), 123_456);
    }

    #[test]
    fn poll_flags_and_sigblk_parsing() {
        assert_eq!(poll_to_epoll(libc::POLLRDNORM), libc::EPOLLIN as u32);
        assert_eq!(poll_to_epoll(libc::POLLWRNORM), libc::EPOLLOUT as u32);
        assert_eq!(poll_to_epoll(libc::POLLRDBAND), libc::EPOLLPRI as u32);
        assert_eq!(poll_to_epoll(libc::POLLWRBAND), libc::EPOLLWRBAND as u32);

        let status = "Name:\tfoo\nSigBlk:\t0000000000000200\n"; // bit 9 -> signal 10 (SIGUSR1)
        assert!(sig_blocked_in_status(status, 10));
        assert!(!sig_blocked_in_status(status, 12));
        assert!(!sig_blocked_in_status(status, 0));
    }
}

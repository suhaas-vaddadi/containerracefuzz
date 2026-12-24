//! Per-run deterministic virtual clock and virtualization of timed waits
//! (`clock_gettime`, `nanosleep`, `epoll_pwait`, `ppoll`, `pselect6`, timed `futex`).

use super::seccomp;
use crate::gate::{GateMap, WakeEvent, WAKE_FUTEX, WAKE_SIGNAL};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeSet, HashMap, VecDeque};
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

pub(super) enum SyscallOutcome {
    /// Not a clock or timed-wait syscall; handle normally.
    NotClock,
    /// Handled by the virtual clock.
    Handled,
}

enum WaitKind {
    Sleep { rmtp: u64, abs: bool },
    Epoll { duped: OwnedFd, user_events: u64, maxevents: usize },
    Ppoll { duped: Vec<(OwnedFd, i16, usize, bool)>, user_fds: u64, nfds: usize },
    Futex { uaddr: u64, bitset: u32 },
}

struct Waiter {
    req_id: u64,
    tid: u32,
    tgid: u32,
    deadline: u64,
    kind: WaitKind,
}

pub(super) struct VirtualClock {
    vnow: u64,
    /// `CLOCK_REALTIME` when the run starts.
    real_epoch: u64,
    master_epfd: OwnedFd,
    next_seq: u64,
    waiters: HashMap<u64, Waiter>,
    deadlines: BTreeSet<(u64, u64)>,
    futex_by_key: HashMap<(u32, u64), VecDeque<u64>>,
    by_tgid: HashMap<u32, Vec<u64>>,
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
            master_epfd,
            next_seq: TOKEN_WAITER_BASE,
            waiters: HashMap::new(),
            deadlines: BTreeSet::new(),
            futex_by_key: HashMap::new(),
            by_tgid: HashMap::new(),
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

    /// Count live parked virtual sleepers.
    pub(super) fn live_sleepers(&self, notify_fd: RawFd) -> u32 {
        self.waiters.values().filter(|w| seccomp::id_valid(notify_fd, w.req_id)).count() as u32
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        seq
    }

    /// Handle a clock or timed-wait syscall if `nr` is one of ours.
    pub(super) fn handle_syscall(
        &mut self,
        notify_fd: RawFd,
        gate: &GateMap,
        req: &libc::seccomp_notif,
    ) -> Result<SyscallOutcome> {
        let (tid, nr, args) = (req.pid, req.data.nr as i64, req.data.args);
        match nr {
            libc::SYS_clock_gettime => {
                self.emulate_clock_gettime(notify_fd, req.id, tid, args[0] as i32, args[1])?;
                Ok(SyscallOutcome::Handled)
            }
            libc::SYS_gettimeofday => {
                self.emulate_gettimeofday(notify_fd, req.id, tid, args[0], args[1])?;
                Ok(SyscallOutcome::Handled)
            }
            libc::SYS_clock_getres => {
                self.emulate_clock_getres(notify_fd, req.id, tid, args[0] as i32, args[1])?;
                Ok(SyscallOutcome::Handled)
            }
            libc::SYS_nanosleep => {
                self.handle_nanosleep(notify_fd, gate, req.id, tid, libc::CLOCK_MONOTONIC, 0, args[0], args[1])?;
                Ok(SyscallOutcome::Handled)
            }
            libc::SYS_clock_nanosleep => {
                self.handle_nanosleep(notify_fd, gate, req.id, tid, args[0] as i32, args[1] as i32, args[2], args[3])?;
                Ok(SyscallOutcome::Handled)
            }
            libc::SYS_epoll_pwait => {
                self.handle_epoll_pwait(notify_fd, gate, req.id, tid, args, false)?;
                Ok(SyscallOutcome::Handled)
            }
            libc::SYS_epoll_pwait2 => {
                self.handle_epoll_pwait(notify_fd, gate, req.id, tid, args, true)?;
                Ok(SyscallOutcome::Handled)
            }
            libc::SYS_ppoll => {
                self.handle_ppoll(notify_fd, gate, req.id, tid, args)?;
                Ok(SyscallOutcome::Handled)
            }
            libc::SYS_pselect6 => {
                self.handle_pselect6(notify_fd, gate, req.id, tid, args)?;
                Ok(SyscallOutcome::Handled)
            }
            libc::SYS_futex => {
                self.handle_futex(notify_fd, gate, req.id, tid, args)?;
                Ok(SyscallOutcome::Handled)
            }
            seccomp::SYS_FUTEX_WAIT | seccomp::SYS_FUTEX_WAITV => {
                reply_ok(notify_fd, req.id, 0, -libc::ENOSYS)?;
                Ok(SyscallOutcome::Handled)
            }
            _ => Ok(SyscallOutcome::NotClock),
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
    fn emulate_clock_gettime(&self, notify_fd: RawFd, id: u64, tid: u32, clk_id: i32, tp: u64) -> Result<()> {
        let ns = match self.clock_ns(clk_id) {
            Ok(ns) => ns,
            Err(e) => {
                reply_ok(notify_fd, id, 0, e)?;
                return Ok(());
            }
        };
        if tp == 0 {
            reply_ok(notify_fd, id, 0, -libc::EFAULT)?;
            return Ok(());
        }
        let ts = ns_to_timespec(ns);
        match vm_write(tid, tp, &ts) {
            Ok(()) => reply_ok(notify_fd, id, 0, 0)?,
            Err(e) => reply_ok(notify_fd, id, 0, e)?,
        };
        Ok(())
    }

    fn emulate_gettimeofday(&self, notify_fd: RawFd, id: u64, tid: u32, tv: u64, tz: u64) -> Result<()> {
        if tv != 0 {
            let ns = self.realtime_ns();
            let mut buf = [0u8; 16];
            buf[0..8].copy_from_slice(&((ns / NS_PER_SEC) as i64).to_ne_bytes());
            buf[8..16].copy_from_slice(&(((ns % NS_PER_SEC) / 1000) as i64).to_ne_bytes());
            if let Err(e) = vm_write(tid, tv, &buf) {
                reply_ok(notify_fd, id, 0, e)?;
                return Ok(());
            }
        }
        if tz != 0 {
            let zeros = [0u8; 8];
            if let Err(e) = vm_write(tid, tz, &zeros) {
                reply_ok(notify_fd, id, 0, e)?;
                return Ok(());
            }
        }
        reply_ok(notify_fd, id, 0, 0)?;
        Ok(())
    }

    fn emulate_clock_getres(&self, notify_fd: RawFd, id: u64, tid: u32, clk_id: i32, res: u64) -> Result<()> {
        if self.clock_ns(clk_id).is_err() {
            reply_ok(notify_fd, id, 0, -libc::EINVAL)?;
            return Ok(());
        }
        if res != 0 {
            let ts = ns_to_timespec(1);
            if let Err(e) = vm_write(tid, res, &ts) {
                reply_ok(notify_fd, id, 0, e)?;
                return Ok(());
            }
        }
        reply_ok(notify_fd, id, 0, 0)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_nanosleep(
        &mut self,
        notify_fd: RawFd,
        gate: &GateMap,
        id: u64,
        tid: u32,
        clk_id: i32,
        flags: i32,
        rqtp: u64,
        rmtp: u64,
    ) -> Result<()> {
        let Some((_, tgid, entry_sig_seq)) = gate.sys_regs(tid) else {
            reply_ok(notify_fd, id, 0, 0)?;
            return Ok(());
        };
        if flags & !libc::TIMER_ABSTIME != 0 {
            reply_ok(notify_fd, id, 0, -libc::EINVAL)?;
            return Ok(());
        }
        match clk_id {
            libc::CLOCK_MONOTONIC | libc::CLOCK_BOOTTIME | libc::CLOCK_REALTIME => {}
            libc::CLOCK_THREAD_CPUTIME_ID => {
                reply_ok(notify_fd, id, 0, -libc::ENOTSUP)?;
                return Ok(());
            }
            _ => {
                reply_ok(notify_fd, id, 0, -libc::EINVAL)?;
                return Ok(());
            }
        }
        let dur_or_abs = match read_timespec(tid, rqtp) {
            Ok(v) => v,
            Err(e) => {
                reply_ok(notify_fd, id, 0, e)?;
                return Ok(());
            }
        };
        let abs = flags & libc::TIMER_ABSTIME != 0;
        let deadline = if abs {
            match abs_to_mono(self.real_epoch, clk_id, dur_or_abs) {
                Ok(d) => d,
                Err(e) => {
                    reply_ok(notify_fd, id, 0, e)?;
                    return Ok(());
                }
            }
        } else {
            self.vnow.saturating_add(dur_or_abs)
        };
        if deadline <= self.vnow {
            reply_ok(notify_fd, id, 0, 0)?;
            return Ok(());
        }
        // Bounded pass-through for sub-10us spin-backoffs (Go stealWork usleep(3)).
        if !abs && dur_or_abs <= MICRO_BACKOFF_NS {
            let used = self.micro_budget.entry(tid).or_default();
            if *used < MICRO_BACKOFF_LIMIT {
                *used += 1;
                reply_ok(notify_fd, id, 0, 0)?;
                return Ok(());
            }
        }
        let seq = self.alloc_seq();
        self.park(
            notify_fd,
            gate,
            seq,
            entry_sig_seq,
            Waiter { req_id: id, tid, tgid, deadline, kind: WaitKind::Sleep { rmtp, abs } },
        )?;
        Ok(())
    }

    fn handle_epoll_pwait(
        &mut self,
        notify_fd: RawFd,
        gate: &GateMap,
        id: u64,
        tid: u32,
        args: [u64; 6],
        pwait2: bool,
    ) -> Result<()> {
        let Some((_, tgid, entry_sig_seq)) = gate.sys_regs(tid) else {
            continue_ok(notify_fd, id)?;
            return Ok(());
        };
        let dur_ns = if pwait2 {
            match read_timespec(tid, args[3]) {
                Ok(0) => {
                    continue_ok(notify_fd, id)?;
                    return Ok(());
                }
                Ok(ns) => ns,
                Err(e) => {
                    reply_ok(notify_fd, id, 0, e)?;
                    return Ok(());
                }
            }
        } else {
            let ms = args[3] as i32;
            if ms <= 0 {
                continue_ok(notify_fd, id)?;
                return Ok(());
            }
            (ms as u64).saturating_mul(1_000_000)
        };
        let epfd = args[0] as i32;
        let user_events = args[1];
        let maxevents = args[2] as i32;
        let sigmask = args[4];
        if sigmask != 0 {
            bail!("virtual clock: epoll_pwait with non-NULL sigmask not supported (tid={tid})");
        }
        if maxevents <= 0 {
            reply_ok(notify_fd, id, 0, -libc::EINVAL)?;
            return Ok(());
        }
        let duped = match pidfd_getfd(tid, epfd) {
            Ok(fd) => fd,
            Err(e) => {
                reply_ok(notify_fd, id, 0, e)?;
                return Ok(());
            }
        };
        let maxevents = (maxevents as usize).min(4096);
        let mut buf = vec![unsafe { std::mem::zeroed::<libc::epoll_event>() }; maxevents];
        let n = unsafe { libc::epoll_wait(duped.as_raw_fd(), buf.as_mut_ptr(), maxevents as i32, 0) };
        if n > 0 {
            if seccomp::id_valid(notify_fd, id) {
                let bytes = unsafe {
                    std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n as usize * std::mem::size_of::<libc::epoll_event>())
                };
                match vm_write(tid, user_events, bytes) {
                    Ok(()) => reply_ok(notify_fd, id, n as i64, 0)?,
                    Err(e) => reply_ok(notify_fd, id, 0, e)?,
                };
            }
            return Ok(());
        }
        if n < 0 {
            let err = Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL);
            reply_ok(notify_fd, id, 0, -err)?;
            return Ok(());
        }
        let seq = self.alloc_seq();
        let deadline = self.vnow.saturating_add(dur_ns);
        if let Err(e) = epoll_add(
            self.master_epfd.as_raw_fd(),
            duped.as_raw_fd(),
            (libc::EPOLLIN | libc::EPOLLONESHOT) as u32,
            seq,
        ) {
            bail!("virtual clock: nested epoll_ctl failed (tid={tid}): {e}");
        }
        self.park(
            notify_fd,
            gate,
            seq,
            entry_sig_seq,
            Waiter {
                req_id: id,
                tid,
                tgid,
                deadline,
                kind: WaitKind::Epoll { duped, user_events, maxevents },
            },
        )?;
        Ok(())
    }

    fn handle_ppoll(
        &mut self,
        notify_fd: RawFd,
        gate: &GateMap,
        id: u64,
        tid: u32,
        args: [u64; 6],
    ) -> Result<()> {
        let Some((_, tgid, entry_sig_seq)) = gate.sys_regs(tid) else {
            continue_ok(notify_fd, id)?;
            return Ok(());
        };
        let user_fds = args[0];
        let nfds = args[1] as usize;
        let tmo_p = args[2];
        let sigmask = args[3];
        let dur_ns = match read_timespec(tid, tmo_p) {
            Ok(ns) => ns,
            Err(e) => {
                reply_ok(notify_fd, id, 0, e)?;
                return Ok(());
            }
        };
        if dur_ns == 0 {
            continue_ok(notify_fd, id)?;
            return Ok(());
        }
        if sigmask != 0 {
            bail!("virtual clock: ppoll with non-NULL sigmask not supported (tid={tid})");
        }
        if nfds == 0 {
            let seq = self.alloc_seq();
            let deadline = self.vnow.saturating_add(dur_ns);
            self.park(
                notify_fd,
                gate,
                seq,
                entry_sig_seq,
                Waiter { req_id: id, tid, tgid, deadline, kind: WaitKind::Sleep { rmtp: 0, abs: false } },
            )?;
            return Ok(());
        }
        if nfds > 1024 {
            bail!("virtual clock: ppoll nfds={nfds} > 1024");
        }
        let mut raw = vec![0u8; nfds * std::mem::size_of::<libc::pollfd>()];
        if let Err(e) = vm_read(tid, user_fds, &mut raw) {
            reply_ok(notify_fd, id, 0, e)?;
            return Ok(());
        }
        let mut pfds = decode_pollfds(&raw);
        let mut duped = Vec::new();
        let mut local_pfds = Vec::with_capacity(nfds);
        let mut nval_indices = Vec::new();
        for (idx, p) in pfds.iter().enumerate() {
            if p.fd < 0 {
                local_pfds.push(libc::pollfd { fd: -1, events: 0, revents: 0 });
                continue;
            }
            match pidfd_getfd(tid, p.fd) {
                Ok(fd) => {
                    local_pfds.push(libc::pollfd { fd: fd.as_raw_fd(), events: p.events, revents: 0 });
                    duped.push((fd, p.events, idx, false));
                }
                Err(_) => {
                    local_pfds.push(libc::pollfd { fd: -1, events: 0, revents: 0 });
                    nval_indices.push(idx);
                }
            }
        }
        // Check immediate readiness (also covers regular files, which can't be epoll'd).
        let n = unsafe { libc::poll(local_pfds.as_mut_ptr(), local_pfds.len() as libc::nfds_t, 0) };
        if n < 0 {
            let err = Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL);
            reply_ok(notify_fd, id, 0, -err)?;
            return Ok(());
        }
        // Restore POLLNVAL after libc::poll() (kernel clears revents for fd < 0).
        for idx in &nval_indices {
            local_pfds[*idx].revents = libc::POLLNVAL;
        }
        if n > 0 || !nval_indices.is_empty() {
            let mut ready = 0i64;
            for (orig, loc) in pfds.iter_mut().zip(&local_pfds) {
                orig.revents = loc.revents;
                if orig.revents != 0 {
                    ready += 1;
                }
            }
            if seccomp::id_valid(notify_fd, id) {
                let bytes = unsafe {
                    std::slice::from_raw_parts(pfds.as_ptr().cast::<u8>(), pfds.len() * std::mem::size_of::<libc::pollfd>())
                };
                match vm_write(tid, user_fds, bytes) {
                    Ok(()) => reply_ok(notify_fd, id, ready, 0)?,
                    Err(e) => reply_ok(notify_fd, id, 0, e)?,
                };
            }
            return Ok(());
        }
        let seq = self.alloc_seq();
        let deadline = self.vnow.saturating_add(dur_ns);
        for (fd, ev, _, in_epoll) in &mut duped {
            let mask = poll_to_epoll(*ev) | libc::EPOLLONESHOT as u32;
            match epoll_add(self.master_epfd.as_raw_fd(), fd.as_raw_fd(), mask, seq) {
                Ok(()) => *in_epoll = true,
                // Regular files cannot be epoll'd; if events == 0 they can only time out.
                Err(e) if e.raw_os_error() == Some(libc::EPERM) && *ev == 0 => {}
                Err(e) => {
                    for (added, _, _, was_in) in &duped {
                        if *was_in {
                            let _ = epoll_del(self.master_epfd.as_raw_fd(), added.as_raw_fd());
                        }
                    }
                    if e.raw_os_error() == Some(libc::EPERM) {
                        reply_ok(notify_fd, id, 0, -libc::EPERM)?;
                        return Ok(());
                    }
                    bail!("virtual clock: ppoll epoll_ctl failed (tid={tid}): {e}");
                }
            }
        }
        self.park(
            notify_fd,
            gate,
            seq,
            entry_sig_seq,
            Waiter {
                req_id: id,
                tid,
                tgid,
                deadline,
                kind: WaitKind::Ppoll { duped, user_fds, nfds },
            },
        )?;
        Ok(())
    }

    fn handle_pselect6(
        &mut self,
        notify_fd: RawFd,
        gate: &GateMap,
        id: u64,
        tid: u32,
        args: [u64; 6],
    ) -> Result<()> {
        let Some((_, tgid, entry_sig_seq)) = gate.sys_regs(tid) else {
            continue_ok(notify_fd, id)?;
            return Ok(());
        };
        let nfds = args[0] as i32;
        if nfds < 0 {
            reply_ok(notify_fd, id, 0, -libc::EINVAL)?;
            return Ok(());
        }
        let dur_ns = match read_timespec(tid, args[4]) {
            Ok(ns) => ns,
            Err(e) => {
                reply_ok(notify_fd, id, 0, e)?;
                return Ok(());
            }
        };
        if dur_ns == 0 {
            continue_ok(notify_fd, id)?;
            return Ok(());
        }
        if nfds == 0 {
            let seq = self.alloc_seq();
            let deadline = self.vnow.saturating_add(dur_ns);
            self.park(
                notify_fd,
                gate,
                seq,
                entry_sig_seq,
                Waiter { req_id: id, tid, tgid, deadline, kind: WaitKind::Sleep { rmtp: 0, abs: false } },
            )?;
            return Ok(());
        }
        bail!("virtual clock: pselect6 with nfds={nfds} not yet supported (tid={tid})");
    }

    fn handle_futex(
        &mut self,
        notify_fd: RawFd,
        gate: &GateMap,
        id: u64,
        tid: u32,
        args: [u64; 6],
    ) -> Result<()> {
        let op = args[1] as u32;
        let cmd = op & FUTEX_CMD_MASK;
        let expected_val = args[2] as u32;
        let timeout_ptr = args[3];
        let Some((uaddr, tgid, start_seq)) = gate.futex_entry(tid) else {
            // save_regs didn't register (e.g. non-private futex already set escaped=4).
            continue_ok(notify_fd, id)?;
            return Ok(());
        };
        let entry_sig_seq = gate.sys_regs(tid).map(|(_, _, s)| s).unwrap_or(0);
        if uaddr & 3 != 0 {
            gate.unwatch_futex(tid);
            reply_ok(notify_fd, id, 0, -libc::EINVAL)?;
            return Ok(());
        }
        let ts_ns = match read_timespec(tid, timeout_ptr) {
            Ok(ns) => ns,
            Err(e) => {
                gate.unwatch_futex(tid);
                reply_ok(notify_fd, id, 0, e)?;
                return Ok(());
            }
        };
        let (deadline, bitset) = match cmd {
            FUTEX_WAIT => {
                if op & FUTEX_CLOCK_REALTIME != 0 {
                    gate.unwatch_futex(tid);
                    reply_ok(notify_fd, id, 0, -libc::ENOSYS)?;
                    return Ok(());
                }
                (self.vnow.saturating_add(ts_ns), !0u32)
            }
            FUTEX_WAIT_BITSET => {
                let bitset = args[5] as u32;
                if bitset == 0 {
                    gate.unwatch_futex(tid);
                    reply_ok(notify_fd, id, 0, -libc::EINVAL)?;
                    return Ok(());
                }
                let clk = if op & FUTEX_CLOCK_REALTIME != 0 { libc::CLOCK_REALTIME } else { libc::CLOCK_MONOTONIC };
                let d = match abs_to_mono(self.real_epoch, clk, ts_ns) {
                    Ok(d) => d,
                    Err(e) => {
                        gate.unwatch_futex(tid);
                        reply_ok(notify_fd, id, 0, e)?;
                        return Ok(());
                    }
                };
                (d, bitset)
            }
            _ => {
                gate.unwatch_futex(tid);
                continue_ok(notify_fd, id)?;
                return Ok(());
            }
        };

        // Check *uaddr first, then wake_seq, AFTER save_regs already registered watched_futex.
        let mut word = [0u8; 4];
        if let Err(e) = vm_read(tid, uaddr, &mut word) {
            gate.unwatch_futex(tid);
            reply_ok(notify_fd, id, 0, e)?;
            return Ok(());
        }
        if u32::from_ne_bytes(word) != expected_val {
            gate.unwatch_futex(tid);
            reply_ok(notify_fd, id, 0, -libc::EAGAIN)?;
            return Ok(());
        }
        let cur_seq = gate.futex_wake_seq(tgid, uaddr);
        if cur_seq != Some(start_seq) {
            gate.unwatch_futex(tid);
            reply_ok(notify_fd, id, 0, 0)?;
            return Ok(());
        }
        if deadline <= self.vnow {
            gate.unwatch_futex(tid);
            reply_ok(notify_fd, id, 0, -libc::ETIMEDOUT)?;
            return Ok(());
        }

        let seq = self.alloc_seq();
        if !self.park(
            notify_fd,
            gate,
            seq,
            entry_sig_seq,
            Waiter {
                req_id: id,
                tid,
                tgid,
                deadline,
                kind: WaitKind::Futex { uaddr, bitset },
            },
        )? {
            self.futex_by_key.entry((tgid, uaddr)).or_default().push_back(seq);
        }
        Ok(())
    }

    /// Park waiter `w` under token `seq`, or immediately interrupt it with `-EINTR`
    /// if a signal arrived between `save_regs` (`entry_sig_seq`) and `set_vsleep(+1)`.
    /// Returns `true` if immediately interrupted, `false` if parked.
    fn park(&mut self, notify_fd: RawFd, gate: &GateMap, seq: u64, entry_sig_seq: u32, w: Waiter) -> Result<bool> {
        let tgid = w.tgid;
        gate.set_vsleep(tgid, 1);
        if gate.proc_sig_seq(tgid).is_some_and(|cur| cur != entry_sig_seq) {
            // A signal was generated after syscall entry and before set_vsleep(+1).
            gate.set_vsleep(tgid, -1);
            self.detach_waiter_resources(gate, &w);
            self.interrupt_waiter(notify_fd, &w)?;
            return Ok(true);
        }
        let deadline = w.deadline;
        self.deadlines.insert((deadline, seq));
        self.by_tgid.entry(tgid).or_default().push(seq);
        self.waiters.insert(seq, w);
        Ok(false)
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
                gate.unwatch_futex(w.tid);
            }
            WaitKind::Sleep { .. } => {}
        }
    }

    fn interrupt_waiter(&self, notify_fd: RawFd, w: &Waiter) -> Result<bool> {
        if let WaitKind::Sleep { rmtp, abs } = w.kind {
            if rmtp != 0 && !abs && seccomp::id_valid(notify_fd, w.req_id) {
                let rem = ns_to_timespec(w.deadline.saturating_sub(self.vnow));
                let _ = vm_write(w.tid, rmtp, &rem);
            }
        }
        reply_ok(notify_fd, w.req_id, 0, -libc::EINTR)
    }

    fn unpark(&mut self, gate: &GateMap, seq: u64) -> Option<Waiter> {
        let w = self.waiters.remove(&seq)?;
        self.deadlines.remove(&(w.deadline, seq));
        if let Some(v) = self.by_tgid.get_mut(&w.tgid) {
            v.retain(|&s| s != seq);
            if v.is_empty() {
                self.by_tgid.remove(&w.tgid);
            }
        }
        if let WaitKind::Futex { uaddr, .. } = &w.kind {
            if let Some(q) = self.futex_by_key.get_mut(&(w.tgid, *uaddr)) {
                q.retain(|&s| s != seq);
                if q.is_empty() {
                    self.futex_by_key.remove(&(w.tgid, *uaddr));
                }
            }
        }
        self.detach_waiter_resources(gate, &w);
        gate.set_vsleep(w.tgid, -1);
        Some(w)
    }

    /// Handle a readiness event on `master_epfd` for waiter token `seq >= 2`.
    pub(super) fn on_io_ready(&mut self, notify_fd: RawFd, gate: &GateMap, seq: u64) -> Result<()> {
        let Some(w) = self.waiters.get(&seq) else {
            return Ok(());
        };
        match &w.kind {
            WaitKind::Epoll { duped, user_events, maxevents } => {
                let mut buf = vec![unsafe { std::mem::zeroed::<libc::epoll_event>() }; *maxevents];
                let n = unsafe { libc::epoll_wait(duped.as_raw_fd(), buf.as_mut_ptr(), *maxevents as i32, 0) };
                let err = (n < 0).then(|| Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL));
                if n == 0 {
                    // Spurious (another SUT thread drained it): re-arm EPOLLONESHOT.
                    let _ = epoll_mod(
                        self.master_epfd.as_raw_fd(),
                        duped.as_raw_fd(),
                        (libc::EPOLLIN | libc::EPOLLONESHOT) as u32,
                        seq,
                    );
                    return Ok(());
                }
                let user_events = *user_events;
                let w = self.unpark(gate, seq).unwrap();
                if n > 0 {
                    if seccomp::id_valid(notify_fd, w.req_id) {
                        let bytes = unsafe {
                            std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n as usize * std::mem::size_of::<libc::epoll_event>())
                        };
                        match vm_write(w.tid, user_events, bytes) {
                            Ok(()) => reply_ok(notify_fd, w.req_id, n as i64, 0)?,
                            Err(e) => reply_ok(notify_fd, w.req_id, 0, e)?,
                        };
                    }
                } else {
                    reply_ok(notify_fd, w.req_id, 0, -err.unwrap_or(libc::EINVAL))?;
                }
                Ok(())
            }
            WaitKind::Ppoll { duped, user_fds, nfds } => {
                let mut local_pfds: Vec<libc::pollfd> = duped
                    .iter()
                    .map(|(fd, ev, _, _)| libc::pollfd { fd: fd.as_raw_fd(), events: *ev, revents: 0 })
                    .collect();
                let n = unsafe { libc::poll(local_pfds.as_mut_ptr(), local_pfds.len() as libc::nfds_t, 0) };
                let err = (n < 0).then(|| Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL));
                if n == 0 {
                    for (fd, ev, _, in_epoll) in duped {
                        if *in_epoll {
                            let _ = epoll_mod(
                                self.master_epfd.as_raw_fd(),
                                fd.as_raw_fd(),
                                poll_to_epoll(*ev) | libc::EPOLLONESHOT as u32,
                                seq,
                            );
                        }
                    }
                    return Ok(());
                }
                let user_fds = *user_fds;
                let nfds = *nfds;
                let indices: Vec<usize> = duped.iter().map(|(_, _, i, _)| *i).collect();
                let w = self.unpark(gate, seq).unwrap();
                if n > 0 {
                    if seccomp::id_valid(notify_fd, w.req_id) {
                        let mut raw = vec![0u8; nfds * std::mem::size_of::<libc::pollfd>()];
                        if vm_read(w.tid, user_fds, &mut raw).is_ok() {
                            let mut pfds = decode_pollfds(&raw);
                            for p in &mut pfds {
                                p.revents = 0;
                            }
                            let mut ready = 0i64;
                            for (idx, loc) in indices.into_iter().zip(&local_pfds) {
                                pfds[idx].revents = loc.revents;
                                if loc.revents != 0 {
                                    ready += 1;
                                }
                            }
                            let bytes = unsafe {
                                std::slice::from_raw_parts(pfds.as_ptr().cast::<u8>(), pfds.len() * std::mem::size_of::<libc::pollfd>())
                            };
                            match vm_write(w.tid, user_fds, bytes) {
                                Ok(()) => reply_ok(notify_fd, w.req_id, ready, 0)?,
                                Err(e) => reply_ok(notify_fd, w.req_id, 0, e)?,
                            };
                        } else {
                            reply_ok(notify_fd, w.req_id, 0, -libc::EFAULT)?;
                        }
                    }
                } else {
                    reply_ok(notify_fd, w.req_id, 0, -err.unwrap_or(libc::EINVAL))?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Process wake events drained from BPF `wake_rb`.
    pub(super) fn on_wake_events(&mut self, notify_fd: RawFd, gate: &GateMap, events: Vec<WakeEvent>) -> Result<()> {
        for ev in events {
            match ev.kind {
                WAKE_FUTEX => {
                    let mut left = ev.nr;
                    while left > 0 {
                        let found = self.futex_by_key.get(&(ev.tgid, ev.uaddr)).and_then(|q| {
                            q.iter().copied().find(|seq| {
                                matches!(self.waiters.get(seq).map(|w| &w.kind), Some(WaitKind::Futex { bitset, .. }) if bitset & ev.bitset != 0)
                            })
                        });
                        let Some(seq) = found else { break };
                        if let Some(w) = self.unpark(gate, seq) {
                            if reply_ok(notify_fd, w.req_id, 0, 0)? {
                                left -= 1;
                            }
                        }
                    }
                }
                WAKE_SIGNAL => {
                    let candidates: Vec<u64> = self
                        .by_tgid
                        .get(&ev.tgid)
                        .map(|seqs| {
                            seqs.iter()
                                .copied()
                                .filter(|s| {
                                    let Some(w) = self.waiters.get(s) else { return false };
                                    if ev.tid != 0 {
                                        w.tid == ev.tid
                                    } else {
                                        !thread_blocks_sig(w.tgid, w.tid, ev.nr)
                                    }
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    // Process-directed signals must wake every unblocked parked waiter in `tgid`
                    // because Linux `complete_signal()` may have selected any one of them and
                    // `WAIT_KILLABLE_RECV` blocks delivery until that specific thread is answered.
                    for seq in candidates {
                        if let Some(w) = self.unpark(gate, seq) {
                            let _ = self.interrupt_waiter(notify_fd, &w)?;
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
    pub(super) fn advance(&mut self, notify_fd: RawFd, gate: &GateMap, step: Duration, vbudget: Duration) -> Result<Advance> {
        self.prune_dead(notify_fd, gate);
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
        let due: Vec<u64> = self
            .deadlines
            .iter()
            .take_while(|&&(d, _)| d <= self.vnow)
            .map(|&(_, seq)| seq)
            .collect();
        let mut woke = false;
        for seq in due {
            if let Some(w) = self.unpark(gate, seq) {
                let replied = match w.kind {
                    WaitKind::Futex { .. } => reply_ok(notify_fd, w.req_id, 0, -libc::ETIMEDOUT)?,
                    WaitKind::Ppoll { user_fds, nfds, .. } => {
                        // Zero `revents` in user memory on timeout per poll(2).
                        if seccomp::id_valid(notify_fd, w.req_id) && nfds > 0 {
                            let mut raw = vec![0u8; nfds * std::mem::size_of::<libc::pollfd>()];
                            if vm_read(w.tid, user_fds, &mut raw).is_ok() {
                                let mut pfds = decode_pollfds(&raw);
                                for p in &mut pfds {
                                    p.revents = 0;
                                }
                                let bytes = unsafe {
                                    std::slice::from_raw_parts(pfds.as_ptr().cast::<u8>(), pfds.len() * std::mem::size_of::<libc::pollfd>())
                                };
                                let _ = vm_write(w.tid, user_fds, bytes);
                            }
                        }
                        reply_ok(notify_fd, w.req_id, 0, 0)?
                    }
                    WaitKind::Sleep { .. } | WaitKind::Epoll { .. } => reply_ok(notify_fd, w.req_id, 0, 0)?,
                };
                woke |= replied;
            }
        }
        Ok(if woke { Advance::Woke } else { Advance::None })
    }

    fn prune_dead(&mut self, notify_fd: RawFd, gate: &GateMap) {
        let dead: Vec<u64> = self
            .waiters
            .iter()
            .filter(|(_, w)| !seccomp::id_valid(notify_fd, w.req_id))
            .map(|(&seq, _)| seq)
            .collect();
        for seq in dead {
            let _ = self.unpark(gate, seq);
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

/// Returns `Ok(true)` if the reply succeeded, `Ok(false)` if the task was already gone (`ENOENT`).
fn reply_ok(notify_fd: RawFd, id: u64, val: i64, error: i32) -> Result<bool> {
    match seccomp::notif_reply(notify_fd, id, val, error) {
        Ok(()) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn continue_ok(notify_fd: RawFd, id: u64) -> Result<()> {
    match seccomp::notif_continue(notify_fd, id) {
        Err(e) if e.raw_os_error() != Some(libc::ENOENT) => Err(e.into()),
        _ => Ok(()),
    }
}

fn decode_pollfds(raw: &[u8]) -> Vec<libc::pollfd> {
    raw.as_chunks::<{ std::mem::size_of::<libc::pollfd>() }>()
        .0
        .iter()
        .map(|c| unsafe { std::ptr::read_unaligned(c.as_ptr().cast::<libc::pollfd>()) })
        .collect()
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

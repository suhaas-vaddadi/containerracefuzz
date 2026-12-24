//! The gate scheduler (sched_ext BPF): loading it, and `GateMap`, a run's client.

mod bpf_skel {
    include!(concat!(env!("OUT_DIR"), "/bpf_skel.rs"));
}

use anyhow::{bail, ensure, Context, Result};
use bpf_skel::*;
use libbpf_rs::libbpf_sys;
use libbpf_rs::{MapCore, MapFlags, MapHandle, MapType, RingBuffer, RingBufferBuilder};
use scx_utils::{scx_ops_attach, scx_ops_load, scx_ops_open, uei_exited, uei_report};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const PIN_DIR: &str = "/sys/fs/bpf/scx_crfuzz";
const LOCK_PATH: &str = "/run/scx_crfuzz_gate.lock";
/// Maps, then the `SEC("syscall")` programs, then the links of the probes that
/// add a target's forks to `procs` and take its dead out: `procs` stays exact
/// after every crfuzz is gone, so `sweep` kills all of the target and nothing else.
pub const PINS: [&str; 16] = [
    "runs",
    "procs",
    "sys_regs",
    "wake_rbs",
    "watched_futex",
    "futex_entry_seq",
    "vsleep_tgid",
    "unint_tasks",
    "new_run",
    "join",
    "set_gate",
    "unwatch_futex",
    "set_vsleep",
    "set_clock",
    "forked",
    "freed",
];
const OPS: &str = "/sys/kernel/sched_ext/root/ops";

/// Must match `MAX_DEPTH`, `struct run`, `RUN_ABI_VERSION`, and `BUSY_BITS` in `src/bpf/main.bpf.c`.
const MAX_DEPTH: usize = 16;
const RUN_SIZE: usize = 56;
const RUN_ABI_VERSION: u32 = 3;
const BUSY_BITS: u32 = 24;
const BUSY_MASK: u64 = (1 << BUSY_BITS) - 1;
const BUSY_BIAS: u64 = 1 << (BUSY_BITS - 1);

pub fn ops() -> String {
    fs::read_to_string(OPS).unwrap_or_default().trim().to_string()
}

/// Load, attach and pin the gate scheduler, call `ready`, and hold it until
/// `stop()` or ejection (an error).
pub fn serve(stop: &dyn Fn() -> bool, ready: impl FnOnce(u64)) -> Result<()> {
    // `scx_ops_attach` links the ops itself, after the skeleton: libbpf warns each time.
    libbpf_rs::set_print(Some((libbpf_rs::PrintLevel::Warn, |_, m: String| {
        if !m.contains("map skeleton link is uninitialized") {
            eprint!("{m}")
        }
    })));
    host_pids()?;
    // Lock before the state check: two loaders could both see `disabled`.
    let lock = File::create(LOCK_PATH).with_context(|| LOCK_PATH)?;
    // One that was just stopped lets go of it last.
    let end = Instant::now() + Duration::from_secs(1);
    while lock.try_lock().is_err() {
        ensure!(Instant::now() < end, "another crfuzz holds {LOCK_PATH}");
        std::thread::sleep(Duration::from_millis(10));
    }
    let state = sched_ext_state()?;
    if state != "disabled" {
        bail!("sched_ext is {state}, scheduler {:?} ({OPS})", ops());
    }
    // Holding the lock with sched_ext disabled, any pins are stale.
    unpin();

    let mut open_object = MaybeUninit::uninit();
    let builder = BpfSkelBuilder::default();
    let mut skel = scx_ops_open!(builder, &mut open_object, crfuzz_gate_ops, None)?;
    // Else two held ones on a CPU preempt each other until the gate opens. 0 on 6.12, which needs no flag.
    skel.struct_ops.crfuzz_gate_ops_mut().flags |= *scx_utils::compat::SCX_OPS_ENQ_MIGRATION_DISABLED;
    let mut skel = scx_ops_load!(skel, crfuzz_gate_ops, uei)?;
    // Not pinned: the scheduler detaches when this process dies. Also attaches the tracepoints and probes.
    let _link = scx_ops_attach!(skel, crfuzz_gate_ops)?;

    struct Unpin;
    impl Drop for Unpin {
        fn drop(&mut self) {
            unpin();
        }
    }
    let _unpin = Unpin;
    fs::create_dir_all(PIN_DIR)?;
    skel.maps.runs.pin(pin_path("runs"))?;
    skel.maps.procs.pin(pin_path("procs"))?;
    skel.maps.sys_regs.pin(pin_path("sys_regs"))?;
    skel.maps.wake_rbs.pin(pin_path("wake_rbs"))?;
    skel.maps.watched_futex.pin(pin_path("watched_futex"))?;
    skel.maps.futex_entry_seq.pin(pin_path("futex_entry_seq"))?;
    skel.maps.vsleep_tgid.pin(pin_path("vsleep_tgid"))?;
    skel.maps.unint_tasks.pin(pin_path("unint_tasks"))?;
    skel.progs.new_run.pin(pin_path("new_run"))?;
    skel.progs.join.pin(pin_path("join"))?;
    skel.progs.set_gate.pin(pin_path("set_gate"))?;
    skel.progs.unwatch_futex.pin(pin_path("unwatch_futex"))?;
    skel.progs.set_vsleep.pin(pin_path("set_vsleep"))?;
    skel.progs.set_clock.pin(pin_path("set_clock"))?;
    skel.links.forked.as_mut().context("forked")?.pin(pin_path("forked"))?;
    skel.links.freed.as_mut().context("freed")?.pin(pin_path("freed"))?;
    ready(enable_seq()?);

    while !uei_exited!(&skel, uei) {
        if stop() {
            return Ok(());
        }
        // The watchdog would eject us, for everyone, over a gate whose crfuzz died.
        let _ = sweep();
        std::thread::sleep(Duration::from_millis(100));
    }
    uei_report!(&skel, uei)?;
    bail!("gate scheduler ejected; every gate is released");
}

/// The gate scheduler on a thread of this process; Drop detaches it.
pub struct Scheduler {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Scheduler {
    /// None: crfuzz's scheduler already runs.
    pub fn start() -> Result<Option<Self>> {
        reaper()?;
        if running()? {
            return Ok(None);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let s = stop.clone();
        let thread = std::thread::spawn(move || {
            let mut up = false;
            let r = serve(&|| s.load(Ordering::Relaxed), |_| {
                up = true;
                let _ = tx.send(Ok(()));
            });
            match r {
                Err(e) if up => eprintln!("{e:#}"),
                r => drop(tx.send(r)),
            }
        });
        rx.recv().context("gate scheduler thread panicked")??;
        Ok(Some(Self { stop, thread: Some(thread) }))
    }
}

impl Drop for Scheduler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A child that ends our targets as soon as we are gone, also by SIGKILL.
fn reaper() -> Result<()> {
    let us = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) } as RawFd;
    ensure!(us >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
    let us = unsafe { OwnedFd::from_raw_fd(us) };
    if unsafe { libc::fork() } == 0 {
        unsafe {
            // Out of reach of our terminal's ^C and of `pkill scx_crfuzz`.
            libc::setsid();
            libc::prctl(libc::PR_SET_NAME, c"crfuzz-reaper".as_ptr());
            while libc::poll(&mut libc::pollfd { fd: us.as_raw_fd(), events: libc::POLLIN, revents: 0 }, 1, -1) < 0 {}
            let _ = sweep();
            libc::_exit(0);
        }
    }
    Ok(())
}

pub fn status() -> Result<()> {
    println!("state:      {}", sched_ext_state()?);
    println!("enable_seq: {}", enable_seq()?);
    println!("ops:        {}", ops());
    for p in PINS {
        let path = pin_path(p);
        let mark = if Path::new(&path).exists() { "present" } else { "missing" };
        println!("pin:        {path} {mark}");
    }
    Ok(())
}

pub fn sched_ext_state() -> Result<String> {
    const STATE: &str = "/sys/kernel/sched_ext/state";
    Ok(fs::read_to_string(STATE).context(STATE)?.trim().to_string())
}

/// crfuzz's scheduler is enabled and pinned. The pins come last: `serve` removes
/// the old ones first and pins once `enable_seq` has moved, so after this an
/// unchanged `enable_seq` means the scheduler never went away.
pub fn running() -> Result<bool> {
    Ok(sched_ext_state()? == "enabled" && ops().starts_with("crfuzz_gate") && pinned())
}

fn pinned() -> bool {
    PINS.iter().all(|p| Path::new(&pin_path(p)).exists())
}

/// Remove the pins, ending first the runs nobody could find without them.
fn unpin() {
    // Without the links (an older crfuzz's pins) `procs` may name reused pids.
    if pinned() {
        if let Ok(left @ 1..) = sweep() {
            eprintln!("{left} stale runs still have tasks alive");
        }
    }
    let _ = fs::remove_dir_all(PIN_DIR);
}

/// Nothing runs under `pid`: it is free, or a zombie's (it has no `exe`).
pub(crate) fn dead(pid: u32) -> bool {
    fs::metadata(format!("/proc/{pid}/exe")).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// `procs` holds the host's pids: from another pid namespace we would kill
/// whatever has the same ones there.
pub fn host_pids() -> Result<()> {
    // PROC_PID_INIT_INO
    ensure!(fs::metadata("/proc/self/ns/pid")?.ino() == 0xEFFF_FFFC, "run crfuzz in the initial pid namespace");
    Ok(())
}

pub fn enable_seq() -> Result<u64> {
    Ok(fs::read_to_string("/sys/kernel/sched_ext/enable_seq")?.trim().parse()?)
}

fn pin_path(name: &str) -> String {
    format!("{PIN_DIR}/{name}")
}

fn open_map(name: &str) -> Result<MapHandle> {
    MapHandle::from_pinned_path(pin_path(name)).with_context(|| pin_path(name))
}

/// A pinned program or link.
fn open_prog(name: &str) -> Result<OwnedFd> {
    let path = CString::new(pin_path(name))?;
    let fd = unsafe { libbpf_sys::bpf_obj_get(path.as_ptr()) };
    if fd < 0 {
        bail!("{}: {}", pin_path(name), std::io::Error::from_raw_os_error(-fd));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Run a pinned `SEC("syscall")` program on arbitrary context bytes. No allocation.
fn test_run_bytes(prog: RawFd, arg: &[u8]) -> std::io::Result<u32> {
    let mut opts: libbpf_sys::bpf_test_run_opts = unsafe { std::mem::zeroed() };
    opts.sz = std::mem::size_of::<libbpf_sys::bpf_test_run_opts>() as _;
    opts.ctx_in = arg.as_ptr().cast();
    opts.ctx_size_in = arg.len() as _;
    let err = unsafe { libbpf_sys::bpf_prog_test_run_opts(prog, &mut opts) };
    if err < 0 {
        return Err(std::io::Error::from_raw_os_error(-err));
    }
    Ok(opts.retval)
}

/// Run a pinned `SEC("syscall")` program on a `struct run_arg`. No allocation.
fn test_run(prog: RawFd, arg: [u32; 2]) -> std::io::Result<u32> {
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&arg[0].to_ne_bytes());
    bytes[4..].copy_from_slice(&arg[1].to_ne_bytes());
    test_run_bytes(prog, &bytes)
}

fn words(v: &[u8]) -> Vec<u32> {
    v.chunks_exact(4).map(|c| u32::from_ne_bytes(c.try_into().unwrap())).collect()
}

/// BPF can't wait for a page that the kernel is moving or that a `fork` write-protected. Chance: another run may do.
#[derive(Debug)]
pub struct ClockLost(u32);

impl std::error::Error for ClockLost {}

impl std::fmt::Display for ClockLost {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "a clock read of thread {} did not get virtual time: its page could not be written at that moment (the process forked?)", self.0)
    }
}

/// Decode a `struct run` value from `runs`: `Some(epoch)` when `busy == 0`,
/// `None` while runnable/waking/uninterruptible tasks remain. Fails on ABI mismatch or escaped tasks.
fn decode_run_epoch(raw: &[u8; RUN_SIZE]) -> Result<Option<u64>> {
    let r = |i: usize| u32::from_ne_bytes(raw[4 * i..4 * i + 4].try_into().unwrap());
    ensure!(
        r(3) == RUN_ABI_VERSION,
        "gate scheduler ABI mismatch (got {}, want {RUN_ABI_VERSION}); restart `scx_crfuzz gated`",
        r(3)
    );
    ensure!(r(2) != 8, ClockLost(r(6)));
    ensure!(
        r(2) == 0,
        "the gate was ejected, a task of the SUT tree left SCHED_EXT, or the gate could not track or clock-control it (code={}, info={}): the gate can no longer stop the tree",
        r(2),
        r(6)
    );
    let state = u64::from_ne_bytes(raw[16..24].try_into().unwrap());
    Ok((state & BUSY_MASK == BUSY_BIAS).then_some(state >> BUSY_BITS))
}

const MISSED: &str = "a clock read of the target did not get virtual time: its own seccomp filter killed the thread for it, or the kernel skipped our program";

/// `reads` of a `struct run`: 0 if nothing runs.
fn open_reads(raw: &[u8; RUN_SIZE]) -> i32 {
    i32::from_ne_bytes(raw[28..32].try_into().unwrap())
}

/// The tgids of `run`'s tree. A set: a key deleted mid-walk restarts it.
pub(crate) fn members(procs: &MapHandle, run: u32) -> BTreeSet<u32> {
    procs.keys().filter(|k| matches!(procs.lookup(k, MapFlags::ANY), Ok(Some(v)) if words(&v)[0] == run)).map(|k| words(&k)[0]).collect()
}

/// SIGKILL `run`'s tree (not a cgroup: runtimes move processes) for up to
/// 1 s. The run must be ungated. False if some are still there.
fn kill(procs: &MapHandle, run: u32) -> bool {
    // Reaped. Their entries are `freed`'s to delete: a last thread may still be counted.
    let mut gone = BTreeSet::new();
    for _ in 0..1000 {
        let left = &members(procs, run) - &gone;
        if left.is_empty() {
            return true;
        }
        gone.extend(left.into_iter().filter(|&t| unsafe { libc::kill(t as i32, libc::SIGKILL) } != 0));
        std::thread::sleep(Duration::from_millis(1));
    }
    false
}

/// A futex wake or caught signal pushed by BPF into a run's ringbuf.
#[derive(Debug, Clone, Copy)]
pub struct WakeEvent {
    pub kind: u32,
    pub tgid: u32,
    pub tid: u32,
    pub nr: u32,
    pub uaddr: u64,
    pub bitset: u32,
}

pub const WAKE_FUTEX: u32 = 1;
pub const WAKE_SIGNAL: u32 = 2;

/// Delete every per-run map entry whose run is no longer in `runs`.
fn clean_run_maps(
    runs: &MapHandle,
    wake_rbs: &MapHandle,
    watched_futex: &MapHandle,
    futex_entry_seq: &MapHandle,
    vsleep_tgid: &MapHandle,
    unint_tasks: &MapHandle,
) {
    let alive = |run: u32| matches!(runs.lookup(&run.to_ne_bytes(), MapFlags::ANY), Ok(Some(_)));
    for m in [wake_rbs, watched_futex, futex_entry_seq, vsleep_tgid] {
        for k in m.keys().collect::<Vec<_>>() {
            if k.len() >= 4 && !alive(words(&k)[0]) {
                let _ = m.delete(&k);
            }
        }
    }
    for k in unint_tasks.keys().collect::<Vec<_>>() {
        if matches!(unint_tasks.lookup(&k, MapFlags::ANY), Ok(Some(v)) if v.len() >= 4 && !alive(words(&v)[0])) {
            let _ = unint_tasks.delete(&k);
        }
    }
}

/// One run's handle on the gate scheduler. `quiet_epoch` fails once it is gone,
/// but some 20 ms late: check `running` and `enable_seq` before trusting a
/// finished run. Drop ungates and forgets the run.
pub struct GateMap {
    runs: MapHandle,
    pub(crate) procs: MapHandle,
    sys_regs: MapHandle,
    wake_rbs: MapHandle,
    watched_futex: MapHandle,
    futex_entry_seq: MapHandle,
    vsleep_tgid: MapHandle,
    unint_tasks: MapHandle,
    // `wake_rb` must drop before `_wake_rb_map` closes its fd.
    wake_rb: RingBuffer<'static>,
    _wake_rb_map: MapHandle,
    wake_buf: Arc<Mutex<Vec<WakeEvent>>>,
    join: OwnedFd,
    set_gate: OwnedFd,
    unwatch_futex: OwnedFd,
    set_vsleep: OwnedFd,
    set_clock: OwnedFd,
    /// `forked` and `freed`: `procs` stays exact for `kill` even if `gated` stops first.
    _probes: [OwnedFd; 2],
    pub run: u32,
}

impl GateMap {
    pub fn open() -> Result<Self> {
        let state = sched_ext_state()?;
        if state != "enabled" {
            bail!("sched_ext is {state}; is the gate scheduler (`scx_crfuzz gated`) running?");
        }
        // Open every pinned map/prog before allocating a run so partial failures never leak `runs`.
        let runs = open_map("runs")?;
        let procs = open_map("procs")?;
        let sys_regs = open_map("sys_regs")?;
        let wake_rbs = open_map("wake_rbs")?;
        let watched_futex = open_map("watched_futex")?;
        let futex_entry_seq = open_map("futex_entry_seq")?;
        let vsleep_tgid = open_map("vsleep_tgid")?;
        let unint_tasks = open_map("unint_tasks")?;
        let new_run = open_prog("new_run")?;
        let join = open_prog("join")?;
        let set_gate = open_prog("set_gate")?;
        let unwatch_futex = open_prog("unwatch_futex")?;
        let set_vsleep = open_prog("set_vsleep")?;
        let set_clock = open_prog("set_clock")?;
        let _probes = [open_prog("forked")?, open_prog("freed")?];

        let mut opts: libbpf_sys::bpf_map_create_opts = unsafe { std::mem::zeroed() };
        opts.sz = std::mem::size_of::<libbpf_sys::bpf_map_create_opts>() as _;
        let wake_rb_map = MapHandle::create(MapType::RingBuf, Some("wake_rb"), 0, 0, 64 * 1024, &opts)
            .context("create per-run wake ringbuf")?;
        let wake_buf = Arc::new(Mutex::new(Vec::new()));
        let buf_cb = wake_buf.clone();
        let mut rbb = RingBufferBuilder::new();
        rbb.add(&wake_rb_map, move |data: &[u8]| {
            if data.len() >= 32 {
                let u32_at = |o: usize| u32::from_ne_bytes(data[o..o + 4].try_into().unwrap());
                let u64_at = |o: usize| u64::from_ne_bytes(data[o..o + 8].try_into().unwrap());
                buf_cb.lock().unwrap().push(WakeEvent {
                    kind: u32_at(0),
                    tgid: u32_at(4),
                    tid: u32_at(8),
                    nr: u32_at(12),
                    uaddr: u64_at(16),
                    bitset: u32_at(24),
                });
            }
            0
        })?;
        let wake_rb = rbb.build().context("build wake ringbuf")?;

        let run = test_run(new_run.as_raw_fd(), [0; 2])?;
        ensure!(run != 0, "the gate's run table is full");
        let gm = Self {
            runs,
            procs,
            sys_regs,
            wake_rbs,
            watched_futex,
            futex_entry_seq,
            vsleep_tgid,
            unint_tasks,
            wake_rb,
            _wake_rb_map: wake_rb_map,
            wake_buf,
            join,
            set_gate,
            unwatch_futex,
            set_vsleep,
            set_clock,
            _probes,
            run,
        };
        let rb_fd = gm._wake_rb_map.as_fd().as_raw_fd() as u32;
        gm.wake_rbs
            .update(&run.to_ne_bytes(), &rb_fd.to_ne_bytes(), MapFlags::ANY)
            .context("register per-run wake ringbuf")?;
        // Verifies `RUN_ABI_VERSION` before any run starts.
        gm.quiet_epoch()?;
        Ok(gm)
    }

    /// For `pre_exec`, before SCHED_EXT: the caller becomes the run's root. Async-signal-safe.
    pub fn joiner(&self) -> impl Fn() -> std::io::Result<()> + Send + Sync + 'static {
        let (prog, run) = (self.join.as_raw_fd(), self.run);
        move || match test_run(prog, [run, 0])? {
            0 => Ok(()),
            e => Err(std::io::Error::from_raw_os_error(-(e as i32))),
        }
    }

    /// `Some(epoch)` when no task of the tree is runnable, waking, or in
    /// `TASK_UNINTERRUPTIBLE`, where `epoch` advances on every runnable/waking
    /// transition; `None` while busy. Fails if part of the tree escaped the gate
    /// or the gate was ejected.
    pub fn quiet_epoch(&self) -> Result<Option<u64>> {
        let raw = self.state()?;
        let epoch = decode_run_epoch(&raw)?;
        // Read twice: a thread may have woken between the first `state` and its `reads`.
        ensure!(epoch.is_none() || open_reads(&raw) == 0 || decode_run_epoch(&self.state()?)? != epoch, MISSED);
        Ok(epoch)
    }

    fn state(&self) -> Result<[u8; RUN_SIZE]> {
        let mut raw = [0; RUN_SIZE];
        let found = self.runs.lookup_into(&self.run.to_ne_bytes(), &mut raw, MapFlags::ANY).context("read `runs`; if its size differs, restart `scx_crfuzz gated`")?;
        ensure!(found, "the run is gone from the gate");
        Ok(raw)
    }

    /// No thread of the tree is left: has each of its clock reads had virtual time?
    pub fn reads_ended(&self) -> Result<()> {
        ensure!(open_reads(&self.state()?) == 0, MISSED);
        Ok(())
    }

    /// What the tree's clocks say from now on, in ns: monotonic, real, CPU time.
    pub fn set_clock(&self, now: [u64; 3]) -> Result<()> {
        let mut arg = [0u8; 32];
        arg[..4].copy_from_slice(&self.run.to_ne_bytes());
        arg[8..].copy_from_slice(now.map(u64::to_ne_bytes).as_flattened());
        ensure!(test_run_bytes(self.set_clock.as_raw_fd(), &arg)? == 0, "the run is gone from the gate");
        Ok(())
    }

    /// No task of the tree is runnable, waking, or in `TASK_UNINTERRUPTIBLE`.
    /// Fails if part of the tree escaped the gate.
    pub fn quiet(&self) -> Result<bool> {
        Ok(self.quiet_epoch()?.is_some())
    }

    /// Epoll fd that becomes readable when BPF emits a futex wake or caught signal.
    pub fn wake_epoll_fd(&self) -> RawFd {
        self.wake_rb.epoll_fd()
    }

    /// Consume all pending wake events from this run's BPF ringbuf.
    pub fn drain_wakes(&self) -> Vec<WakeEvent> {
        let _ = self.wake_rb.consume();
        std::mem::take(&mut *self.wake_buf.lock().unwrap())
    }

    /// Snapshot saved by `save_regs` for a trapped timed futex: the `(uaddr, tgid)` it is watched by, and `start_seq`.
    pub fn futex_entry(&self, tid: u32) -> Option<(u64, u32, u32)> {
        let mut k = [0u8; 8];
        k[..4].copy_from_slice(&self.run.to_ne_bytes());
        k[4..].copy_from_slice(&tid.to_ne_bytes());
        let v = self.futex_entry_seq.lookup(&k, MapFlags::ANY).ok().flatten()?;
        if v.len() < 16 {
            return None;
        }
        let uaddr = u64::from_ne_bytes(v[0..8].try_into().ok()?);
        let tgid = u32::from_ne_bytes(v[8..12].try_into().ok()?);
        let start_seq = u32::from_ne_bytes(v[12..16].try_into().ok()?);
        Some((uaddr, tgid, start_seq))
    }

    /// Current `wake_seq` for `(tgid, uaddr)` in `watched_futex`.
    pub fn futex_wake_seq(&self, tgid: u32, uaddr: u64) -> Option<u32> {
        let mut k = [0u8; 16];
        k[0..4].copy_from_slice(&self.run.to_ne_bytes());
        k[4..8].copy_from_slice(&tgid.to_ne_bytes());
        k[8..16].copy_from_slice(&uaddr.to_ne_bytes());
        let v = self.watched_futex.lookup(&k, MapFlags::ANY).ok().flatten()?;
        if v.len() < 8 {
            return None;
        }
        Some(u32::from_ne_bytes(v[4..8].try_into().ok()?))
    }

    /// Atomically clear `futex_entry_seq[{run, tid}]` and decrement `watched_futex` waiters.
    pub fn unwatch_futex(&self, tid: u32) {
        let _ = test_run(self.unwatch_futex.as_raw_fd(), [self.run, tid]);
    }

    /// Adjust the count of threads in `tgid` currently parked in virtual sleeps.
    /// True: a signal waits for thread `tid`. The kernel handles it once the
    /// syscall is answered, and only then does it know a `-ERESTART…`.
    pub fn set_vsleep(&self, tgid: u32, tid: u32, delta: i32) -> bool {
        let mut arg = [0u8; 16];
        arg[0..4].copy_from_slice(&self.run.to_ne_bytes());
        arg[4..8].copy_from_slice(&tgid.to_ne_bytes());
        arg[8..12].copy_from_slice(&delta.to_ne_bytes());
        arg[12..].copy_from_slice(&tid.to_ne_bytes());
        test_run_bytes(self.set_vsleep.as_raw_fd(), &arg).is_ok_and(|p| p != 0)
    }

    /// Stop (or let go) the whole tree; asynchronous (IPI), not a barrier.
    pub fn set_gate(&self, on: bool) -> Result<()> {
        ensure!(test_run(self.set_gate.as_raw_fd(), [self.run, on as u32])? == 0, "the run is gone from the gate");
        Ok(())
    }

    /// `tid`'s user `[pc, sp, fp]` at its latest syscall, and its `tgid`.
    pub fn sys_regs(&self, tid: u32) -> Option<([u64; 3], u32)> {
        let v = self.sys_regs.lookup(&tid.to_ne_bytes(), MapFlags::ANY).ok().flatten()?;
        let w = |i: usize| Some(u64::from_ne_bytes(v.get(i * 8..i * 8 + 8)?.try_into().ok()?));
        let tgid = u32::from_ne_bytes(v.get(24..28)?.try_into().ok()?);
        Some(([w(0)?, w(1)?, w(2)?], tgid))
    }

    /// `tgid`'s creation-tree name: the root is `0`, the k-th process a
    /// process forks is `<its name>/k`. None: not of this run, or too deep.
    pub fn name(&self, tgid: u32) -> Option<String> {
        let p = words(&self.procs.lookup(&tgid.to_ne_bytes(), MapFlags::ANY).ok()??);
        let depth = *p.get(2)? as usize;
        let path = p.get(3..3 + depth).filter(|_| p[0] == self.run && depth <= MAX_DEPTH)?;
        Some(path.iter().fold("0".to_string(), |n, k| format!("{n}/{k}")))
    }

    pub fn members(&self) -> BTreeSet<u32> {
        members(&self.procs, self.run)
    }

    /// Kill the tree, which must be ungated; false if some of it is still there.
    pub fn kill(&self) -> bool {
        kill(&self.procs, self.run)
    }

    /// `kill` for another thread.
    pub fn killer(&self) -> Result<impl Fn() -> bool + Send + 'static> {
        let (procs, run) = (open_map("procs")?, self.run);
        Ok(move || kill(&procs, run))
    }
}

impl Drop for GateMap {
    fn drop(&mut self) {
        let _ = self.set_gate(false);
        let _ = self.runs.delete(&self.run.to_ne_bytes());
        clean_run_maps(
            &self.runs,
            &self.wake_rbs,
            &self.watched_futex,
            &self.futex_entry_seq,
            &self.vsleep_tgid,
            &self.unint_tasks,
        );
    }
}

/// End the runs of dead crfuzz processes. Returns how many still have tasks.
// ponytail: a dead owner's pid reused by a live process hides its run, for good once `unpin` runs.
pub fn sweep() -> Result<usize> {
    let (runs, procs, wake_rbs, watched_futex, futex_entry_seq, vsleep_tgid, unint_tasks, gate) = (
        open_map("runs")?,
        open_map("procs")?,
        open_map("wake_rbs")?,
        open_map("watched_futex")?,
        open_map("futex_entry_seq")?,
        open_map("vsleep_tgid")?,
        open_map("unint_tasks")?,
        open_prog("set_gate")?,
    );
    let mut left = 0;
    // Collect first: deleting mid-iteration can skip entries.
    for k in runs.keys().collect::<Vec<_>>() {
        let Ok(Some(r)) = runs.lookup(&k, MapFlags::ANY) else { continue };
        if !dead(words(&r)[0]) {
            continue;
        }
        let run = words(&k)[0];
        let _ = test_run(gate.as_raw_fd(), [run, 0]);
        left += !kill(&procs, run) as usize;
        // Only once they are dead, or a second is over: another crfuzz's sweep must see the run
        // and wait, or it would unpin `forked` under us.
        let _ = runs.delete(&k);
    }
    clean_run_maps(&runs, &wake_rbs, &watched_futex, &futex_entry_seq, &vsleep_tgid, &unint_tasks);
    Ok(left)
}

/// `scx_crfuzz reset`: ungate every run.
pub fn reset_all() -> Result<()> {
    let (runs, gate) = (open_map("runs")?, open_prog("set_gate")?);
    for k in runs.keys() {
        test_run(gate.as_raw_fd(), [words(&k)[0], 0])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPOCH_STEP: u64 = 1 << BUSY_BITS;

    fn raw_run(escaped: u32, version: u32, state: u64, escape_info: u32) -> [u8; RUN_SIZE] {
        let mut buf = [0u8; RUN_SIZE];
        buf[8..12].copy_from_slice(&escaped.to_ne_bytes());
        buf[12..16].copy_from_slice(&version.to_ne_bytes());
        buf[16..24].copy_from_slice(&state.to_ne_bytes());
        buf[24..28].copy_from_slice(&escape_info.to_ne_bytes());
        buf
    }

    #[test]
    fn decode_run_epoch_tracks_busy_and_aba() {
        let mut state = BUSY_BIAS;
        assert_eq!(decode_run_epoch(&raw_run(0, RUN_ABI_VERSION, state, 0)).unwrap(), Some(0));

        // Wakeup (+1): busy=1, epoch=1.
        state = state.wrapping_add(EPOCH_STEP + 1);
        assert_eq!(decode_run_epoch(&raw_run(0, RUN_ABI_VERSION, state, 0)).unwrap(), None);

        // Sleep (-1): busy=0, epoch=1 (differs from 0 -> catches ABA).
        state = state.wrapping_add((-1i64) as u64);
        assert_eq!(decode_run_epoch(&raw_run(0, RUN_ABI_VERSION, state, 0)).unwrap(), Some(1));

        // Transient negative dip does not borrow from epoch.
        state = state.wrapping_add((-1i64) as u64);
        assert_eq!(decode_run_epoch(&raw_run(0, RUN_ABI_VERSION, state, 0)).unwrap(), None);
        state = state.wrapping_add(EPOCH_STEP + 1);
        assert_eq!(decode_run_epoch(&raw_run(0, RUN_ABI_VERSION, state, 0)).unwrap(), Some(2));
    }

    #[test]
    fn decode_run_epoch_rejects_stale_abi_and_escaped() {
        assert!(decode_run_epoch(&raw_run(0, RUN_ABI_VERSION - 1, BUSY_BIAS, 0)).is_err());
        assert!(decode_run_epoch(&raw_run(8, RUN_ABI_VERSION, BUSY_BIAS, 42)).unwrap_err().is::<ClockLost>());
        let err = decode_run_epoch(&raw_run(5, RUN_ABI_VERSION, BUSY_BIAS, 42)).unwrap_err().to_string();
        assert!(err.contains("code=5, info=42"), "{err}");
    }
}

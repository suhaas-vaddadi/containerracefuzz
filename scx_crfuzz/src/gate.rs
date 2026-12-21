//! The gate scheduler (sched_ext BPF): loading it, and `GateMap`, a run's client.

mod bpf_skel {
    include!(concat!(env!("OUT_DIR"), "/bpf_skel.rs"));
}

use anyhow::{bail, ensure, Context, Result};
use bpf_skel::*;
use libbpf_rs::libbpf_sys;
use libbpf_rs::{MapCore, MapFlags, MapHandle};
use scx_utils::{scx_ops_attach, scx_ops_load, scx_ops_open, uei_exited, uei_report};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;
use std::time::Duration;

pub const PIN_DIR: &str = "/sys/fs/bpf/scx_crfuzz";
const LOCK_PATH: &str = "/run/scx_crfuzz_gate.lock";
/// Maps, then the `SEC("syscall")` programs.
pub const PINS: [&str; 6] = ["runs", "procs", "sys_regs", "new_run", "join", "set_gate"];
const OPS: &str = "/sys/kernel/sched_ext/root/ops";

/// Must match `RUN_ABI_VERSION` and `BUSY_BITS` in `src/bpf/main.bpf.c`.
const RUN_ABI_VERSION: u32 = 1;
const BUSY_BITS: u32 = 24;
const BUSY_MASK: u64 = (1 << BUSY_BITS) - 1;
const BUSY_BIAS: u64 = 1 << (BUSY_BITS - 1);

pub fn ops() -> String {
    fs::read_to_string(OPS).unwrap_or_default().trim().to_string()
}

/// Load, attach and pin the gate scheduler, call `ready`, and hold it until
/// `stop()` or ejection (an error).
pub fn serve(stop: &dyn Fn() -> bool, ready: impl FnOnce(u64)) -> Result<()> {
    libbpf_rs::set_print(Some((libbpf_rs::PrintLevel::Warn, |_, m: String| eprint!("{m}"))));
    // Lock before the state check: two loaders could both see `disabled`.
    let lock = File::create(LOCK_PATH).with_context(|| LOCK_PATH)?;
    if lock.try_lock().is_err() {
        bail!("another crfuzz holds {LOCK_PATH}");
    }
    let state = sched_ext_state()?;
    if state != "disabled" {
        bail!("sched_ext is {state}, scheduler {:?} ({OPS})", ops());
    }
    // Holding the lock with sched_ext disabled, any pins are stale.
    let _ = fs::remove_dir_all(PIN_DIR);

    let mut open_object = MaybeUninit::uninit();
    let builder = BpfSkelBuilder::default();
    let mut skel = scx_ops_open!(builder, &mut open_object, crfuzz_gate_ops, None)?;
    let mut skel = scx_ops_load!(skel, crfuzz_gate_ops, uei)?;
    // Not pinned: the scheduler detaches when this process dies. Also attaches the tracepoints and kprobe.
    let _link = scx_ops_attach!(skel, crfuzz_gate_ops)?;

    struct Unpin;
    impl Drop for Unpin {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(PIN_DIR);
        }
    }
    let _unpin = Unpin;
    fs::create_dir_all(PIN_DIR)?;
    skel.maps.runs.pin(pin_path("runs"))?;
    skel.maps.procs.pin(pin_path("procs"))?;
    skel.maps.sys_regs.pin(pin_path("sys_regs"))?;
    skel.progs.new_run.pin(pin_path("new_run"))?;
    skel.progs.join.pin(pin_path("join"))?;
    skel.progs.set_gate.pin(pin_path("set_gate"))?;
    ready(enable_seq()?);

    while !uei_exited!(&skel, uei) {
        if stop() {
            return Ok(());
        }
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

/// crfuzz's scheduler is enabled and pinned.
pub fn running() -> Result<bool> {
    let pinned = PINS.iter().all(|p| Path::new(&pin_path(p)).exists());
    Ok(sched_ext_state()? == "enabled" && ops().starts_with("crfuzz_gate") && pinned)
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

fn open_prog(name: &str) -> Result<OwnedFd> {
    let path = CString::new(pin_path(name))?;
    let fd = unsafe { libbpf_sys::bpf_obj_get(path.as_ptr()) };
    if fd < 0 {
        bail!("{}: {}", pin_path(name), std::io::Error::from_raw_os_error(-fd));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Run a pinned `SEC("syscall")` program on a `struct run_arg`. No allocation.
fn test_run(prog: RawFd, arg: [u32; 2]) -> std::io::Result<u32> {
    let mut opts: libbpf_sys::bpf_test_run_opts = unsafe { std::mem::zeroed() };
    opts.sz = std::mem::size_of::<libbpf_sys::bpf_test_run_opts>() as _;
    opts.ctx_in = arg.as_ptr().cast();
    opts.ctx_size_in = std::mem::size_of_val(&arg) as _;
    let err = unsafe { libbpf_sys::bpf_prog_test_run_opts(prog, &mut opts) };
    if err < 0 {
        return Err(std::io::Error::from_raw_os_error(-err));
    }
    Ok(opts.retval)
}

fn words(v: &[u8]) -> Vec<u32> {
    v.chunks_exact(4).map(|c| u32::from_ne_bytes(c.try_into().unwrap())).collect()
}

/// Decode a `struct run` value from `runs`: `Some(epoch)` when `busy == 0`,
/// `None` while runnable/waking tasks remain. Fails on ABI mismatch or escaped tasks.
fn decode_run_epoch(raw: &[u8]) -> Result<Option<u64>> {
    ensure!(raw.len() >= 24, "unexpected `runs` map value size ({} bytes); restart `scx_crfuzz gated`", raw.len());
    let r = words(raw);
    ensure!(
        r[3] == RUN_ABI_VERSION,
        "gate scheduler ABI mismatch (got {}, want {RUN_ABI_VERSION}); restart `scx_crfuzz gated`",
        r[3]
    );
    ensure!(r[2] == 0, "a task of the SUT tree left SCHED_EXT, or the gate's process table is full: the gate can no longer stop the tree");
    let state = u64::from_ne_bytes(raw[16..24].try_into().unwrap());
    Ok((state & BUSY_MASK == BUSY_BIAS).then_some(state >> BUSY_BITS))
}

/// The tgids of `run`'s tree. A set: a key deleted mid-walk restarts it.
fn members(procs: &MapHandle, run: u32) -> BTreeSet<u32> {
    procs.keys().filter(|k| matches!(procs.lookup(k, MapFlags::ANY), Ok(Some(v)) if words(&v)[0] == run)).map(|k| words(&k)[0]).collect()
}

/// SIGKILL `run`'s tree (not a cgroup: runtimes move processes) for up to
/// 1 s. The run must be ungated. False if some are still there.
fn kill(procs: &MapHandle, run: u32) -> bool {
    for _ in 0..1000 {
        let left = members(procs, run);
        if left.is_empty() {
            return true;
        }
        for t in left {
            if unsafe { libc::kill(t as i32, libc::SIGKILL) } != 0 {
                let _ = procs.delete(&t.to_ne_bytes());
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    false
}

/// One run's handle on the gate scheduler. Every call checks it is still the
/// one opened (not ejected or restarted). Drop ungates and forgets the run.
pub struct GateMap {
    runs: MapHandle,
    procs: MapHandle,
    sys_regs: MapHandle,
    join: OwnedFd,
    set_gate: OwnedFd,
    enable_seq: u64,
    pub run: u32,
}

impl GateMap {
    pub fn open() -> Result<Self> {
        let state = sched_ext_state()?;
        if state != "enabled" {
            bail!("sched_ext is {state}; is the gate scheduler (`scx_crfuzz gated`) running?");
        }
        // Before opening pins, so a restart in between fails the first check.
        let enable_seq = enable_seq()?;
        let gm = Self {
            runs: open_map("runs")?,
            procs: open_map("procs")?,
            sys_regs: open_map("sys_regs")?,
            join: open_prog("join")?,
            set_gate: open_prog("set_gate")?,
            enable_seq,
            run: test_run(open_prog("new_run")?.as_raw_fd(), [0; 2])?,
        };
        ensure!(gm.run != 0, "the gate's run table is full");
        // Verifies both scheduler liveness and `RUN_ABI_VERSION` before any run starts.
        gm.quiet_epoch()?;
        Ok(gm)
    }

    pub fn check(&self) -> Result<()> {
        let state = sched_ext_state()?;
        if state != "enabled" || enable_seq()? != self.enable_seq {
            bail!("gate scheduler ejected or restarted (state={state}); every hold is released");
        }
        Ok(())
    }

    /// For `pre_exec`, before SCHED_EXT: the caller becomes the run's root. Async-signal-safe.
    pub fn joiner(&self) -> impl Fn() -> std::io::Result<()> + Send + Sync + 'static {
        let (prog, run) = (self.join.as_raw_fd(), self.run);
        move || match test_run(prog, [run, 0])? {
            0 => Ok(()),
            e => Err(std::io::Error::from_raw_os_error(-(e as i32))),
        }
    }

    /// `Some(epoch)` when no task of the tree is runnable or being woken, where
    /// `epoch` advances on every runnable/waking transition; `None` while busy.
    /// Fails if part of the tree escaped the gate.
    pub fn quiet_epoch(&self) -> Result<Option<u64>> {
        self.check()?;
        let v = self.runs.lookup(&self.run.to_ne_bytes(), MapFlags::ANY)?.context("the run is gone from the gate")?;
        decode_run_epoch(&v)
    }

    /// No task of the tree is runnable or being woken. Fails if part of the
    /// tree escaped the gate.
    pub fn quiet(&self) -> Result<bool> {
        Ok(self.quiet_epoch()?.is_some())
    }

    /// Stop (or let go) the whole tree; asynchronous (IPI), not a barrier.
    pub fn set_gate(&self, on: bool) -> Result<()> {
        self.check()?;
        ensure!(test_run(self.set_gate.as_raw_fd(), [self.run, on as u32])? == 0, "the run is gone from the gate");
        Ok(())
    }

    /// `tid`'s user `[pc, sp, fp]` at its latest syscall, and its tgid.
    pub fn sys_regs(&self, tid: u32) -> Option<([u64; 3], u32)> {
        let v = self.sys_regs.lookup(&tid.to_ne_bytes(), MapFlags::ANY).ok().flatten()?;
        let w = |i: usize| Some(u64::from_ne_bytes(v.get(i * 8..i * 8 + 8)?.try_into().ok()?));
        Some(([w(0)?, w(1)?, w(2)?], w(3)? as u32))
    }

    /// `tgid`'s creation-tree name: the root is `0`, the k-th process a
    /// process forks is `<its name>/k`. None: not of this run, or too deep.
    pub fn name(&self, tgid: u32) -> Option<String> {
        let p = words(&self.procs.lookup(&tgid.to_ne_bytes(), MapFlags::ANY).ok()??);
        let path = p.get(3..3 + p[2] as usize).filter(|_| p[0] == self.run)?;
        Some(path.iter().fold("0".to_string(), |n, k| format!("{n}/{k}")))
    }

    pub fn members(&self) -> BTreeSet<u32> {
        members(&self.procs, self.run)
    }

    /// Ungate and kill the tree; false if some of it is still there.
    pub fn kill(&self) -> bool {
        let _ = self.set_gate(false);
        kill(&self.procs, self.run)
    }
}

impl Drop for GateMap {
    fn drop(&mut self) {
        let _ = self.set_gate(false);
        let _ = self.runs.delete(&self.run.to_ne_bytes());
    }
}

/// End the runs of dead crfuzz processes. Returns how many still have tasks.
// ponytail: a dead owner's pid reused by a live process keeps its stale run until that pid exits.
pub fn sweep() -> Result<usize> {
    let (runs, procs, gate) = (open_map("runs")?, open_map("procs")?, open_prog("set_gate")?);
    let mut left = 0;
    // Collect first: deleting mid-iteration can skip entries.
    for k in runs.keys().collect::<Vec<_>>() {
        let Ok(Some(r)) = runs.lookup(&k, MapFlags::ANY) else { continue };
        if Path::new(&format!("/proc/{}", words(&r)[0])).exists() {
            continue;
        }
        let run = words(&k)[0];
        let _ = test_run(gate.as_raw_fd(), [run, 0]);
        let _ = runs.delete(&k);
        left += !kill(&procs, run) as usize;
    }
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

    fn raw_run(escaped: u32, version: u32, state: u64) -> [u8; 24] {
        let mut buf = [0u8; 24];
        buf[8..12].copy_from_slice(&escaped.to_ne_bytes());
        buf[12..16].copy_from_slice(&version.to_ne_bytes());
        buf[16..24].copy_from_slice(&state.to_ne_bytes());
        buf
    }

    #[test]
    fn decode_run_epoch_tracks_busy_and_aba() {
        let mut state = BUSY_BIAS;
        assert_eq!(decode_run_epoch(&raw_run(0, RUN_ABI_VERSION, state)).unwrap(), Some(0));

        // Wakeup (+1): busy=1, epoch=1.
        state = state.wrapping_add(EPOCH_STEP + 1);
        assert_eq!(decode_run_epoch(&raw_run(0, RUN_ABI_VERSION, state)).unwrap(), None);

        // Sleep (-1): busy=0, epoch=1 (differs from 0 -> catches ABA).
        state = state.wrapping_add((-1i64) as u64);
        assert_eq!(decode_run_epoch(&raw_run(0, RUN_ABI_VERSION, state)).unwrap(), Some(1));

        // Transient negative dip does not borrow from epoch.
        state = state.wrapping_add((-1i64) as u64);
        assert_eq!(decode_run_epoch(&raw_run(0, RUN_ABI_VERSION, state)).unwrap(), None);
        state = state.wrapping_add(EPOCH_STEP + 1);
        assert_eq!(decode_run_epoch(&raw_run(0, RUN_ABI_VERSION, state)).unwrap(), Some(2));
    }

    #[test]
    fn decode_run_epoch_rejects_stale_abi_and_escaped() {
        assert!(decode_run_epoch(&raw_run(0, 0, BUSY_BIAS)).is_err());
        assert!(decode_run_epoch(&raw_run(1, RUN_ABI_VERSION, BUSY_BIAS)).is_err());
        assert!(decode_run_epoch(&[0u8; 16]).is_err());
    }
}

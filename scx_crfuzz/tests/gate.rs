//! Needs root and a running `scx_crfuzz gated`:
//!   sudo env PATH=$PATH <test-binary> --ignored --test-threads=1

use scx_crfuzz::gate::GateMap;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, Instant};

const SCHED_EXT: i32 = 7;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn enroll_self() -> std::io::Result<()> {
    let param = libc::sched_param { sched_priority: 0 };
    match unsafe { libc::sched_setscheduler(0, SCHED_EXT, &param) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Kills the tree when the test ends, also when it fails: a spinner left behind
/// loads the machine for every later test.
struct KillTree<'a>(&'a GateMap);

impl Drop for KillTree<'_> {
    fn drop(&mut self) {
        self.0.kill();
    }
}

/// A spinner that is the root of `gm`'s tree.
fn spawn_spinner(gm: &GateMap) -> Child {
    spawn_sh(gm, "while :; do :; done")
}

/// `sh -c script` as the root of `gm`'s tree.
fn spawn_sh(gm: &GateMap, script: &str) -> Child {
    let join = gm.joiner();
    let mut cmd = Command::new("sh");
    cmd.args(["-c", script]);
    unsafe {
        cmd.pre_exec(move || {
            join()?;
            enroll_self()
        })
    };
    cmd.spawn().unwrap()
}

fn pin(cpu: usize) {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        assert_eq!(libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set), 0);
    }
}

/// utime + stime in clock ticks (fields 14, 15 of /proc/<pid>/stat).
fn cpu_ticks(proc_path: &str) -> u64 {
    let stat = std::fs::read_to_string(format!("{proc_path}/stat")).unwrap();
    let f: Vec<&str> = stat.rsplit_once(')').unwrap().1.split_whitespace().collect();
    f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()
}

fn ticks_over(proc_path: &str, d: Duration) -> u64 {
    let a = cpu_ticks(proc_path);
    sleep(d);
    cpu_ticks(proc_path) - a
}

#[test]
#[ignore]
fn gate_stops_and_ungate_resumes() {
    let gm = GateMap::open().unwrap();
    let _tree = KillTree(&gm);
    let e0 = gm.quiet_epoch().unwrap().expect("fresh run is quiet");
    let mut child = spawn_spinner(&gm);
    let p = format!("/proc/{}", child.id());
    sleep(ms(200));
    assert!(ticks_over(&p, ms(500)) > 0);
    assert!(!gm.quiet().unwrap(), "a spinner read quiet");
    assert_eq!(gm.quiet_epoch().unwrap(), None, "a spinner read a quiet epoch");
    assert_eq!(gm.name(child.id()).as_deref(), Some("0"));
    assert_eq!(gm.members().into_iter().collect::<Vec<_>>(), [child.id()]);

    gm.set_gate(true).unwrap();
    sleep(ms(100));
    assert_eq!(ticks_over(&p, Duration::from_secs(1)), 0, "gated task ran");
    assert!(!gm.quiet().unwrap(), "a gated spinner is still runnable");

    gm.set_gate(false).unwrap();
    assert!(ticks_over(&p, ms(500)) > 0, "ungated task stuck");

    child.kill().unwrap();
    child.wait().unwrap();
    assert!(gm.kill(), "the tree outlived its root");
    assert!(gm.quiet().unwrap(), "an empty tree is quiet");
    let e1 = gm.quiet_epoch().unwrap().expect("an empty tree has a quiet epoch");
    assert!(e1 > e0, "wakeup epoch did not advance ({e0} -> {e1})");
}

/// The kick of a `set_gate` can preempt a task in the middle of its exit. Its
/// CPU must run it again at once, not idle until something else wakes it.
/// Pinned, or another CPU could take it.
#[test]
#[ignore]
fn kick_never_strands_an_exiting_task() {
    let gm = GateMap::open().unwrap();
    let _tree = KillTree(&gm);
    // Each child inherits it, so its exit takes long enough to be hit.
    let _mem = std::hint::black_box(vec![1u8; 64 << 20]);
    let slow = (0..200).filter(|i| {
        let join = gm.joiner();
        let (mut fds, mut st) = ([0; 2], 0);
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            pin(0);
            if join().is_ok() && enroll_self().is_ok() {
                unsafe { libc::read(fds[0], [0u8].as_mut_ptr().cast(), 1) };
            }
            unsafe { libc::_exit(0) };
        }
        sleep(ms(5));
        gm.set_gate(true).unwrap();
        assert_eq!(unsafe { libc::write(fds[1], [0u8].as_ptr().cast(), 1) }, 1);
        sleep(ms(5));
        let t = Instant::now();
        gm.set_gate(false).unwrap();
        while t.elapsed() < Duration::from_micros(2 * i) {}
        gm.set_gate(false).unwrap();
        assert_eq!(unsafe { libc::waitpid(pid, &mut st, 0) }, pid);
        for fd in fds {
            unsafe { libc::close(fd) };
        }
        t.elapsed() > ms(100)
    });
    assert_eq!(slow.count(), 0, "of 200 exits took over 100 ms");
}

/// A process can be reaped and freed while its last thread is still exiting, here
/// busy with the zombies it leaves. That thread must not stay in the count.
#[test]
#[ignore]
fn last_thread_outlives_its_process() {
    extern "C" fn last(_: *mut libc::c_void) -> *mut libc::c_void {
        // The gate allows no real timers, so no sleep.
        let t = Instant::now();
        while t.elapsed() < ms(50) {}
        unsafe { libc::syscall(libc::SYS_exit, 0) };
        std::ptr::null_mut()
    }
    let gm = GateMap::open().unwrap();
    let _tree = KillTree(&gm);
    let join = gm.joiner();
    let root = unsafe { libc::fork() };
    if root == 0 {
        unsafe {
            if join().is_err() || enroll_self().is_err() {
                libc::_exit(1);
            }
            // Whoever leaves it a zombie has to release that itself.
            libc::signal(libc::SIGCHLD, libc::SIG_IGN);
            libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1);
            if libc::fork() == 0 {
                libc::signal(libc::SIGCHLD, libc::SIG_DFL);
                let _ = (0..20_000).any(|_| libc::fork() == 0 && libc::_exit(0));
                libc::pthread_create(&mut 0, std::ptr::null(), last, std::ptr::null_mut());
                libc::syscall(libc::SYS_exit, 0);
            }
            loop {
                libc::pause();
            }
        }
    }
    let within = |s, done: &dyn Fn() -> bool| (0..s * 1000).any(|_| done() || { sleep(ms(1)); false });
    let came = within(5, &|| gm.members().len() > 1);
    let went = within(60, &|| gm.members().len() == 1);
    let quiet = within(5, &|| gm.quiet().unwrap());
    unsafe { libc::kill(root, libc::SIGKILL) };
    unsafe { libc::waitpid(root, std::ptr::null_mut(), 0) };
    assert!(came && went, "the process never came or went");
    assert!(quiet, "busy for ever with nothing left to run");
}

/// As `xargs` does: the vDSO entry of a new program is behind all of these.
#[test]
#[ignore]
fn long_command_lines_are_tracked() {
    let gm = GateMap::open().unwrap();
    let mut child = spawn_sh(&gm, "for i in $(seq 2000); do export V$i=; done; /bin/true $(seq 20000)");
    assert!(child.wait().unwrap().success());
    gm.quiet_epoch().unwrap();
}

/// io_uring makes its threads without a fork event: the end of one must not end
/// the membership of its process.
#[test]
#[ignore]
fn io_uring_thread_leaves_its_process_in() {
    let gm = GateMap::open().unwrap();
    let _tree = KillTree(&gm);
    let join = gm.joiner();
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            if join().is_ok() && enroll_self().is_ok() {
                let mut params = [0u32; 30];
                params[2] = 2; // flags: IORING_SETUP_SQPOLL
                let ring = libc::syscall(libc::SYS_io_uring_setup, 1, params.as_mut_ptr());
                libc::close(ring as i32);
                if ring >= 0 {
                    loop {
                        libc::pause();
                    }
                }
            }
            libc::_exit(1);
        }
    }
    sleep(ms(500));
    let there = gm.members();
    unsafe { libc::kill(pid, libc::SIGKILL) };
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    assert_eq!(there.into_iter().collect::<Vec<_>>(), [pid as u32]);
}

/// Close the gate; did the tree then use more than 1 ms of CPU time in 50?
/// Less is no leak: a task may be switched in once, to be sent to HOLD_DSQ.
fn runs_while_held(gm: &GateMap) -> bool {
    let ran = |t: &u32| Some((*t, std::fs::read_to_string(format!("/proc/{t}/schedstat")).ok()?.split(' ').next()?.parse::<u64>().ok()?));
    gm.set_gate(true).unwrap();
    sleep(ms(5));
    let before: Vec<_> = gm.members().iter().filter_map(ran).collect();
    sleep(ms(50));
    before.iter().filter_map(|(t, a)| Some(ran(t)?.1 - a)).sum::<u64>() > 1_000_000
}

/// Tasks waiting for a CPU when the gate closes must not get one after:
/// behind each other (RUN_DSQ), or behind a normal task (local DSQ).
#[test]
#[ignore]
fn gate_catches_waiting_tasks() {
    let cpus = std::thread::available_parallelism().unwrap().get();
    for (tasks, hogs) in [(2 * cpus, 0), (1, cpus)] {
        // The hogs run until this is dropped.
        let on = Arc::new(());
        for c in 0..hogs {
            let on = Arc::downgrade(&on);
            std::thread::spawn(move || {
                pin(c);
                while on.strong_count() > 0 {
                    let t = Instant::now();
                    while t.elapsed() < ms(40) {}
                    sleep(ms(10));
                }
            });
        }
        let gm = GateMap::open().unwrap();
        let _tree = KillTree(&gm);
        let mut child = spawn_sh(&gm, &format!("for i in $(seq 2 {tasks}); do while :; do :; done & done; while :; do :; done"));
        let late = (0..30).filter(|i| {
            gm.set_gate(false).unwrap();
            sleep(ms(37 + i));
            runs_while_held(&gm)
        });
        let late = late.count();
        gm.set_gate(false).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(gm.kill());
        assert_eq!(late, 0, "of 30 gates let {tasks} tasks run, next to {hogs} normal ones");
    }
}

/// Tasks of an opened gate must get a CPU while those of another run queue for all of them.
#[test]
#[ignore]
fn opened_gate_is_not_starved_by_another_run() {
    let cpus = std::thread::available_parallelism().unwrap().get();
    let (busy, gm) = (GateMap::open().unwrap(), GateMap::open().unwrap());
    let _trees = [KillTree(&busy), KillTree(&gm)];
    let mut hogs = spawn_sh(&busy, &format!("for i in $(seq {}); do while :; do :; done & done; wait", 2 * cpus));
    let mut child = spawn_spinner(&gm);
    sleep(ms(200));
    gm.set_gate(true).unwrap();
    sleep(ms(50));
    gm.set_gate(false).unwrap();
    let ran = ticks_over(&format!("/proc/{}", child.id()), ms(1000));
    for c in [&mut hogs, &mut child] {
        c.kill().unwrap();
        c.wait().unwrap();
    }
    assert!(ran > 0, "never ran after its gate opened");
}

/// A task that a normal one drives off its CPU must go on on another that is idle. From Linux 6.19.
#[test]
#[ignore]
fn driven_off_its_cpu_runs_on_another() {
    let gm = GateMap::open().unwrap();
    let _tree = KillTree(&gm);
    let mut child = spawn_spinner(&gm);
    let p = format!("/proc/{}", child.id());
    sleep(ms(200));
    let stat = std::fs::read_to_string(format!("{p}/stat")).unwrap();
    let cpu = stat.rsplit_once(')').unwrap().1.split_whitespace().nth(36).unwrap().parse().unwrap();
    // The hog runs until this is dropped.
    let on = Arc::new(());
    let hog = Arc::downgrade(&on);
    std::thread::spawn(move || {
        pin(cpu);
        while hog.strong_count() > 0 {}
    });
    sleep(ms(200));
    let ran = ticks_over(&p, ms(1000));
    drop(on);
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(ran > 0, "stuck on CPU {cpu} behind a normal task");
}

/// Held tasks that exit must wait like any other, not keep a CPU busy by
/// preempting each other. A mount namespace each: its end makes them sleep.
#[test]
#[ignore]
fn gate_holds_exiting_tasks() {
    let busy = (0..30).filter(|i| {
        let gm = GateMap::open().unwrap();
        let _tree = KillTree(&gm);
        let join = gm.joiner();
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            pin(0);
            if join().is_ok() && enroll_self().is_ok() {
                unsafe {
                    let _ = (0..15).any(|_| libc::fork() == 0);
                    libc::unshare(libc::CLONE_NEWNS);
                    libc::read(fds[0], [0u8].as_mut_ptr().cast(), 1);
                }
            }
            unsafe { libc::_exit(0) };
        }
        sleep(ms(50));
        assert_eq!(unsafe { libc::write(fds[1], [0u8; 16].as_ptr().cast(), 16) }, 16);
        sleep(Duration::from_micros(100 * i));
        let busy = runs_while_held(&gm);
        gm.set_gate(false).unwrap();
        assert_eq!(unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) }, pid);
        assert!(gm.kill());
        for fd in fds {
            unsafe { libc::close(fd) };
        }
        busy
    });
    assert_eq!(busy.count(), 0, "of 30 gates kept a CPU busy");
}

#[test]
#[ignore]
fn drop_clears_only_own_run() {
    let a = GateMap::open().unwrap();
    let b = GateMap::open().unwrap();
    assert_ne!(a.run, b.run);

    let (mut ca, mut cb) = (spawn_spinner(&a), spawn_spinner(&b));
    a.set_gate(true).unwrap();
    b.set_gate(true).unwrap();
    drop(a);
    sleep(ms(100));
    let ran = [&ca, &cb].map(|c| ticks_over(&format!("/proc/{}", c.id()), ms(500)));

    drop(b);
    for c in [&mut ca, &mut cb] {
        c.kill().unwrap();
        c.wait().unwrap();
    }
    assert!(ran[0] > 0, "a's gate survived drop");
    assert_eq!(ran[1], 0, "a's drop released b");
}

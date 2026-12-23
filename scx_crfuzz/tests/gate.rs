//! Needs root and a running `scx_crfuzz gated`:
//!   sudo env PATH=$PATH <test-binary> --ignored --test-threads=1

use scx_crfuzz::gate::GateMap;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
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
    let join = gm.joiner();
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "while :; do :; done"]);
    unsafe {
        cmd.pre_exec(move || {
            join()?;
            enroll_self()
        })
    };
    cmd.spawn().unwrap()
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

/// A task that uses up its slice must not wait on a DSQ no gate looks at: it
/// would run on after the gate closes.
#[test]
#[ignore]
fn gate_catches_a_task_past_its_slice() {
    let gm = GateMap::open().unwrap();
    let _tree = KillTree(&gm);
    let mut child = spawn_spinner(&gm);
    let p = format!("/proc/{}/schedstat", child.id());
    let ran = || std::fs::read_to_string(&p).unwrap().split(' ').next().unwrap().parse::<u64>().unwrap();
    let late = (0..50).filter(|_| {
        gm.set_gate(false).unwrap();
        sleep(ms(37));
        gm.set_gate(true).unwrap();
        sleep(ms(5));
        let t = ran();
        sleep(ms(50));
        ran() != t
    });
    let late = late.count();
    child.kill().unwrap();
    gm.set_gate(false).unwrap();
    child.wait().unwrap();
    assert_eq!(late, 0, "of 50 gates let the task run");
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

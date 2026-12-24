//! Virtual clock & timed-wait virtualization tests: vDSO strip, frozen clock,
//! fast-forward nanosleep/clock_nanosleep, epoll/ppoll I/O vs timeout + POLLNVAL,
//! futex wake vs timeout + bitset realtime, caught signal EINTR, and PastDeadline.
//! Needs root, a running `scx_crfuzz gated` and `cc`:
//!   sudo env PATH=$PATH <test-binary> --ignored --test-threads=1 --nocapture

use scx_crfuzz::backend::{GateBackend, Poll};
use scx_crfuzz::engine::{run, Decision, End};
use scx_crfuzz::pos::Pos;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn c_bin() -> PathBuf {
    let out = std::env::temp_dir().join("crfuzz_clock_test");
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/clock.c");
    let ok = Command::new("cc").args(["-pthread", "-o"]).arg(&out).arg(src).status().unwrap().success();
    assert!(ok, "cc failed");
    out
}

fn run_mode(mode: &str) -> Duration {
    run_logged(mode).0
}

fn run_logged(mode: &str) -> (Duration, Vec<Decision>) {
    let bin = c_bin();
    let mut cmd = Command::new(&bin);
    cmd.arg(mode);
    let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
    let mut log = Vec::new();
    let t0 = Instant::now();
    let end = run(&mut be, &mut Pos::new(0), &[], None, None, None, None, Instant::now() + Duration::from_secs(20), &mut log)
        .unwrap_or_else(|e| panic!("{mode} failed: {e:#}"));
    let wall = t0.elapsed();
    assert!(matches!(end, End::Exited), "{mode}: {end:?}");
    let status = be.child().wait().unwrap();
    assert!(status.success(), "{mode}: child exited with {status}");
    (wall, log)
}

#[test]
#[ignore]
fn vdso_stripped_frozen_and_fastforward() {
    let wall = run_mode("basic");
    assert!(wall < Duration::from_secs(1), "7s virtual sleep took {wall:?}");
}

#[test]
#[ignore]
fn every_clock_is_virtual() {
    run_mode("clocks");
}

/// A clock read that `clock_read` did not see end may have shown real time.
#[test]
#[ignore]
fn a_missed_clock_read_fails_the_run() {
    run_mode("denied");
    let mut cmd = Command::new(c_bin());
    cmd.arg("missed");
    let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
    let end = run(&mut be, &mut Pos::new(0), &[], None, None, None, None, Instant::now() + Duration::from_secs(20), &mut Vec::new());
    assert!(end.is_err_and(|e| e.to_string().contains("clock read")));
}

#[test]
#[ignore]
fn epoll_io_and_timeout() {
    run_mode("epoll_io");
    let wall = run_mode("epoll_timeout");
    assert!(wall < Duration::from_secs(1), "5s virtual epoll timeout took {wall:?}");
}

#[test]
#[ignore]
fn ppoll_nval_io_and_timeout() {
    let wall = run_mode("ppoll");
    assert!(wall < Duration::from_secs(1), "ppoll test took {wall:?}");
}

#[test]
#[ignore]
fn poll_and_select_of_files_and_pipes() {
    run_mode("fds");
}

#[test]
#[ignore]
fn a_killed_poller_leaves_nothing_open() {
    run_mode("port");
}

#[test]
#[ignore]
fn futex_wake_and_timeout() {
    run_mode("futex_wake");
    let wall = run_mode("futex_timeout");
    assert!(wall < Duration::from_secs(1), "7s virtual futex timeout took {wall:?}");
}

#[test]
#[ignore]
fn caught_signal_interrupts_virtual_sleep() {
    let wall = run_mode("signal");
    assert!(wall < Duration::from_secs(1), "signal EINTR took {wall:?}");
}

#[test]
#[ignore]
fn signals_end_the_waits_that_let_them_in() {
    run_mode("masks");
}

#[test]
#[ignore]
fn a_stopped_sleeper_goes_on() {
    run_mode("stop");
}

#[test]
#[ignore]
fn a_cgroup_with_a_sleeper_freezes() {
    run_mode("freeze");
}

#[test]
#[ignore]
fn a_sleep_does_not_overtake_a_timer() {
    let wall = run_mode("timers");
    assert!(wall < Duration::from_secs(5), "timers of 3 s took {wall:?}");
}

/// While a thread runs, virtual time keeps to real time: slower lets a sleep
/// never end, faster lets a timeout overtake the work it bounds.
#[test]
#[ignore]
fn running_threads_hold_the_clock_to_real_time() {
    run_mode("compute");
    run_mode("spin");
}

/// Go's sweeper spins until a sleep of 100 µs is over: it must not last until nothing is held.
#[test]
#[ignore]
fn a_short_sleep_ends_while_a_syscall_is_held() {
    let partial = run_logged("nap").1.iter().filter(|d| d.partial).count();
    assert!(partial <= 3, "{partial} decisions over an incomplete frontier");
}

/// Time passes for a thread that only reads the clock, and many of them don't keep the engine from its deadline.
#[test]
#[ignore]
fn polling_the_clock_ends() {
    run_mode("poll_clock");
    run_mode("poll_clock_many");
}

/// What wakes the tree in real time, over and over, does not keep a virtual sleep from its end.
#[test]
#[ignore]
fn a_real_timer_does_not_stop_the_clock() {
    run_mode("ticker");
}

#[test]
#[ignore]
fn a_wait_after_the_main_thread_has_ended() {
    run_mode("leader");
}

/// A timeout does not overtake an answer from a process that is not in the tree.
#[test]
#[ignore]
fn an_answer_from_outside_beats_the_timeout() {
    for ms in ["10000", "150"] {
        let mut cmd = Command::new(c_bin());
        cmd.args(["outside", ms]).stdin(std::process::Stdio::piped());
        let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
        let mut stdin = be.child().stdin.take().unwrap();
        let answer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            std::io::Write::write_all(&mut stdin, b"x").unwrap();
        });
        let end = run(&mut be, &mut Pos::new(0), &[], None, None, None, None, Instant::now() + Duration::from_secs(20), &mut Vec::new()).unwrap();
        assert!(matches!(end, End::Exited), "{end:?}");
        assert!(be.child().wait().unwrap().success(), "the timeout of {ms} ms came first");
        let _ = answer.join();
    }
}

#[test]
#[ignore]
fn processes_share_a_futex() {
    run_mode("shared");
}

#[test]
#[ignore]
fn a_shared_futex_is_woken_from_outside() {
    use std::os::fd::AsRawFd;
    let path = std::env::temp_dir().join("crfuzz_clock_futex");
    let file = std::fs::File::options().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    file.set_len(4096).unwrap();
    let mem = unsafe { libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, file.as_raw_fd(), 0) } as *const std::sync::atomic::AtomicU32;
    let word = unsafe { std::slice::from_raw_parts(mem, 2) };
    let mut cmd = Command::new(c_bin());
    cmd.arg("shared_outside").stdin(file);
    let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
    let waker = std::thread::spawn(move || {
        while word[1].load(std::sync::atomic::Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(50));
        unsafe { libc::syscall(libc::SYS_futex, word.as_ptr(), libc::FUTEX_WAKE, 1, 0, 0, 0) };
    });
    let end = run(&mut be, &mut Pos::new(0), &[], None, None, None, None, Instant::now() + Duration::from_secs(20), &mut Vec::new()).unwrap();
    assert!(matches!(end, End::Exited), "{end:?}");
    assert!(be.child().wait().unwrap().success(), "the wake was lost");
    waker.join().unwrap();
}

#[test]
#[ignore]
fn sleep_beyond_budget_hits_deadline_immediately() {
    let bin = c_bin();
    let mut cmd = Command::new(&bin);
    cmd.arg("past_deadline");
    let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
    let mut log = Vec::new();
    let t0 = Instant::now();
    let end = run(&mut be, &mut Pos::new(0), &[], None, None, None, None, Instant::now() + Duration::from_secs(5), &mut log)
        .unwrap_or_else(|e| panic!("past_deadline failed: {e:#}"));
    assert!(matches!(end, End::Deadline), "{end:?}");
    assert!(t0.elapsed() < Duration::from_secs(1), "60s sleep over 5s budget took {:?}", t0.elapsed());
}

/// A wait we can't virtualize fails the run, also when a held syscall is received just before it.
#[test]
#[ignore]
fn unsupported_wait_behind_a_held_syscall_fails() {
    let mut cmd = Command::new(c_bin());
    cmd.arg("ppoll_many");
    let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
    for _ in 0..50 {
        // Until both threads have trapped.
        while !be.quiet().unwrap() {
            std::thread::sleep(Duration::from_millis(1));
        }
        match be.poll(Duration::ZERO) {
            Err(_) => return,
            Ok(Poll::Events(evs)) => {
                assert!(!evs.iter().any(|e| e.path.as_deref() == Some(Path::new("/dev/null"))), "the error was dropped");
                evs.iter().for_each(|e| be.release(e).unwrap());
            }
            Ok(_) => {}
        }
    }
    panic!("the wait never trapped");
}

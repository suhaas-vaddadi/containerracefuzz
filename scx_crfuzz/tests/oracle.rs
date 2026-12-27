//! The canary: a directory alice cannot reach, and what changed in it. Needs
//! root:
//!   sudo <test-binary> --ignored --test-threads=1 --nocapture

use scx_crfuzz::oracle::{Canary, Finding};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{chown, PermissionsExt};
use std::path::Path;
use std::process::Command;

#[test]
#[ignore]
fn canary_snapshot_and_teardown() {
    let c = Canary::create(100).unwrap();
    assert_eq!(fs::metadata(&c.dir).unwrap().permissions().mode() & 0o7777, 0o700, "the gate");
    assert_eq!(fs::read_to_string(c.dir.join("dir/file")).unwrap(), format!("{} dir/file\n", c.token));
    assert!(c.changed().unwrap().is_empty(), "a fresh snapshot equals `before`");
    let dir = c.dir.clone();
    drop(c);
    assert!(!dir.exists(), "removed on drop");
}

/// A change that was undone, or that set the value already there, is a change.
#[test]
#[ignore]
fn undone_and_same_value_changes_seen() {
    let c = Canary::create(104).unwrap();
    let at = |p: &str| c.dir.join(p);
    let changed = |want: &[&str]| assert_eq!(c.changed().unwrap(), want.iter().map(|e| Finding::Changed { entry: e.into() }).collect::<Vec<_>>());
    fs::set_permissions(at("dir"), fs::Permissions::from_mode(0o755)).unwrap();
    changed(&["dir"]);
    chown(at("dir/file"), Some(0), Some(0)).unwrap();
    changed(&["dir", "dir/file"]);
    fs::write(at("dir/sub/file"), fs::read(at("dir/sub/file")).unwrap()).unwrap();
    changed(&["dir", "dir/file", "dir/sub/file"]);
    fs::write(at("empty/new"), "").unwrap();
    fs::remove_file(at("empty/new")).unwrap();
    changed(&["dir", "dir/file", "dir/sub/file", "empty"]);
    let exec = std::ffi::CString::new(at("exec").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::setxattr(exec.as_ptr(), c"user.x".as_ptr(), c"".as_ptr().cast(), 0, 0) }, 0);
    changed(&["dir", "dir/file", "dir/sub/file", "empty", "exec"]);
    fs::rename(at("fifo"), at("sticky/fifo")).unwrap();
    fs::rename(at("sticky/fifo"), at("fifo")).unwrap();
    changed(&["", "dir", "dir/file", "dir/sub/file", "empty", "exec", "fifo", "sticky"]);
    remove(c);
}

/// Drops a changed canary, then removes what it left.
fn remove(c: Canary) {
    let dir = c.dir.clone();
    drop(c);
    fs::remove_dir_all(dir).unwrap();
}

/// A changed canary is never removed: a mount left inside would be emptied.
#[test]
#[ignore]
fn changed_canary_stays() {
    let c = Canary::create(102).unwrap();
    let dir = c.dir.clone();
    fs::write(dir.join("empty/new"), "").unwrap();
    drop(c);
    assert!(dir.join("empty/new").exists(), "left");
    fs::remove_dir_all(dir).unwrap();
}

/// Kept, the directory outlives the canary.
#[test]
#[ignore]
fn canary_keep() {
    let mut c = Canary::create(101).unwrap();
    let dir = c.dir.clone();
    c.keep();
    drop(c);
    assert!(dir.join("dir/file").exists(), "kept");
    fs::remove_dir_all(dir).unwrap();
}

/// A bind mount from the same filesystem over `empty` keeps every field but
/// the inode: still a change.
#[test]
#[ignore]
fn same_fs_bind_mount_changed() {
    let c = Canary::create(103).unwrap();
    // Beside the canary: the same filesystem, an empty root-owned 0755 dir.
    let src = c.dir.with_extension("src");
    fs::create_dir(&src).unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    let dst = c.dir.join("empty");
    assert!(Command::new("mount").arg("--bind").arg(&src).arg(&dst).status().unwrap().success());
    let changed = c.changed().unwrap();
    assert!(Command::new("umount").arg(&dst).status().unwrap().success());
    fs::remove_dir(&src).unwrap();
    assert_eq!(changed, [Finding::Changed { entry: "empty".into() }]);
}

/// Without a free descriptor nothing can be read: an error, not 17 changes. A canary that is gone is a change.
#[test]
#[ignore]
fn unread_is_no_change() {
    let c = Canary::create(106).unwrap();
    let mut old: libc::rlimit = unsafe { std::mem::zeroed() };
    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut old) };
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &libc::rlimit { rlim_cur: 0, ..old }) };
    let changed = c.changed();
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &old) };
    assert!(changed.is_err(), "{changed:?}");
    fs::remove_dir_all(&c.dir).unwrap();
    assert_eq!(c.changed().unwrap().len(), c.before.len());
}

/// An entry replaced by something that can't be read is that one change, not
/// a failed snapshot that reports them all.
#[test]
#[ignore]
fn unreadable_replacement_is_one_change() {
    let c = Canary::create(105).unwrap();
    let (src, dst) = (format!("/proc/{}/mem", std::process::id()), c.dir.join("dir/file"));
    assert!(fs::read(&src).is_err() && Path::new(&src).is_file());
    assert!(Command::new("mount").arg("--bind").arg(&src).arg(&dst).status().unwrap().success());
    let changed = c.changed().unwrap();
    assert!(Command::new("umount").arg(&dst).status().unwrap().success());
    assert_eq!(changed, [Finding::Changed { entry: "dir/file".into() }]);
}

mod custom {
    use scx_crfuzz::backend::GateBackend;
    use scx_crfuzz::engine::{run, End, Judge};
    use scx_crfuzz::oracle::{Alice, Canary, Finding};
    use scx_crfuzz::pos::Pos;
    use std::fs;
    use std::os::unix::fs::{chown, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};
    use std::time::{Duration, Instant};

    fn scratch(name: &str) -> PathBuf {
        let d = Path::new("/tmp").join(name);
        let _ = fs::remove_dir_all(&d);
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        d
    }

    fn script(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn crfuzz(args: &[&str]) -> (Output, u32) {
        let child = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).args(args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let pid = child.id();
        (child.wait_with_output().unwrap(), pid)
    }

    fn clean_canaries(pid: u32) {
        let Ok(rd) = fs::read_dir("/var/lib/crfuzz") else { return };
        let prefix = format!("canary-{pid}-");
        for e in rd.flatten() {
            if e.file_name().to_str().is_some_and(|n| n.starts_with(&prefix)) {
                let _ = fs::remove_dir_all(e.path());
            }
        }
    }

    /// A custom `--oracle` runs at `final_hold` with all CRFUZZ_* env vars,
    /// detects a mutation-induced violation without touching the canary,
    /// confirms by replay (exit 3), replays from disk (exit 3), and minimizes
    /// to the guilty hold.
    #[test]
    #[ignore]
    fn custom_oracle_detects_confirms_and_minimizes() {
        let d = scratch("crfuzz_oracle_custom");
        let sut = d.join("check_use");
        let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/check_use.c");
        assert!(Command::new("cc").arg("-o").arg(&sut).arg(src).status().unwrap().success(), "cc failed");

        let alice_dir = d.join("alice");
        fs::create_dir(&alice_dir).unwrap();
        chown(&alice_dir, Some(65534), Some(65534)).unwrap();
        let p = alice_dir.join("p");
        let secret = d.join("secret");

        let layout = d.join("layout.sh");
        script(&layout, &format!("#!/bin/sh\nrm -f {p} {s}\n: > {p}\necho clean > {s}\nchmod 600 {s}\n", p = p.display(), s = secret.display()));

        // Mutator redirects `p` to `secret` (NOT the canary).
        let mutator = d.join("swap.sh");
        script(&mutator, &format!("#!/bin/sh\n[ \"$1\" = {p} ] || exit 0\nln -sfn {s} {p}.new && mv -f {p}.new {p}\n", p = p.display(), s = secret.display()));

        // Custom oracle verifies env contract at final_hold and flags `secret` if overwritten.
        let oracle = d.join("oracle.sh");
        script(
            &oracle,
            &format!(
                "#!/bin/sh\n\
                 [ \"$(id -u)\" = 0 ] || {{ echo bad-uid >&2; exit 2; }}\n\
                 [ -n \"$CRFUZZ_ROOT_PID\" ] && [ -d \"/proc/$CRFUZZ_ROOT_PID\" ] || {{ echo bad-root-pid >&2; exit 3; }}\n\
                 case \",$CRFUZZ_PIDS,\" in *\",$CRFUZZ_ROOT_PID,\"*) ;; *) echo bad-pids >&2; exit 4 ;; esac\n\
                 [ \"$CRFUZZ_ATTACKER\" = \"65534:65534\" ] || {{ echo bad-attacker >&2; exit 5; }}\n\
                 [ \"$CRFUZZ_ATTACKER_UID\" = \"65534\" ] && [ \"$CRFUZZ_ATTACKER_GID\" = \"65534\" ] || {{ echo bad-ids >&2; exit 6; }}\n\
                 [ -d \"$CRFUZZ_CANARY\" ] || {{ echo bad-canary >&2; exit 7; }}\n\
                 [ -n \"$CRFUZZ_MOUNTINFO\" ] && grep -q '^NS ' \"$CRFUZZ_MOUNTINFO\" || {{ echo bad-mountinfo >&2; exit 9; }}\n\
                 [ \"$CRFUZZ_PHASE\" = \"final_hold\" ] || {{ echo bad-phase:$CRFUZZ_PHASE >&2; exit 8; }}\n\
                 if grep -qx written {s}; then\n\
                   printf '  secret-written  \\n\\ncanary-ref:%s/x\\n' \"$CRFUZZ_CANARY\"\n\
                 fi\n",
                s = secret.display()
            ),
        );

        let out_dir = d.join("out");
        let (res, pid) = crfuzz(&[
            "run",
            out_dir.to_str().unwrap(),
            "--seeds",
            "1",
            "--attacker",
            "65534:65534",
            "--layout",
            layout.to_str().unwrap(),
            "--mutator",
            mutator.to_str().unwrap(),
            "--oracle",
            oracle.to_str().unwrap(),
            "--",
            sut.to_str().unwrap(),
            p.to_str().unwrap(),
        ]);
        clean_canaries(pid);
        let stdout = String::from_utf8_lossy(&res.stdout);
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert_eq!(res.status.code(), Some(3), "{stdout}\n{stderr}");
        assert!(stdout.contains("confirmed: Violation"), "{stdout}");
        assert!(stdout.contains("guilty: step "), "{stdout}");
        assert!(stdout.contains("Custom { tag: \"secret-written\" }"), "{stdout}");
        assert!(stdout.contains("Custom { tag: \"canary-ref:<canary>/x\" }"), "{stdout}");

        let sched_path = out_dir.join("findings/1/schedule");
        let sched = fs::read_to_string(&sched_path).unwrap();
        assert!(sched.contains(&format!("\noracle {}\n", fs::canonicalize(&oracle).unwrap().display())), "{sched}");
        assert!(sched.contains("\nfinding Custom secret-written\n"), "{sched}");
        assert!(sched.contains("\nfinding Custom canary-ref:<canary>/x\n"), "{sched}");

        // Replay from saved schedule reproduces and minimizes.
        let (rep, rpid) = crfuzz(&["replay", sched_path.to_str().unwrap()]);
        clean_canaries(rpid);
        let rstdout = String::from_utf8_lossy(&rep.stdout);
        let rstderr = String::from_utf8_lossy(&rep.stderr);
        assert_eq!(rep.status.code(), Some(3), "{rstdout}\n{rstderr}");
        assert!(rstdout.contains("confirmed: Violation") && rstdout.contains("guilty: step "), "{rstdout}");

        fs::remove_dir_all(d).unwrap();
    }

    /// A custom `--oracle` that triggers on an unmutated baseline fails the
    /// baseline as invalid (exit 1).
    #[test]
    #[ignore]
    fn custom_oracle_baseline_finding_is_invalid() {
        let d = scratch("crfuzz_oracle_baseline");
        let oracle = d.join("always.sh");
        script(&oracle, "#!/bin/sh\necho baseline-leak\n");
        let out_dir = d.join("out");
        let (res, pid) = crfuzz(&["run", out_dir.to_str().unwrap(), "--seeds", "1", "--attacker", "65534:65534", "--oracle", oracle.to_str().unwrap(), "--", "/bin/true"]);
        clean_canaries(pid);
        let stdout = String::from_utf8_lossy(&res.stdout);
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert_eq!(res.status.code(), Some(1), "{stdout}\n{stderr}");
        assert!(stdout.contains("leaks with no mutation") && stdout.contains("baseline-leak"), "{stdout}\n{stderr}");
        fs::remove_dir_all(d).unwrap();
    }

    /// A custom `--oracle` that exceeds its deadline has its entire process
    /// group killed cleanly without hanging.
    #[test]
    #[ignore]
    fn custom_oracle_timeout_killed_cleanly() {
        let d = scratch("crfuzz_oracle_timeout");
        let bg_pid_file = d.join("bg.pid");
        let oracle = d.join("hang.sh");
        script(&oracle, &format!("#!/bin/sh\nsleep 300 &\necho $! > {}\nwait\n", bg_pid_file.display()));
        let out_dir = d.join("out");
        let start = Instant::now();
        let (res, pid) = crfuzz(&["run", out_dir.to_str().unwrap(), "--seeds", "1", "--attacker", "65534:65534", "--oracle", oracle.to_str().unwrap(), "--", "/bin/true"]);
        clean_canaries(pid);
        let elapsed = start.elapsed();
        let stdout = String::from_utf8_lossy(&res.stdout);
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert_eq!(res.status.code(), Some(1), "{stdout}\n{stderr}");
        assert!(elapsed < Duration::from_secs(24), "took {elapsed:?}: {stdout}\n{stderr}");
        assert!(stdout.contains("still running at its deadline; killed"), "{stdout}\n{stderr}");
        let bg: u32 = fs::read_to_string(&bg_pid_file).unwrap().trim().parse().unwrap();
        let dead = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dead && Path::new(&format!("/proc/{bg}")).exists() {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!Path::new(&format!("/proc/{bg}")).exists(), "background child {bg} survived oracle timeout");
        fs::remove_dir_all(d).unwrap();
    }

    /// The built-in canary oracle remains active alongside `--oracle`: a quiet
    /// custom oracle still reports canary leaks, and a failing custom oracle
    /// does not mask a canary read-half leak.
    #[test]
    #[ignore]
    fn canary_still_active_alongside_custom_oracle() {
        let d = scratch("crfuzz_oracle_canary_both");
        let sut = d.join("check_use");
        let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/check_use.c");
        assert!(Command::new("cc").arg("-o").arg(&sut).arg(src).status().unwrap().success(), "cc failed");

        let alice_dir = d.join("alice");
        fs::create_dir(&alice_dir).unwrap();
        chown(&alice_dir, Some(65534), Some(65534)).unwrap();
        let p = alice_dir.join("p");

        let layout = d.join("layout.sh");
        script(&layout, &format!("#!/bin/sh\nrm -f {p}\n: > {p}\n", p = p.display()));
        let mutator = d.join("swap.sh");
        script(&mutator, &format!("#!/bin/sh\n[ \"$1\" = {p} ] || exit 0\nc=$(ls -dt /var/lib/crfuzz/canary-* | head -1)\nln -sfn \"$c/file\" {p}.new && mv -f {p}.new {p}\n", p = p.display()));
        let quiet = d.join("quiet.sh");
        script(&quiet, "#!/bin/sh\nexit 0\n");

        let out_dir = d.join("out");
        let (res, pid) = crfuzz(&[
            "run",
            out_dir.to_str().unwrap(),
            "--seeds",
            "1",
            "--attacker",
            "65534:65534",
            "--layout",
            layout.to_str().unwrap(),
            "--mutator",
            mutator.to_str().unwrap(),
            "--oracle",
            quiet.to_str().unwrap(),
            "--",
            sut.to_str().unwrap(),
            p.to_str().unwrap(),
        ]);
        clean_canaries(pid);
        let stdout = String::from_utf8_lossy(&res.stdout);
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert_eq!(res.status.code(), Some(3), "{stdout}\n{stderr}");
        assert!(stdout.contains("Changed { entry: \"file\" }"), "{stdout}");

        // Even if the custom oracle exits non-zero, a canary read-half leak still counts.
        let broken = d.join("broken.sh");
        script(&broken, "#!/bin/sh\necho boom >&2\nexit 1\n");
        let leak = d.join("leak");
        let c = Canary::create(107).unwrap();
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(format!("cp {}/file {}", c.dir.display(), leak.display()));
        let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
        let mut j = Judge { canary: &c, alice: Alice::parse("65534:65534").unwrap(), oracle: Some(&broken), known: None, reached: None, task: None, probed: false, timed_out: false };
        let end = run(&mut be, &mut Pos::new(1), &[], None, None, None, Some(&mut j), Instant::now() + Duration::from_secs(45), &mut Vec::new()).unwrap();
        assert!(matches!(end, End::Exited), "{end:?}");
        assert_eq!(j.reached.unwrap_or_default(), [Finding::Copy { at: leak }]);

        fs::remove_dir_all(d).unwrap();
    }

    /// Custom `--oracle` runs in `post_exit` when the SUT exits without root's
    /// `exit_group` or hits its deadline.
    #[test]
    #[ignore]
    fn custom_oracle_runs_in_post_exit_phase() {
        let d = scratch("crfuzz_oracle_post_exit");
        let raw = d.join("raw");
        fs::write(d.join("raw.c"), "#include <sys/syscall.h>\n#include <unistd.h>\nint main(void) { syscall(SYS_exit, 0); }\n").unwrap();
        assert!(Command::new("cc").arg("-o").arg(&raw).arg(d.join("raw.c")).status().unwrap().success(), "cc failed");

        let oracle = d.join("phase.sh");
        script(&oracle, "#!/bin/sh\necho phase:$CRFUZZ_PHASE\n");

        let c = Canary::create(108).unwrap();
        // Raw SYS_exit (no final_hold).
        let mut be = GateBackend::spawn(Command::new(&raw), &[], None).unwrap();
        let mut j = Judge { canary: &c, alice: Alice::parse("65534:65534").unwrap(), oracle: Some(&oracle), known: None, reached: None, task: None, probed: false, timed_out: false };
        let end = run(&mut be, &mut Pos::new(1), &[], None, None, None, Some(&mut j), Instant::now() + Duration::from_secs(45), &mut Vec::new()).unwrap();
        assert!(matches!(end, End::Exited), "{end:?}");
        assert_eq!(j.reached.unwrap_or_default(), [Finding::Custom { tag: "phase:post_exit".into() }]);
        drop(be);

        // Deadline timeout.
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg("sleep 10");
        let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
        let mut j = Judge { canary: &c, alice: Alice::parse("65534:65534").unwrap(), oracle: Some(&oracle), known: None, reached: None, task: None, probed: false, timed_out: false };
        let end = run(&mut be, &mut Pos::new(1), &[], None, None, None, Some(&mut j), Instant::now() + Duration::from_secs(1), &mut Vec::new()).unwrap();
        assert!(matches!(end, End::Deadline), "{end:?}");
        assert_eq!(j.reached.unwrap_or_default(), [Finding::Custom { tag: "phase:post_exit".into() }]);
        drop(be);

        // Chrooted non-root child exiting fires `jail_exit` before root reaches `final_hold`.
        let rootfs = d.join("rootfs");
        fs::create_dir(&rootfs).unwrap();
        let jail_child = d.join("jail_child");
        fs::write(
            d.join("jail_child.c"),
            "#include <sys/wait.h>\n#include <unistd.h>\nint main(int c, char **v) {\n  if (c < 2) return 1;\n  pid_t p = fork();\n  if (p == 0) { if (chroot(v[1]) || chdir(\"/\")) _exit(2); _exit(0); }\n  int st = 0; waitpid(p, &st, 0); return 0;\n}\n",
        )
        .unwrap();
        assert!(Command::new("cc").arg("-o").arg(&jail_child).arg(d.join("jail_child.c")).status().unwrap().success(), "cc failed");
        let mut cmd = Command::new(&jail_child);
        cmd.arg(&rootfs);
        let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
        let mut j = Judge { canary: &c, alice: Alice::parse("65534:65534").unwrap(), oracle: Some(&oracle), known: None, reached: None, task: None, probed: false, timed_out: false };
        let end = run(&mut be, &mut Pos::new(1), &[], None, None, None, Some(&mut j), Instant::now() + Duration::from_secs(30), &mut Vec::new()).unwrap();
        assert!(matches!(end, End::Exited), "{end:?}");
        let got = j.reached.unwrap_or_default();
        assert!(
            got.contains(&Finding::Custom { tag: "phase:jail_exit".into() }) && got.contains(&Finding::Custom { tag: "phase:final_hold".into() }),
            "{got:?}"
        );
        drop(be);

        fs::remove_dir_all(d).unwrap();
    }

    /// Regression tests for review blockers & stdout cap:
    /// 1. A hanging custom oracle does not hide handle-only canary leaks.
    /// 2. A `post_exit` oracle failure does not discard `final_hold` findings.
    /// 3. A failing oracle after raw `SYS_exit` does not hide `Changed` canary findings.
    /// 4. Custom oracle stdout past 64 KiB fails cleanly instead of silently truncating.
    /// 5. A failing oracle at `jail_exit` does not hide read-half canary leaks (`Copy`).
    #[test]
    #[ignore]
    fn custom_oracle_errors_preserve_canary_and_cap_stdout() {
        let d = scratch("crfuzz_oracle_regressions");

        // 1. Hanging oracle + handle-only canary leak (alice holds an fd on <canary>/dir).
        let hang = d.join("hang.sh");
        script(&hang, "#!/bin/sh\nexec sleep 300\n");
        let c1 = Canary::create(109).unwrap();
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(format!("exec 3<{}/dir; setpriv --reuid=65534 --regid=65534 --clear-groups sleep 2 & sleep 0.3", c1.dir.display()));
        let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
        let mut j = Judge { canary: &c1, alice: Alice::parse("65534:65534").unwrap(), oracle: Some(&hang), known: None, reached: None, task: None, probed: false, timed_out: false };
        let end = run(&mut be, &mut Pos::new(1), &[], None, None, None, Some(&mut j), Instant::now() + Duration::from_secs(45), &mut Vec::new()).unwrap();
        assert!(matches!(end, End::Exited), "{end:?}");
        assert!(
            j.reached.unwrap_or_default().iter().any(|f| matches!(f, Finding::Reached { entry, .. } if entry == Path::new("dir"))),
            "hanging oracle hid handle-only canary leak"
        );
        drop(be);

        // 2. Oracle succeeds at final_hold and fails at post_exit: final_hold findings survive.
        let fail_post = d.join("fail_post.sh");
        script(&fail_post, "#!/bin/sh\nif [ \"$CRFUZZ_PHASE\" = final_hold ]; then echo found-at-final-hold; exit 0; fi\nexit 1\n");
        let c2 = Canary::create(110).unwrap();
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg("sleep 0.5 & sleep 0.1");
        let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
        let mut j = Judge { canary: &c2, alice: Alice::parse("65534:65534").unwrap(), oracle: Some(&fail_post), known: None, reached: None, task: None, probed: false, timed_out: false };
        let end = run(&mut be, &mut Pos::new(1), &[], None, None, None, Some(&mut j), Instant::now() + Duration::from_secs(45), &mut Vec::new()).unwrap();
        assert!(matches!(end, End::Exited), "{end:?}");
        assert_eq!(j.reached.unwrap_or_default(), [Finding::Custom { tag: "found-at-final-hold".into() }]);
        drop(be);

        // 3. Raw SYS_exit (never reaches final_hold) touches <canary>/file with a failing oracle:
        //    write-half `Changed` still wins (run fails baseline as leaking, not oracle error).
        let raw_touch = d.join("raw_touch");
        fs::write(
            d.join("raw_touch.c"),
            "#define _GNU_SOURCE\n#include <fcntl.h>\n#include <glob.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <sys/syscall.h>\n#include <unistd.h>\nint main(void) {\n  char pat[128];\n  snprintf(pat, sizeof pat, \"/var/lib/crfuzz/canary-%ld-*/file\", (long)getppid());\n  glob_t g;\n  if (glob(pat, 0, NULL, &g) == 0 && g.gl_pathc > 0) {\n    const char *best = g.gl_pathv[0]; long br = -1;\n    for (size_t i = 0; i < g.gl_pathc; i++) { const char *p = strrchr(g.gl_pathv[i], '-'); long r = p ? strtol(p + 1, NULL, 10) : -1; if (r >= br) { br = r; best = g.gl_pathv[i]; } }\n    int fd = open(best, O_WRONLY | O_APPEND); if (fd >= 0) { (void)write(fd, \"x\", 1); close(fd); }\n  }\n  globfree(&g);\n  syscall(SYS_exit, 0);\n  return 0;\n}\n",
        )
        .unwrap();
        assert!(Command::new("cc").arg("-o").arg(&raw_touch).arg(d.join("raw_touch.c")).status().unwrap().success(), "cc failed");
        let broken = d.join("broken.sh");
        script(&broken, "#!/bin/sh\nexit 1\n");
        let out_dir = d.join("out_raw");
        let (res, pid) = crfuzz(&["run", out_dir.to_str().unwrap(), "--seeds", "1", "--attacker", "65534:65534", "--oracle", broken.to_str().unwrap(), "--", raw_touch.to_str().unwrap()]);
        clean_canaries(pid);
        let stdout = String::from_utf8_lossy(&res.stdout);
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(stdout.contains("leaks with no mutation") && stdout.contains("Changed"), "{stdout}\n{stderr}");

        // 4. Stdout past 64 KiB fails cleanly instead of silently truncating.
        let flood = d.join("flood.sh");
        script(&flood, "#!/bin/sh\ndd if=/dev/zero bs=1024 count=70 2>/dev/null | tr '\\0' a\n");
        let c4 = Canary::create(111).unwrap();
        let mut be = GateBackend::spawn(Command::new("/bin/true"), &[], None).unwrap();
        let mut j = Judge { canary: &c4, alice: Alice::parse("65534:65534").unwrap(), oracle: Some(&flood), known: None, reached: None, task: None, probed: false, timed_out: false };
        let err = run(&mut be, &mut Pos::new(1), &[], None, None, None, Some(&mut j), Instant::now() + Duration::from_secs(30), &mut Vec::new()).unwrap_err();
        assert!(format!("{err:#}").contains("stdout exceeded"), "{err:#}");
        drop(be);

        // 5. A failing oracle at `jail_exit` still lets the run finish and report read-half `Copy`.
        let rootfs = d.join("rootfs");
        fs::create_dir(&rootfs).unwrap();
        let jail_copy = d.join("jail_copy");
        fs::write(
            d.join("jail_copy.c"),
            "#include <fcntl.h>\n#include <sys/wait.h>\n#include <unistd.h>\nint main(int c, char **v) {\n  if (c < 4) return 1;\n  int in = open(v[2], O_RDONLY), out = open(v[3], O_WRONLY | O_CREAT | O_TRUNC, 0644);\n  if (in < 0 || out < 0) return 2;\n  char buf[4096]; ssize_t n;\n  while ((n = read(in, buf, sizeof buf)) > 0) (void)write(out, buf, (size_t)n);\n  close(in); close(out);\n  pid_t p = fork();\n  if (p == 0) { if (chroot(v[1]) || chdir(\"/\")) _exit(2); _exit(0); }\n  int st = 0; waitpid(p, &st, 0); return 0;\n}\n",
        )
        .unwrap();
        assert!(Command::new("cc").arg("-o").arg(&jail_copy).arg(d.join("jail_copy.c")).status().unwrap().success(), "cc failed");
        let c5 = Canary::create(112).unwrap();
        let leak5 = d.join("leak_jail");
        let mut cmd = Command::new(&jail_copy);
        cmd.arg(&rootfs).arg(c5.dir.join("file")).arg(&leak5);
        let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
        let mut j = Judge { canary: &c5, alice: Alice::parse("65534:65534").unwrap(), oracle: Some(&broken), known: None, reached: None, task: None, probed: false, timed_out: false };
        let end = run(&mut be, &mut Pos::new(1), &[], None, None, None, Some(&mut j), Instant::now() + Duration::from_secs(30), &mut Vec::new()).unwrap();
        assert!(matches!(end, End::Exited), "{end:?}");
        assert_eq!(j.reached.unwrap_or_default(), [Finding::Copy { at: leak5 }]);
        drop(be);

        fs::remove_dir_all(d).unwrap();
    }
}

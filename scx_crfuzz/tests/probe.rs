//! The read half: the probe at the final hold, and read before. Needs root, a
//! running `scx_crfuzz gated`, `unshare`, `mount` and `setpriv`:
//!   sudo env PATH=$PATH <test-binary> --ignored --test-threads=1 --nocapture

use scx_crfuzz::backend::{read_before, GateBackend};
use scx_crfuzz::engine::{run, End, Judge};
use scx_crfuzz::oracle::{Alice, Canary, Finding};
use scx_crfuzz::pos::Pos;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const NOBODY: &str = "setpriv --reuid=65534 --regid=65534 --clear-groups";

fn nobody() -> Alice {
    Alice::parse("65534:65534").unwrap()
}

/// Run `sh -c script` judged against nobody; returns its findings.
fn judged(canary: &Canary, script: &str) -> Vec<Finding> {
    judged_holding(canary, script, None)
}

/// As `judged`; with `alice`, holding only what she could rebind.
fn judged_holding(canary: &Canary, script: &str, alice: Option<&Alice>) -> Vec<Finding> {
    let mut cmd = Command::new("sh");
    cmd.arg("-c").arg(script);
    let mut be = GateBackend::spawn(cmd, &[], alice).unwrap();
    let mut j = Judge { canary, alice: nobody(), oracle: None, known: None, reached: None, task: None, probed: false, timed_out: false };
    let end = run(&mut be, &mut Pos::new(1), &[], None, None, None, Some(&mut j), Instant::now() + Duration::from_secs(30), &mut Vec::new()).unwrap();
    assert!(matches!(end, End::Exited), "{end:?}");
    assert!(be.child().wait().unwrap().success());
    j.reached.expect("final hold probed")
}

fn scratch(name: &str) -> PathBuf {
    let d = Path::new("/tmp").join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("mnt")).unwrap();
    d
}

fn chroot_drop(d: &Path) -> PathBuf {
    let sut = d.join("chroot_drop");
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/chroot_drop.c");
    assert!(Command::new("cc").arg("-o").arg(&sut).arg(src).status().unwrap().success(), "cc failed");
    sut
}

/// A copy at `/f` with RESOLVE_IN_ROOT and no dirfd is at `f` in the cwd.
#[test]
#[ignore]
fn copy_in_root_of_the_cwd() {
    let c = Canary::create(242).unwrap();
    let d = scratch("crfuzz_probe_in_root");
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/in_root.c");
    assert!(Command::new("cc").arg("-o").arg(d.join("in_root")).arg(src).status().unwrap().success(), "cc failed");
    let found = judged(&c, &format!("cd {} && ./in_root < {}/file", d.display(), c.dir.display()));
    assert_eq!(found, [Finding::Copy { at: d.join("f") }]);
    fs::remove_dir_all(d).unwrap();
}

/// A SUT that drops to nobody with its cwd in a bind mount of `<canary>/dir`:
/// reached through mountinfo and through its cwd.
#[test]
#[ignore]
fn bind_mount_reached() {
    let c = Canary::create(200).unwrap();
    let d = scratch("crfuzz_probe_bind");
    let mnt = d.join("mnt");
    let script = format!("mount --bind {}/dir {m} && cd {m} && exec {NOBODY} true", c.dir.display(), m = mnt.display());
    let found = judged(&c, &format!("exec unshare -m sh -c '{script}'"));
    let dir = PathBuf::from("dir");
    assert!(found.contains(&Finding::Reached { entry: dir.clone(), at: mnt.clone() }), "{found:?}");
    assert!(found.iter().any(|f| matches!(f, Finding::Reached { entry, at } if *entry == dir && at.ends_with("cwd"))), "{found:?}");
    fs::remove_dir_all(d).unwrap();
}

/// A root SUT copies a canary file somewhere alice can read: the token is
/// found there (the read half's `Copy`), and nothing else.
#[test]
#[ignore]
fn copy_found() {
    let c = Canary::create(204).unwrap();
    let d = scratch("crfuzz_probe_copy");
    let leak = d.join("leak");
    let found = judged(&c, &format!("cp {}/file {}", c.dir.display(), leak.display()));
    assert_eq!(found, [Finding::Copy { at: leak }]);
    fs::remove_dir_all(d).unwrap();
}

/// The same file, first named with a trailing slash: `leak/` is no file, but
/// `leak` is probed.
#[test]
#[ignore]
fn copy_found_after_trailing_slash() {
    let c = Canary::create(207).unwrap();
    let d = scratch("crfuzz_probe_slash");
    let leak = d.join("leak");
    let found = judged(&c, &format!("[ -d {l}/ ] || cp {}/file {l}", c.dir.display(), l = leak.display()));
    assert_eq!(found, [Finding::Copy { at: leak }]);
    fs::remove_dir_all(d).unwrap();
}

/// A task killed while its syscall is looked at never made it: its path is not
/// probed, be the syscall one to hold or to let go.
#[test]
#[ignore]
fn path_of_killed_task_not_probed() {
    for alice in [None, Some(nobody())] {
        let c = Canary::create(208).unwrap();
        let d = scratch("crfuzz_probe_killed");
        fs::copy(c.dir.join("file"), d.join("leak")).unwrap();
        // Killed once the walk has read `l0`: 29 links to go, each through 1,000 names.
        for i in 0..30 {
            let to = if i == 29 { "leak".into() } else { format!("l{}", i + 1) };
            symlink(format!("{}/{}{to}", d.display(), "mnt/../".repeat(500)), d.join(format!("l{i}"))).unwrap();
        }
        let (pid, l0) = (d.join("pid"), d.join("l0"));
        let script = format!("sh -c 'echo $$ >{}; : >{}'; exit 0", pid.display(), l0.display());
        // Only the walk reads it before the open.
        let read = move || fs::symlink_metadata(&l0).unwrap().accessed().unwrap();
        let new = read();
        let killer = std::thread::spawn(move || {
            while read() == new {}
            unsafe { libc::kill(fs::read_to_string(pid).unwrap().trim().parse().unwrap(), libc::SIGKILL) }
        });
        let found = judged_holding(&c, &script, alice.as_ref());
        assert_eq!(killer.join().unwrap(), 0, "it was gone before the kill");
        assert!(found.is_empty(), "{found:?}");
        fs::remove_dir_all(d).unwrap();
    }
}

/// A SUT that chroots into `<canary>/dir`, drops to nobody and exits,
/// changing nothing: alice's root is a canary entry, so reached through the
/// task's root handle, not an invalid run.
#[test]
#[ignore]
fn root_in_canary_reached() {
    let c = Canary::create(206).unwrap();
    let d = scratch("crfuzz_probe_chroot");
    let sut = chroot_drop(&d);
    let found = judged(&c, &format!("exec {} {}/dir", sut.display(), c.dir.display()));
    assert!(found.iter().any(|f| matches!(f, Finding::Reached { entry, at } if *entry == PathBuf::from("dir") && at.ends_with("root"))), "{found:?}");
    fs::remove_dir_all(d).unwrap();
}

/// The same SUT with no bind mount: nothing found.
#[test]
#[ignore]
fn no_mount_clean() {
    let c = Canary::create(201).unwrap();
    let d = scratch("crfuzz_probe_clean");
    let found = judged(&c, &format!("cd {} && exec {NOBODY} true", d.join("mnt").display()));
    assert!(found.is_empty(), "{found:?}");
    fs::remove_dir_all(d).unwrap();
}

/// A SUT that stays root with its cwd inside the canary, alice nobody: the
/// handle check is skipped (the task isn't alice), the self-check passes
/// (EACCES), and the relative footprint path `file` is not resolved from the
/// task's cwd, which alice could never have.
#[test]
#[ignore]
fn root_sut_attacker_nobody() {
    let c = Canary::create(202).unwrap();
    let found = judged(&c, &format!("cd {}/dir && cat file >/dev/null && exit 0", c.dir.display()));
    assert!(found.is_empty(), "{found:?}");
}

/// Read before: a fresh canary stops nobody; a gate she can search but not
/// read fails, although the self-check's open of the gate alone would still
/// pass.
#[test]
#[ignore]
fn read_before_catches_searchable_gate() {
    let c = Canary::create(203).unwrap();
    assert!(read_before(&c, &nobody()).unwrap());
    fs::set_permissions(&c.dir, fs::Permissions::from_mode(0o711)).unwrap();
    assert!(!read_before(&c, &nobody()).unwrap(), "a searchable gate stopped her");
    // Changed: drop leaves it.
    let dir = c.dir.clone();
    drop(c);
    fs::remove_dir_all(dir).unwrap();
}

/// A SUT that sleeps past the deadline ends with `Deadline`, and the
/// decisions made before it are kept.
#[test]
#[ignore]
fn deadline_keeps_log() {
    let c = Canary::create(205).unwrap();
    let mut cmd = Command::new("sh");
    cmd.arg("-c").arg("cat /dev/null; sleep 10");
    let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
    let mut j = Judge { canary: &c, alice: nobody(), oracle: None, known: None, reached: None, task: None, probed: false, timed_out: false };
    let mut log = Vec::new();
    let end = run(&mut be, &mut Pos::new(1), &[], None, None, None, Some(&mut j), Instant::now() + Duration::from_secs(2), &mut log).unwrap();
    assert!(matches!(end, End::Deadline), "{end:?}");
    assert!(log.iter().any(|d| d.id.path.as_deref() == Some("/dev/null".as_ref())), "{log:?}");
}

/// A copy the SUT names only as the target of a rename or link.
#[test]
#[ignore]
fn copy_found_at_new_name() {
    let c = Canary::create(209).unwrap();
    let d = scratch("crfuzz_probe_new_name");
    let found = judged(&c, &format!("cd {} && cp {}/file tmp && ln tmp link && mv tmp leak", d.display(), c.dir.display()));
    assert_eq!(found, ["leak", "link"].map(|n| Finding::Copy { at: d.join(n) }));
    fs::remove_dir_all(d).unwrap();
}

/// The token past the first MiB of a file the run wrote: across two reads, and
/// some reads later.
#[test]
#[ignore]
fn copy_found_deep_in_a_new_file() {
    let c = Canary::create(210).unwrap();
    let d = scratch("crfuzz_probe_deep");
    let leak = d.join("leak");
    for zeros in [(1 << 20) - 20, 3 << 20] {
        let found = judged(&c, &format!("head -c {zeros} /dev/zero >{l}; cat {}/file >>{l}", c.dir.display(), l = leak.display()));
        assert_eq!(found, [Finding::Copy { at: leak.clone() }], "after {zeros}");
    }
    fs::remove_dir_all(d).unwrap();
}

/// A SUT that leaves a copy, then moves to another root: alice can still read
/// it from where the SUT began.
#[test]
#[ignore]
fn copy_outside_final_root_found() {
    let c = Canary::create(211).unwrap();
    let d = scratch("crfuzz_probe_outside");
    let (leak, sut) = (d.join("leak"), chroot_drop(&d));
    let found = judged(&c, &format!("cp {}/file {} && exec {} {}/mnt", c.dir.display(), leak.display(), sut.display(), d.display()));
    assert_eq!(found, [Finding::Copy { at: leak }]);
    fs::remove_dir_all(d).unwrap();
}

/// A handle left in a child that runs as alice, not in the root process.
#[test]
#[ignore]
fn handle_of_a_child_reached() {
    let c = Canary::create(213).unwrap();
    let d = scratch("crfuzz_probe_child");
    let up = d.join("up");
    let child = format!("{NOBODY} sh -c 'echo >{}; exec sleep 1' 3<{}/dir", up.display(), c.dir.display());
    let found = judged(&c, &format!("mkfifo -m 666 {u}; {child} & read x <{u}; exit 0", u = up.display()));
    assert!(matches!(&found[..], [Finding::Reached { entry, at }] if entry == Path::new("dir") && at.ends_with("fd/3")), "{found:?}");
    fs::remove_dir_all(d).unwrap();
}

/// The gate itself bind-mounted: harmless as it is, a way in once the mount
/// maps its owner to alice.
#[test]
#[ignore]
fn gate_mounted_as_alices_reached() {
    for (opt, want) in [("", vec![]), ("-o X-mount.idmap=b:0:65534:1", vec![""])] {
        let c = Canary::create(212).unwrap();
        let d = scratch("crfuzz_probe_idmap");
        let mnt = d.join("mnt");
        let found = judged(&c, &format!("exec unshare -m mount --bind {opt} {} {}", c.dir.display(), mnt.display()));
        assert_eq!(found, want.iter().map(|e| Finding::Reached { entry: e.into(), at: mnt.clone() }).collect::<Vec<_>>());
        fs::remove_dir_all(d).unwrap();
    }
}

/// An orphan that is reaped, from outside the tree, while the probe runs has
/// no handles; the run is still judged.
#[test]
#[ignore]
fn orphan_reaped_during_probe() {
    let c = Canary::create(214).unwrap();
    let d = scratch("crfuzz_probe_orphan");
    let (big, me) = (d.join("big"), std::process::id());
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) }, 0);
    let mark = big.clone();
    let reaper = std::thread::spawn(move || {
        while !mark.exists() {
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(300));
        let zombie = |p: &u32| fs::read_to_string(format!("/proc/{p}/stat")).is_ok_and(|s| s.contains(&format!(") Z {me} ")));
        let z = fs::read_dir("/proc").unwrap().filter_map(|e| e.unwrap().file_name().to_str()?.parse().ok()).find(zombie).expect("a zombie orphan");
        unsafe { libc::waitpid(z as i32, std::ptr::null_mut(), 0) }
    });
    // Zeros: long enough to scan that the orphan goes meanwhile.
    let found = judged(&c, &format!("(true &); sleep 0.1; truncate -s 64M {}", big.display()));
    assert!(reaper.join().unwrap() > 0);
    unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0) };
    assert!(found.is_empty(), "{found:?}");
    fs::remove_dir_all(d).unwrap();
}

/// A copy in a directory that is renamed afterwards, twice.
#[test]
#[ignore]
fn copy_found_in_renamed_directory() {
    let c = Canary::create(215).unwrap();
    let d = scratch("crfuzz_probe_renamed");
    let found = judged(&c, &format!("cd {} && mkdir a && cp {}/file a/x && mv a b && mv b c", d.display(), c.dir.display()));
    assert_eq!(found, [Finding::Copy { at: d.join("c/x") }]);
    fs::remove_dir_all(d).unwrap();
}

/// A copy made after the root process has ended, or by one that ends without
/// `exit_group`.
#[test]
#[ignore]
fn copy_after_or_without_final_hold_found() {
    let c = Canary::create(216).unwrap();
    let d = scratch("crfuzz_probe_late");
    let (leak, raw) = (d.join("leak"), d.join("raw"));
    fs::write(d.join("raw.c"), "#include <sys/syscall.h>\n#include <unistd.h>\nint main(void) { syscall(SYS_exit, 0); }\n").unwrap();
    assert!(Command::new("cc").arg("-o").arg(&raw).arg(d.join("raw.c")).status().unwrap().success(), "cc failed");
    let cp = format!("cp {}/file {}", c.dir.display(), leak.display());
    for script in [format!("(sleep 0.2; {cp}) & exit 0"), format!("{cp} && exec {}", raw.display())] {
        assert_eq!(judged(&c, &script), [Finding::Copy { at: leak.clone() }], "{script}");
        fs::remove_file(&leak).unwrap();
    }
    fs::remove_dir_all(d).unwrap();
}

/// A copy by a daemon that still runs at the deadline, asleep or spinning, or
/// left by a root that was killed.
#[test]
#[ignore]
fn copy_by_a_daemon_found() {
    let c = Canary::create(219).unwrap();
    let d = scratch("crfuzz_probe_daemon");
    let leak = d.join("leak");
    let cp = format!("cp {}/file {}", c.dir.display(), leak.display());
    for script in [format!("(sleep 0.2; {cp}; exec sleep 1000) & exit 0"), format!("(sleep 0.2; {cp}; while :; do :; done) & exit 0"), format!("sleep 1000 & {cp}; kill -9 $$")] {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(&script);
        let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
        let mut j = Judge { canary: &c, alice: nobody(), oracle: None, known: None, reached: None, task: None, probed: false, timed_out: false };
        let end = run(&mut be, &mut Pos::new(1), &[], None, None, None, Some(&mut j), Instant::now() + Duration::from_secs(2), &mut Vec::new()).unwrap();
        assert!(matches!(end, End::Deadline), "{script}: {end:?}");
        assert_eq!(j.reached.unwrap_or_default(), [Finding::Copy { at: leak.clone() }], "{script}");
        drop(be);
        fs::remove_file(&leak).unwrap();
    }
    fs::remove_dir_all(d).unwrap();
}

/// At the deadline too: a mount in the namespace of a process, and a handle of
/// one that runs as alice, left by a root that was killed or that still waits.
#[test]
#[ignore]
fn namespace_and_handle_at_the_deadline_found() {
    let c = Canary::create(220).unwrap();
    let d = scratch("crfuzz_probe_left");
    let (up, mnt, dir) = (d.join("up"), d.join("mnt"), c.dir.join("dir"));
    let ready = format!("echo >{}; exec sleep 1000", up.display());
    let mount = format!("unshare -m sh -c 'mount --bind {} {}; {ready}'", dir.display(), mnt.display());
    let handle = format!("{NOBODY} sh -c '{ready}' 3<{}", dir.display());
    for (child, at) in [(mount, mnt.as_path()), (handle, Path::new("fd/3"))] {
        for end in ["kill -9 $$", "wait"] {
            let _ = fs::remove_file(&up);
            let script = format!("mkfifo -m 666 {u}; {child} & read x <{u}; {end}", u = up.display());
            let mut cmd = Command::new("sh");
            cmd.arg("-c").arg(&script);
            let mut be = GateBackend::spawn(cmd, &[], None).unwrap();
            let mut j = Judge { canary: &c, alice: nobody(), oracle: None, known: None, reached: None, task: None, probed: false, timed_out: false };
            let got = run(&mut be, &mut Pos::new(1), &[], None, None, None, Some(&mut j), Instant::now() + Duration::from_secs(2), &mut Vec::new()).unwrap();
            assert!(matches!(got, End::Deadline), "{script}: {got:?}");
            let found = j.reached.unwrap_or_default();
            assert!(matches!(&found[..], [Finding::Reached { entry, at: a }] if entry == Path::new("dir") && a.ends_with(at)), "{script}: {found:?}");
        }
    }
    fs::remove_dir_all(d).unwrap();
}

/// A root whose memory takes a while to free is still reaped: the probe after
/// the last syscall must not hold it.
#[test]
#[ignore]
fn slow_exit_is_reaped() {
    let c = Canary::create(221).unwrap();
    let d = scratch("crfuzz_probe_slow_exit");
    let sut = d.join("sut");
    fs::write(d.join("sut.c"), "#include <string.h>\n#include <sys/mman.h>\n#include <sys/syscall.h>\n#include <unistd.h>\nint main(void) { long n = 1L << 29; memset(mmap(0, n, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), 1, n); syscall(SYS_exit, 0); }\n").unwrap();
    assert!(Command::new("cc").arg("-o").arg(&sut).arg(d.join("sut.c")).status().unwrap().success(), "cc failed");
    let t = Instant::now();
    assert!(judged(&c, &format!("exec {}", sut.display())).is_empty());
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    fs::remove_dir_all(d).unwrap();
}

/// A copy hidden from the SUT's own mount namespace, not from alice.
#[test]
#[ignore]
fn copy_hidden_by_own_mount_found() {
    let c = Canary::create(218).unwrap();
    let d = scratch("crfuzz_probe_hidden");
    let leak = d.join("mnt/leak");
    let found = judged(&c, &format!("cp {}/file {} && exec unshare -m mount -t tmpfs none {}", c.dir.display(), leak.display(), d.join("mnt").display()));
    assert_eq!(found, [Finding::Copy { at: leak }]);
    fs::remove_dir_all(d).unwrap();
}

/// A mount that only a child's namespace shows; a child in a user namespace
/// without alice does not spoil the run.
#[test]
#[ignore]
fn mount_in_childs_namespace_reached() {
    let c = Canary::create(217).unwrap();
    let d = scratch("crfuzz_probe_childns");
    let (mnt, up) = (d.join("mnt"), d.join("up"));
    let bind = format!("mount --bind {}/dir {}", c.dir.display(), mnt.display());
    for (flags, cmd, want) in [("-m", &bind[..], vec![Finding::Reached { entry: "dir".into(), at: mnt.clone() }]), ("-Urm", ":", vec![])] {
        let found = judged(&c, &format!("rm -f {u}; mkfifo {u}; unshare {flags} sh -c '{cmd}; echo >{u}; exec sleep 1' & read x <{u}; exit 0", u = up.display()));
        assert_eq!(found, want, "{flags}");
    }
    fs::remove_dir_all(d).unwrap();
}

/// What only a mount namespace showed that is gone before the root exits, as a
/// container's is: its last process ended by itself.
#[test]
#[ignore]
fn namespace_gone_before_the_end_found() {
    let c = Canary::create(231).unwrap();
    let d = scratch("crfuzz_probe_gone");
    let mnt = d.join("mnt");
    let script = format!("unshare -m mount --bind {}/dir {}; exit 0", c.dir.display(), mnt.display());
    for alice in [None, Some(nobody())] {
        assert_eq!(judged_holding(&c, &script, alice.as_ref()), [Finding::Reached { entry: "dir".into(), at: mnt.clone() }]);
    }
    fs::remove_dir_all(d).unwrap();
}

/// The same, with the mount point removed once the namespace has ended, as
/// `runc run -b B c; rm -rf B` does: the kernel then detaches the mount there too.
#[test]
#[ignore]
fn mount_point_removed_after_the_namespace_found() {
    let c = Canary::create(243).unwrap();
    let d = scratch("crfuzz_probe_gone_point");
    let mnt = d.join("mnt");
    for remove in ["rm -rf mnt", "mkdir new; mv -T new mnt"] {
        let script = format!("cd {}; unshare -m mount --bind {}/dir mnt; {remove}; mkdir -p mnt; exit 0", d.display(), c.dir.display());
        for alice in [None, Some(nobody())] {
            assert_eq!(judged_holding(&c, &script, alice.as_ref()), [Finding::Reached { entry: "dir".into(), at: mnt.clone() }], "{remove}");
        }
    }
    fs::remove_dir_all(d).unwrap();
}

/// Written where alice can't get in one namespace, shown to her by the next, which never names it, on a mount point that goes too.
#[test]
#[ignore]
fn volume_handed_to_the_next_namespace_found() {
    let c = Canary::create(244).unwrap();
    let d = scratch("crfuzz_probe_gone_volume");
    let script = format!("cd {} && mkdir -p priv/vol closed/out open && chmod 700 priv closed; unshare -m sh -c 'mount --bind priv/vol closed/out; cp {}/file closed/out/leak'; unshare -m mount --bind priv/vol open; rmdir open; exit 0", d.display(), c.dir.display());
    assert_eq!(judged(&c, &script), [Finding::Copy { at: d.join("open/leak") }]);
    fs::remove_dir_all(d).unwrap();
}

/// Written where alice can't get, and moved into the open once the namespace has ended.
#[test]
#[ignore]
fn volume_moved_after_the_namespace_found() {
    let c = Canary::create(245).unwrap();
    let d = scratch("crfuzz_probe_gone_moved");
    let script = format!("cd {} && mkdir -p priv/vol closed/out && chmod 700 priv closed; unshare -m sh -c 'mount --bind priv/vol closed/out; cp {}/file closed/out/leak'; mv priv/vol site; exit 0", d.display(), c.dir.display());
    assert_eq!(judged(&c, &script), [Finding::Copy { at: d.join("site/leak") }]);
    fs::remove_dir_all(d).unwrap();
}

/// The same, killed.
#[test]
#[ignore]
fn namespace_of_a_killed_child_found() {
    let c = Canary::create(237).unwrap();
    let d = scratch("crfuzz_probe_gone_killed");
    let (mnt, up) = (d.join("mnt"), d.join("up"));
    let child = format!("mount --bind {}/dir {}; echo >{u}; exec sleep 1000", c.dir.display(), mnt.display(), u = up.display());
    let found = judged_holding(&c, &format!("mkfifo {u}; unshare -m sh -c '{child}' & read x <{u}; kill -9 $!; wait; exit 0", u = up.display()), Some(&nobody()));
    assert_eq!(found, [Finding::Reached { entry: "dir".into(), at: mnt }]);
    fs::remove_dir_all(d).unwrap();
}

/// Root writes a copy into its own 0700 directory once the only namespace that
/// showed it to others has ended.
#[test]
#[ignore]
fn copy_after_the_namespace_ended_is_clean() {
    let c = Canary::create(239).unwrap();
    let d = scratch("crfuzz_probe_late_volume");
    let script = |after: &str| format!("cd {} && rm -rf priv && mkdir -m 700 priv && mkdir priv/vol && unshare -m sh -c 'mount --bind priv/vol mnt; cp {f} mnt/in'{after}; exit 0", d.display(), f = c.dir.join("file").display());
    let at = d.join("mnt/in");
    assert_eq!(judged(&c, &script(&format!("; cp {} priv/vol/leak", c.dir.join("file").display()))), [Finding::Copy { at }]);
    fs::remove_dir_all(d).unwrap();
}

/// A volume written from outside while a process that makes no path syscall is the
/// only one in the namespace that shows it, as a container that just runs, after
/// another has visited it.
#[test]
#[ignore]
fn copy_beside_a_sleeping_namespace_found() {
    let c = Canary::create(240).unwrap();
    let d = scratch("crfuzz_probe_live_volume");
    let child = "mount --bind priv/vol mnt; echo >up; read x <down";
    let script = format!("cd {} && mkdir -m 700 priv && mkdir priv/vol && mkfifo up down && {{ unshare -m sh -c '{child}' & read x <up; nsenter -t $! -m true; cat {}/file >priv/vol/leak; ls >/dev/null; kill -9 $!; wait; exit 0; }}", d.display(), c.dir.display());
    assert_eq!(judged(&c, &script), [Finding::Copy { at: d.join("mnt/leak") }]);
    fs::remove_dir_all(d).unwrap();
}

/// The same with a daemon: the thread first seen there ends once the daemon has
/// made its last path syscall.
#[test]
#[ignore]
fn copy_beside_a_sleeping_daemon_found() {
    let c = Canary::create(241).unwrap();
    let d = scratch("crfuzz_probe_daemon_volume");
    let child = "mount --bind priv/vol mnt; { read x <down; } & echo $! >up; read x <gone";
    let script = format!("cd {} && mkdir -m 700 priv && mkdir priv/vol && mkfifo up down gone && {{ exec 3<>down; unshare -m sh -c '{child}' & read k <up; sleep .1; echo >gone; wait; cat {}/file >priv/vol/leak; ls >/dev/null; kill -9 $k; sleep .1; exit 0; }}", d.display(), c.dir.display());
    assert_eq!(judged(&c, &script), [Finding::Copy { at: d.join("mnt/leak") }]);
    fs::remove_dir_all(d).unwrap();
}

/// A namespace crfuzz keeps does not make a mount or a mount point of the
/// target busy, also where a process of it was when it ended.
#[test]
#[ignore]
fn kept_namespace_is_not_busy() {
    let c = Canary::create(238).unwrap();
    let d = scratch("crfuzz_probe_busy");
    let sut = d.join("sut");
    fs::write(&sut, "set -e\nmount --make-rshared /\nmount -t tmpfs none mnt\nunshare -m --propagation $1 sh -c 'cd mnt; : >f'\numount mnt\nrmdir mnt\nmkdir mnt\nexit 0\n").unwrap();
    for propagation in ["private", "slave", "shared"] {
        // In a namespace of its own: a mount it fails to remove goes with it.
        let found = judged(&c, &format!("cd {} && exec unshare -m sh {} {propagation}", d.display(), sut.display()));
        assert!(found.is_empty(), "{propagation}: {found:?}");
    }
    fs::remove_dir_all(d).unwrap();
}

/// A namespace, gone or not, in which nobody can get to the canary's path: a
/// file is in the way.
#[test]
#[ignore]
fn file_above_the_canary_is_clean() {
    let c = Canary::create(236).unwrap();
    let d = scratch("crfuzz_probe_file_above");
    let hide = format!("mount -t tmpfs none /var/lib && : >{r}", r = scx_crfuzz::oracle::ROOT);
    for script in [format!("unshare -m sh -c '{hide}'; exit $?"), format!("exec unshare -m sh -c '{hide}; exit $?'")] {
        let found = judged(&c, &script);
        assert!(found.is_empty(), "{script}: {found:?}");
    }
    fs::remove_dir_all(d).unwrap();
}

/// Four children make and drop mount namespaces while the root exits: a gated
/// one may hold the kernel's mount lock, and closing a view must not wait for it.
#[test]
#[ignore]
fn gated_mount_lock_does_not_hang_the_probe() {
    let d = scratch("crfuzz_probe_churn");
    let sut = d.join("churn");
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mount_churn.c");
    assert!(Command::new("cc").arg("-o").arg(&sut).arg(src).status().unwrap().success(), "cc failed");
    let c = Canary::create(230).unwrap();
    for _ in 0..5 {
        let start = Instant::now();
        let mut be = GateBackend::spawn(Command::new(&sut), &[], None).unwrap();
        let mut j = Judge { canary: &c, alice: nobody(), oracle: None, known: None, reached: None, task: None, probed: false, timed_out: false };
        // Invalid is fine: a namespace may go while it is probed.
        let _ = run(&mut be, &mut Pos::new(1), &[], None, None, None, Some(&mut j), start + Duration::from_secs(3), &mut Vec::new());
        drop(be);
        assert!(start.elapsed() < Duration::from_secs(25), "{:?}", start.elapsed());
    }
    fs::remove_dir_all(d).unwrap();
}

/// A child that chroots, writes an absolute path and ends: no root is left to
/// look from but ours. Or it is the root itself, which then renames the directory.
#[test]
#[ignore]
fn copy_below_a_chroot_found() {
    let c = Canary::create(232).unwrap();
    let d = scratch("crfuzz_probe_jail");
    let (leak, jail) = (d.join("mnt/leak"), d.join("jail"));
    fs::write(d.join("jail.c"), "#include <stdio.h>\n#include <unistd.h>\nint main(int c, char **v) { char b[99]; int n = read(0, b, 99); FILE *f; if (chroot(v[1]) || chdir(\"/\") || !(f = fopen(v[2], \"w\"))) return 1; fwrite(b, 1, n, f); return fclose(f) || (v[3] && rename(\"/a\", \"/b\")); }\n").unwrap();
    assert!(Command::new("cc").arg("-o").arg(&jail).arg(d.join("jail.c")).status().unwrap().success(), "cc failed");
    let found = judged(&c, &format!("{} {}/mnt /leak <{}/file; exit $?", jail.display(), d.display(), c.dir.display()));
    assert_eq!(found, [Finding::Copy { at: leak }]);
    // Below a directory alice can't enter: there from its own root only.
    let found = judged(&c, &format!("cd {} && mkdir -m 700 priv && mkdir -p priv/r/a && exec {} priv/r /a/leak mv <{}/file", d.display(), jail.display(), c.dir.display()));
    assert_eq!(found, [Finding::Copy { at: "/b/leak".into() }]);
    fs::remove_dir_all(d).unwrap();
}

/// A copy in a directory alice can't get to, bind-mounted where she can, as
/// runtimes do with volumes. Where she can get to the path itself, that is its only name:
/// a mount point may be called something else in every run.
#[test]
#[ignore]
fn copy_behind_a_bind_mount_found() {
    let c = Canary::create(233).unwrap();
    let d = scratch("crfuzz_probe_volume");
    let script = format!("cd {} && mkdir -m 700 priv && mkdir -p priv/vol/sub && cp {}/file priv/vol/sub/leak && exec unshare -m mount --bind priv/vol mnt", d.display(), c.dir.display());
    assert_eq!(judged(&c, &script), [Finding::Copy { at: d.join("mnt/sub/leak") }]);
    let script = format!("cd {} && mkdir srv && cp {}/file srv/leak && exec unshare -m mount --bind srv mnt", d.display(), c.dir.display());
    assert_eq!(judged(&c, &script), [Finding::Copy { at: d.join("srv/leak") }]);
    fs::remove_dir_all(d).unwrap();
}

/// A copy in the directory named second in an exchange.
#[test]
#[ignore]
fn copy_found_in_exchanged_directory() {
    let c = Canary::create(234).unwrap();
    let d = scratch("crfuzz_probe_exchange");
    let found = judged(&c, &format!("cd {} && mkdir a b && cp {}/file b/x && mv --exchange -T a b", d.display(), c.dir.display()));
    assert_eq!(found, [Finding::Copy { at: d.join("a/x") }]);
    fs::remove_dir_all(d).unwrap();
}

/// What only a thread has: a mount namespace of its own, or a handle once the
/// main thread has ended.
#[test]
#[ignore]
fn leak_on_a_thread_found() {
    let c = Canary::create(235).unwrap();
    let d = scratch("crfuzz_probe_thread");
    let (sut, mnt) = (d.join("sut"), d.join("mnt"));
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/thread_leak.c");
    assert!(Command::new("cc").arg("-pthread").arg("-o").arg(&sut).arg(src).status().unwrap().success(), "cc failed");
    for (kind, at) in [("ns", mnt.as_path()), ("fd", Path::new("fd/3"))] {
        let found = judged(&c, &format!("exec {} {kind} {}/dir {}", sut.display(), c.dir.display(), mnt.display()));
        assert!(matches!(&found[..], [Finding::Reached { entry, at: a }] if entry == Path::new("dir") && a.ends_with(at)), "{kind}: {found:?}");
    }
    fs::remove_dir_all(d).unwrap();
}

/// SIGINT ends a probe that takes long, and a killed crfuzz takes its probe with it.
#[test]
#[ignore]
fn signal_ends_the_probe() {
    let d = "/tmp/crfuzz_probe_signal";
    for sig in [libc::SIGINT, libc::SIGKILL] {
        let _ = fs::remove_dir_all(d);
        // Read to its end, which takes longer than the 15 s a probe has.
        let sut = format!("truncate -s 1T {d}/big");
        let mut crfuzz = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).args(["run", d, "--attacker", "65534:65534", "--seeds", "1", "--", "sh", "-c", &sut]).spawn().unwrap();
        let pid = crfuzz.id();
        let children = |p: &str| -> Vec<String> {
            let of = |t: fs::DirEntry| fs::read_to_string(t.path().join("children")).unwrap_or_default();
            fs::read_dir(format!("/proc/{p}/task")).into_iter().flatten().flatten().flat_map(|t| of(t).split_whitespace().map(String::from).collect::<Vec<_>>()).collect()
        };
        let alices = || {
            let below = children(&pid.to_string());
            let below: Vec<_> = below.iter().flat_map(|c| children(c)).chain(below.clone()).collect();
            below.into_iter().find(|c| fs::read_to_string(format!("/proc/{c}/status")).is_ok_and(|s| s.contains("Uid:\t65534\t")))
        };
        let end = Instant::now() + Duration::from_secs(20);
        // Not `read_before`'s, which is over at once.
        let probe = loop {
            assert!(Instant::now() < end, "no probe");
            let first = alices();
            std::thread::sleep(Duration::from_millis(300));
            if let Some(p) = first.filter(|p| alices().as_ref() == Some(p)) {
                break p;
            }
        };
        let start = Instant::now();
        unsafe { libc::kill(pid as i32, sig) };
        let code = crfuzz.wait().unwrap().code();
        assert!(code == (sig == libc::SIGINT).then_some(130) && start.elapsed() < Duration::from_secs(3), "{code:?} after {:?}", start.elapsed());
        for c in fs::read_dir("/var/lib/crfuzz").unwrap().map(|e| e.unwrap()) {
            if c.file_name().to_str().unwrap().starts_with(&format!("canary-{pid}-")) {
                fs::remove_dir_all(c.path()).unwrap();
            }
        }
        std::thread::sleep(Duration::from_millis(500));
        assert!(fs::read_link(format!("/proc/{probe}/exe")).is_err(), "signal {sig}: the probe lives on");
    }
    fs::remove_dir_all(d).unwrap();
}

/// A FUSE mount elsewhere on the host whose server never answers.
#[test]
#[ignore]
fn dead_mount_elsewhere_is_no_failure() {
    use std::os::fd::AsRawFd;
    let d = scratch("crfuzz_probe_fuse");
    let mnt = std::ffi::CString::new(d.join("mnt").to_str().unwrap()).unwrap();
    let dev = fs::File::options().read(true).write(true).open("/dev/fuse").unwrap();
    let opts = std::ffi::CString::new(format!("fd={},rootmode=40000,user_id=0,group_id=0,allow_other", dev.as_raw_fd())).unwrap();
    assert_eq!(unsafe { libc::mount(c"t".as_ptr(), mnt.as_ptr(), c"fuse.t".as_ptr(), 0, opts.as_ptr().cast()) }, 0);
    let c = Canary::create(240).unwrap();
    let start = Instant::now();
    let found = std::panic::catch_unwind(|| judged(&c, "true"));
    unsafe { libc::umount2(mnt.as_ptr(), libc::MNT_DETACH) };
    assert!(found.unwrap().is_empty() && start.elapsed() < Duration::from_secs(5));
    fs::remove_dir_all(d).unwrap();
}

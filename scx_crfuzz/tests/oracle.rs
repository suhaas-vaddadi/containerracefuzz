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

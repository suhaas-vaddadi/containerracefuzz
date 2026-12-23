//! Syscall path decoding, VFS resolution walk, conflict keys and `can_rebind`.

use crate::oracle::Alice;
use crate::pos::{Key, Keys};
use std::collections::BTreeSet;
use std::ffi::{CString, OsString};
use std::fs::{self, File};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

/// (dirfd arg, path arg, writes it) for syscall `nr`; the first is the event's path.
pub(super) fn path_args(nr: i64) -> &'static [(Option<usize>, usize, bool)] {
    match nr {
        libc::SYS_openat
        | libc::SYS_openat2
        | libc::SYS_newfstatat
        | libc::SYS_statx
        | libc::SYS_faccessat
        | libc::SYS_faccessat2
        | libc::SYS_readlinkat => &[(Some(0), 1, false)],
        libc::SYS_fchmodat | libc::SYS_fchownat => &[(Some(0), 1, true)],
        libc::SYS_unlinkat | libc::SYS_mkdirat | libc::SYS_mknodat => &[(Some(0), 1, true)],
        libc::SYS_renameat2 => &[(Some(0), 1, true), (Some(2), 3, true)],
        libc::SYS_linkat => &[(Some(0), 1, false), (Some(2), 3, true)],
        // The target string (arg 0) is stored, not resolved.
        libc::SYS_symlinkat => &[(Some(1), 2, true)],
        libc::SYS_chdir => &[(None, 0, false)],
        _ => &[],
    }
}

/// The event's path and conflict keys: a walk reads every key it passes; a
/// rebind writes the final name and object. The booleans: `alice` could rebind
/// some component walked (false without alice), and the first path resolves
/// under `openat2(..., RESOLVE_IN_ROOT)`.
pub(super) fn observe(tid: u32, nr: i64, args: &[u64; 6], alice: Option<&Alice>) -> (Option<PathBuf>, Keys, bool, bool) {
    let mut k = Keys::default();
    // chdir moves every relative path in the process: ordered against everything.
    k.all = nr == libc::SYS_chdir || path_args(nr).is_empty();
    let (mut first, mut rebindable, mut first_in_root) = (None, false, false);
    for (i, &(dirfd, arg, rebind)) in path_args(nr).iter().enumerate() {
        let Some(path) = read_cstr(tid, args[arg]) else {
            k.all = true;
            continue;
        };
        let rebind = rebind
            || match nr {
                libc::SYS_openat => args[2] as i32 & libc::O_CREAT != 0,
                // ponytail: openat2's flags are behind a pointer; assume O_CREAT.
                libc::SYS_openat2 => true,
                _ => false,
            };
        // openat2 RESOLVE_IN_ROOT (runc's mount destinations): an absolute
        // path resolves from the dirfd.
        // ponytail: an absolute symlink met on the way still resolves from
        // tid's root, and `..` isn't clamped at the dirfd: only such a walk's
        // keys are off; pass the root through walk_at if a target races there.
        let in_root = nr == libc::SYS_openat2
            && args[3] >= 24
            && args[2].checked_add(16).and_then(|a| read_u64(tid, a)).is_some_and(|r| r & libc::RESOLVE_IN_ROOT != 0);
        let walked = if in_root { path.strip_prefix("/").unwrap_or(&path) } else { &path };
        match walk(tid, dirfd.map(|d| args[d] as i32), walked, &mut k.reads, alice, &mut rebindable) {
            Some(tail) if rebind => k.writes.extend(tail),
            Some(_) => {}
            None => k.all = true,
        }
        if i == 0 {
            first = Some(path);
            first_in_root = in_root;
        }
    }
    (first, k, rebindable, first_in_root)
}

/// Resolve `path` as `tid` would, adding every key walked to `reads`. Returns
/// the final name and object of the link and each target it chains to; None
/// at a procfs magic link. Sets `rebindable` if `alice` could rebind a name
/// walked (ancestors of a cwd or dirfd start don't count).
// ponytail: `..` above tid's root isn't clamped.
pub(super) fn walk(tid: u32, dirfd: Option<i32>, path: &Path, reads: &mut BTreeSet<Key>, alice: Option<&Alice>, rebindable: &mut bool) -> Option<Vec<Key>> {
    let at = PathBuf::from(match dirfd {
        _ if path.is_absolute() => format!("/proc/{tid}/root"),
        Some(fd) if fd != libc::AT_FDCWD => format!("/proc/{tid}/fd/{fd}"),
        _ => format!("/proc/{tid}/cwd"),
    });
    // A relative walk is below every ancestor of its base, so `--scope` can match one.
    if !path.is_absolute() {
        // With the mount: a bind mount can repeat an inode on the way up.
        let id = |p: &Path| {
            let c = CString::new(p.as_os_str().as_bytes()).ok()?;
            let mut s: libc::statx = unsafe { std::mem::zeroed() };
            let r = unsafe { libc::statx(libc::AT_FDCWD, c.as_ptr(), 0, libc::STATX_INO | libc::STATX_MNT_ID, &mut s) };
            (r == 0).then(|| (libc::makedev(s.stx_dev_major, s.stx_dev_minor), s.stx_ino, s.stx_mnt_id))
        };
        let root = id(Path::new(&format!("/proc/{tid}/root")));
        let (mut up, mut last) = (at.clone(), None);
        while let Some(d) = id(&up).filter(|&d| Some(d) != last) {
            reads.insert(Key::Ino(d.0, d.1));
            if Some(d) == root {
                break;
            }
            last = Some(d);
            up.push("..");
        }
    }
    let mut links = 0;
    let tail = walk_at(tid, at, path, reads, alice, rebindable, &mut links)?.1;
    reads.extend(tail.iter().cloned());
    Some(tail)
}

/// Walk `path` from `at`, following symlinks by walking their targets. Returns
/// where it ended (None: missing or a loop) and the tail.
fn walk_at(
    tid: u32,
    mut at: PathBuf,
    path: &Path,
    reads: &mut BTreeSet<Key>,
    alice: Option<&Alice>,
    rebindable: &mut bool,
    links: &mut u32,
) -> Option<(Option<PathBuf>, Vec<Key>)> {
    let Ok(mut dm) = fs::metadata(&at) else { return Some((None, Vec::new())) };
    let mut dir = (dm.dev(), dm.ino());
    reads.insert(Key::Ino(dir.0, dir.1));
    let names: Vec<_> = path.components().filter(|c| !matches!(c, Component::RootDir | Component::CurDir)).collect();
    let mut tail = Vec::new();
    // `.`, `/` or empty: the start is the object.
    if names.is_empty() {
        tail.push(Key::Ino(dir.0, dir.1));
    }
    for (i, c) in names.iter().enumerate() {
        let last = i + 1 == names.len();
        let name = Key::Name(dir.0, dir.1, c.as_os_str().to_os_string());
        reads.insert(name.clone());
        if last {
            tail.push(name);
        }
        at.push(c);
        let Ok(m) = fs::symlink_metadata(&at) else {
            *rebindable |= alice.is_some_and(|a| can_rebind(a, &dm, None));
            return Some((None, tail));
        };
        *rebindable |= alice.is_some_and(|a| can_rebind(a, &dm, Some(&m)));
        if last {
            tail.push(Key::Ino(m.dev(), m.ino()));
        }
        if !m.file_type().is_symlink() {
            dir = (m.dev(), m.ino());
            reads.insert(Key::Ino(dir.0, dir.1));
            dm = m;
            continue;
        }
        // MAXSYMLINKS
        *links += 1;
        let target = match fs::read_link(&at) {
            Ok(t) if *links <= 40 => proc_link(tid, &at, t)?,
            _ => return Some((None, tail)),
        };
        let from = if target.is_absolute() { PathBuf::from(format!("/proc/{tid}/root")) } else { at.parent().unwrap().into() };
        let (end, t) = walk_at(tid, from, &target, reads, alice, rebindable, links)?;
        if last {
            tail.extend(t);
        }
        let Some(end) = end else { return Some((None, tail)) };
        let Ok(m) = fs::metadata(&end) else { return Some((None, tail)) };
        dir = (m.dev(), m.ino());
        reads.insert(Key::Ino(dir.0, dir.1));
        (at, dm) = (end, m);
    }
    Some((Some(at), tail))
}

/// `alice` may create or delete a name in `dir` (the kernel's rule): `dir` is
/// a directory with w and x in her class of its bits (owner, else group, else
/// other), and in a sticky `dir` the existing `child` (None: missing) or `dir`
/// must be hers.
// ponytail: mode bits only; ACLs and userns-mapped owners not modelled, add when a rootless target lands.
pub(super) fn can_rebind(alice: &Alice, dir: &fs::Metadata, child: Option<&fs::Metadata>) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let mode = dir.mode();
    let class = if dir.uid() == alice.uid {
        mode >> 6
    } else if dir.gid() == alice.gid || alice.groups.contains(&dir.gid()) {
        mode >> 3
    } else {
        mode
    };
    let sticky_ok = mode & 0o1000 == 0 || dir.uid() == alice.uid || child.is_none_or(|c| c.uid() == alice.uid);
    class & 0o3 == 0o3 && sticky_ok
}

/// A symlink's target as tid would follow it: procfs `self`/`thread-self` are
/// rewritten to tid's; any other procfs link is magic (None).
// ponytail: in a /proc of a pid namespace below ours they don't resolve for us,
// and the walk ends there.
fn proc_link(tid: u32, at: &Path, target: PathBuf) -> Option<PathBuf> {
    // statfs the directory: on the link it would follow it.
    let c = CString::new(at.parent()?.as_os_str().as_bytes()).ok()?;
    let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut sf) } != 0 || sf.f_type != libc::PROC_SUPER_MAGIC {
        return Some(target);
    }
    let tgid = || -> Option<String> {
        let mut b = [0; 256]; // the fourth line
        let n = File::open(format!("/proc/{tid}/status")).ok()?.read_at(&mut b, 0).ok()?;
        String::from_utf8_lossy(&b[..n]).lines().find_map(|l| l.strip_prefix("Tgid:\t")).map(String::from)
    };
    match at.file_name()?.to_str()? {
        "self" => Some(tgid()?.into()),
        "thread-self" => Some(format!("{}/task/{tid}", tgid()?).into()),
        _ => None,
    }
}

/// NUL-terminated string at `addr` in `tid`'s memory.
fn read_cstr(tid: u32, addr: u64) -> Option<PathBuf> {
    const PAGE: u64 = 4096;
    let mem = File::open(format!("/proc/{tid}/mem")).ok()?;
    let mut out = Vec::new();
    let mut at = addr;
    while out.len() < libc::PATH_MAX as usize {
        let mut buf = [0u8; PAGE as usize];
        let room = (PAGE - at % PAGE) as usize;
        let n = mem.read_at(&mut buf[..room], at).ok()?;
        if n == 0 {
            return None;
        }
        if let Some(z) = buf[..n].iter().position(|&b| b == 0) {
            out.extend_from_slice(&buf[..z]);
            return Some(PathBuf::from(OsString::from_vec(out)));
        }
        out.extend_from_slice(&buf[..n]);
        at += n as u64;
    }
    None
}

/// The u64 at `addr` in `tid`'s memory.
fn read_u64(tid: u32, addr: u64) -> Option<u64> {
    let mut b = [0; 8];
    File::open(format!("/proc/{tid}/mem")).ok()?.read_exact_at(&mut b, addr).ok()?;
    Some(u64::from_ne_bytes(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn walk_keys() {
        let d = std::env::temp_dir().join(format!("crfuzz_walk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("a")).unwrap();
        fs::write(d.join("a/f"), "").unwrap();
        std::os::unix::fs::symlink("a", d.join("l")).unwrap();
        let tid = std::process::id();
        let ino = |p: &Path| {
            let m = fs::symlink_metadata(p).unwrap();
            Key::Ino(m.dev(), m.ino())
        };
        let name = |p: &Path, n: &str| {
            let m = fs::metadata(p).unwrap();
            Key::Name(m.dev(), m.ino(), n.into())
        };

        // Through a symlinked dir: the link's name, the dir it points at, the file.
        let mut r = BTreeSet::new();
        let tail = walk(tid, None, &d.join("l/f"), &mut r, None, &mut false).unwrap();
        assert!(r.contains(&name(&d, "l")) && r.contains(&ino(&d.join("a"))) && r.contains(&ino(&d.join("a/f"))));
        assert_eq!(tail, vec![name(&d.join("a"), "f"), ino(&d.join("a/f"))]);

        // A rename of `a` writes what the open above read.
        let mut ren = Keys::default();
        ren.writes.extend(walk(tid, None, &d.join("a"), &mut ren.reads, None, &mut false).unwrap());
        let open = Keys { reads: r, ..Keys::default() };
        assert!(ren.conflicts(&open));

        // Missing component: stops after its name; a create there writes it.
        let mut r = BTreeSet::new();
        let tail = walk(tid, None, &d.join("a/nope/x"), &mut r, None, &mut false).unwrap();
        assert!(r.contains(&name(&d.join("a"), "nope")));
        assert!(!r.iter().any(|k| matches!(k, Key::Name(_, _, n) if n == "x")));
        assert!(tail.is_empty());

        // O_CREAT through a dangling link creates the target's name: a create
        // there and an open of the target must conflict.
        std::os::unix::fs::symlink(d.join("a/new"), d.join("dangle")).unwrap();
        let mut create = Keys::default();
        create.writes.extend(walk(tid, None, &d.join("dangle"), &mut create.reads, None, &mut false).unwrap());
        assert!(create.writes.contains(&name(&d.join("a"), "new")));
        let mut open = Keys::default();
        walk(tid, None, &d.join("a/new"), &mut open.reads, None, &mut false);
        assert!(create.conflicts(&open));

        // A chain: every link on the way and the final target, from the link's
        // directory for a relative target.
        std::os::unix::fs::symlink("l/f", d.join("l2")).unwrap();
        let mut r = BTreeSet::new();
        let tail = walk(tid, None, &d.join("l2"), &mut r, None, &mut false).unwrap();
        assert!(r.contains(&name(&d, "l")) && r.contains(&name(&d, "a")));
        assert_eq!(tail, vec![name(&d, "l2"), ino(&d.join("l2")), name(&d.join("a"), "f"), ino(&d.join("a/f"))]);

        // A loop ends (the syscall would fail ELOOP).
        std::os::unix::fs::symlink("y", d.join("x")).unwrap();
        std::os::unix::fs::symlink("x", d.join("y")).unwrap();
        walk(tid, None, &d.join("x/f"), &mut BTreeSet::new(), None, &mut false);

        // Relative to a dirfd.
        let dirf = File::open(d.join("a")).unwrap();
        let mut r = BTreeSet::new();
        let tail = walk(tid, Some(dirf.as_raw_fd()), Path::new("f"), &mut r, None, &mut false).unwrap();
        assert_eq!(tail, vec![name(&d.join("a"), "f"), ino(&d.join("a/f"))]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rebind_rule() {
        let d = std::env::temp_dir().join(format!("crfuzz_rebind_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("f"), "").unwrap();
        let child = fs::symlink_metadata(d.join("f")).unwrap();
        let dir = |mode| {
            fs::set_permissions(&d, fs::Permissions::from_mode(mode)).unwrap();
            fs::metadata(&d).unwrap()
        };
        let m = fs::metadata(&d).unwrap();
        let other = Alice { uid: 65534, gid: 65534, groups: vec![], cap_eff: 0 };
        let owner = Alice { uid: m.uid(), ..other.clone() };
        let group = Alice { gid: m.gid(), ..other.clone() };
        assert!(!can_rebind(&other, &dir(0o755), Some(&child)));
        assert!(can_rebind(&other, &dir(0o777), Some(&child)));
        assert!(!can_rebind(&other, &dir(0o1777), Some(&child)), "sticky: neither the entry nor the dir is hers");
        assert!(can_rebind(&other, &dir(0o1777), None), "sticky: she can create it");
        assert!(!can_rebind(&other, &dir(0o772), Some(&child)), "w without x");
        assert!(can_rebind(&group, &dir(0o770), Some(&child)));
        assert!(!can_rebind(&owner, &dir(0o577), Some(&child)), "owner bits win");
        assert!(can_rebind(&owner, &dir(0o700), Some(&child)));
        dir(0o755);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn walk_rebindable() {
        let d = std::env::temp_dir().join(format!("crfuzz_walk_rb_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for s in ["ro", "rw"] {
            fs::create_dir_all(d.join(s)).unwrap();
            fs::write(d.join(s).join("f"), "").unwrap();
        }
        fs::set_permissions(d.join("ro"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(d.join("rw"), fs::Permissions::from_mode(0o777)).unwrap();
        std::os::unix::fs::symlink("../rw/f", d.join("ro/l")).unwrap();
        let alice = Alice { uid: 65534, gid: 65534, groups: vec![], cap_eff: 0 };
        let tid = std::process::id();
        let rb = |dirfd, p: &Path, a: Option<&Alice>| {
            let mut rb = false;
            walk(tid, dirfd, p, &mut BTreeSet::new(), a, &mut rb);
            rb
        };
        assert!(!rb(None, &d.join("ro/f"), Some(&alice)));
        assert!(rb(None, &d.join("rw/f"), Some(&alice)));
        assert!(rb(None, &d.join("ro/l"), Some(&alice)), "inside the followed link");
        assert!(rb(None, &d.join("rw/missing"), Some(&alice)));
        let ro = File::open(d.join("ro")).unwrap();
        assert!(!rb(Some(ro.as_raw_fd()), Path::new("f"), Some(&alice)), "the start's ancestors don't count");
        assert!(!rb(None, &d.join("rw/f"), None));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn walk_procfs() {
        let ino = |p: &str| {
            let m = fs::metadata(p).unwrap();
            Key::Ino(m.dev(), m.ino())
        };
        // /proc/self as another task resolves to its /proc entry, not ours.
        let mut child = std::process::Command::new("sleep").arg("5").spawn().unwrap();
        let mut r = BTreeSet::new();
        walk(child.id(), None, Path::new("/proc/self"), &mut r, None, &mut false).unwrap();
        assert!(r.contains(&ino(&format!("/proc/{}", child.id()))));
        assert!(!r.contains(&ino(&format!("/proc/{}", std::process::id()))));
        child.kill().unwrap();
        child.wait().unwrap();
        // /dev/stdin -> /proc/self/fd/0: a magic link, footprint unknown.
        assert!(walk(std::process::id(), None, Path::new("/dev/stdin"), &mut BTreeSet::new(), None, &mut false).is_none());
    }

    #[test]
    fn observe_keys() {
        let d = std::env::temp_dir().join(format!("crfuzz_observe_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("f"), "").unwrap();
        let tid = std::process::id();
        let cs = |p: &Path| CString::new(p.as_os_str().as_bytes()).unwrap();
        let (f, new, tgt) = (cs(&d.join("f")), cs(&d.join("new")), cs(Path::new("anything")));
        let at = libc::AT_FDCWD as u64;
        let name = |n: &str| {
            let m = fs::metadata(&d).unwrap();
            Key::Name(m.dev(), m.ino(), n.into())
        };

        let (path, k, _, _) = observe(tid, libc::SYS_chdir, &[f.as_ptr() as u64, 0, 0, 0, 0, 0], None);
        assert_eq!(path.as_deref(), Some(d.join("f").as_path()));
        assert!(k.all, "chdir orders against everything");
        assert!(observe(tid, libc::SYS_exit_group, &[0; 6], None).1.all, "undecoded");

        // symlinkat(target, dirfd, linkpath): writes the link's name, never resolves the target.
        let (path, k, _, _) = observe(tid, libc::SYS_symlinkat, &[tgt.as_ptr() as u64, at, new.as_ptr() as u64, 0, 0, 0], None);
        assert_eq!(path.as_deref(), Some(d.join("new").as_path()));
        assert!(!k.all && k.writes.contains(&name("new")));
        assert!(!k.reads.iter().any(|k| matches!(k, Key::Name(_, _, n) if n == "anything")));

        // linkat(olddirfd, old, newdirfd, new): reads old, writes new.
        let (_, k, _, _) = observe(tid, libc::SYS_linkat, &[at, f.as_ptr() as u64, at, new.as_ptr() as u64, 0, 0], None);
        assert!(k.reads.contains(&name("f")) && !k.writes.contains(&name("f")));
        assert!(k.writes.contains(&name("new")));

        // fchmodat writes its target: a walk through a chmod'd directory can change.
        let (_, k, _, _) = observe(tid, libc::SYS_fchmodat, &[at, f.as_ptr() as u64, 0o600, 0, 0, 0], None);
        assert!(!k.all && k.writes.contains(&name("f")));
        // ... also when that is where the walk starts.
        let dirf = File::open(&d).unwrap();
        let (dot, m) = (cs(Path::new(".")), fs::metadata(&d).unwrap());
        let (_, k, _, _) = observe(tid, libc::SYS_fchmodat, &[dirf.as_raw_fd() as u64, dot.as_ptr() as u64, 0o700, 0, 0, 0], None);
        assert!(k.writes.contains(&Key::Ino(m.dev(), m.ino())));

        // openat2 RESOLVE_IN_ROOT (runc's mount destinations): "/f" from the dirfd.
        let how: [u64; 3] = [0, 0, libc::RESOLVE_IN_ROOT]; // open_how: flags, mode, resolve
        let abs = cs(Path::new("/f"));
        let args = [dirf.as_raw_fd() as u64, abs.as_ptr() as u64, &how as *const _ as u64, 24, 0, 0];
        let (path, k, _, in_root) = observe(tid, libc::SYS_openat2, &args, None);
        assert_eq!(path.as_deref(), Some(Path::new("/f")), "identity as issued");
        assert!(in_root && k.reads.contains(&name("f")), "{k:?}");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn reads_own_cstr() {
        let s = b"/some/path\0";
        let got = read_cstr(std::process::id(), s.as_ptr() as u64).unwrap();
        assert_eq!(got, Path::new("/some/path"));
    }
}

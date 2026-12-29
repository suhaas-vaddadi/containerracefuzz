//! Syscall path decoding, VFS resolution walk, conflict keys and `can_rebind`.

use super::clock::vm_read;
use crate::oracle::Alice;
use crate::pos::{Key, Keys};
use std::collections::BTreeSet;
use std::ffi::{CString, OsStr};
use std::fs::{self, Metadata};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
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
        libc::SYS_renameat | libc::SYS_renameat2 => &[(Some(0), 1, true), (Some(2), 3, true)],
        libc::SYS_linkat => &[(Some(0), 1, false), (Some(2), 3, true)],
        // The target string (arg 0) is stored, not resolved.
        libc::SYS_symlinkat => &[(Some(1), 2, true)],
        libc::SYS_chdir => &[(None, 0, false)],
        _ => &[],
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Observed {
    pub path: Option<PathBuf>,
    pub keys: Keys,
    pub tail: Vec<Key>,
    pub rebindable: Option<usize>,
    pub in_root: bool,
}

/// The first path, conflict keys, and deduplicated resolved tail keys: a walk
/// reads every key it passes; a rebind writes the final name and object.
/// `rebindable` is the first path (its index) of which `alice` could rebind
/// some component (None without alice), and `in_root` records whether the first
/// path resolves under `openat2(..., RESOLVE_IN_ROOT)`. If she could rebind
/// none, the event is let go, and the keys lack the directories above a
/// relative path.
pub(super) fn observe(tid: u32, nr: i64, args: &[u64; 6], alice: Option<&Alice>) -> Observed {
    let mut k = Keys::default();
    let mut tails = Vec::new();
    // chdir moves every relative path in the process: ordered against everything.
    k.all = nr == libc::SYS_chdir || path_args(nr).is_empty();
    let (mut first, mut rebindable, mut first_in_root) = (None, None, false);
    let mut bases = Vec::new();
    for (i, &(dirfd, arg, rebind)) in path_args(nr).iter().enumerate() {
        // A NULL path with AT_EMPTY_PATH is an empty one since Linux 6.11.
        let null = args[arg] == 0 && matches!(nr, libc::SYS_newfstatat | libc::SYS_statx);
        let Some(path) = null.then(PathBuf::new).or_else(|| read_cstr(tid, args[arg])) else {
            k.all = true;
            continue;
        };
        let how = if nr == libc::SYS_openat2 && args[3] >= 24 { read_how(tid, args[2]) } else { None };
        // Not readable: it may write any name.
        k.all |= nr == libc::SYS_openat2 && how.is_none();
        let rebind = rebind
            || match nr {
                libc::SYS_openat => args[2] as i32 & libc::O_CREAT != 0,
                libc::SYS_openat2 => how.is_some_and(|h| h[0] & libc::O_CREAT as u64 != 0),
                _ => false,
            };
        // openat2 RESOLVE_IN_ROOT (runc's mount destinations): an absolute
        // path resolves from the dirfd.
        // ponytail: an absolute symlink met on the way still resolves from
        // tid's root, and `..` isn't clamped at the dirfd: only such a walk's
        // keys are off; pass the root through walk_at if a target races there.
        let in_root = how.is_some_and(|h| h[2] & libc::RESOLVE_IN_ROOT != 0);
        let walked = if in_root { path.strip_prefix("/").unwrap_or(&path) } else { &path };
        let dirfd = dirfd.map(|d| args[d] as i32);
        if !walked.is_absolute() {
            bases.push(base(tid, dirfd));
        }
        // An empty path (an fstat) has no name to rebind.
        if alice.is_none() || !walked.as_os_str().is_empty() {
            let mut rb = false;
            let mut magic_file = false;
            let tail = walk_inner(tid, dirfd, walked, &mut k.reads, alice, &mut rb, &mut magic_file);
            if nr == libc::SYS_readlinkat && magic_file {
                k.all = true;
            }
            if rebind {
                k.writes.extend(tail.iter().cloned());
            }
            for key in tail {
                if !tails.contains(&key) {
                    tails.push(key);
                }
            }
            rebindable = rebindable.or(rb.then_some(i));
        }
        if i == 0 {
            first = Some(path);
            first_in_root = in_root;
        }
    }
    if alice.is_none() || rebindable.is_some() {
        bases.into_iter().for_each(|b| ancestors(tid, b, &mut k.reads));
    }
    Observed { path: first, keys: k, tail: tails, rebindable, in_root: first_in_root }
}

/// Where `tid`'s relative paths start.
fn base(tid: u32, dirfd: Option<i32>) -> PathBuf {
    match dirfd {
        Some(fd) if fd != libc::AT_FDCWD => format!("/proc/{tid}/fd/{fd}").into(),
        _ => format!("/proc/{tid}/cwd").into(),
    }
}

/// Add `up` and every directory above it to `tid`'s root, so `--scope` can
/// match a relative walk by one.
fn ancestors(tid: u32, mut up: PathBuf, reads: &mut BTreeSet<Key>) {
    // With the mount: a bind mount can repeat an inode on the way up.
    let id = |p: &Path| statx(p, 0).map(|s| (libc::makedev(s.stx_dev_major, s.stx_dev_minor), s.stx_ino, s.stx_mnt_id));
    let root = id(Path::new(&format!("/proc/{tid}/root")));
    let mut last = None;
    while let Some(d) = id(&up).filter(|&d| Some(d) != last) {
        reads.insert(Key::Ino(d.0, d.1));
        if Some(d) == root {
            break;
        }
        last = Some(d);
        up.push("..");
    }
}

/// What std's `Metadata` leaves out.
fn statx(p: &Path, flags: i32) -> Option<libc::statx> {
    let c = CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statx = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::statx(libc::AT_FDCWD, c.as_ptr(), flags, libc::STATX_INO | libc::STATX_MNT_ID, &mut s) };
    (r == 0).then_some(s)
}

/// Resolve `path` as `tid` would, adding every key walked to `reads`. Returns
/// the final name and object of the link and each target it chains to. Sets
/// `rebindable` if `alice` could rebind a name walked.
// ponytail: `..` above tid's root isn't clamped.
#[cfg(test)]
pub(super) fn walk(tid: u32, dirfd: Option<i32>, path: &Path, reads: &mut BTreeSet<Key>, alice: Option<&Alice>, rebindable: &mut bool) -> Vec<Key> {
    walk_inner(tid, dirfd, path, reads, alice, rebindable, &mut false)
}

fn walk_inner(
    tid: u32,
    dirfd: Option<i32>,
    path: &Path,
    reads: &mut BTreeSet<Key>,
    alice: Option<&Alice>,
    rebindable: &mut bool,
    magic_file: &mut bool,
) -> Vec<Key> {
    let at = if path.is_absolute() { format!("/proc/{tid}/root").into() } else { base(tid, dirfd) };
    let Ok(dm) = fs::metadata(&at) else { return Vec::new() };
    let tail = walk_at(tid, (at, dm), path, reads, alice, rebindable, &mut 0, magic_file).1;
    reads.extend(tail.iter().cloned());
    tail
}

/// Where a walk is, and what it is.
type At = (PathBuf, Metadata);

/// Walk `path` from `at` (`dm`: its metadata), following symlinks by walking
/// their targets. Returns where it ended (None: missing or a loop) and the tail.
#[allow(clippy::too_many_arguments)]
fn walk_at(
    tid: u32,
    (mut at, mut dm): At,
    path: &Path,
    reads: &mut BTreeSet<Key>,
    alice: Option<&Alice>,
    rebindable: &mut bool,
    links: &mut u32,
    magic_file: &mut bool,
) -> (Option<At>, Vec<Key>) {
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
        if last {
            tail.push(name.clone());
        }
        reads.insert(name);
        // Her processes in procfs are hers, but nobody can chmod or rebind there.
        let alice = alice.filter(|a| dm.uid() != a.uid || dm.mode() & 0o200 != 0 || !procfs(&at));
        at.push(c);
        let Ok(m) = fs::symlink_metadata(&at) else {
            *rebindable |= alice.is_some_and(|a| can_rebind(a, &dm, None));
            return (None, tail);
        };
        // Nobody renames or removes a mount point (EBUSY). `..` is no name of its own.
        let fixed = || c != &Component::ParentDir && statx(&at, libc::AT_SYMLINK_NOFOLLOW).is_some_and(|s| s.stx_attributes & libc::STATX_ATTR_MOUNT_ROOT as u64 != 0);
        *rebindable = *rebindable || alice.is_some_and(|a| can_rebind(a, &dm, Some(&m))) && !fixed();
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
        if *links > 40 {
            return (None, tail);
        }
        if at.parent().is_some_and(procfs) {
            let self_ref = c.as_os_str() == "self" || c.as_os_str() == "thread-self";
            if self_ref {
                let Some(to) = self_link(tid, &at) else { return (None, tail) };
                at.set_file_name(to);
            }
            let Ok(m) = fs::metadata(&at) else { return (None, tail) };
            if !self_ref {
                if m.is_dir() {
                    // Magic: it leads us where it leads tid, and counts as below its directories.
                    ancestors(tid, at.clone(), reads);
                } else if last {
                    // `readlinkat` on a non-directory magic link returns its full path, which
                    // depends on every ancestor directory (`ancestors` cannot step `..` from a file).
                    *magic_file = true;
                }
            }
            dm = m;
            dir = (dm.dev(), dm.ino());
            reads.insert(Key::Ino(dir.0, dir.1));
            if last {
                tail.push(Key::Ino(dir.0, dir.1));
            }
            continue;
        }
        let Ok(target) = fs::read_link(&at) else { return (None, tail) };
        if target.is_absolute() {
            at = format!("/proc/{tid}/root").into();
            let Ok(m) = fs::metadata(&at) else { return (None, tail) };
            dm = m;
        } else {
            at.pop();
        }
        let (end, t) = walk_at(tid, (at, dm), &target, reads, alice, rebindable, links, magic_file);
        if last {
            tail.extend(t);
        }
        let Some(end) = end else { return (None, tail) };
        (at, dm) = end;
        dir = (dm.dev(), dm.ino());
    }
    (Some((at, dm)), tail)
}

/// `alice` may create or delete a name in `dir`: `dir` is a directory of hers
/// (she can chmod it first), or has w and x in her class of its bits (group,
/// else other) and, if it is sticky, no `child` (None: missing) of another's.
// ponytail: mode bits only; ACLs and userns-mapped owners not modelled, add when a rootless target lands.
pub(super) fn can_rebind(alice: &Alice, dir: &Metadata, child: Option<&Metadata>) -> bool {
    if !dir.is_dir() || dir.uid() == alice.uid {
        return dir.is_dir();
    }
    let mode = dir.mode();
    let class = if dir.gid() == alice.gid || alice.groups.contains(&dir.gid()) {
        mode >> 3
    } else {
        mode
    };
    let sticky_ok = mode & 0o1000 == 0 || child.is_none_or(|c| c.uid() == alice.uid);
    class & 0o3 == 0o3 && sticky_ok
}

fn procfs(dir: &Path) -> bool {
    let Ok(c) = CString::new(dir.as_os_str().as_bytes()) else { return false };
    let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
    unsafe { libc::statfs(c.as_ptr(), &mut sf) == 0 && sf.f_type == libc::PROC_SUPER_MAGIC }
}

/// Where procfs `self` or `thread-self` leads `tid`, as its ids are numbered in
/// that /proc. None: it is not in it.
fn self_link(tid: u32, link: &Path) -> Option<String> {
    // A number for each pid namespace, from that of the /proc read to tid's own.
    let ids = |status: &Path| {
        let s = fs::read_to_string(status).ok()?;
        let of = |key| Some(s.lines().find_map(|l| l.strip_prefix(key))?.split_whitespace().map(String::from).collect::<Vec<_>>());
        let [p, t] = [of("NStgid:")?, of("NSpid:")?];
        (!p.is_empty() && p.len() == t.len()).then_some([p, t])
    };
    let [p, t] = ids(Path::new(&format!("/proc/{tid}/status")))?;
    // Readable: it is ours.
    let i = if fs::read_link(link).is_ok() {
        0
    } else {
        let pidns = fs::read_link(format!("/proc/{tid}/ns/pid")).ok()?;
        let same = |&i: &usize| {
            let dir = link.with_file_name(format!("{}/task/{}", p[i], t[i]));
            fs::read_link(dir.join("ns/pid")).ok().as_deref() == Some(pidns.as_path())
                && ids(&dir.join("status")).is_some_and(|[q, u]| q == p[i..] && u == t[i..])
        };
        (1..t.len()).find(same)?
    };
    Some(if link.ends_with("self") { p[i].clone() } else { format!("{}/task/{}", p[i], t[i]) })
}

/// NUL-terminated string at `addr` in `tid`'s memory.
pub(super) fn read_cstr(tid: u32, addr: u64) -> Option<PathBuf> {
    const PAGE: u64 = 4096;
    let mut buf = [0; libc::PATH_MAX as usize];
    let mut n = 0;
    while n < buf.len() {
        let at = addr + n as u64;
        // To the end of the page: the next one may be unmapped.
        let end = buf.len().min(n + (PAGE - at % PAGE) as usize);
        vm_read(tid, at, &mut buf[n..end]).ok()?;
        if let Some(z) = buf[n..end].iter().position(|&b| b == 0) {
            return Some(OsStr::from_bytes(&buf[..n + z]).into());
        }
        n = end;
    }
    None
}

/// The `open_how` at `addr` in `tid`'s memory: flags, mode, resolve.
fn read_how(tid: u32, addr: u64) -> Option<[u64; 3]> {
    let mut b = [0; 24];
    vm_read(tid, addr, &mut b).ok()?;
    Some([0, 8, 16].map(|i| u64::from_ne_bytes(b[i..i + 8].try_into().unwrap())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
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
        let tail = walk(tid, None, &d.join("l/f"), &mut r, None, &mut false);
        assert!(r.contains(&name(&d, "l")) && r.contains(&ino(&d.join("a"))) && r.contains(&ino(&d.join("a/f"))));
        assert_eq!(tail, vec![name(&d.join("a"), "f"), ino(&d.join("a/f"))]);

        // A rename of `a` writes what the open above read.
        let mut ren = Keys::default();
        ren.writes.extend(walk(tid, None, &d.join("a"), &mut ren.reads, None, &mut false));
        let open = Keys { reads: r, ..Keys::default() };
        assert!(ren.conflicts(&open));

        // Missing component: stops after its name; a create there writes it.
        let mut r = BTreeSet::new();
        let tail = walk(tid, None, &d.join("a/nope/x"), &mut r, None, &mut false);
        assert!(r.contains(&name(&d.join("a"), "nope")));
        assert!(!r.iter().any(|k| matches!(k, Key::Name(_, _, n) if n == "x")));
        assert!(tail.is_empty());

        // O_CREAT through a dangling link creates the target's name: a create
        // there and an open of the target must conflict.
        std::os::unix::fs::symlink(d.join("a/new"), d.join("dangle")).unwrap();
        let mut create = Keys::default();
        create.writes.extend(walk(tid, None, &d.join("dangle"), &mut create.reads, None, &mut false));
        assert!(create.writes.contains(&name(&d.join("a"), "new")));
        let mut open = Keys::default();
        walk(tid, None, &d.join("a/new"), &mut open.reads, None, &mut false);
        assert!(create.conflicts(&open));

        // A chain: every link on the way and the final target, from the link's
        // directory for a relative target.
        std::os::unix::fs::symlink("l/f", d.join("l2")).unwrap();
        let mut r = BTreeSet::new();
        let tail = walk(tid, None, &d.join("l2"), &mut r, None, &mut false);
        assert!(r.contains(&name(&d, "l")) && r.contains(&name(&d, "a")));
        assert_eq!(tail, vec![name(&d, "l2"), ino(&d.join("l2")), name(&d.join("a"), "f"), ino(&d.join("a/f"))]);

        // A loop ends (the syscall would fail ELOOP).
        std::os::unix::fs::symlink("y", d.join("x")).unwrap();
        std::os::unix::fs::symlink("x", d.join("y")).unwrap();
        walk(tid, None, &d.join("x/f"), &mut BTreeSet::new(), None, &mut false);

        // Relative to a dirfd.
        let dirf = File::open(d.join("a")).unwrap();
        let mut r = BTreeSet::new();
        let tail = walk(tid, Some(dirf.as_raw_fd()), Path::new("f"), &mut r, None, &mut false);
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
        assert!(can_rebind(&owner, &dir(0o577), Some(&child)), "she can chmod it");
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
        let me = Alice { uid: unsafe { libc::getuid() }, ..alice };
        assert!(!rb(None, Path::new("/proc/self/stat"), Some(&me)), "her process, but nobody rebinds a name in procfs");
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
        walk(child.id(), None, Path::new("/proc/self"), &mut r, None, &mut false);
        assert!(r.contains(&ino(&format!("/proc/{}", child.id()))));
        assert!(!r.contains(&ino(&format!("/proc/{}", std::process::id()))));
        child.kill().unwrap();
        child.wait().unwrap();
        // A magic link is its own name and the object it leads to, a pipe too.
        let (r, _w) = std::io::pipe().unwrap();
        let p = format!("/proc/self/fd/{}", r.as_raw_fd());
        let link = fs::symlink_metadata(&p).unwrap();
        let tail = walk(std::process::id(), None, Path::new(&p), &mut BTreeSet::new(), None, &mut false);
        assert_eq!(tail[1..], [Key::Ino(link.dev(), link.ino()), ino(&p)]);

        // Bare /proc/self/fd/N for a directory still records ancestors; readlinkat
        // on a regular-file fd conflicts with everything (its path depends on ancestors).
        let d = std::env::temp_dir().join(format!("crfuzz_proc_fd_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("sub")).unwrap();
        fs::write(d.join("sub/f"), "").unwrap();
        let dirf = File::open(d.join("sub")).unwrap();
        let filef = File::open(d.join("sub/f")).unwrap();
        let dirp = CString::new(format!("/proc/self/fd/{}", dirf.as_raw_fd())).unwrap();
        let filep = CString::new(format!("/proc/self/fd/{}", filef.as_raw_fd())).unwrap();
        let at = libc::AT_FDCWD as u64;
        let k_dir_open = observe(std::process::id(), libc::SYS_openat, &[at, dirp.as_ptr() as u64, 0, 0, 0, 0], None).keys;
        assert!(!k_dir_open.all && k_dir_open.reads.contains(&ino(d.to_str().unwrap())));
        let k_dir_rl = observe(std::process::id(), libc::SYS_readlinkat, &[at, dirp.as_ptr() as u64, 0, 0, 0, 0], None).keys;
        assert!(!k_dir_rl.all && k_dir_rl.reads.contains(&ino(d.to_str().unwrap())));
        let k_file_open = observe(std::process::id(), libc::SYS_openat, &[at, filep.as_ptr() as u64, 0, 0, 0, 0], None).keys;
        assert!(!k_file_open.all && k_file_open.reads.contains(&ino(d.join("sub/f").to_str().unwrap())));
        let k_file_rl = observe(std::process::id(), libc::SYS_readlinkat, &[at, filep.as_ptr() as u64, 0, 0, 0, 0], None).keys;
        assert!(k_file_rl.all);
        fs::remove_dir_all(&d).unwrap();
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
        let f_ino = {
            let m = fs::symlink_metadata(d.join("f")).unwrap();
            Key::Ino(m.dev(), m.ino())
        };

        let obs = observe(tid, libc::SYS_chdir, &[f.as_ptr() as u64, 0, 0, 0, 0, 0], None);
        assert_eq!(obs.path.as_deref(), Some(d.join("f").as_path()));
        assert!(obs.keys.all, "chdir orders against everything");
        assert_eq!(obs.tail, vec![name("f"), f_ino.clone()], "chdir still populates tail");
        assert!(observe(tid, libc::SYS_exit_group, &[0; 6], None).keys.all, "undecoded");
        assert!(observe(tid, libc::SYS_exit_group, &[0; 6], None).tail.is_empty());

        // Checks populate tail for both existing files and ENOENT targets, and Uses do too.
        let stat_existing = observe(tid, libc::SYS_newfstatat, &[at, f.as_ptr() as u64, 0, 0, 0, 0], None);
        assert_eq!(stat_existing.tail, vec![name("f"), f_ino.clone()]);
        let stat_missing = observe(tid, libc::SYS_newfstatat, &[at, new.as_ptr() as u64, 0, 0, 0, 0], None);
        assert_eq!(stat_missing.tail, vec![name("new")]);
        let open_existing = observe(tid, libc::SYS_openat, &[at, f.as_ptr() as u64, 0, 0, 0, 0], None);
        assert_eq!(open_existing.tail, vec![name("f"), f_ino.clone()]);
        let mkdir_missing = observe(tid, libc::SYS_mkdirat, &[at, new.as_ptr() as u64, 0o755, 0, 0, 0], None);
        assert_eq!(mkdir_missing.tail, vec![name("new")]);

        // symlinkat(target, dirfd, linkpath): writes the link's name, never resolves the target.
        let obs = observe(tid, libc::SYS_symlinkat, &[tgt.as_ptr() as u64, at, new.as_ptr() as u64, 0, 0, 0], None);
        assert_eq!(obs.path.as_deref(), Some(d.join("new").as_path()));
        assert!(!obs.keys.all && obs.keys.writes.contains(&name("new")));
        assert!(!obs.keys.reads.iter().any(|k| matches!(k, Key::Name(_, _, n) if n == "anything")));
        assert_eq!(obs.tail, vec![name("new")]);

        // linkat(olddirfd, old, newdirfd, new): reads old, writes new.
        let obs = observe(tid, libc::SYS_linkat, &[at, f.as_ptr() as u64, at, new.as_ptr() as u64, 0, 0], None);
        assert!(obs.keys.reads.contains(&name("f")) && !obs.keys.writes.contains(&name("f")));
        assert!(obs.keys.writes.contains(&name("new")));
        assert_eq!(obs.tail, vec![name("f"), f_ino.clone(), name("new")]);

        // renameat(olddirfd, old, newdirfd, new), glibc's and Go's rename: writes both; self-rename deduplicates tail.
        let obs = observe(tid, libc::SYS_renameat, &[at, f.as_ptr() as u64, at, new.as_ptr() as u64, 0, 0], None);
        assert!(!obs.keys.all && obs.keys.writes.contains(&name("f")) && obs.keys.writes.contains(&name("new")));
        assert_eq!(obs.tail, vec![name("f"), f_ino.clone(), name("new")]);
        let self_ren = observe(tid, libc::SYS_renameat, &[at, f.as_ptr() as u64, at, f.as_ptr() as u64, 0, 0], None);
        assert_eq!(self_ren.tail, vec![name("f"), f_ino]);

        // fchmodat writes its target: a walk through a chmod'd directory can change.
        let k = observe(tid, libc::SYS_fchmodat, &[at, f.as_ptr() as u64, 0o600, 0, 0, 0], None).keys;
        assert!(!k.all && k.writes.contains(&name("f")));
        // ... also when that is where the walk starts.
        let dirf = File::open(&d).unwrap();
        let (dot, m) = (cs(Path::new(".")), fs::metadata(&d).unwrap());
        let k = observe(tid, libc::SYS_fchmodat, &[dirf.as_raw_fd() as u64, dot.as_ptr() as u64, 0o700, 0, 0, 0], None).keys;
        assert!(k.writes.contains(&Key::Ino(m.dev(), m.ino())));

        // statx(fd, NULL, AT_EMPTY_PATH): the fd's object, as with "".
        let fstat = |path| observe(tid, libc::SYS_statx, &[dirf.as_raw_fd() as u64, path, libc::AT_EMPTY_PATH as u64, 0, 0, 0], None);
        assert_eq!(fstat(0), fstat(c"".as_ptr() as u64));
        assert!(!fstat(0).keys.all);

        // Held for its second path, the first keeps every key.
        let alice = Alice { uid: m.uid(), gid: m.gid(), groups: vec![], cap_eff: 0 };
        let root = fs::metadata("/").unwrap();
        for (i, old) in ["f", ""].into_iter().enumerate() {
            let old = cs(Path::new(old));
            let args = [dirf.as_raw_fd() as u64, old.as_ptr() as u64, at, new.as_ptr() as u64, 0, 0];
            let (all, held) = (observe(tid, libc::SYS_linkat, &args, None), observe(tid, libc::SYS_linkat, &args, Some(&alice)));
            assert!(held.rebindable == Some(i) && held.keys == all.keys && held.keys.reads.contains(&Key::Ino(root.dev(), root.ino())));
        }

        // openat2 RESOLVE_IN_ROOT (runc's mount destinations): "/f" from the dirfd.
        let how: [u64; 3] = [0, 0, libc::RESOLVE_IN_ROOT]; // open_how: flags, mode, resolve
        let abs = cs(Path::new("/f"));
        let args = [dirf.as_raw_fd() as u64, abs.as_ptr() as u64, &how as *const _ as u64, 24, 0, 0];
        let obs = observe(tid, libc::SYS_openat2, &args, None);
        assert_eq!(obs.path.as_deref(), Some(Path::new("/f")), "identity as issued");
        assert!(obs.in_root && obs.keys.reads.contains(&name("f")), "{:?}", obs.keys);
        // It writes a name only with O_CREAT.
        assert!(obs.keys.writes.is_empty(), "{:?}", obs.keys);
        let how = [libc::O_CREAT as u64, 0, libc::RESOLVE_IN_ROOT];
        let k = observe(tid, libc::SYS_openat2, &[args[0], args[1], &how as *const _ as u64, 24, 0, 0], None).keys;
        assert!(k.writes.contains(&name("f")));
        assert!(observe(tid, libc::SYS_openat2, &[args[0], args[1], 8, 24, 0, 0], None).keys.all, "unreadable open_how");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn reads_as_the_kernel_does() {
        // Three pages, the last one out of reach.
        let (page, prot) = (4096, libc::PROT_READ | libc::PROT_WRITE);
        let m = unsafe { libc::mmap(std::ptr::null_mut(), 3 * page, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) };
        assert_eq!(unsafe { libc::mprotect(m.add(2 * page), page, libc::PROT_NONE) }, 0);
        let mem = unsafe { std::slice::from_raw_parts_mut(m.cast::<u8>(), 2 * page) };
        mem.fill(b'a');
        mem[2 * page - 1] = 0;
        // A string from `at` to the last byte before the hole.
        let read = |at: usize| read_cstr(std::process::id(), m as u64 + at as u64).map(|p| p.as_os_str().len());
        assert_eq!(read(2 * page - 1), Some(0));
        assert_eq!(read(2 * page - 9), Some(8));
        assert_eq!(read(page), Some(4095), "PATH_MAX counts the NUL");
        assert_eq!(read(page - 1), None, "too long");
        assert_eq!(read(1), None, "too long");
        mem[page + 3] = 0;
        assert_eq!(read(page - 2), Some(5), "across a page boundary");
        mem[2 * page - 1] = b'a';
        assert_eq!(read(2 * page - 9), None, "no NUL before the hole");
        assert_eq!(read(2 * page), None);
        unsafe { libc::munmap(m, 3 * page) };
    }
}

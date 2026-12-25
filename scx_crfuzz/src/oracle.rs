//! The oracle: a canary alice cannot reach, the attacker, and the outcome
//! class. A `Violation` is alice reaching or changing the canary.

use anyhow::{ensure, Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{CString, OsString};
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::Read;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::Arc;

pub const ROOT: &str = "/var/lib/crfuzz";

/// Everything but atime and mtime.
#[derive(Debug, PartialEq)]
pub struct State {
    /// Nobody can set it: it moves even when a change is undone, or sets the
    /// value already there (chown to root), or shows nowhere else (xattrs).
    // ponytail: before Linux 6.13 it steps once per tick, so such a change within
    // a tick of `create` is missed.
    pub(crate) ctime: (i64, i64),
    dev: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u64,
    size: u64,
    rdev: u64,
    body: Body,
}

#[derive(Debug, PartialEq)]
enum Body {
    Bytes(Vec<u8>),
    Target(PathBuf),
    Other,
}

pub struct Entry {
    /// `(dev, ino)`, for reachability.
    pub id: (u64, u64),
    pub state: State,
}

/// Keyed by path relative to the canary directory; "" is the gate itself.
pub type Tree = BTreeMap<PathBuf, Entry>;

/// ROOT and its ancestors are root-owned, not group/other writable, not symlinks.
pub fn root_only() -> Result<()> {
    for a in Path::new(ROOT).ancestors() {
        let m = match fs::symlink_metadata(a) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            m => m.with_context(|| a.display().to_string())?,
        };
        ensure!(m.uid() == 0 && m.mode() & 0o022 == 0 && !m.file_type().is_symlink(), "{} is not root-only", a.display());
    }
    Ok(())
}

/// Removed on drop unless `keep()` (the evidence of a Violation).
pub struct Canary {
    pub dir: PathBuf,
    pub token: String,
    pub before: Arc<Tree>,
    keep: bool,
}

impl Canary {
    /// A fresh canary whose top directory (the gate) is `root:root 0700`.
    pub fn create(run: u32) -> Result<Self> {
        ensure!(unsafe { libc::geteuid() } == 0, "the canary must be root's");
        match DirBuilder::new().mode(0o755).create(ROOT) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e).context(ROOT),
            _ => {}
        }
        root_only()?;
        let mut raw = [0u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut raw)?;
        let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let dir = Path::new(ROOT).join(format!("canary-{}-{run}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&dir).with_context(|| dir.display().to_string())?;
        let mut c = Canary { dir, token, before: Arc::default(), keep: false };
        let (dir, token) = (&c.dir, &c.token);

        let at = |p: &str| dir.join(p);
        let chmod = |p: &str, mode: u32| fs::set_permissions(at(p), Permissions::from_mode(mode));
        let file = |p: &str, mode: u32| -> Result<()> {
            fs::write(at(p), format!("{token} {p}\n"))?;
            Ok(chmod(p, mode)?)
        };
        let mkdir = |p: &str, mode: u32| -> Result<()> {
            fs::create_dir(at(p))?;
            Ok(chmod(p, mode)?)
        };
        let node = |p: &str, mode: u32, dev: libc::dev_t| -> Result<()> {
            let c = CString::new(at(p).as_os_str().as_bytes())?;
            ensure!(unsafe { libc::mknod(c.as_ptr(), mode, dev) } == 0, "mknod {p}: {}", std::io::Error::last_os_error());
            Ok(chmod(p, mode & 0o7777)?)
        };
        file("file", 0o644)?;
        file("exec", 0o755)?;
        file("suid", 0o4755)?;
        fs::hard_link(at("file"), at("hard"))?;
        symlink("file", at("link"))?;
        symlink(at("file"), at("abslink"))?;
        symlink(at("missing"), at("dangling"))?;
        mkdir("dir", 0o755)?;
        file("dir/file", 0o644)?;
        mkdir("dir/sub", 0o755)?;
        file("dir/sub/file", 0o644)?;
        mkdir("empty", 0o755)?;
        mkdir("sticky", 0o1777)?;
        node("fifo", libc::S_IFIFO | 0o644, 0)?;
        node("null", libc::S_IFCHR | 0o666, libc::makedev(1, 3))?;
        drop(UnixListener::bind(at("sock"))?);
        chmod("sock", 0o755)?;

        c.before = Arc::new(c.snapshot()?);
        Ok(c)
    }

    pub fn snapshot(&self) -> Result<Tree> {
        let mut tree = Tree::new();
        walk(&self.dir, Path::new(""), &self.before, &mut tree)?;
        Ok(tree)
    }

    /// `(dev, ino)` → entry; hard links report the first name.
    pub fn ids(&self) -> HashMap<(u64, u64), PathBuf> {
        let mut ids = HashMap::new();
        for (k, e) in self.before.iter() {
            ids.entry(e.id).or_insert_with(|| k.clone());
        }
        ids
    }

    /// The write half, once the SUT is gone. An error is ours (no descriptor left), not a change.
    pub fn changed(&self) -> Result<Vec<Finding>> {
        let now = self.snapshot().context("invalid: reading the canary")?;
        let keys: BTreeSet<&PathBuf> = self.before.keys().chain(now.keys()).collect();
        Ok(keys
            .into_iter()
            .filter(|k| self.before.get(*k).map(|e| (e.id, &e.state)) != now.get(*k).map(|e| (e.id, &e.state)))
            .map(|k| Finding::Changed { entry: k.clone() })
            .collect())
    }

    pub fn keep(&mut self) {
        self.keep = true;
    }

    /// The same canary for another reader; the original alone removes it.
    pub fn share(&self) -> Self {
        Canary { dir: self.dir.clone(), token: self.token.clone(), before: self.before.clone(), keep: true }
    }
}

impl Drop for Canary {
    fn drop(&mut self) {
        // A changed canary may hold a mount remove_dir_all would empty: leave it.
        if !self.keep {
            if !self.before.is_empty() && !self.changed().is_ok_and(|c| c.is_empty()) {
                eprintln!("left {}: changed", self.dir.display());
            } else if let Err(e) = fs::remove_dir_all(&self.dir) {
                eprintln!("left {}: {e}", self.dir.display());
            }
        }
    }
}

fn walk(base: &Path, rel: &Path, before: &Tree, tree: &mut Tree) -> Result<()> {
    let p = base.join(rel);
    let m = match fs::symlink_metadata(&p) {
        // Removed, or covered by a mount that doesn't answer: missing, so changed.
        Err(_) if !before.is_empty() => return Ok(()),
        m => m?,
    };
    let (t, id) = (m.file_type(), (m.dev(), m.ino()));
    // Anything else here now (a mount, a new entry) is a change already: not
    // read, which may block or fail, nor entered.
    let ours = before.get(rel).map_or(before.is_empty(), |e| e.id == id);
    let body = if ours && t.is_file() {
        let mut buf = Vec::new();
        let f = File::options().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&p)?;
        // ponytail: 1 MiB cap; `size` catches growth past it.
        f.take(1 << 20).read_to_end(&mut buf)?;
        Body::Bytes(buf)
    } else if t.is_symlink() {
        Body::Target(fs::read_link(&p)?)
    } else {
        Body::Other
    };
    let state = State { ctime: (m.ctime(), m.ctime_nsec()), dev: m.dev(), mode: m.mode(), uid: m.uid(), gid: m.gid(), nlink: m.nlink(), size: m.size(), rdev: m.rdev(), body };
    tree.insert(rel.into(), Entry { id, state });
    if ours && t.is_dir() {
        for e in fs::read_dir(&p)? {
            walk(base, &rel.join(e?.file_name()), before, tree)?;
        }
    }
    Ok(())
}

/// The attacker, in host ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alice {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub cap_eff: u64,
}

impl Alice {
    /// `--attacker uid:gid`: no supplementary groups, no capabilities.
    pub fn parse(s: &str) -> Result<Self> {
        let (u, g) = s.split_once(':').context("--attacker uid:gid")?;
        let (uid, gid): (u32, u32) = (u.parse()?, g.parse()?);
        // setres*id reads u32::MAX as "unchanged".
        ensure!(uid != u32::MAX && gid != u32::MAX, "--attacker: {} is not an id", u32::MAX);
        Ok(Alice { uid, gid, groups: vec![], cap_eff: 0 })
    }
}

pub fn euid(tid: u32) -> Result<u32> {
    let s = fs::read_to_string(format!("/proc/{tid}/status"))?;
    let uid = s.lines().find_map(|l| l.strip_prefix("Uid:")).context("no Uid:")?;
    Ok(uid.split_whitespace().nth(1).context("short Uid:")?.parse()?)
}

impl std::fmt::Display for Alice {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "alice: uid={} gid={} groups={:?} capeff={:016x}", self.uid, self.gid, self.groups, self.cap_eff)
    }
}

pub use crate::schedule::{Class, Finding};

/// A mountinfo line: the filesystem, what of it is mounted, and where.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Mount {
    dev: Vec<u8>,
    root: PathBuf,
    at: PathBuf,
}

/// Fields 3 to 5 of a mountinfo, unescaped.
pub fn mounts(mountinfo: &[u8]) -> Vec<Mount> {
    let unescape = |b: &[u8]| {
        let (mut out, mut i) = (Vec::new(), 0);
        while i < b.len() {
            match (b[i], b.get(i + 1..i + 4).and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok())) {
                (b'\\', Some(c)) => (out.push(c), i += 4),
                (c, _) => (out.push(c), i += 1),
            };
        }
        PathBuf::from(OsString::from_vec(out))
    };
    let mount = |l: &[u8]| {
        let mut f = l.split(|&c| c == b' ').skip(2);
        Some(Mount { dev: f.next()?.to_vec(), root: unescape(f.next()?), at: unescape(f.next()?) })
    };
    mountinfo.split(|&c| c == b'\n').filter_map(mount).collect()
}

/// Every mount point of `places` (each a namespace), and where else a bind
/// mount shows a path of `footprint`: alice may reach it there only.
pub fn elsewhere(footprint: &BTreeSet<PathBuf>, places: &[Vec<Mount>]) -> BTreeSet<PathBuf> {
    fn below<'a>(set: &'a BTreeSet<PathBuf>, dir: &'a Path) -> impl Iterator<Item = (&'a PathBuf, &'a Path)> {
        set.range(dir.to_path_buf()..).map_while(move |p| Some((p, p.strip_prefix(dir).ok()?)))
    }
    // Most namespaces of a target show the same mounts.
    let places: BTreeSet<_> = places.iter().collect();
    // Of each filesystem: what is mounted where, and what of it the footprint names.
    let mut all: BTreeMap<&[u8], (BTreeSet<_>, BTreeSet<PathBuf>)> = BTreeMap::new();
    for m in places.iter().copied().flatten() {
        all.entry(&m.dev).or_default().0.insert((&*m.root, &*m.at));
    }
    for ms in places {
        // The last mount of a mount point.
        let at: HashMap<&Path, &Mount> = ms.iter().map(|m| (&*m.at, m)).collect();
        for on in at.values() {
            let (mounts, files) = all.get_mut(&*on.dev).expect("inserted above");
            // Mounted once, it shows nothing elsewhere.
            if mounts.len() > 1 {
                let deepest = |p: &Path| p.ancestors().find(|a| at.contains_key(a)) == Some(&on.at);
                files.extend(below(footprint, &on.at).filter(|(p, _)| deepest(p)).map(|(_, rest)| on.root.join(rest)));
            }
        }
    }
    let mut out = BTreeSet::new();
    for (mounts, files) in all.values() {
        for (root, at) in mounts {
            out.insert(at.to_path_buf());
            out.extend(below(files, root).map(|(_, rest)| at.join(rest)));
        }
    }
    out
}

/// First match wins. `sut` None: the deadline.
pub fn outcome(findings: &[Finding], sut: Option<ExitStatus>, baseline: Option<ExitStatus>) -> Class {
    let ok = |s: Option<ExitStatus>| s.is_some_and(|s| s.success());
    if !findings.is_empty() {
        Class::Violation
    } else if !ok(baseline) {
        Class::RuntimeError
    } else if ok(sut) {
        Class::Clean
    } else if sut.is_some_and(|s| s.code().is_some()) {
        Class::RuntimeRefused
    } else {
        Class::RuntimeError
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn outcome_order() {
        let (ok, fail, killed) = (Some(ExitStatus::from_raw(0)), Some(ExitStatus::from_raw(1 << 8)), Some(ExitStatus::from_raw(9)));
        let f = [Finding::Changed { entry: "file".into() }];
        assert_eq!(outcome(&f, fail, ok), Class::Violation);
        assert_eq!(outcome(&[], fail, ok), Class::RuntimeRefused);
        assert_eq!(outcome(&[], ok, fail), Class::RuntimeError);
        assert_eq!(outcome(&[], killed, ok), Class::RuntimeError);
        assert_eq!(outcome(&[], None, ok), Class::RuntimeError);
        assert_eq!(outcome(&[], ok, ok), Class::Clean);
    }

    #[test]
    fn attacker_minus_one_refused() {
        assert!(Alice::parse("65534:4294967295").is_err());
        assert!(Alice::parse("4294967295:65534").is_err());
        assert_eq!(Alice::parse("65534:65534").unwrap().gid, 65534);
    }

    #[test]
    fn bind_mounts_followed() {
        let mi = b"22 1 0:21 / / rw - ext4 /dev/vda rw\n36 22 0:21 /p/d /a\\040b rw,noatime master:1 - ext4 /dev/vda rw\n37 22 0:9 / /t rw - tmpfs t rw\n";
        let paths = |p: &[&str]| p.iter().map(PathBuf::from).collect::<BTreeSet<_>>();
        assert_eq!(elsewhere(&paths(&["/p/d/x", "/t/y", "/q"]), &[mounts(mi)]), paths(&["/", "/a b", "/a b/x", "/p/d/x", "/q", "/t"]));
    }
}

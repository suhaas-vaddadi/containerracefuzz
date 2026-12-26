//! The built-in target: containerd -> shim -> runc starting a busybox
//! container from a rootfs alice owns. Sets up D, then runs `D/campaign`.

use crate::campaign::Campaign;
use crate::cli::{self, Check};
use anyhow::{anyhow, ensure, Context, Result};
use scx_crfuzz::oracle::Alice;
use scx_crfuzz::schedule::Config;
use std::ffi::OsString;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Static: it runs inside the container's rootfs.
const MUTATOR: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mutator_all"));
/// Static: container-boundary oracle (leaked host fd/cwd and writable unmasked /proc).
const ORACLE_BOUNDARY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/oracle_boundary"));
const SUT: &str = include_str!("../../targets/containerd/sut.sh");
const LAYOUT: &str = include_str!("../../targets/containerd/layout.sh");

pub struct Opts {
    pub dir: String,
    pub image: String,
    pub attacker: String,
    pub oracle: Option<PathBuf>,
    pub seeds: Option<u64>,
    pub time: Option<Duration>,
    pub jobs: usize,
    pub resume: bool,
    pub verbose: bool,
}

/// Whether an ELF64 LE image has a PT_INTERP. None: not ELF64 LE.
fn dynamic(elf: &[u8]) -> Option<bool> {
    let u = |o: usize, n: usize| Some(elf.get(o..o.checked_add(n)?)?.iter().rev().fold(0u64, |a, &b| a << 8 | b as u64));
    if elf.get(..6)? != b"\x7fELF\x02\x01" {
        return None;
    }
    let (off, size) = (u(0x20, 8)?, u(0x36, 2)?);
    for i in 0..u(0x38, 2)? {
        if u(usize::try_from(off.checked_add(i * size)?).ok()?, 4)? == 3 {
            return Some(true);
        }
    }
    Some(false)
}

fn on_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(name)).find(|p| p.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
}

fn checks(busybox: &Path) -> Vec<Check> {
    let missing = || "not on PATH; install it, or keep PATH through sudo (sudo env PATH=$PATH ...)".to_string();
    let mut checks: Vec<Check> = ["containerd", "ctr", "runc"].into_iter().map(|p| (p, on_path(p).map(drop).ok_or_else(missing))).collect();
    let image = match std::fs::read(busybox) {
        Err(e) => Err(format!("{}: {e}; pass --image a static busybox", busybox.display())),
        Ok(elf) => match dynamic(&elf) {
            Some(false) => Ok(()),
            Some(true) => Err(format!("{} is dynamically linked, but the container holds no libc; pass --image a static busybox", busybox.display())),
            None => Err(format!("{} is not an ELF64 executable; pass --image a static busybox", busybox.display())),
        },
    };
    checks.push(("busybox image", image));
    checks
}

/// Recreate D (see the README), then run the campaign `D/campaign` from it.
pub fn run(o: Opts) -> Result<i32> {
    let alice = Alice::parse(&o.attacker)?;
    // alice has to get into D.
    unsafe { libc::umask(0o022) };
    let mut extra = checks(Path::new(&o.image));
    extra.extend(cli::programs(&Config { oracle: o.oracle.clone(), ..Config::default() }, &alice));
    cli::preflight_ok(extra)?;
    // Root runs scripts from D: D and its ancestors must be root-only (sticky allowed).
    let d = std::path::absolute(&o.dir)?;
    let (parent, name) = d.parent().zip(d.file_name()).with_context(|| format!("--dir {}: not a scratch directory", d.display()))?;
    let parent = std::fs::canonicalize(parent).with_context(|| format!("--dir {}: its parent", d.display()))?;
    for a in parent.ancestors() {
        let m = std::fs::symlink_metadata(a).with_context(|| a.display().to_string())?;
        ensure!(m.uid() == 0 && (m.mode() & 0o022 == 0 || m.mode() & 0o1000 != 0), "--dir {}: {} is not root-only; pass another", d.display(), a.display());
    }
    let d = parent.join(name);
    // containerd takes a socket path of 104 bytes, here D/run/sock.ttrpc. ctr reads `,` and `"` as CSV and its socket as a URL, env `=`.
    ensure!(
        d.to_str().is_some_and(|d| d.len() <= 89 && !d.contains(|c: char| c.is_control() || ",\"=%?#".contains(c))),
        "--dir {d:?}: containerd or ctr would fail there: at most 89 bytes, no control character and none of , \" = % ? #; pass another"
    );
    match std::fs::DirBuilder::new().mode(0o755).create(&d) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e).context(d.display().to_string()),
        _ => {}
    }
    let m = std::fs::symlink_metadata(&d)?;
    ensure!(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0, "--dir {}: not root-only; pass another", d.display());
    // Only a former D (marked) is ever wiped.
    let marker = d.join(".crfuzz-containerd");
    let mut rd = std::fs::read_dir(&d)?.peekable();
    ensure!(rd.peek().is_none() || marker.exists(), "--dir {}: not empty and not a containerd scenario (no {}); pass another", d.display(), marker.display());
    let old = d.join("campaign");
    ensure!(o.resume || std::fs::read_dir(&old).map_or(true, |mut e| e.next().is_none()), "--dir {}: holds a campaign; rerun with --resume, or remove {}", d.display(), old.display());
    // As `campaign::run` locks it: what is replaced below is in use while a campaign runs.
    if let Ok(config) = std::fs::File::open(old.join("config")) {
        config.try_lock().with_context(|| format!("does a campaign still run in {}?", old.display()))?;
    }
    // The attacker must get in, also to one of `mktemp -d`.
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755))?;
    std::fs::write(&marker, "")?;
    for e in rd {
        let e = e?;
        if e.path() == marker || o.resume && (e.file_name() == "campaign" || e.file_name() == "logs") {
            continue;
        }
        if e.file_type()?.is_dir() { std::fs::remove_dir_all(e.path()) } else { std::fs::remove_file(e.path()) }.with_context(|| e.path().display().to_string())?;
    }
    let (rootfs, vol, mutator, oracle_boundary, state) = (d.join("rootfs"), d.join("vol"), d.join("mut/mutator_all"), d.join("mut/oracle_boundary"), d.join("run"));
    let shared = [PathBuf::from("/run/containerd/s"), PathBuf::from("/run/nri")];
    for p in [rootfs.join("bin"), rootfs.join("proc"), rootfs.join("dev"), rootfs.join("tmp"), vol.join("sub"), d.join("mut"), d.join("logs"), state.clone()].iter().chain(&shared) {
        std::fs::create_dir_all(p).with_context(|| p.display().to_string())?;
    }
    // The log is alice's; logs/ stays root's so she can't redirect the SUT's log.
    let log = d.join("logs/mutator.log");
    std::fs::File::options().create(true).append(true).open(&log)?;
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o666))?;
    std::fs::copy(&o.image, rootfs.join("bin/busybox")).with_context(|| o.image.clone())?;
    // Mirrored inside the rootfs: the held task's view after pivot_root.
    let mirror = rootfs.join(mutator.strip_prefix("/")?);
    std::fs::create_dir_all(mirror.parent().context("mutator dir")?)?;
    for (p, body) in [(&mutator, MUTATOR), (&mirror, MUTATOR), (&oracle_boundary, ORACLE_BOUNDARY), (&d.join("sut.sh"), SUT.as_bytes()), (&d.join("layout.sh"), LAYOUT.as_bytes())] {
        std::fs::write(p, body).with_context(|| p.display().to_string())?;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755))?;
    }
    let sh = |c: &mut Command| -> Result<()> {
        let st = c.status().with_context(|| format!("{c:?}"))?;
        ensure!(st.success(), "{c:?}: {st}");
        Ok(())
    };
    sh(Command::new("chown").arg("-R").arg(format!("{}:{}", alice.uid, alice.gid)).arg("--").arg(&rootfs).arg(&vol))?;
    sh(Command::new("cp").arg("-a").arg("--").arg(&rootfs).arg(d.join("rootfs.orig")))?;
    sh(Command::new("cp").arg("-a").arg("--").arg(&vol).arg(d.join("vol.orig")))?;
    // Still single-threaded: set_var is sound.
    std::env::set_var("CRFUZZ_DIR", &d);
    std::env::set_var("CRFUZZ_ROOTFS", &rootfs);
    std::env::set_var("CRFUZZ_VOL", &vol);
    std::env::set_var("CRFUZZ_LOG", &log);
    std::env::set_var("CRFUZZ_CONTAINERD", on_path("containerd").context("containerd")?);
    std::env::set_var("CRFUZZ_CTR", on_path("ctr").context("ctr")?);
    std::env::set_current_dir(&d)?;
    let env = cli::env(o.resume.then_some(&d.join("campaign")))?;
    let utf8 = |s: OsString| s.into_string().map_err(|s| anyhow!("{s:?}: not UTF-8"));
    // Nothing else of the caller's environment, or a replay from another shell
    // differs: runc makes a file in XDG_RUNTIME_DIR, sh stats OLDPWD.
    let mut cmd = vec!["/usr/bin/env".into(), "-i".into()];
    for (k, v) in env.clone().into_iter().chain([("PATH".into(), std::env::var_os("PATH").unwrap_or_default())]) {
        cmd.push(format!("{}={}", utf8(k)?, utf8(v)?));
    }
    cmd.push(utf8(d.join("sut.sh").into())?);
    println!("scenario: containerd -> shim -> runc start, exec and teardown; busybox rootfs and volume (/vol, tmpfs on /vol/sub) owned by {}", o.attacker);
    println!("campaign: {}", d.join("campaign").display());
    let cfg = Config {
        attacker: o.attacker,
        mutator: Some(mutator),
        layout: Some(d.join("layout.sh")),
        oracle: o.oracle.or(Some(oracle_boundary)),
        timeout: cli::TIMEOUT,
        private: [rootfs, vol, state].into_iter().chain(shared).collect(),
        scope: vec![],
        env,
        cmd,
    };
    cli::campaign(Campaign { dir: d.join("campaign"), cfg, first: 0, seeds: o.seeds, time: o.time, jobs: o.jobs, resume: o.resume, verbose: o.verbose })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_interp() {
        let elf = |t: u8| {
            let mut b = vec![0; 120];
            b[..6].copy_from_slice(b"\x7fELF\x02\x01");
            (b[0x20], b[0x36], b[0x38], b[64]) = (64, 56, 1, t);
            b
        };
        assert_eq!([dynamic(&elf(3)), dynamic(&elf(1)), dynamic(&elf(3)[..66]), dynamic(b"#!/bin/sh")], [Some(true), Some(false), None, None]);
    }
}

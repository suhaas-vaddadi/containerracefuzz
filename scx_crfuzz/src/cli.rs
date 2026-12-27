//! The command line and the preflight.

use crate::campaign::{self, Campaign};
use crate::run;
use crate::targets::containerd;
use anyhow::{ensure, Context, Result};
use scx_crfuzz::backend::DATE;
use scx_crfuzz::oracle::{self, Alice};
use scx_crfuzz::schedule::Config;
use scx_crfuzz::{engine, gate};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io::Write;
use std::os::unix::{ffi::OsStrExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage: scx_crfuzz run DIR --attacker UID:GID [--seeds N] [--time DURATION] [--first-seed S] [--resume]
                      [--jobs N] [--private DIR]... [--mutator PROG] [--layout PROG] [--oracle PROG] [--scope DIR]... [--timeout SECS] [-v] -- CMD [ARGS...]
       scx_crfuzz replay FILE [-v]
       scx_crfuzz containerd [--dir D] [--image BUSYBOX] [--attacker UID:GID] [--oracle PROG] [--seeds N] [--time DURATION] [--jobs N] [--resume] [-v]
       scx_crfuzz gated     hold the gate scheduler until SIGINT/SIGTERM
       scx_crfuzz status    sched_ext state and pins
       scx_crfuzz reset     ungate every run
       scx_crfuzz check     can this machine run it? Loads the gate scheduler for a moment
       scx_crfuzz --help | --version
exit status: 0 no finding, 1 an error or no verdict, 2 wrong arguments, 3 a confirmed finding,
             4 only unconfirmed ones (replay: not reproduced), 130 interrupted";

/// `--timeout`'s default, and the containerd target's.
pub const TIMEOUT: u64 = 30;

/// A bad or missing argument: exit 2, after the usage.
#[derive(Debug)]
struct Usage(String);

impl std::fmt::Display for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}\n{USAGE}", self.0)
    }
}

impl std::error::Error for Usage {}

fn usage(why: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Usage(why.into()))
}

enum Cmd {
    Help,
    Version,
    Gated,
    Status,
    Reset,
    Check,
    Replay { file: String, verbose: bool },
    Run(Campaign),
    Containerd(containerd::Opts),
}

/// `90`, `90s`, `30m`, `2h`: digits, then at most one unit.
fn duration(s: &str) -> Option<Duration> {
    let (n, mul) = [("s", 1), ("m", 60), ("h", 3600)].into_iter().find_map(|(u, m)| Some((s.strip_suffix(u)?, m))).unwrap_or((s, 1));
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse::<u64>().ok()?.checked_mul(mul).map(Duration::from_secs)
}

type Args = std::vec::IntoIter<String>;

fn val(args: &mut Args, flag: &str) -> Result<String> {
    args.next().ok_or_else(|| usage(format!("{flag} needs a value")))
}

fn num(args: &mut Args, flag: &str) -> Result<u64> {
    val(args, flag)?.parse().map_err(|_| usage(format!("{flag}: not a number")))
}

fn nonzero(args: &mut Args, flag: &str) -> Result<u64> {
    Some(num(args, flag)?).filter(|&v| v > 0).ok_or_else(|| usage(format!("{flag}: must be at least 1")))
}

fn time(args: &mut Args) -> Result<Duration> {
    let v = val(args, "--time")?;
    let ok = |d: &Duration| !d.is_zero() && Instant::now().checked_add(*d).is_some();
    duration(&v).filter(ok).ok_or_else(|| usage(format!("--time {v}: not N, Ns, Nm or Nh, or out of range")))
}

/// `UID:GID`, never inferred.
fn attacker(args: &mut Args) -> Result<String> {
    let a = val(args, "--attacker")?;
    Alice::parse(&a).map_err(|_| usage(format!("--attacker {a}: not UID:GID, two numbers below {}", u32::MAX)))?;
    Ok(a)
}

/// An existing path, made absolute.
fn path(args: &mut Args, flag: &'static str) -> Result<PathBuf> {
    let v = val(args, flag)?;
    std::fs::canonicalize(&v).with_context(|| format!("{flag} {v}"))
}

/// Where the campaign runs, and its SUTs start.
pub const CWD: &str = "CRFUZZ_CWD";

/// The `CRFUZZ_*` environment, with `CWD` and `DATE` set. A campaign in `old` keeps its date.
pub fn env(old: Option<&Path>) -> Result<BTreeMap<OsString, OsString>> {
    // Still single-threaded: set_var is sound.
    std::env::set_var(CWD, std::env::current_dir().context("the working directory")?);
    if std::env::var_os(DATE).is_none() {
        let date = match old {
            // What is wrong with it, `campaign::run` says.
            Some(dir) => std::fs::read_to_string(dir.join("config")).ok().and_then(|c| c.parse::<Config>().ok()?.env.remove(OsStr::new(DATE))),
            None => Some(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs().to_string().into()),
        };
        date.into_iter().for_each(|d| std::env::set_var(DATE, d));
    }
    if let Some(d) = std::env::var_os(DATE) {
        ensure!(d.to_str().is_some_and(|d| d.parse::<u64>().is_ok()), "{DATE}={}: not Unix seconds", d.display());
    }
    Ok(std::env::vars_os().filter(|(k, _)| k.as_bytes().starts_with(b"CRFUZZ_")).collect())
}

fn parse(all: Vec<OsString>) -> Result<Cmd> {
    let all = all.into_iter().map(|a| a.into_string().map_err(|a| usage(format!("{a:?}: not UTF-8")))).collect::<Result<Vec<_>>>()?;
    if all.iter().take_while(|a| *a != "--").any(|a| a == "-h" || a == "--help") {
        return Ok(Cmd::Help);
    }
    let mut args = all.into_iter();
    let cmd = args.next().ok_or_else(|| usage("a command is required"))?;
    Ok(match cmd.as_str() {
        "-V" | "--version" => Cmd::Version,
        "gated" | "status" | "reset" | "check" => {
            if let Some(a) = args.next() {
                return Err(usage(format!("unknown argument {a}")));
            }
            match cmd.as_str() {
                "gated" => Cmd::Gated,
                "status" => Cmd::Status,
                "reset" => Cmd::Reset,
                _ => Cmd::Check,
            }
        }
        "replay" => {
            let (mut file, mut verbose) = (None, false);
            for a in args {
                match a.as_str() {
                    "-v" => verbose = true,
                    _ if file.is_none() && !a.starts_with('-') => file = Some(a),
                    _ => return Err(usage(format!("unknown argument {a}"))),
                }
            }
            Cmd::Replay { file: file.ok_or_else(|| usage("replay needs a FILE"))?, verbose }
        }
        "run" => {
            let dir = args.next().filter(|d| !d.starts_with('-')).ok_or_else(|| usage("run needs a DIR"))?;
            let mut c = Campaign { dir: dir.into(), cfg: Config { timeout: TIMEOUT, ..Config::default() }, first: 0, seeds: None, time: None, jobs: 1, resume: false, verbose: false };
            loop {
                match args.next().as_deref() {
                    Some("--attacker") => c.cfg.attacker = attacker(&mut args)?,
                    Some("--seeds") => c.seeds = Some(nonzero(&mut args, "--seeds")?),
                    Some("--time") => c.time = Some(time(&mut args)?),
                    Some("--first-seed") => c.first = num(&mut args, "--first-seed")?,
                    Some("--resume") => c.resume = true,
                    Some("--jobs") => c.jobs = nonzero(&mut args, "--jobs")? as usize,
                    Some("--private") => c.cfg.private.push(path(&mut args, "--private")?),
                    Some("--mutator") => c.cfg.mutator = Some(path(&mut args, "--mutator")?),
                    Some("--layout") => c.cfg.layout = Some(path(&mut args, "--layout")?),
                    Some("--oracle") => c.cfg.oracle = Some(path(&mut args, "--oracle")?),
                    Some("--scope") => c.cfg.scope.push(path(&mut args, "--scope")?),
                    Some("--timeout") => c.cfg.timeout = Some(num(&mut args, "--timeout")?).filter(|t| (1..=30).contains(t)).ok_or_else(|| usage("--timeout: 1 to 30 seconds"))?,
                    Some("-v") => c.verbose = true,
                    Some("--") => break,
                    Some(a) => return Err(usage(format!("unknown argument {a}"))),
                    None => return Err(usage("run needs -- CMD")),
                }
            }
            c.cfg.cmd = args.collect();
            if c.cfg.attacker.is_empty() {
                return Err(usage("--attacker is required"));
            }
            if c.cfg.cmd.is_empty() {
                return Err(usage("run needs a CMD after --"));
            }
            if c.seeds.is_some_and(|n| c.first.checked_add(n).is_none()) {
                return Err(usage("--first-seed + --seeds overflows"));
            }
            if c.jobs > 1 && c.cfg.private.is_empty() {
                return Err(usage("--jobs N > 1 needs --private DIR: the workers share one filesystem, so their layouts, SUTs and mutators would meet in what the runs write"));
            }
            c.cfg.env = env(c.resume.then_some(&c.dir))?;
            Cmd::Run(c)
        }
        "containerd" => {
            let mut o = containerd::Opts { dir: "/tmp/crfuzz-containerd".into(), image: "/usr/bin/busybox".into(), attacker: "65534:65534".into(), oracle: None, seeds: None, time: None, jobs: 1, resume: false, verbose: false };
            while let Some(a) = args.next() {
                match a.as_str() {
                    "--dir" => o.dir = val(&mut args, "--dir")?,
                    "--image" => o.image = val(&mut args, "--image")?,
                    "--attacker" => o.attacker = attacker(&mut args)?,
                    "--oracle" => o.oracle = Some(path(&mut args, "--oracle")?),
                    "--seeds" => o.seeds = Some(nonzero(&mut args, "--seeds")?),
                    "--jobs" => o.jobs = nonzero(&mut args, "--jobs")? as usize,
                    "--time" => o.time = Some(time(&mut args)?),
                    "--resume" => o.resume = true,
                    "-v" => o.verbose = true,
                    _ => return Err(usage(format!("unknown argument {a}"))),
                }
            }
            Cmd::Containerd(o)
        }
        a => return Err(usage(format!("unknown command {a}"))),
    })
}

/// A check's name and, on failure, how to fix it.
pub type Check = (&'static str, Result<(), String>);

/// Linux 6.12.11: before it a gated task may run on. RHEL and Oracle call all their kernels 6.12.0, and have the fix from build 76.
fn keeps_slice(release: &str) -> bool {
    let mut v = release.split(|c: char| !c.is_ascii_digit()).map(|n| n.parse::<u32>().unwrap_or(0));
    let mut n = || v.next().unwrap_or(0);
    let kernel = (n(), n(), n());
    kernel >= (6, 12, 11) || kernel == (6, 12, 0) && release.contains(".el") && n() >= 76
}

pub fn preflight() -> Vec<Check> {
    let euid = unsafe { libc::geteuid() };
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut u) };
    let release = unsafe { CStr::from_ptr(u.release.as_ptr()) }.to_string_lossy().into_owned();
    let bpffs = || -> Result<(), String> {
        let (p, c) = ("/sys/fs/bpf", CString::new("/sys/fs/bpf").unwrap());
        let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c.as_ptr(), &mut sf) } != 0 {
            return Err(format!("{p}: {}; mount bpf there", std::io::Error::last_os_error()));
        }
        if sf.f_type as u32 != libc::BPF_FS_MAGIC as u32 {
            return Err(format!("{p} is not bpf; mount it: mount -t bpf none {p}"));
        }
        Ok(())
    };
    vec![
        ("root", if euid == 0 { Ok(()) } else { Err(format!("euid {euid}; run as root (sudo)")) }),
        ("pid namespace", gate::host_pids().map_err(|e| format!("{e:#}"))),
        ("kernel >= 6.12.11", if keeps_slice(&release) { Ok(()) } else { Err(format!("{release}; boot 6.12.11 or later (RHEL: 10.1 or later)")) }),
        ("sched_ext", scheduler(euid)),
        ("bpffs", bpffs()),
        ("/var/lib/crfuzz", oracle::root_only().map_err(|e| format!("{e:#}; chown root and chmod go-w it"))),
    ]
}

/// None runs, or crfuzz's. One that is just starting or stopping gets a second.
fn scheduler(euid: u32) -> Result<(), String> {
    let end = Instant::now() + Duration::from_secs(1);
    loop {
        match gate::sched_ext_state() {
            Err(e) => return Err(format!("{e:#}; needs a kernel built with CONFIG_SCHED_CLASS_EXT")),
            Ok(s) if s == "disabled" || gate::running().unwrap_or(false) => return Ok(()),
            Ok(_) if Instant::now() < end => std::thread::sleep(Duration::from_millis(10)),
            Ok(s) if euid != 0 => return Err(format!("{s}; only root can tell if it is crfuzz's gate ({})", gate::PIN_DIR)),
            Ok(s) => return Err(format!("{s} with {:?}; needs it disabled, or crfuzz's gate with its pins in {}: stop any other scheduler", gate::ops(), gate::PIN_DIR)),
        }
    }
}

/// The mutator as alice, the layout and oracle as root: if one can't be executed, no run would ever be valid.
pub fn programs(cfg: &Config, alice: &Alice) -> Vec<Check> {
    let check = |name, p: &Option<PathBuf>, uid, gid| {
        let p = p.as_ref()?;
        // Fails to start without root, which the preflight reports.
        let ok = p.is_file() && Command::new("test").arg("-x").arg(p).uid(uid).gid(gid).status().map_or(true, |s| s.success());
        Some((name, if ok { Ok(()) } else { Err(format!("{}: uid {uid} can't execute it: missing, its mode or a directory's, or a noexec mount", p.display())) }))
    };
    [check("mutator", &cfg.mutator, alice.uid, alice.gid), check("layout", &cfg.layout, 0, 0), check("oracle", &cfg.oracle, 0, 0)].into_iter().flatten().collect()
}

/// The preflight plus `more`; fails if any check does.
pub fn preflight_ok(more: Vec<Check>) -> Result<()> {
    let failed: Vec<String> = preflight().into_iter().chain(more).filter_map(|(name, r)| Some(format!("{name}: FAIL: {}", r.err()?))).collect();
    ensure!(failed.is_empty(), "preflight:\n{}", failed.join("\n"));
    Ok(())
}

/// A campaign, and what its exit status 0 is worth.
pub fn campaign(c: Campaign) -> Result<i32> {
    let code = campaign::run(c)?;
    if code == 0 {
        println!("no finding is no proof: each seed tries one order of the calls and one mutation per window; more seeds try others");
    }
    Ok(code)
}

fn command(all: Vec<OsString>) -> Result<i32> {
    let cmd = parse(all)?;
    if matches!(cmd, Cmd::Help | Cmd::Version | Cmd::Status | Cmd::Check) {
        // `| head` and `| grep -q` close the pipe early. The others have to clean up.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    match cmd {
        Cmd::Help => println!("{USAGE}"),
        Cmd::Version => println!("scx_crfuzz {}", env!("CARGO_PKG_VERSION")),
        Cmd::Gated => {
            engine::stop_on_signals();
            gate::serve(&engine::stopped, |seq| println!("scx_crfuzz gated: attached, enable_seq={seq}"))?;
        }
        Cmd::Status => gate::status()?,
        Cmd::Reset => {
            ensure!(unsafe { libc::geteuid() } == 0, "run as root (sudo)");
            ensure!(gate::running()?, "no gate scheduler of crfuzz is running, so there is nothing to ungate");
            gate::reset_all()?;
        }
        Cmd::Check => {
            let mut checks = preflight();
            if checks.iter().all(|(_, r)| r.is_ok()) {
                // Only the kernel knows if it takes the BPF programs (lockdown, kprobes, capabilities).
                checks.push(("gate scheduler", gate::Scheduler::start().map(drop).map_err(|e| format!("{e:#}"))));
            }
            for (name, r) in &checks {
                println!("{name}: {}", r.as_ref().map_or_else(|e| format!("FAIL: {e}"), |()| "ok".into()));
            }
            return Ok(if checks.iter().all(|(_, r)| r.is_ok()) { 0 } else { 1 });
        }
        Cmd::Replay { file, verbose } => return run::replay(&file, verbose),
        Cmd::Run(c) => return campaign(c),
        Cmd::Containerd(o) => return containerd::run(o),
    }
    Ok(0)
}

/// The exit status, as in `USAGE`.
pub fn main(all: Vec<OsString>) -> i32 {
    let code = match std::panic::catch_unwind(|| command(all)) {
        Ok(Ok(code)) => return code,
        Ok(Err(e)) => {
            let bad = e.is::<Usage>();
            // stderr may be gone too, and eprintln would panic.
            let _ = if bad { writeln!(std::io::stderr(), "{e}") } else { writeln!(std::io::stderr(), "Error: {e:#}") };
            if bad { 2 } else { 1 }
        }
        // It has said why.
        Err(_) => 1,
    };
    // In `| tee log` Ctrl-C ends tee too, and then printing fails.
    if engine::stopped() { 130 } else { code }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernels() {
        for ok in ["6.12.11", "6.12.43+deb13-arm64", "6.13.0-rc7", "6.19.10-300.fc44.aarch64", "7.0", "6.12.0-124.8.1.el10_1.aarch64", "6.12.0-100.28.2.el10uek.aarch64"] {
            assert!(keeps_slice(ok), "{ok}");
        }
        for old in ["6.12.10", "6.11.4-301.fc41.aarch64", "6.12.0", "6.12.0-55.9.1.el10_0.aarch64", "6.12.0-160000.9-default"] {
            assert!(!keeps_slice(old), "{old}");
        }
    }

    #[test]
    fn durations() {
        let secs = |s| duration(s).map(|d| d.as_secs());
        assert_eq!([secs("90"), secs("90s"), secs("30m"), secs("2h"), secs("0")], [Some(90), Some(90), Some(1800), Some(7200), Some(0)]);
        for bad in ["", "s", "1d", "1.5h", "+1", "-1", "1 h", "1hs", "2H"] {
            assert_eq!(secs(bad), None, "{bad}");
        }
    }

    #[test]
    fn oracle_args() {
        let args = |a: &[&str]| a.iter().map(OsString::from).collect::<Vec<_>>();
        let bin = std::fs::canonicalize("/bin/true").unwrap();
        match parse(args(&["run", "/tmp/d", "--attacker", "1:1", "--oracle", "/bin/true", "--", "/bin/true"])).unwrap() {
            Cmd::Run(c) => assert_eq!(c.cfg.oracle, Some(bin.clone())),
            _ => panic!("expected Run"),
        }
        match parse(args(&["containerd", "--oracle", "/bin/true"])).unwrap() {
            Cmd::Containerd(o) => assert_eq!(o.oracle, Some(bin)),
            _ => panic!("expected Containerd"),
        }
        assert!(parse(args(&["run", "/tmp/d", "--attacker", "1:1", "--oracle"])).err().unwrap().is::<Usage>());
        assert!(parse(args(&["containerd", "--oracle"])).err().unwrap().is::<Usage>());
        let missing = parse(args(&["run", "/tmp/d", "--attacker", "1:1", "--oracle", "/no/such/oracle", "--", "/bin/true"])).err().unwrap();
        assert!(!missing.is::<Usage>() && format!("{missing:#}").contains("--oracle /no/such/oracle"));
        // Non-file oracle fails `programs` check even without root.
        let checks = programs(&Config { oracle: Some("/tmp".into()), ..Config::default() }, &Alice::parse("1:1").unwrap());
        assert_eq!(checks.len(), 1);
        assert!(checks[0].0 == "oracle" && checks[0].1.is_err());
    }
}

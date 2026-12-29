//! One judged run, and a seed's baseline, discoveries, confirmation and
//! minimization; `replay` does the last two from a schedule.

use crate::cli;
use anyhow::{bail, ensure, Context, Result};
use scx_crfuzz::backend::{self, GateBackend};
use scx_crfuzz::engine::{self, Decision, End, Judge, Replay};
use scx_crfuzz::gate;
use scx_crfuzz::name::{self, EventId, Words};
use scx_crfuzz::oracle::{self, Alice, Canary, Class, Finding};
use scx_crfuzz::pos::{Key, Pos};
use scx_crfuzz::schedule::{self, Config, Fixed, Schedule};
use std::collections::{BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fs::{File, Permissions};
use std::io::{Seek, Write};
use std::os::fd::FromRawFd;
use std::os::unix::{ffi::OsStrExt, fs::DirBuilderExt, fs::PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const CONFIRM_TRIES: u32 = 3;

pub struct Judged {
    /// None: the deadline, or a self-check failed on a changed canary.
    pub end: Option<ExitStatus>,
    found: Vec<Finding>,
    deadline: bool,
    /// The mutation left its path as it was.
    pub idle: bool,
    /// `found`, normalized: what replays compare.
    norm: BTreeSet<Finding>,
    pub canary: Canary,
}

enum Ran {
    Judged(Judged),
    /// Not started or cut short; nothing records it.
    Stopped,
    /// A replay diverged, or the mutator failed: a lost confirm try or
    /// minimize step, otherwise an invalid run.
    Missed(String),
}

pub struct Baseline {
    pub end: Option<ExitStatus>,
    pub targets: Vec<EventId>,
    /// Some path holds are too deep to name, and so to mutate.
    pub unnamed: bool,
    pub secs: f64,
}

pub enum Confirmed {
    Stopped,
    No,
    /// The guilty step; None: no single guilty hold, or not a Violation.
    Yes(Option<usize>),
}

pub struct Runner {
    pub cfg: Config,
    pub alice: Alice,
    verbose: bool,
    until: Option<Instant>,
    pub fatal: AtomicBool,
    /// The gate scheduler is gone or restarted.
    pub lost: AtomicBool,
    seq: u64,
    runs: AtomicU32,
    dirs: Vec<PathBuf>,
    /// The words of the first run, which is unmutated and serves nothing else, or of the schedule to replay.
    known: OnceLock<Words>,
    /// Held during that first run.
    first: Mutex<()>,
    /// `--private` copies, `work/<worker>/<i>`; removed on drop.
    work: PathBuf,
    _sched: Option<gate::Scheduler>,
}

/// Refuse `--private` directories that overlap the canaries or `output` (DIR).
pub fn check_private(cfg: &Config, output: Option<&Path>) -> Result<()> {
    let canaries = std::fs::canonicalize(oracle::ROOT).unwrap_or_else(|_| oracle::ROOT.into());
    let output = output.map(|d| std::fs::canonicalize(d).or_else(|_| std::path::absolute(d))).transpose()?;
    for d in &cfg.private {
        ensure!(d.is_dir(), "--private {}: not a directory", d.display());
        ensure!(!canaries.starts_with(d) && !d.starts_with(&canaries), "--private {}: overlaps {}, where the canaries must stay shared", d.display(), canaries.display());
        ensure!(!output.as_ref().is_some_and(|o| o.starts_with(d)), "--private {}: holds DIR, whose output would land in a private copy", d.display());
    }
    Ok(())
}

/// Move this thread into its own mount namespace (`/` rslave) with each of
/// `dirs` bind-mounted over by a `cp -a` copy under `work`.
fn isolate(dirs: &[PathBuf], work: &Path) -> Result<()> {
    let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).context("NUL in path");
    let ok = |r: i32, what: &dyn std::fmt::Display| -> Result<()> {
        ensure!(r == 0, "{what}: {}", std::io::Error::last_os_error());
        Ok(())
    };
    let cwd = std::env::current_dir()?;
    ok(unsafe { libc::unshare(libc::CLONE_NEWNS) }, &"unshare(CLONE_NEWNS)")?;
    ok(unsafe { libc::mount(std::ptr::null(), c"/".as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_SLAVE, std::ptr::null()) }, &"make / rslave")?;
    // 0700: alice must not reach another worker's copies.
    let base = work.parent().and_then(Path::parent).context("work dir")?;
    std::fs::DirBuilder::new().recursive(true).mode(0o755).create(base).with_context(|| base.display().to_string())?;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(work).with_context(|| work.display().to_string())?;
    for (i, d) in dirs.iter().enumerate() {
        let copy = work.join(i.to_string());
        let st = Command::new("cp").arg("-a").arg("--").arg(d).arg(&copy).status().context("cp")?;
        ensure!(st.success(), "cp -a {} {}: {st}", d.display(), copy.display());
        let r = unsafe { libc::mount(c(&copy)?.as_ptr(), c(d)?.as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null()) };
        ok(r, &format_args!("bind {} over {}", copy.display(), d.display()))?;
    }
    // A cwd inside a DIR still points at the original.
    std::env::set_current_dir(&cwd).with_context(|| cwd.display().to_string())
}

pub fn telemetry(log: &[Decision], targets: usize, secs: f64) -> String {
    let procs: BTreeSet<&str> = log.iter().map(|d| d.id.process.as_str()).collect();
    format!(
        "telemetry: {} decisions ({} partial, {} over a timed sleep), {} processes, {targets} mutation targets, {secs:.1}s",
        log.len(),
        log.iter().filter(|d| d.partial).count(),
        log.iter().filter(|d| d.sleepers).count(),
        procs.len(),
    )
}

/// Rank baseline path holds by 2-tier Check→Use (`UaCO`) ordering:
/// Use syscalls whose walk touches a key from an earlier Check's resolved `tail`
/// come first (in trace order), followed by all remaining named path holds
/// (in trace order). Returns `(targets, unnamed_count)`.
fn rank_targets(log: &[Decision]) -> (Vec<EventId>, usize) {
    let mut seen_check_tails: HashSet<&Key> = HashSet::new();
    let mut uac = Vec::new();
    let mut rest = Vec::new();
    let mut unnamed = 0usize;

    for d in log {
        if d.id.path.is_none() {
            continue;
        }
        if backend::is_check(d.id.nr) {
            seen_check_tails.extend(&d.tail);
        }
        if d.id.process.starts_with('?') {
            unnamed += 1;
            continue;
        }
        let is_uac = backend::is_use(d.id.nr)
            && (d.keys.reads.iter().any(|k| seen_check_tails.contains(k))
                || d.tail.iter().any(|k| seen_check_tails.contains(k)));
        if is_uac {
            uac.push(d.id.clone());
        } else {
            rest.push(d.id.clone());
        }
    }
    uac.extend(rest);
    (uac, unnamed)
}

impl Runner {
    /// Preflight, gate scheduler, startup sweep. `time` counts from here.
    pub fn new(cfg: Config, verbose: bool, time: Option<Duration>) -> Result<Self> {
        let alice = Alice::parse(&cfg.attacker)?;
        cli::preflight_ok(cli::programs(&cfg, &alice))?;
        // Go and sh stat these, and a replay's caller has others.
        // Still single-threaded: remove_var is sound.
        std::env::remove_var("PWD");
        std::env::remove_var("OLDPWD");
        // As every login's and service's default: under the caller's, a leaked copy could be 0600 in one of campaign and replay.
        unsafe { libc::umask(0o022) };
        engine::stop_on_signals();
        let sched = gate::Scheduler::start()?;
        let seq = gate::enable_seq()?;
        backend::sweep();
        let work = Path::new(oracle::ROOT).join(format!("work/{}", std::process::id()));
        // Left by a dead crfuzz that had our pid.
        let _ = std::fs::remove_dir_all(&work);
        let until = time.map(|t| Instant::now() + t);
        Ok(Runner { dirs: cfg.dirs(), cfg, alice, verbose, until, fatal: AtomicBool::new(false), lost: AtomicBool::new(false), seq, runs: AtomicU32::new(0), known: OnceLock::new(), first: Mutex::new(()), work, _sched: sched })
    }

    pub fn isolate(&self, w: usize) -> Result<()> {
        if self.cfg.private.is_empty() {
            return Ok(());
        }
        isolate(&self.cfg.private, &self.work.join(w.to_string()))
    }

    /// A replay goes on past `--time`: it confirms what was just found.
    fn stopped(&self, replay: bool) -> bool {
        engine::stopped() || !replay && self.until.is_some_and(|u| Instant::now() >= u) || self.fatal.load(Relaxed) || self.lost.load(Relaxed)
    }

    /// One run with its own canary. SUT and layout output go to `out` after a
    /// `== <name>` line (none: discarded, or to stderr with -v at the run's end).
    #[allow(clippy::too_many_arguments)]
    fn judged(&self, seed: u64, mutator: Option<&Path>, target: Option<&EventId>, replay: Option<&mut Replay>, out: Option<&Path>, name: &str, log: &mut Vec<Decision>) -> Result<Ran> {
        if self.stopped(replay.is_some()) {
            return Ok(Ran::Stopped);
        }
        let mut file = match out {
            Some(p) => File::options().create(true).append(true).open(p).with_context(|| p.display().to_string())?,
            // A replay's output is a file too: tar opens nothing if it is /dev/null, others ask for a terminal.
            None => {
                let fd = unsafe { libc::memfd_create(c"out".as_ptr(), libc::MFD_CLOEXEC) };
                ensure!(fd >= 0, "memfd_create: {}", std::io::Error::last_os_error());
                let f = unsafe { File::from_raw_fd(fd) };
                // As the campaign's log: a target that gave up root can't reopen /dev/stdout.
                f.set_permissions(Permissions::from_mode(0o644))?;
                f
            }
        };
        file.write_all(format!("== {name}\n").as_bytes())?;
        let has_tries = replay.is_some();
        let mut r = self.judge(seed, mutator, target, replay, &file, log);
        if !has_tries && matches!(&r, Err(e) if e.is::<gate::ClockLost>()) {
            log.clear();
            r = self.judge(seed, mutator, target, None, &file, log);
        }
        // Only now: the tree is dead, or a survivor could write faster than this reads.
        if self.verbose && out.is_none() {
            file.rewind()?;
            std::io::copy(&mut file, &mut std::io::stderr())?;
        }
        // Cut short: the run's ending isn't its own.
        if engine::stopped() {
            return Ok(Ran::Stopped);
        }
        // Even if Ok: an ejected gate lets tasks go some 20 ms before `quiet_epoch` fails.
        if !gate::running().unwrap_or(false) || gate::enable_seq().ok() != Some(self.seq) {
            if !self.lost.swap(true, Relaxed) {
                eprintln!("the gate scheduler is gone (ejected, or the crfuzz that ran it exited); --resume reruns the unfinished seeds");
            }
            return Ok(Ran::Stopped);
        }
        r
    }

    fn judge(&self, seed: u64, mutator: Option<&Path>, target: Option<&EventId>, replay: Option<&mut Replay>, file: &File, log: &mut Vec<Decision>) -> Result<Ran> {
        let stdio = |c: &mut Command| -> Result<()> {
            c.stdin(Stdio::null()).stdout(file.try_clone()?).stderr(file.try_clone()?);
            Ok(())
        };
        if let Some(l) = &self.cfg.layout {
            let mut c = Command::new(l);
            stdio(&mut c)?;
            let st = c.status().with_context(|| l.display().to_string())?;
            if !st.success() {
                // What it writes, as the `--private` copies, may be on the canaries' disk: full, that is no fault of this run.
                Canary::create(self.runs.fetch_add(1, Relaxed))?;
                bail!("invalid: layout {} failed: {st}", l.display());
            }
        }
        let canary = Canary::create(self.runs.fetch_add(1, Relaxed))?;
        ensure!(backend::read_before(&canary, &self.alice)?, "invalid: self-check: the canary gate does not stop alice before the SUT has run");
        let (prog, rest) = self.cfg.cmd.split_first().context("no CMD")?;
        let mut sut = Command::new(prog);
        sut.args(rest);
        stdio(&mut sut)?;
        let mut be = GateBackend::spawn(sut, &self.cfg.scope, Some(&self.alice))?;
        let mut j = Judge { canary: &canary, alice: self.alice.clone(), oracle: self.cfg.oracle.as_deref(), known: self.known.get(), reached: None, task: None, probed: false, timed_out: false };
        let until = Instant::now().checked_add(Duration::from_secs(self.cfg.timeout)).context("--timeout too large")?;
        let end = engine::run(&mut be, &mut Pos::new(seed), &self.dirs, mutator, target, replay, Some(&mut j), until, log);
        if self.verbose {
            let mut so = std::io::stdout().lock();
            log.iter().try_for_each(|d| writeln!(so, "{d:?}"))?;
        }
        let status = if matches!(end, Ok(End::Exited)) { Some(be.child().wait()?) } else { None };
        let (paths, idle) = (be.footprint(), be.idle_mutation());
        // Kill the tree before the write half: a gated task may serve a mount inside the canary.
        let ended = be.end();
        drop(be);
        let end = match end {
            // The probe failed; what the target did to the canary still counts.
            Err(e) if j.probed && canary.changed().is_ok_and(|c| !c.is_empty()) => {
                eprintln!("{e:#}");
                if j.timed_out { End::Deadline } else { End::Exited }
            }
            end => end?,
        };
        let deadline = match end {
            End::Exited => false,
            End::Deadline => true,
            // read_before passed, so the SUT opened the gate: judged on the write half.
            End::SelfCheck if !canary.changed()?.is_empty() => false,
            End::SelfCheck => bail!("invalid: self-check: alice's credentials are not stopped by the canary gate"),
            End::Interrupted => return Ok(Ran::Stopped),
            End::Diverged(d) => return Ok(Ran::Missed(d.to_string())),
        };
        let known = self.known.get_or_init(|| {
            // Where else a mutated run can get to: the canary and what its dangling link names, a mount, a handle.
            let mounts = std::fs::read("/proc/self/mountinfo").unwrap_or_default();
            // Not the ids beside them: a short random number may equal one.
            let mounts = oracle::elsewhere(&BTreeSet::new(), &[oracle::mounts(&mounts)]);
            name::words(paths.iter().chain(canary.before.keys()).chain(&mounts).map(|p| p.as_os_str()).chain([OsStr::new("missing/proc/cwd/root/fd")]))
        });
        let mut found = j.reached.unwrap_or_default();
        match canary.changed() {
            Ok(c) => found.extend(c),
            Err(e) if found.is_empty() => return Err(e),
            // What alice has reached is a leak all the same.
            Err(e) => eprintln!("{e:#}"),
        }
        ensure!(ended || !found.is_empty(), "invalid: tasks of the SUT tree outlived SIGKILL, and may still change the canary");
        let failed = log.iter().find_map(|d| match &d.mutation {
            Some(Err(e)) => Some(e.clone()),
            Some(Ok(st)) if !st.success() => Some(st.to_string()),
            _ => None,
        });
        if let (true, Some(e)) = (found.is_empty(), failed) {
            return Ok(Ran::Missed(format!("invalid: mutator failed: {e}")));
        }
        let task = j.task.as_ref().map(|(tid, tgid, name)| (*tid, *tgid, name.as_str()));
        let norm = found.iter().map(|f| schedule::normalize(f, &canary.dir, task, Some(known))).collect();
        Ok(Ran::Judged(Judged { end: status, found, deadline, idle, norm, canary }))
    }

    fn valid(r: Ran) -> Result<Option<Judged>> {
        match r {
            Ran::Judged(j) => Ok(Some(j)),
            Ran::Stopped => Ok(None),
            Ran::Missed(why) => bail!(why),
        }
    }

    /// A seed's unmutated run, which must leak nothing. Targets: every named
    /// path hold, ranked by 2-tier Check→Use (`UaCO`) ordering (Uses touching
    /// an earlier Check's resolved tail first, then all remaining holds,
    /// preserving trace order within each tier). None: stopped.
    pub fn baseline(&self, seed: u64, out: Option<&Path>, log: &mut Vec<Decision>) -> Result<Option<Baseline>> {
        log.clear();
        let first = self.first.lock().unwrap();
        if self.known.get().is_none() {
            // One seed, whichever is first here: `--jobs`, `--first-seed` and `--resume` must not change a name.
            let Some(j) = self.judged(0, None, None, None, out, "names", log).and_then(Self::valid).context("the first run, which names the paths")? else { return Ok(None) };
            if !j.end.is_some_and(|s| s.success()) {
                eprintln!("the first run, which names the paths, {}: a word it did not come to reads <n>", j.end.map_or("did not end".into(), |s| format!("failed ({s})")));
            }
            log.clear();
        }
        drop(first);
        let t = Instant::now();
        let Some(mut b) = Self::valid(self.judged(seed, None, None, None, out, "baseline", log)?)? else { return Ok(None) };
        if !b.found.is_empty() {
            b.canary.keep();
            bail!("invalid: the scenario leaks with no mutation: {:?}", b.found);
        }
        let (targets, unnamed) = rank_targets(log);
        if unnamed > 0 {
            let why = format!("{unnamed} holds are no window: their processes are more than 16 generations below CMD");
            ensure!(self.cfg.mutator.is_none() || !targets.is_empty(), "invalid: {why}");
            eprintln!("seed {seed}: {why}");
        }
        Ok(Some(Baseline { end: b.end, targets, unnamed: self.cfg.mutator.is_some() && unnamed > 0, secs: t.elapsed().as_secs_f64() }))
    }

    /// Window k (from 1) mutates ranked target k; without any, window 0 is the baseline.
    pub fn windows(&self, targets: &[EventId]) -> Vec<(usize, Option<EventId>)> {
        if self.cfg.mutator.is_none() || targets.is_empty() {
            vec![(0, None)]
        } else {
            (1..).zip(targets.iter().cloned().map(Some)).collect()
        }
    }

    pub fn schedule(&self, seed: u64, class: Class, deadline: bool, findings: BTreeSet<Finding>, log: &[Decision]) -> Schedule {
        Schedule { seed, cfg: self.cfg.clone(), class, deadline, findings, steps: engine::project(log) }
    }

    /// Discovery against the baseline's `end`. None: stopped.
    pub fn discover(&self, seed: u64, target: &EventId, end: Option<ExitStatus>, out: &Path, log: &mut Vec<Decision>) -> Result<Option<(Class, Judged, Schedule)>> {
        log.clear();
        let Some(mut run) = Self::valid(self.judged(seed, self.cfg.mutator.as_deref(), Some(target), None, Some(out), "discovery", log)?)? else { return Ok(None) };
        let class = oracle::outcome(&run.found, run.end, end);
        if class == Class::Violation {
            run.canary.keep();
        }
        let s = self.schedule(seed, class, run.deadline, std::mem::take(&mut run.norm), log);
        Ok(Some((class, run, s)))
    }

    /// Confirm `sched`, then minimize a Violation.
    pub fn confirm(&self, sched: &Schedule, end: Option<ExitStatus>, out: Option<&Path>, log: &mut Vec<Decision>, pre: &str, w: &mut dyn Write) -> Result<Confirmed> {
        let mutator = self.cfg.mutator.as_deref();
        // One of a Violation's leaks is enough: some may depend on timing.
        let same = |class, norm: &BTreeSet<Finding>| class == sched.class && (class != Class::Violation || !norm.is_disjoint(&sched.findings));
        // An error loses this try, not the finding.
        let missed = |e| Ran::Missed(format!("{e:#}"));
        let fixed = || Fixed { steps: &sched.steps, next: 0, checked: 0, deadline: sched.deadline };
        // Several tries: M:N runtimes (Go) are not deterministic between holds.
        // ponytail: first match wins; report a rate over all tries if one is needed.
        let (mut confirmed, mut errors) = (None, 0);
        for t in 1..=CONFIRM_TRIES {
            log.clear();
            let mut r = Replay { fixed: fixed(), only: None, diverged: None };
            let run = match self.judged(sched.seed, mutator, None, Some(&mut r), out, &format!("confirm {t}/{CONFIRM_TRIES}"), log).or_else(|e| {
                errors += 1;
                // Nothing was replayed: invalid, not "not confirmed".
                if errors == CONFIRM_TRIES { Err(e) } else { Ok(missed(e)) }
            })? {
                Ran::Stopped => return Ok(Confirmed::Stopped),
                Ran::Missed(why) => {
                    writeln!(w, "{pre}not confirmed ({t}/{CONFIRM_TRIES}): {why}")?;
                    continue;
                }
                Ran::Judged(run) => run,
            };
            let class = oracle::outcome(&run.found, run.end, end);
            if !same(class, &run.norm) {
                writeln!(w, "{pre}not confirmed ({t}/{CONFIRM_TRIES}): {class}, normalized {:?}", run.norm)?;
                continue;
            }
            confirmed = Some(run);
            break;
        }
        let Some(mut run) = confirmed else { return Ok(Confirmed::No) };
        let now = if run.norm == sched.findings { String::new() } else { format!(", this time {:?}", run.norm) };
        writeln!(w, "{pre}confirmed: {}{now}", sched.class)?;
        if sched.class != Class::Violation {
            return Ok(Confirmed::Yes(None));
        }
        run.canary.keep();
        drop(run);

        // Minimize: the first hold whose mutation alone flags one of the findings.
        let holds: Vec<usize> = (0..sched.steps.len()).filter(|&k| sched.steps[k].mutate).collect();
        let guilty = |k: usize, w: &mut dyn Write| -> Result<Confirmed> {
            writeln!(w, "{pre}guilty: step {k} {:?}", sched.steps[k].id)?;
            Ok(Confirmed::Yes(Some(k)))
        };
        // Discovery mutates one at most: the confirmation has just shown it.
        if let [k] = holds[..] {
            return guilty(k, w);
        }
        // ponytail: single holds only; add a pair search if findings need two.
        for k in holds {
            log.clear();
            let mut r = Replay { fixed: fixed(), only: Some(k), diverged: None };
            let run = match self.judged(sched.seed, mutator, None, Some(&mut r), out, &format!("minimize step {k}"), log).unwrap_or_else(missed) {
                Ran::Stopped => return Ok(Confirmed::Stopped),
                Ran::Missed(why) => {
                    writeln!(w, "{pre}minimize step {k}: {why}")?;
                    continue;
                }
                Ran::Judged(run) => run,
            };
            let class = oracle::outcome(&run.found, run.end, end);
            let tail = r.diverged.map(|d| format!(" (then POS: {d})")).unwrap_or_default();
            writeln!(w, "{pre}minimize step {k}: {class} {:?}{tail}", run.norm)?;
            if same(class, &run.norm) {
                return guilty(k, w);
            }
        }
        writeln!(w, "{pre}guilty: no single hold reproduced it")?;
        Ok(Confirmed::Yes(None))
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        match std::fs::remove_dir_all(&self.work) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => eprintln!("left {}: {e}", self.work.display()),
            _ => {}
        }
    }
}

/// `replay FILE`: a baseline, then confirm and minimize as a campaign does.
pub fn replay(file: &str, verbose: bool) -> Result<i32> {
    let s: Schedule = std::fs::read_to_string(file).context(file.to_string())?.parse().context(file.to_string())?;
    ensure!(s.class != Class::Invalid && (s.class == Class::Violation) != s.findings.is_empty(), "{file}: no outcome to repeat: cut short, or an invalid run's");
    // Still single-threaded: remove_var and set_var are sound.
    for (k, _) in std::env::vars_os().filter(|(k, _)| k.as_bytes().starts_with(b"CRFUZZ_")) {
        std::env::remove_var(k);
    }
    for (k, v) in &s.cfg.env {
        std::env::set_var(k, v);
    }
    if let Some(d) = s.cfg.env.get(OsStr::new(cli::CWD)) {
        std::env::set_current_dir(d).with_context(|| format!("{} {}", cli::CWD, d.display()))?;
    }
    check_private(&s.cfg, None)?;
    let r = Runner::new(s.cfg.clone(), verbose, None)?;
    println!("{}", r.alice);
    r.isolate(0)?;
    let at = s.findings.iter().flat_map(|f| match f {
        Finding::Reached { entry, at } => vec![entry.as_os_str(), at.as_os_str()],
        Finding::Copy { at: p } | Finding::Changed { entry: p } => vec![p.as_os_str()],
        Finding::Custom { .. } => vec![],
    });
    let _ = r.known.set(name::words(s.steps.iter().filter_map(|s| s.id.path.as_deref()).chain(at)));
    let mut log = Vec::new();
    let hint = || {
        if !verbose && !engine::stopped() {
            eprintln!("(rerun with -v for the decision log)");
        }
    };
    let stopped = || -> Result<i32> {
        ensure!(!r.lost.load(Relaxed), "the gate scheduler is gone");
        eprintln!("interrupted");
        Ok(130)
    };
    let Some(b) = r.baseline(s.seed, None, &mut log).inspect_err(|_| hint())? else { return stopped() };
    println!("{}", telemetry(&log, b.targets.len(), b.secs));
    println!("discovery: {}", s.class);
    match r.confirm(&s, b.end, None, &mut log, "", &mut std::io::stdout()).inspect_err(|_| hint())? {
        Confirmed::Stopped => stopped(),
        Confirmed::No => {
            eprintln!("not reproduced in {CONFIRM_TRIES} tries: {}", s.class);
            hint();
            Ok(4)
        }
        Confirmed::Yes(_) => Ok(if s.class == Class::Violation { 3 } else { 0 }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scx_crfuzz::pos::Keys;

    fn ino(i: u64) -> Key {
        Key::Ino(1, i)
    }

    fn name(dir: u64, n: &str) -> Key {
        Key::Name(1, dir, n.into())
    }

    fn dec(process: &str, callsite: u64, nr: i64, path: Option<&str>, reads: &[Key], tail: &[Key], all: bool) -> Decision {
        let mut r: BTreeSet<Key> = reads.iter().cloned().collect();
        r.extend(tail.iter().cloned());
        Decision {
            id: EventId { process: process.into(), callsite, nr, path: path.map(Into::into), n: 0 },
            keys: Keys { reads: r, writes: BTreeSet::new(), all },
            tail: tail.to_vec(),
            frames: 1,
            partial: false,
            sleepers: false,
            mutation: None,
        }
    }

    fn sites(targets: &[EventId]) -> Vec<u64> {
        targets.iter().map(|id| id.callsite).collect()
    }

    #[test]
    fn uaco_promotes_classic_stat_then_open() {
        let log = vec![
            dec("0", 1, libc::SYS_newfstatat, Some("/a/f"), &[ino(1), ino(2)], &[name(2, "f"), ino(3)], false),
            dec("0", 2, libc::SYS_openat, Some("/a/f"), &[ino(1), ino(2)], &[name(2, "f"), ino(3)], false),
        ];
        let (targets, unnamed) = rank_targets(&log);
        assert_eq!(unnamed, 0);
        assert_eq!(sites(&targets), vec![2, 1]);
    }

    #[test]
    fn uaco_promotes_enoent_stat_then_mkdirat_via_name() {
        let log = vec![
            dec("0", 1, libc::SYS_newfstatat, Some("/a/new"), &[ino(1), ino(2)], &[name(2, "new")], false),
            dec("0", 2, libc::SYS_mkdirat, Some("/a/new"), &[ino(1), ino(2)], &[name(2, "new")], false),
        ];
        let (targets, unnamed) = rank_targets(&log);
        assert_eq!(unnamed, 0);
        assert_eq!(sites(&targets), vec![2, 1]);
    }

    #[test]
    fn uaco_promotes_stat_then_chdir_despite_keys_all() {
        let log = vec![
            dec("0", 1, libc::SYS_newfstatat, Some("/a/d"), &[ino(1), ino(2)], &[name(2, "d"), ino(3)], false),
            dec("0", 2, libc::SYS_chdir, Some("/a/d"), &[ino(1), ino(2)], &[name(2, "d"), ino(3)], true),
        ];
        let (targets, unnamed) = rank_targets(&log);
        assert_eq!(unnamed, 0);
        assert_eq!(sites(&targets), vec![2, 1]);
    }

    #[test]
    fn uaco_promotes_parent_dir_check_then_child_use() {
        let log = vec![
            dec("0", 1, libc::SYS_newfstatat, Some("/a/d"), &[ino(1), ino(2)], &[name(2, "d"), ino(3)], false),
            dec("0", 2, libc::SYS_openat, Some("/a/d/child"), &[ino(1), ino(2), ino(3)], &[name(3, "child"), ino(4)], false),
        ];
        let (targets, unnamed) = rank_targets(&log);
        assert_eq!(unnamed, 0);
        assert_eq!(sites(&targets), vec![2, 1]);
    }

    #[test]
    fn uaco_does_not_match_shared_ancestor_outside_check_tail() {
        // Both walk /a (ino 2), but stat's tail is /a/x and open's is /a/y.
        let log = vec![
            dec("0", 1, libc::SYS_newfstatat, Some("/a/x"), &[ino(1), ino(2)], &[name(2, "x"), ino(3)], false),
            dec("0", 2, libc::SYS_openat, Some("/a/y"), &[ino(1), ino(2)], &[name(2, "y"), ino(4)], false),
        ];
        let (targets, unnamed) = rank_targets(&log);
        assert_eq!(unnamed, 0);
        assert_eq!(sites(&targets), vec![1, 2]);
    }

    #[test]
    fn uaco_preserves_first_touch_check_before_unrelated_use() {
        let log = vec![
            dec("0", 1, libc::SYS_statx, Some("/a/checked"), &[ino(1), ino(2)], &[name(2, "checked"), ino(3)], false),
            dec("0", 2, libc::SYS_openat, Some("/b/other"), &[ino(1), ino(10)], &[name(10, "other"), ino(11)], false),
            dec("0", 3, libc::SYS_faccessat2, Some("/c/checked2"), &[ino(1), ino(20)], &[name(20, "checked2"), ino(21)], false),
        ];
        let (targets, unnamed) = rank_targets(&log);
        assert_eq!(unnamed, 0);
        assert_eq!(sites(&targets), vec![1, 2, 3]);
    }

    #[test]
    fn uaco_preserves_pure_single_touch_holds_and_skips_non_path() {
        let log = vec![
            dec("0", 1, libc::SYS_openat, Some("/a/1"), &[ino(1), ino(2)], &[name(2, "1"), ino(3)], false),
            dec("0", 2, libc::SYS_unlinkat, Some("/a/2"), &[ino(1), ino(2)], &[name(2, "2"), ino(4)], false),
            dec("0", 3, libc::SYS_renameat2, Some("/a/3"), &[ino(1), ino(2)], &[name(2, "3"), ino(5)], false),
            dec("0", 4, libc::SYS_exit_group, None, &[], &[], true),
        ];
        let (targets, unnamed) = rank_targets(&log);
        assert_eq!(unnamed, 0);
        assert_eq!(sites(&targets), vec![1, 2, 3]);
    }

    #[test]
    fn uaco_handles_unnamed_check_and_unnamed_use() {
        let log = vec![
            dec("?999", 1, libc::SYS_newfstatat, Some("/a/f"), &[ino(1), ino(2)], &[name(2, "f"), ino(3)], false),
            dec("0", 2, libc::SYS_openat, Some("/a/unrelated"), &[ino(1), ino(2)], &[name(2, "unrelated"), ino(4)], false),
            dec("?999", 3, libc::SYS_openat, Some("/a/f"), &[ino(1), ino(2)], &[name(2, "f"), ino(3)], false),
            dec("0", 4, libc::SYS_openat, Some("/a/f"), &[ino(1), ino(2)], &[name(2, "f"), ino(3)], false),
        ];
        let (targets, unnamed) = rank_targets(&log);
        assert_eq!(unnamed, 2);
        // Unnamed check (1) seeded seen_check_tails, so named use (4) is promoted ahead of (2);
        // unnamed holds (1, 3) are excluded.
        assert_eq!(sites(&targets), vec![4, 2]);
    }

    #[test]
    fn uaco_stably_partitions_multiple_uac_and_rest_holds() {
        let log = vec![
            dec("0", 1, libc::SYS_openat, Some("/a/first_use"), &[ino(1), ino(2)], &[name(2, "first_use"), ino(10)], false),
            dec("0", 2, libc::SYS_newfstatat, Some("/a/p"), &[ino(1), ino(2)], &[name(2, "p"), ino(11)], false),
            dec("0", 3, libc::SYS_readlinkat, Some("/a/q"), &[ino(1), ino(2)], &[name(2, "q"), ino(12)], false),
            dec("0", 4, libc::SYS_openat, Some("/a/p"), &[ino(1), ino(2)], &[name(2, "p"), ino(11)], false),
            dec("0", 5, libc::SYS_openat, Some("/a/other"), &[ino(1), ino(2)], &[name(2, "other"), ino(13)], false),
            dec("0", 6, libc::SYS_fchmodat, Some("/a/q"), &[ino(1), ino(2)], &[name(2, "q"), ino(12)], false),
        ];
        let (targets, unnamed) = rank_targets(&log);
        assert_eq!(unnamed, 0);
        // Tier 1 (UaC): 4, 6 in trace order. Tier 2 (rest): 1, 2, 3, 5 in trace order.
        assert_eq!(sites(&targets), vec![4, 6, 1, 2, 3, 5]);
    }
}

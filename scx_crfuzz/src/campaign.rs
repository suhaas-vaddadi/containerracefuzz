//! A campaign: seeds swept into DIR, `--jobs` at a time.

use crate::run::{self, Baseline, Confirmed, Runner};
use anyhow::{ensure, Context, Result};
use scx_crfuzz::engine::{self, Decision};
use scx_crfuzz::name::EventId;
use scx_crfuzz::names;
use scx_crfuzz::oracle::{self, Class};
use scx_crfuzz::schedule::{self, Config, Dedup, Schedule};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct Campaign {
    pub dir: PathBuf,
    pub cfg: Config,
    /// Seeds `first..first + seeds`; no `seeds`: until stopped.
    pub first: u64,
    pub seeds: Option<u64>,
    pub time: Option<Duration>,
    pub jobs: usize,
    pub resume: bool,
    pub verbose: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Verdict {
    Safe,
    Unsafe,
    Incomplete,
    NoWindows,
}

names!(Verdict { Safe = "safe", Unsafe = "unsafe", Incomplete = "incomplete", NoWindows = "no windows" });

const VERDICTS: [Verdict; 4] = [Verdict::Safe, Verdict::Unsafe, Verdict::Incomplete, Verdict::NoWindows];

/// What became of a window's Violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    None,
    New,
    Repeat,
    Unconfirmed,
    Invalid,
}

names!(Status { None = "-", New = "new", Repeat = "repeat", Unconfirmed = "unconfirmed", Invalid = "invalid" });

/// A row of `runs.tsv`.
struct Row {
    seed: u64,
    /// None: an invalid baseline.
    window: Option<usize>,
    class: Class,
    status: Status,
    finding: Option<usize>,
    decisions: usize,
    partial: usize,
    secs: f64,
    note: String,
}

/// The note of a run whose mutation changed nothing about its path.
const IDLE: &str = "path unchanged";

const HEAD: &str = "seed\twindow\tclass\tstatus\tfinding\tdecisions\tpartial\tsecs\tnote";

impl std::fmt::Display for Row {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let opt = |o: Option<usize>| o.map_or("-".into(), |v| v.to_string());
        let Row { seed, class, status, decisions, partial, secs, note, .. } = self;
        write!(f, "{seed}\t{}\t{class}\t{status}\t{}\t{decisions}\t{partial}\t{secs:.3}\t{note}", opt(self.window), opt(self.finding))
    }
}

impl std::str::FromStr for Row {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let opt = |s: &str| if s == "-" { Ok(None) } else { s.parse().map(Some) };
        let c: Vec<&str> = s.split('\t').collect();
        ensure!(c.len() == 9, "not 9 columns");
        Ok(Row { seed: c[0].parse()?, window: opt(c[1])?, class: c[2].parse()?, status: c[3].parse()?, finding: opt(c[4])?, decisions: c[5].parse()?, partial: c[6].parse()?, secs: c[7].parse()?, note: c[8].into() })
    }
}

struct Tally {
    tsv: File,
    seeds: File,
    total: u64,
    invalid: u64,
    decisions: usize,
    partial: usize,
    time: Duration,
    /// Hashes of canonical orders (ponytail: a collision only undercounts).
    orders: HashSet<u64>,
    unmutated: u64,
    /// Mutations that left their path as it was.
    idle: u64,
    /// Violations no replay repeated.
    unconfirmed: u64,
    classes: BTreeMap<Class, u64>,
    verdicts: BTreeMap<Verdict, u64>,
    /// The plan line is out.
    planned: bool,
}

impl Tally {
    fn count(&mut self, r: &Row) -> Result<()> {
        *self.classes.entry(r.class).or_default() += 1;
        self.invalid += (r.class == Class::Invalid || r.status == Status::Invalid) as u64;
        self.unconfirmed += (r.class == Class::Violation && r.finding.is_none()) as u64;
        if r.window.is_some() {
            self.total += 1;
            self.decisions += r.decisions;
            self.partial += r.partial;
            self.time += Duration::try_from_secs_f64(r.secs)?;
            self.unmutated += r.note.starts_with("unmutated") as u64;
            self.idle += (r.note == IDLE) as u64;
        }
        Ok(())
    }

    fn done(&self) -> u64 {
        self.verdicts.values().sum()
    }
}

/// A worker's stdout: live at --jobs 1, else buffered per seed.
struct Out {
    live: bool,
    buf: Vec<u8>,
}

impl Write for Out {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.live { std::io::stdout().write(b) } else { self.buf.write(b) }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stdout().flush()
    }
}

fn hms(s: f64) -> String {
    let s = s.round() as u64;
    if s >= 3600 { format!("{}h{:02}m", s / 3600, s / 60 % 60) } else if s >= 60 { format!("{}m{:02}s", s / 60, s % 60) } else { format!("{s}s") }
}

fn hold(id: &EventId) -> String {
    format!("({} {}) in process {}, call {:x}/{}", id.nr, id.path.as_deref().map_or("-".into(), |p| p.display().to_string()), id.process, id.callsite, id.n)
}

fn partial(log: &[Decision]) -> usize {
    log.iter().filter(|d| d.partial).count()
}

/// A hash of the run's canonical order, occurrences dropped (replay treats
/// events differing only there as interchangeable).
fn order(log: &[Decision]) -> u64 {
    let pairs: Vec<_> = log.iter().map(|d| (&d.id, &d.keys)).collect();
    let canon = schedule::canonical_indices(&pairs);
    let mut h = DefaultHasher::new();
    h.write_usize(canon.len());
    for i in canon {
        let id = &log[i].id;
        (&id.process, id.callsite, id.nr, &id.path).hash(&mut h);
    }
    h.finish()
}

/// A table's whole lines (a crash or a full disk may have cut the last one); "" if missing.
fn read(p: &Path) -> Result<String> {
    let mut b = match fs::read(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
        r => r.with_context(|| p.display().to_string())?,
    };
    b.truncate(b.iter().rposition(|&c| c == b'\n').map_or(0, |i| i + 1));
    String::from_utf8(b).with_context(|| p.display().to_string())
}

/// A new file, on the disk before a rename or a verdict relies on it.
fn save(p: &Path, text: &str) -> Result<()> {
    let mut f = File::create(p).with_context(|| p.display().to_string())?;
    f.write_all(text.as_bytes())?;
    Ok(f.sync_all()?)
}

/// Nothing more can be written: no fault of this run, and the next ones would fail alike.
fn disk_full(e: &anyhow::Error) -> bool {
    use std::io::ErrorKind::{QuotaExceeded, ReadOnlyFilesystem, StorageFull};
    e.chain().filter_map(|c| c.downcast_ref::<std::io::Error>()).any(|e| matches!(e.kind(), StorageFull | QuotaExceeded | ReadOnlyFilesystem))
}

struct Sweep<'a> {
    c: &'a Campaign,
    r: &'a Runner,
    complete: BTreeMap<u64, Verdict>,
    tally: Mutex<Tally>,
    /// Each finding with its runs. Held across confirm so two
    /// workers on one new bug give a finding and a repeat.
    found: Mutex<Vec<(Dedup, u64)>>,
    next: AtomicU64,
    jobs: usize,
    started: Instant,
    /// Progress line on stderr (tty, no -v).
    tty: bool,
}

impl<'a> Sweep<'a> {
    /// Open DIR, keeping complete seeds (those with a verdict) and dropping the rest.
    fn open(c: &'a Campaign, r: &'a Runner) -> Result<Self> {
        let dir = &c.dir;
        let seeds_tsv = read(&dir.join("seeds.tsv"))?;
        let mut complete = BTreeMap::new();
        let verdict_rows: Vec<&str> = seeds_tsv
            .lines()
            .skip(1)
            .filter(|l| l.split_once('\t').and_then(|(s, v)| Some((s.parse::<u64>().ok()?, v.parse::<Verdict>().ok()?))).is_some_and(|(s, v)| complete.insert(s, v).is_none()))
            .collect();
        let of_complete = |l: &str, sep: char| l.split(sep).next().and_then(|s| s.parse().ok()).is_some_and(|s: u64| complete.contains_key(&s));
        let runs_tsv = read(&dir.join("runs.tsv"))?;
        let rows: Vec<&str> = runs_tsv.lines().skip(1).filter(|l| of_complete(l, '\t')).collect();
        for e in fs::read_dir(dir.join("runs"))? {
            let e = e?;
            if !e.file_name().to_str().is_some_and(|s| of_complete(s, '/')) {
                fs::remove_dir_all(e.path()).with_context(|| e.path().display().to_string())?;
            }
        }
        let table = |name: &str, head: &str, rows: &[&str]| -> Result<File> {
            let (p, tmp) = (dir.join(name), dir.join(format!("{name}.tmp")));
            save(&tmp, &rows.iter().fold(format!("{head}\n"), |s, r| s + r + "\n"))?;
            fs::rename(&tmp, &p)?;
            Ok(File::options().append(true).open(&p)?)
        };
        let mut tally = Tally {
            tsv: table("runs.tsv", HEAD, &rows)?,
            seeds: table("seeds.tsv", "seed\tverdict", &verdict_rows)?,
            total: 0,
            invalid: 0,
            decisions: 0,
            partial: 0,
            time: Duration::ZERO,
            orders: HashSet::new(),
            unmutated: 0,
            idle: 0,
            unconfirmed: 0,
            classes: BTreeMap::new(),
            verdicts: BTreeMap::new(),
            planned: false,
        };
        let mut found = Vec::new();
        for n in 1.. {
            let f = dir.join(format!("findings/{n}"));
            if !f.exists() {
                break;
            }
            let s: Schedule = fs::read_to_string(f.join("schedule")).map_err(Into::into).and_then(|s| s.parse()).with_context(|| f.display().to_string())?;
            found.push((Dedup::from(&s), 0));
        }
        let mut hits = vec![String::new(); found.len()];
        // Only this range's seeds count (`--first-seed` may move on a resume).
        let range = c.first..c.seeds.map_or(u64::MAX, |n| c.first + n);
        for v in complete.range(range.clone()).map(|e| e.1) {
            *tally.verdicts.entry(*v).or_default() += 1;
        }
        for row in &rows {
            let bad = || format!("{}: bad row {row:?}", dir.join("runs.tsv").display());
            let row: Row = row.parse().with_context(bad)?;
            if let (Some(n), Some(k)) = (row.finding, row.window) {
                let i = n.wrapping_sub(1);
                *hits.get_mut(i).context("no such finding").with_context(bad)? += &format!("{}:{k}\n", row.seed);
                found[i].1 += 1;
            }
            if range.contains(&row.seed) {
                tally.count(&row).with_context(bad)?;
            }
        }
        for (n, list) in (1..).zip(hits) {
            fs::write(dir.join(format!("findings/{n}/seeds")), list)?;
        }
        complete.retain(|s, _| range.contains(s));
        let jobs = c.seeds.map_or(c.jobs, |n| n.min(c.jobs as u64) as usize);
        let tty = !c.verbose && std::io::stderr().is_terminal();
        Ok(Sweep { c, r, complete, tally: Mutex::new(tally), found: Mutex::new(found), next: AtomicU64::new(0), jobs, started: Instant::now(), tty })
    }

    fn clear(&self) {
        if self.tty {
            eprint!("\r\x1b[K");
        }
    }

    fn bar(&self, t: &Tally) {
        if !self.tty {
            return;
        }
        let (done, elapsed) = (t.done(), self.started.elapsed());
        let head = match self.c.seeds {
            Some(n) => {
                let w = 24;
                let fill = (done.min(n) * w / n) as usize;
                let ran = done.saturating_sub(self.complete.len() as u64);
                let eta = if ran == 0 { "?".into() } else { hms(elapsed.as_secs_f64() / ran as f64 * n.saturating_sub(done) as f64) };
                format!("[{}{}] {done}/{n} seeds  ETA {eta}", "#".repeat(fill), ".".repeat(w as usize - fill))
            }
            None => {
                let left = self.c.time.map(|l| format!("  {} left", hms(l.saturating_sub(elapsed).as_secs_f64()))).unwrap_or_default();
                format!("{done} seeds  {} elapsed{left}", hms(elapsed.as_secs_f64()))
            }
        };
        let counts: Vec<String> = t.classes.iter().map(|(c, k)| format!("{c} {k}")).collect();
        eprint!("\r{head}  {}\x1b[K", counts.join("  "));
    }

    fn say(&self, w: &mut Out, line: String) -> Result<()> {
        if w.live {
            self.clear();
        }
        Ok(writeln!(w, "{line}")?)
    }

    fn show(&self, w: &mut Out, t: &Tally, end: bool) -> Result<()> {
        if !w.live && end {
            self.clear();
            std::io::stdout().write_all(&std::mem::take(&mut w.buf))?;
        }
        if w.live || end {
            self.bar(t);
        }
        Ok(())
    }

    fn record(&self, g: &mut Tally, row: &Row) -> Result<()> {
        g.tsv.write_all(format!("{row}\n").as_bytes())?;
        g.count(row)
    }

    fn verdict(&self, g: &mut Tally, w: &mut Out, tag: &str, seed: u64, v: Verdict, why: &str) -> Result<()> {
        *g.verdicts.entry(v).or_default() += 1;
        self.say(w, format!("{tag}: {v}{why}"))?;
        // A power cut must not leave a verdict without its rows.
        g.tsv.sync_data()?;
        g.seeds.write_all(format!("{seed}\t{v}\n").as_bytes())?;
        self.show(w, g, true)
    }

    /// Window `k` of `seed`: discovery, then confirm and minimize a new
    /// Violation. Window 0 is the baseline, still in `log`. None: stopped; the window leaves no trace.
    #[allow(clippy::too_many_arguments)]
    fn window(&self, seed: u64, k: usize, target: Option<&EventId>, b: &Baseline, rd: &Path, tag: &str, log: &mut Vec<Decision>, w: &mut Out) -> Result<Option<(Row, Option<u64>)>> {
        let (c, r, end) = (self.c, self.r, b.end);
        let t = Instant::now();
        let (out, file) = (rd.join(format!("{k}.log")), rd.join(format!("{k}.sched")));
        let Some(target) = target else {
            let class = oracle::outcome(&[], end, end);
            fs::write(&file, r.schedule(seed, class, end.is_none(), BTreeSet::new(), log).to_string())?;
            let row = Row { seed, window: Some(k), class, status: Status::None, finding: None, decisions: log.len(), partial: partial(log), secs: b.secs, note: String::new() };
            return Ok(Some((row, Some(order(log)))));
        };
        let ran = r.discover(seed, target, end, &out, log);
        let unmutated = ran.is_ok() && !log.iter().any(|d| d.mutation.is_some());
        let mut row = Row { seed, window: Some(k), class: Class::Invalid, status: Status::None, finding: None, decisions: log.len(), partial: partial(log), secs: t.elapsed().as_secs_f64(), note: String::new() };
        let mut canon = None;
        match ran {
            Ok(None) => return Ok(None),
            Err(e) if disk_full(&e) => return Err(e),
            Err(e) => {
                fs::write(&file, r.schedule(seed, Class::Invalid, false, BTreeSet::new(), log).to_string())?;
                row.note = format!("{e:#}");
            }
            Ok(Some((class, run, s))) => {
                row.class = class;
                if run.idle && class != Class::Violation {
                    row.note = IDLE.into();
                }
                let kept = run.canary.dir.clone();
                drop(run);
                canon = Some(order(log));
                // Before the confirmation, which may be interrupted: this is what repeats the leak.
                fs::write(&file, s.to_string())?;
                if class == Class::Violation {
                    let key = Dedup::from(&s);
                    let mut found = self.found.lock().unwrap();
                    if let Some(i) = found.iter().position(|(d, _)| d.covers(&key)) {
                        (row.status, row.finding) = (Status::Repeat, Some(i + 1));
                    } else {
                        self.say(w, format!("{tag} window {k}: Violation, confirming"))?;
                        // Not deleted: it may hold a mount, as in `Canary::drop`.
                        let left = || eprintln!("left {}: a Violation not confirmed yet: replay {}", kept.display(), file.display());
                        match r.confirm(&s, end, Some(&out), log, "  ", w) {
                            Ok(Confirmed::Stopped) => {
                                left();
                                return Ok(None);
                            }
                            Err(e) if disk_full(&e) => {
                                left();
                                return Err(e);
                            }
                            Err(e) => (row.status, row.note) = (Status::Invalid, format!("{e:#}")),
                            Ok(Confirmed::No) => row.status = Status::Unconfirmed,
                            Ok(Confirmed::Yes(g)) => {
                                let id = g.map(|g| &s.steps[g].id);
                                row.note = match (g, id) {
                                    (Some(g), Some(id)) => format!("guilty step {g} {}", hold(id)),
                                    _ => "no hold was mutated".into(),
                                };
                                found.push((key, 0));
                                let f = c.dir.join(format!("findings/{}", found.len()));
                                // Whole or not at all: `open` must read it after a crash, a power cut or a full disk.
                                let tmp = c.dir.join("findings/tmp");
                                fs::create_dir_all(&tmp)?;
                                save(&tmp.join("schedule"), &s.to_string())?;
                                save(&tmp.join("guilty"), &(g.map_or("-".into(), |g| g.to_string()) + "\n"))?;
                                fs::rename(&tmp, &f)?;
                                File::open(c.dir.join("findings"))?.sync_all()?;
                                (row.status, row.finding) = (Status::New, Some(found.len()));
                            }
                        }
                    }
                    if let Some(i) = row.finding {
                        found[i - 1].1 += 1;
                        let mut seeds = File::options().append(true).create(true).open(c.dir.join(format!("findings/{i}/seeds")))?;
                        seeds.write_all(format!("{seed}:{k}\n").as_bytes())?;
                    }
                }
            }
        }
        let note = match (unmutated, row.note.is_empty()) {
            (false, _) => row.note,
            (true, true) => "unmutated".into(),
            (true, false) => format!("unmutated; {}", row.note),
        };
        row.note = note.replace(['\t', '\n'], " ");
        Ok(Some((row, canon)))
    }

    fn worker(&self, wk: usize) -> Result<()> {
        let (c, r) = (self.c, self.r);
        r.isolate(wk)?;
        let mut log = Vec::new();
        let mut w = Out { live: self.jobs == 1, buf: Vec::new() };
        let of = c.seeds.map_or(String::new(), |n| format!("/{n}"));
        'seeds: loop {
            let idx = self.next.fetch_add(1, Relaxed);
            if c.seeds.is_some_and(|n| idx >= n) {
                break;
            }
            let seed = c.first + idx;
            if self.complete.contains_key(&seed) {
                continue;
            }
            let tag = format!("[{}{of}] seed {seed}", idx + 1);
            let t = Instant::now();
            let rd = c.dir.join(format!("runs/{seed}"));
            fs::create_dir_all(&rd)?;
            let b = match r.baseline(seed, Some(&rd.join("baseline.log")), &mut log) {
                Ok(Some(b)) => b,
                Ok(None) => break,
                Err(e) if disk_full(&e) => return Err(e),
                Err(e) => {
                    let note = format!("baseline: {e:#}").replace(['\t', '\n'], " ");
                    let row = Row { seed, window: None, class: Class::Invalid, status: Status::None, finding: None, decisions: log.len(), partial: partial(&log), secs: t.elapsed().as_secs_f64(), note };
                    let mut g = self.tally.lock().unwrap();
                    g.planned = true;
                    self.record(&mut g, &row)?;
                    self.verdict(&mut g, &mut w, &tag, seed, Verdict::Incomplete, &format!(", {}", row.note))?;
                    continue;
                }
            };
            let ws = r.windows(&b.targets);
            let mut g = self.tally.lock().unwrap();
            // The plan, estimated from the first baseline.
            if !std::mem::replace(&mut g.planned, true) {
                let per = ws.iter().filter(|w| w.0 > 0).count() as u64 + 1;
                self.clear();
                match c.seeds {
                    Some(n) => println!("plan: {n} seeds, {} windows in seed {seed}, ~{} runs, est. {} (+ confirms)", ws.len(), n.saturating_mul(per), hms(n as f64 * per as f64 * b.secs / self.jobs as f64)),
                    None => println!("plan: open-ended, {} windows in seed {seed}, ~{per} runs a seed, est. {} a seed (+ confirms)", ws.len(), hms(per as f64 * b.secs)),
                }
            }
            self.say(&mut w, format!("{tag}: {}", run::telemetry(&log, b.targets.len(), b.secs)))?;
            self.show(&mut w, &g, false)?;
            drop(g);
            let (mut bad, mut gap) = (false, b.unnamed);
            for (k, target) in &ws {
                let Some((row, canon)) = self.window(seed, *k, target.as_ref(), &b, &rd, &tag, &mut log, &mut w)? else { break 'seeds };
                let unmutated = row.note.starts_with("unmutated");
                bad |= row.class == Class::Violation;
                gap |= unmutated || row.class == Class::Invalid;
                let mut g = self.tally.lock().unwrap();
                g.orders.extend(canon);
                self.record(&mut g, &row)?;
                let f = row.finding.map_or("-".into(), |i| i.to_string());
                let what = match row.status {
                    Status::New => format!("Violation → confirmed, {} → finding #{f} (new)", row.note),
                    Status::Repeat => format!("Violation → repeat of finding #{f}"),
                    Status::Unconfirmed => "Violation → not confirmed".into(),
                    Status::Invalid => format!("Violation → invalid: {}", row.note),
                    Status::None if row.class == Class::Invalid => format!("invalid: {}", row.note),
                    Status::None if row.note == IDLE => format!("{} ({IDLE})", row.class),
                    Status::None => row.class.to_string(),
                };
                self.say(&mut w, format!("{tag} window {k}/{}: {what}{}  {:.1}s", ws.len(), if unmutated { " (unmutated)" } else { "" }, row.secs))?;
                self.show(&mut w, &g, false)?;
            }
            // What comes after the failure or the deadline was never run.
            let why = match b.end {
                None => format!(", the baseline does not end within --timeout {}", c.cfg.timeout),
                Some(s) if !s.success() => format!(", the baseline already fails: {s}"),
                _ => String::new(),
            };
            let v = if bad {
                Verdict::Unsafe
            } else if gap || !why.is_empty() {
                Verdict::Incomplete
            } else if ws[0].0 == 0 {
                Verdict::NoWindows
            } else {
                Verdict::Safe
            };
            self.verdict(&mut self.tally.lock().unwrap(), &mut w, &tag, seed, v, &why)?;
        }
        if !w.buf.is_empty() {
            self.show(&mut w, &self.tally.lock().unwrap(), true)?;
        }
        Ok(())
    }
}

/// `run`. Exit status: 0, 3 a confirmed finding, 4 only unconfirmed Violations, 130 interrupted, 1 scheduler lost or no seed judged.
pub fn run(c: Campaign) -> Result<i32> {
    let dir = &c.dir;
    if c.resume {
        let old: Config = fs::read_to_string(dir.join("config")).with_context(|| format!("--resume: {} holds no campaign", dir.display()))?.parse().with_context(|| dir.join("config").display().to_string())?;
        ensure!(old == c.cfg, "--resume: the campaign differs from {} (the directory it is run from counts; only --seeds, --first-seed, --time, --jobs and -v may change)", dir.join("config").display());
    } else {
        ensure!(fs::read_dir(dir).map_or(true, |mut e| e.next().is_none()), "run: {} is not empty (--resume continues its campaign)", dir.display());
    }
    run::check_private(&c.cfg, Some(dir))?;
    if let Ok(cpus) = std::thread::available_parallelism() {
        if c.jobs > cpus.get() {
            eprintln!("warning: --jobs {} > {cpus} CPUs: runs compete for them, and more decisions turn partial", c.jobs);
        }
    }
    let r = Runner::new(c.cfg.clone(), c.verbose, c.time)?;
    println!("{}", r.alice);
    fs::create_dir_all(dir.join("runs")).with_context(|| dir.display().to_string())?;
    // Locked until we end, however that is: a second campaign here would drop the first one's unfinished seeds.
    let mut config = File::options().write(true).create_new(!c.resume).open(dir.join("config")).with_context(|| dir.join("config").display().to_string())?;
    config.try_lock().with_context(|| format!("does a campaign still run in {}?", dir.display()))?;
    if !c.resume {
        config.write_all(c.cfg.to_string().as_bytes())?;
        config.sync_all()?;
    }
    let sweep = Sweep::open(&c, &r)?;
    let sweep = &sweep;
    std::thread::scope(|s| {
        let ws: Vec<_> = (0..sweep.jobs)
            .map(|wk| {
                s.spawn(move || {
                    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sweep.worker(wk)));
                    if !matches!(done, Ok(Ok(()))) {
                        sweep.r.fatal.store(true, Relaxed);
                    }
                    done.unwrap_or_else(|p| std::panic::resume_unwind(p))
                })
            })
            .collect();
        ws.into_iter().map(|h| h.join().expect("worker panicked")).collect::<Result<Vec<()>>>()
    })
    .context("the campaign stops here; --resume reruns its unfinished seeds")?;
    sweep.clear();
    let t = sweep.tally.lock().unwrap();
    let found = sweep.found.lock().unwrap();

    let (stopped, lost, done) = (engine::stopped(), r.lost.load(Relaxed), t.done());
    if stopped {
        println!("interrupted: {done} seeds complete");
    } else if lost {
        println!("scheduler lost: {done} seeds complete");
    } else if c.seeds.is_none_or(|n| done < n) {
        println!("time limit: {done} seeds complete");
    }
    println!("campaign: {} seeds, {} runs, {} invalid, discovery {:.1}s", c.seeds.unwrap_or(done), t.total, t.invalid, t.time.as_secs_f64());
    let v: Vec<String> = VERDICTS.iter().map(|v| format!("{} {v}", t.verdicts.get(v).copied().unwrap_or(0))).collect();
    println!("seeds: {}", v.join(", "));
    println!("distinct partial orders: {}{}", t.orders.len(), if sweep.complete.is_empty() { "" } else { " (this session's runs only)" });
    println!("partial decisions: {}/{} ({:.0}%)", t.partial, t.decisions, 100.0 * t.partial as f64 / t.decisions.max(1) as f64);
    if t.unmutated > 0 {
        println!("unmutated: {}/{} runs never reached their target", t.unmutated, t.total);
    }
    if t.idle > 0 {
        println!("path unchanged: {}/{} runs, the mutation did nothing there", t.idle, t.total);
    }
    if t.unconfirmed > 0 {
        println!("unconfirmed: {}/{} runs, a Violation that no replay repeated ({})", t.unconfirmed, t.total, dir.join("runs.tsv").display());
    }
    println!("findings: {}", found.len());
    for (i, (d, runs)) in found.iter().enumerate() {
        let guilty = d.hold.as_ref().map_or("-".into(), hold);
        println!("finding #{}: {runs} runs, guilty {guilty}, {:?}, {}", i + 1, d.findings, dir.join(format!("findings/{}", i + 1)).display());
    }
    // Nothing was mutated: a wrong --attacker or CMD looks the same.
    let untested = |v: &Verdict| *v == Verdict::Incomplete || *v == Verdict::NoWindows && c.cfg.mutator.is_some();
    if c.cfg.mutator.is_some() && !t.verdicts.is_empty() && t.verdicts.keys().all(|v| *v == Verdict::NoWindows) {
        eprintln!("no windows: the attacker can't change any path that the program and its children use, so the mutator never ran");
    }
    Ok(if stopped { 130 } else if lost { 1 } else if !found.is_empty() { 3 } else if t.unconfirmed > 0 { 4 } else { t.verdicts.keys().all(untested) as i32 })
}

//! A campaign over check_use dedups to findings on `p`; over the corrected
//! bundle, none; at --jobs 4 the same; interrupted and resumed, the same.
//! Needs root, a running `scx_crfuzz gated` and cc:
//!   sudo env PATH=$PATH <test-binary> --ignored --test-threads=1 --nocapture

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::{chown, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

const D: &str = "/tmp/crfuzz_campaign";
/// Each seed runs every window, so each guilty hold on `p` is hit once per
/// seed: the second seed's are repeats.
const SEEDS: usize = 2;

/// A campaign's stdout, `--seeds` and the like in `opts`; fails unless it
/// exits `code`. Removes the canaries it kept.
fn campaign(dir: &Path, opts: &[&str], cmd: &[&str], m: &Path, layout: &Path, code: i32) -> String {
    let mut args = vec!["run", dir.to_str().unwrap(), "--attacker", "65534:65534"];
    args.extend(opts);
    args.extend(["--mutator", m.to_str().unwrap(), "--layout", layout.to_str().unwrap(), "--"]);
    args.extend(cmd);
    let child = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).args(&args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let pid = child.id();
    let res = child.wait_with_output().unwrap();
    let out = String::from_utf8_lossy(&res.stdout).into_owned();
    assert_eq!(res.status.code(), Some(code), "{out}\n{}", String::from_utf8_lossy(&res.stderr));
    forget(pid);
    eprintln!("{out}");
    out
}

/// Removes the canaries crfuzz `pid` kept.
fn forget(pid: u32) {
    for e in fs::read_dir("/var/lib/crfuzz").unwrap().flatten() {
        if e.file_name().to_string_lossy().starts_with(&format!("canary-{pid}-")) {
            fs::remove_dir_all(e.path()).unwrap();
        }
    }
}

/// Schedules under `DIR/runs/<seed>/`.
fn runs(dir: &Path) -> usize {
    let scheds = |s: fs::DirEntry| fs::read_dir(s.path()).unwrap().filter(|e| e.as_ref().unwrap().path().extension().is_some_and(|x| x == "sched")).count();
    fs::read_dir(dir.join("runs")).unwrap().map(|s| scheds(s.unwrap())).sum()
}

fn line<'a>(out: &'a str, prefix: &str) -> &'a str {
    out.lines().find_map(|l| l.strip_prefix(prefix)).unwrap_or_else(|| panic!("no {prefix:?}: {out}"))
}

/// The tests/replay.rs scenario: check_use on alice's `p`, her mutator swaps
/// `p` for a symlink into the current run's canary, layout resets `p`.
#[test]
#[ignore]
fn campaign_dedups() {
    let d = Path::new(D);
    let _ = fs::remove_dir_all(d);
    fs::create_dir_all(d.join("alice")).unwrap();
    let sut = d.join("check_use");
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/check_use.c");
    assert!(Command::new("cc").arg("-o").arg(&sut).arg(src).status().unwrap().success(), "cc failed");
    let p = d.join("alice/p");
    chown(d.join("alice"), Some(65534), Some(65534)).unwrap();
    let m = d.join("swap.sh");
    let script = format!(
        "#!/bin/sh\n[ \"$1\" = {p} ] || exit 0\nc=$(ls -dt /var/lib/crfuzz/canary-* | head -1)\nln -sfn \"$c/file\" {p}.new && mv -f {p}.new {p}\n",
        p = p.display()
    );
    fs::write(&m, script).unwrap();
    fs::set_permissions(&m, fs::Permissions::from_mode(0o755)).unwrap();
    let layout = d.join("layout.sh");
    fs::write(&layout, format!("#!/bin/sh\nrm -f {p}\n: > {p}\n", p = p.display())).unwrap();
    fs::set_permissions(&layout, fs::Permissions::from_mode(0o755)).unwrap();
    let (sut_s, p_s) = (sut.to_str().unwrap(), p.to_str().unwrap());

    let c = d.join("bug");
    // 3: a confirmed finding.
    let out = campaign(&c, &["--seeds", &SEEDS.to_string()], &[sut_s, p_s], &m, &layout, 3);
    assert!(line(&out, "campaign: ").contains(" 0 invalid"), "{out}");
    let n: usize = line(&out, "findings: ").parse().unwrap();
    assert!(n >= 1, "{out}");
    // Every finding's guilty hold is on `p`.
    assert_eq!(out.lines().filter(|l| l.starts_with("finding #") && l.contains(&format!(" {p_s}) in process 0, call "))).count(), n, "{out}");
    assert!(line(&out, "distinct partial orders: ").parse::<usize>().unwrap() >= 1, "{out}");
    assert_eq!(line(&out, "seeds: "), format!("0 safe, {SEEDS} unsafe, 0 incomplete, 0 no windows"), "{out}");
    // runs.tsv: header, then seed window class status finding ..., a row per
    // window and a schedule per row.
    let tsv = fs::read_to_string(c.join("runs.tsv")).unwrap();
    let rows: Vec<Vec<&str>> = tsv.lines().skip(1).map(|l| l.split('\t').collect()).collect();
    assert_eq!(runs(&c), rows.len(), "{tsv}");
    assert!(rows.iter().any(|r| r[3] == "repeat"), "{tsv}");
    // A new finding's window log: its discovery, then its confirmation, which shows the one hold guilty.
    let r = rows.iter().find(|r| r[3] == "new").unwrap();
    let wlog = fs::read_to_string(c.join(format!("runs/{}/{}.log", r[0], r[1]))).unwrap();
    let heads: Vec<&str> = wlog.lines().filter(|l| l.starts_with("== ")).collect();
    assert_eq!(heads, ["== discovery", "== confirm 1/3"], "{wlog}");
    assert!(fs::read_to_string(c.join(format!("runs/{}/baseline.log", r[0]))).unwrap().starts_with("== names\n== baseline\n"));
    for i in 1..=n {
        let f = c.join(format!("findings/{i}"));
        let mut want: Vec<String> = rows.iter().filter(|r| r[4] == i.to_string()).map(|r| format!("{}:{}", r[0], r[1])).collect();
        let seeds = fs::read_to_string(f.join("seeds")).unwrap();
        let mut got: Vec<String> = seeds.lines().map(String::from).collect();
        want.sort();
        got.sort();
        assert_eq!(got, want, "{tsv}");
        assert!(fs::read_to_string(f.join("schedule")).unwrap().contains("outcome Violation"));
    }

    let c = d.join("fixed");
    let out = campaign(&c, &["--seeds", &SEEDS.to_string(), "--first-seed", "5"], &[sut_s, p_s, "nofollow"], &m, &layout, 0);
    assert_eq!(line(&out, "findings: "), "0", "{out}");
    assert_eq!(line(&out, "seeds: "), format!("{SEEDS} safe, 0 unsafe, 0 incomplete, 0 no windows"), "{out}");
    // Seeds 5 and 6, counted from 1 within the run.
    let mut seeds: Vec<String> = fs::read_dir(c.join("runs")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    seeds.sort();
    assert_eq!(seeds, ["5", "6"]);
    assert_eq!(out.lines().filter_map(|l| l.strip_prefix("[2/2] seed 6: ")).last(), Some("safe"), "{out}");
    fs::remove_dir_all(d).unwrap();
}

/// A campaign's findings as `guilty <hold>, <findings>`, sorted: what dedup compares.
fn deduped(out: &str) -> Vec<String> {
    let mut v: Vec<String> = out.lines().filter(|l| l.starts_with("finding #")).map(|l| l[l.find("guilty ").unwrap()..l.rfind(", /").unwrap()].into()).collect();
    v.sort();
    v
}

/// --jobs: check_use at --jobs 4 with `alice` private
/// finds what --jobs 1 finds, the fixed SUT nothing, a finding replays on its
/// own, and the shared `alice` is never touched. The mutator finds its canary
/// by $CRFUZZ_CANARY; the layout restores `alice`'s contents in place.
#[test]
#[ignore]
fn campaign_jobs() {
    let d = Path::new("/tmp/crfuzz_jobs");
    let _ = fs::remove_dir_all(d);
    let alice = d.join("alice");
    fs::create_dir_all(&alice).unwrap();
    let sut = d.join("check_use");
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/check_use.c");
    assert!(Command::new("cc").arg("-o").arg(&sut).arg(src).status().unwrap().success(), "cc failed");
    let p = alice.join("p");
    fs::write(&p, "shared\n").unwrap();
    chown(&alice, Some(65534), Some(65534)).unwrap();
    let m = d.join("swap.sh");
    fs::write(&m, format!("#!/bin/sh\n[ \"$1\" = {p} ] || exit 0\nln -sfn \"$CRFUZZ_CANARY/file\" {p}.new && mv -f {p}.new {p}\n", p = p.display())).unwrap();
    let layout = d.join("layout.sh");
    fs::write(&layout, format!("#!/bin/sh\nrm -f {p}\n: > {p}\n", p = p.display())).unwrap();
    for f in [&m, &layout] {
        fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let (sut_s, p_s, a_s) = (sut.to_str().unwrap(), p.to_str().unwrap(), alice.to_str().unwrap());

    let one = campaign(&d.join("j1"), &["--seeds", "4", "--private", a_s], &[sut_s, p_s], &m, &layout, 3);
    let c = d.join("j4");
    let four = campaign(&c, &["--seeds", "4", "--jobs", "4", "--private", a_s], &[sut_s, p_s], &m, &layout, 3);
    assert!(!deduped(&one).is_empty());
    assert_eq!(deduped(&four), deduped(&one), "{one}\n{four}");
    assert!(line(&four, "campaign: ").contains(" 0 invalid"), "{four}");
    assert_eq!(line(&four, "seeds: "), "0 safe, 4 unsafe, 0 incomplete, 0 no windows", "{four}");
    let tsv = fs::read_to_string(c.join("runs.tsv")).unwrap();
    assert_eq!(runs(&c), tsv.lines().count() - 1, "{tsv}");
    assert_eq!(fs::read_to_string(&p).unwrap(), "shared\n", "a worker's layout reached the shared alice");
    assert!(!Path::new("/var/lib/crfuzz/work").read_dir().is_ok_and(|mut e| e.next().is_some()), "private copies left");

    // A J=4 finding replays alone, its `private` line set up again.
    let f = c.join("findings/1/schedule");
    assert!(fs::read_to_string(&f).unwrap().contains(&format!("\nprivate {a_s}\n")));
    let r = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).arg("replay").arg(&f).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let pid = r.id();
    let r = r.wait_with_output().unwrap();
    forget(pid);
    let out = String::from_utf8_lossy(&r.stdout);
    assert_eq!(r.status.code(), Some(3), "{out}");
    assert!(out.contains("\nconfirmed: Violation\n"), "{out}");

    let fixed = campaign(&d.join("fixed"), &["--seeds", "4", "--jobs", "4", "--private", a_s], &[sut_s, p_s, "nofollow"], &m, &layout, 0);
    assert_eq!(line(&fixed, "findings: "), "0", "{fixed}");
    fs::remove_dir_all(d).unwrap();
}

/// The rows of `DIR/<name>` (header dropped), columns `cols` of each, sorted.
fn table(dir: &Path, name: &str, cols: &[usize]) -> Vec<String> {
    let t = fs::read_to_string(dir.join(name)).unwrap();
    let mut v: Vec<String> = t.lines().skip(1).map(|l| l.split('\t').collect::<Vec<_>>()).map(|c| cols.iter().map(|&i| c[i]).collect::<Vec<_>>().join("\t")).collect();
    v.sort();
    v
}

/// Each finding as `guilty <hold>, <findings>` with its sorted seed:k lines.
fn findings(dir: &Path, out: &str) -> Vec<(String, Vec<String>)> {
    let f = |l: &str| {
        let mut seeds: Vec<String> = fs::read_to_string(dir.join(format!("findings/{}/seeds", &l[..l.find(':').unwrap()]))).unwrap().lines().map(String::from).collect();
        seeds.sort();
        (l[l.find("guilty ").unwrap()..l.rfind(", /").unwrap()].to_string(), seeds)
    };
    let mut v: Vec<_> = out.lines().filter_map(|l| l.strip_prefix("finding #")).map(f).collect();
    v.sort();
    v
}

/// A campaign whose disk was full resumes (RLIMIT_FSIZE cuts the files short
/// here), also after saving a finding failed halfway. Its finding, a copy of
/// the canary's file, replays under another umask, though the target writes an
/// archive to stdout. A target that fails by itself is not "safe".
#[test]
#[ignore]
fn full_disk_umask_and_stdout() {
    let d = Path::new("/tmp/crfuzz_full");
    let _ = fs::remove_dir_all(d);
    fs::create_dir_all(d.join("alice")).unwrap();
    chown(d.join("alice"), Some(65534), Some(65534)).unwrap();
    let (p, m, layout) = (d.join("alice/p"), d.join("swap.sh"), d.join("layout.sh"));
    fs::write(&m, format!("#!/bin/sh\n[ \"$1\" = {p} ] || exit 0\nln -sfn \"$CRFUZZ_CANARY/file\" {p}.new && mv -f {p}.new {p}\n", p = p.display())).unwrap();
    fs::write(&layout, format!("#!/bin/sh\nrm -f {0} {1}/leak\n: > {0}\n", p.display(), d.display())).unwrap();
    for f in [&m, &layout] {
        fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let c = d.join("c");
    // Its output is not to meet the limit.
    let run = |sh: &str, args: &[&str]| {
        let mut child = Command::new("sh").args(["-c", &format!("{sh}; exec \"$@\""), "sh", env!("CARGO_BIN_EXE_scx_crfuzz")]).args(args).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let code = child.wait().unwrap().code();
        forget(child.id());
        code
    };
    let copy = format!("tar cf - {0}; cat {0} > {1}/leak", p.display(), d.display());
    let args = |resume| {
        let mut v = vec!["run", c.to_str().unwrap(), "--attacker", "65534:65534", "--seeds", "1", "--mutator", m.to_str().unwrap(), "--layout", layout.to_str().unwrap()];
        v.extend(resume);
        v.extend(["--", "sh", "-c", &copy]);
        v
    };
    assert_eq!(run(":", &args(None)), Some(3));
    let config = fs::metadata(c.join("config")).unwrap().len();
    fs::remove_dir_all(&c).unwrap();
    assert_ne!(run(&format!("prlimit --fsize={} --pid $$", config + 50), &args(None)), Some(3));
    assert_ne!(run(&format!("prlimit --fsize={} --pid $$", config - 50), &args(Some("--resume"))), Some(3));
    // Saving the finding fails halfway: none is left, and what is left does not matter.
    fs::create_dir_all(c.join("findings/tmp/guilty")).unwrap();
    assert_eq!(run(":", &args(Some("--resume"))), Some(1));
    assert!(c.join("findings/tmp/schedule").exists() && !c.join("findings/1").exists());
    fs::remove_dir(c.join("findings/tmp/guilty")).unwrap();
    assert_eq!(run(":", &args(Some("--resume"))), Some(3), "resumed");
    let f = c.join("findings/1/schedule");
    assert_eq!(run(":", &["replay", f.to_str().unwrap()]), Some(3), "replay");
    assert_eq!(run("umask 077", &["replay", f.to_str().unwrap()]), Some(3), "umask");
    // -v shows the output of a run that fails before its target starts too.
    fs::write(&layout, "#!/bin/sh\necho why >&2; exit 1\n").unwrap();
    run(&format!("exec 2>{}/err", d.display()), &["replay", f.to_str().unwrap(), "-v"]);
    assert!(fs::read_to_string(d.join("err")).unwrap().contains("\nwhy\n"));
    let none = d.join("alice/none");
    // Fails, fails before any window, does not end.
    for (i, sut) in [format!("cat {}", none.display()), "exit 1".into(), format!("echo > {}; sleep 99", none.display())].iter().enumerate() {
        let b = d.join(format!("b{i}"));
        run(":", &["run", b.to_str().unwrap(), "--attacker", "65534:65534", "--seeds", "1", "--timeout", "5", "--mutator", m.to_str().unwrap(), "--", "sh", "-c", sut]);
        assert_eq!(table(&b, "seeds.tsv", &[1]), ["incomplete"], "{sut}");
    }
    fs::remove_dir_all(d).unwrap();
}

/// --resume: a 3-seed campaign stopped by SIGINT once seed 0 ends, then
/// `--resume`d, ends as the uninterrupted one: the same runs.tsv seeds,
/// windows, classes and finding numbers, seeds.tsv, findings and totals.
/// Other arguments, or no `--resume`, are refused.
#[test]
#[ignore]
fn campaign_resume() {
    let d = Path::new("/tmp/crfuzz_resume");
    let _ = fs::remove_dir_all(d);
    fs::create_dir_all(d.join("alice")).unwrap();
    let sut = d.join("check_use");
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/check_use.c");
    assert!(Command::new("cc").arg("-o").arg(&sut).arg(src).status().unwrap().success(), "cc failed");
    let p = d.join("alice/p");
    chown(d.join("alice"), Some(65534), Some(65534)).unwrap();
    let m = d.join("swap.sh");
    fs::write(&m, format!("#!/bin/sh\n[ \"$1\" = {p} ] || exit 0\nln -sfn \"$CRFUZZ_CANARY/file\" {p}.new && mv -f {p}.new {p}\n", p = p.display())).unwrap();
    let layout = d.join("layout.sh");
    fs::write(&layout, format!("#!/bin/sh\nrm -f {p}\n: > {p}\n", p = p.display())).unwrap();
    for f in [&m, &layout] {
        fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let cmd = [sut.to_str().unwrap(), p.to_str().unwrap()];

    let whole = d.join("whole");
    let want = campaign(&whole, &["--seeds", "3"], &cmd, &m, &layout, 3);

    // Stopped in seed 1.
    let c = d.join("part");
    let (ms, ls) = (m.to_str().unwrap(), layout.to_str().unwrap());
    let args = [&["run", c.to_str().unwrap(), "--attacker", "65534:65534", "--seeds", "3", "--mutator", ms, "--layout", ls, "--"][..], &cmd].concat();
    let mut child = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).args(&args).stdout(Stdio::piped()).spawn().unwrap();
    let mut so = BufReader::new(child.stdout.take().unwrap());
    let mut out = String::new();
    while !out.lines().any(|l| l == "[1/3] seed 0: unsafe") {
        assert!(so.read_line(&mut out).unwrap() > 0, "{out}");
    }
    assert!(Command::new("kill").args(["-INT", &child.id().to_string()]).status().unwrap().success());
    so.read_to_string(&mut out).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(130), "{out}");
    forget(child.id());
    eprintln!("{out}");
    assert_eq!(line(&out, "interrupted: "), "1 seeds complete", "{out}");
    assert_eq!(table(&c, "seeds.tsv", &[0]), ["0"]);
    assert!(c.join("runs/1").exists(), "nothing of seed 1 to drop");

    // 1: other arguments, or a non-empty DIR without --resume.
    campaign(&c, &["--resume", "--seeds", "3", "--timeout", "29"], &cmd, &m, &layout, 1);
    campaign(&c, &["--seeds", "3"], &cmd, &m, &layout, 1);
    let got = campaign(&c, &["--resume", "--seeds", "3"], &cmd, &m, &layout, 3);

    assert_eq!(table(&c, "runs.tsv", &[0, 1, 2, 4]), table(&whole, "runs.tsv", &[0, 1, 2, 4]));
    assert_eq!(table(&c, "seeds.tsv", &[0, 1]), table(&whole, "seeds.tsv", &[0, 1]));
    assert_eq!(table(&c, "seeds.tsv", &[0, 1]), ["0\tunsafe", "1\tunsafe", "2\tunsafe"]);
    assert_eq!(runs(&c), table(&c, "runs.tsv", &[0]).len());
    assert!(!findings(&c, &got).is_empty());
    assert_eq!(findings(&c, &got), findings(&whole, &want), "{want}\n{got}");
    let totals = |o: &str| line(o, "campaign: ").split(", discovery").next().unwrap().to_string();
    assert_eq!(totals(&got), totals(&want), "{want}\n{got}");
    assert_eq!(line(&got, "seeds: "), line(&want, "seeds: "));
    assert!(line(&got, "distinct partial orders: ").ends_with(" (this session's runs only)"), "{got}");
    fs::remove_dir_all(d).unwrap();
}

/// What is in DIR stays whole: one campaign at a time; a row cut short (inside the seed's number: `1` of `12`) and a
/// lost `seeds` do not matter; a disk without room for a canary, or on which the layout can't write, ends the campaign, and the seeds rerun.
#[test]
#[ignore]
fn store() {
    let d = Path::new("/tmp/crfuzz_store");
    let _ = fs::remove_dir_all(d);
    fs::create_dir(d).unwrap();
    let (m, layout, c) = (d.join("swap.sh"), d.join("layout.sh"), d.join("c"));
    fs::write(&layout, format!("#!/bin/sh\ncd {}\nrm -rf alice leak\nmkdir alice; echo mine > alice/p; sleep 0.2\nchown -R 65534:65534 alice\nmkdir /var/lib/crfuzz/store && rmdir /var/lib/crfuzz/store\n", d.display())).unwrap();
    fs::write(&m, format!("#!/bin/sh\ncd {}/alice\nln -s $CRFUZZ_CANARY/file new && mv -f new p\n", d.display())).unwrap();
    for f in [&m, &layout] {
        fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let cmd = format!("cat {0}/alice/p > {0}/leak", d.display());
    let start = |sh: &str, opts: &[&str]| {
        let mut p = Command::new("unshare");
        p.args(["-m", "sh", "-c", &format!("{sh}; exec \"$@\""), "sh", env!("CARGO_BIN_EXE_scx_crfuzz"), "run", c.to_str().unwrap(), "--attacker", "65534:65534"]);
        p.args(opts).args(["--mutator", m.to_str().unwrap(), "--layout", layout.to_str().unwrap(), "--", "sh", "-c", &cmd]);
        p.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
    };
    let end = |child: std::process::Child| {
        let pid = child.id();
        let r = child.wait_with_output().unwrap();
        forget(pid);
        (r.status.code(), format!("{}{}", String::from_utf8_lossy(&r.stdout), String::from_utf8_lossy(&r.stderr)))
    };
    let first = start(":", &["--seeds", "3"]);
    while !c.join("runs/0").exists() {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let second = end(start(":", &["--resume", "--seeds", "3"]));
    let first = end(first);

    let whole = fs::read_to_string(c.join("runs.tsv")).unwrap();
    fs::write(c.join("runs.tsv"), [whole.as_bytes(), b"1\t\xe2"].concat()).unwrap();
    fs::write(c.join("findings/1/seeds"), "").unwrap();
    let cut = end(start(":", &["--resume", "--seeds", "3"]));
    let seeds = fs::read_to_string(c.join("findings/1/seeds")).unwrap_or_default();

    let full = end(start("mount -t tmpfs -o nr_inodes=5,mode=755 none /var/lib/crfuzz", &["--resume", "--seeds", "5"]));
    let ro = end(start("mount -t tmpfs -o ro,mode=755 none /var/lib/crfuzz", &["--resume", "--seeds", "5"]));
    let left = table(&c, "seeds.tsv", &[0, 1]);
    let room = end(start(":", &["--resume", "--seeds", "5"]));
    let all = table(&c, "seeds.tsv", &[0, 1]);
    fs::remove_dir_all(d).unwrap();
    assert!(second.0 == Some(1) && second.1.contains("does a campaign still run"), "{second:?}");
    assert!(first.0 == Some(3) && first.1.contains("\nseeds: 0 safe, 3 unsafe,"), "{first:?}");
    assert!(cut.0 == Some(3) && cut.1.contains("\nfinding #1: 3 runs"), "{cut:?}");
    assert_eq!(seeds, "0:1\n1:1\n2:1\n");
    assert!(full.0 == Some(1) && full.1.contains("No space left on device"), "{full:?}");
    assert!(ro.0 == Some(1) && ro.1.contains("Read-only file system"), "{ro:?}");
    assert_eq!(left, ["0\tunsafe", "1\tunsafe", "2\tunsafe"]);
    assert!(room.0 == Some(3) && all.len() == 5 && all.iter().all(|s| s.ends_with("unsafe")), "{room:?}");
}

/// A mount the SUT was tricked into making inside the canary keeps its files
/// when the campaign stops while confirming.
#[test]
#[ignore]
fn interrupted_confirm_spares_mounts() {
    let d = Path::new("/tmp/crfuzz_mounted");
    let (alice, p, data) = (d.join("alice"), d.join("alice/p"), d.join("precious/data"));
    let umount = |at: &Path| Command::new("umount").arg("-q").arg(at).status().unwrap().success();
    umount(&p);
    let _ = fs::remove_dir_all(d);
    fs::create_dir_all(&alice).unwrap();
    chown(&alice, Some(65534), Some(65534)).unwrap();
    fs::create_dir(d.join("precious")).unwrap();
    fs::write(&data, "important").unwrap();
    let (m, layout) = (d.join("swap.sh"), d.join("layout.sh"));
    fs::write(&m, format!("#!/bin/sh\n[ \"$1\" = {p} ] || exit 0\nrmdir {p} && ln -s \"$CRFUZZ_CANARY/dir\" {p}\n", p = p.display())).unwrap();
    // The sleep leaves time to interrupt the confirmation.
    fs::write(&layout, format!("#!/bin/sh\n[ -L {p} ] && rm {p} || umount -q {p}\nmkdir -p {p}; sleep 0.3\n", p = p.display())).unwrap();
    for f in [&m, &layout] {
        fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz"))
        .args(["run", d.join("c").to_str().unwrap(), "--attacker", "65534:65534", "--seeds", "1", "--mutator", m.to_str().unwrap(), "--layout", layout.to_str().unwrap()])
        .args(["--", "mount", "--bind", d.join("precious").to_str().unwrap(), p.to_str().unwrap()])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines().map(Result::unwrap);
    lines.by_ref().find(|l| l.ends_with(": Violation, confirming")).expect("a violation");
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    lines.for_each(drop);
    let code = child.wait().unwrap().code();
    let kept = fs::read_to_string(&data);
    let canaries = fs::read_dir("/var/lib/crfuzz").unwrap().map(|e| e.unwrap().path());
    // What repeats it is saved.
    let saved = fs::read_dir(d.join("c/runs/0")).unwrap().filter(|e| fs::read_to_string(e.as_ref().unwrap().path()).unwrap().contains("\noutcome Violation\n")).count();
    let mounts = canaries.filter(|c| c.file_name().unwrap().to_string_lossy().starts_with(&format!("canary-{}-", child.id()))).filter(|c| umount(&c.join("dir"))).count();
    umount(&p);
    forget(child.id());
    fs::remove_dir_all(d).unwrap();
    assert!(code == Some(130) && mounts > 0 && saved == 1, "{code:?}, {mounts} mounts, {saved} schedules");
    assert_eq!(kept.unwrap(), "important");
}

/// The use is a window of its own, and the mutator gets the path alice can rebind: a `chdir`, the new name of a
/// `rename`, a name behind a procfs magic link; the same call on the same path in a second process.
#[test]
#[ignore]
fn every_use_is_a_window() {
    // On the canary's file system, for the rename.
    let d = Path::new("/var/tmp/crfuzz_uses");
    let _ = fs::remove_dir_all(d);
    fs::create_dir(d).unwrap();
    let (sut, m, layout) = (d.join("uses"), d.join("swap.sh"), d.join("layout.sh"));
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/uses.c");
    assert!(Command::new("cc").arg("-o").arg(&sut).arg(src).status().unwrap().success(), "cc failed");
    fs::write(&layout, format!("#!/bin/sh\ncd {}\nrm -rf alice x leak\nmkdir -p alice/d; echo > x; echo mine > alice/d/file; ln -s /dev/stdout alice/out\nchown -hR 65534:65534 alice\n", d.display())).unwrap();
    // The directory above the use, as she finds it from the path she is given.
    let swap = format!("#!/bin/sh\ncd {}\ncase $1 in alice/out) ln -sfn \"$CRFUZZ_CANARY/file\" alice/out; exit;; alice/d|*/d/new|*/d/file) ;; *) exit 0;; esac\nmv alice/d alice/old && ln -s \"$CRFUZZ_CANARY\" alice/d\n", d.display());
    fs::write(&m, swap).unwrap();
    for f in [&m, &layout] {
        fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let kinds = ["chdir", "rename", "magic", "twice", "stdout"];
    let found = kinds.map(|how| {
        let args = ["run", d.join(how).to_str().unwrap(), "--attacker", "65534:65534", "--seeds", "1", "--mutator", m.to_str().unwrap(), "--layout", layout.to_str().unwrap(), "--"].map(String::from);
        let twice = format!("cd {}; grep -q mine alice/d/file && cat alice/d/file > leak; true", d.display());
        let stdout = format!("cd {}; echo > alice/out", d.display());
        let cmd = match how {
            "twice" => ["sh", "-c", &twice],
            "stdout" => ["sh", "-c", &stdout],
            _ => [sut.to_str().unwrap(), how, d.to_str().unwrap()],
        };
        let child = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).args(args).args(cmd).stdout(Stdio::piped()).spawn().unwrap();
        let pid = child.id();
        let r = child.wait_with_output().unwrap();
        forget(pid);
        (how, r.status.code())
    });
    fs::remove_dir_all(d).unwrap();
    assert_eq!(found, kinds.map(|how| (how, Some(3))));
}

/// A temp file with random letters in its name: a violation beside it and one on it are confirmed and replay.
/// One that no replay repeats is no success.
#[test]
#[ignore]
fn random_names_replay() {
    let d = Path::new("/tmp/crfuzz_names");
    let _ = fs::remove_dir_all(d);
    fs::create_dir_all(d.join("hers")).unwrap();
    chown(d.join("hers"), Some(65534), Some(65534)).unwrap();
    let (m, layout) = (d.join("swap.sh"), d.join("layout.sh"));
    fs::write(&layout, format!("#!/bin/sh\ncd {}\nrm -rf alice leak\nmkdir alice; echo mine > alice/p\nchown -R 65534:65534 alice\n", d.display())).unwrap();
    let swap = format!("#!/bin/sh\ncd {}\ncase $1 in $CRFUZZ_AT) ;; *) exit 0;; esac\n[ -z \"$CRFUZZ_ONCE\" ] || mkdir hers/done || exit 0\nln -s \"$CRFUZZ_CANARY/file\" alice/new && mv -f alice/new \"$1\"\n", d.display());
    fs::write(&m, swap).unwrap();
    for f in [&m, &layout] {
        fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let run = |args: &[&str], at: &str, once: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).args(args).env("CRFUZZ_AT", at).env("CRFUZZ_ONCE", once).stdout(Stdio::null()).spawn().unwrap();
        let code = child.wait().unwrap().code();
        forget(child.id());
        code
    };
    let cmd = format!("cd {}; t=$(mktemp alice/t.XXXXXX); echo mine > $t; cat alice/p $t > leak; rm $t", d.display());
    let got = [("beside", "alice/p", ""), ("on", "alice/t.*", ""), ("once", "alice/p", "1")].map(|(name, at, once)| {
        let c = d.join(name);
        let code = run(&["run", c.to_str().unwrap(), "--attacker", "65534:65534", "--seeds", "2", "--mutator", m.to_str().unwrap(), "--layout", layout.to_str().unwrap(), "--", "sh", "-c", &cmd], at, once);
        let status = table(&c, "runs.tsv", &[3]);
        let f = c.join("findings/1/schedule");
        (name, code, status.iter().any(|s| s == "unconfirmed"), f.exists().then(|| run(&["replay", f.to_str().unwrap()], "", "")).flatten())
    });
    // A name that only some seeds come to reads the same whichever seed runs first.
    let race = format!("cd {}; for x in ann bob; do (mkdir alice/l 2>/dev/null && echo $x > alice/w) & done; wait; read x < alice/w; cat alice/p.$x; true", d.display());
    let steps = |name: &str, first: usize, seeds: &str| {
        let c = d.join(name);
        run(&["run", c.to_str().unwrap(), "--attacker", "65534:65534", "--seeds", seeds, "--first-seed", &first.to_string(), "--layout", layout.to_str().unwrap(), "--", "sh", "-c", &race], "", "");
        move |seed: usize| fs::read_to_string(c.join(format!("runs/{seed}/0.sched"))).unwrap().lines().filter(|l| l.starts_with("step ")).map(String::from).collect::<Vec<_>>()
    };
    let all = steps("all", 0, "8");
    let k = (1..8).find(|&k| all(k).iter().any(|l| l.ends_with("alice/p.<n>"))).expect("a seed that ends the race otherwise than seed 0");
    let (one, want) = (steps("one", k, "1")(k), all(k));
    fs::remove_dir_all(d).unwrap();
    assert_eq!(one, want);
    assert_eq!(got, [("beside", Some(3), false, Some(3)), ("on", Some(3), false, Some(3)), ("once", Some(4), true, None)]);
}

/// The target's date is the files': a job on what is over a week old finds alice's file, and its schedule replays.
#[test]
#[ignore]
fn old_files_are_old() {
    let d = Path::new("/tmp/crfuzz_old");
    let _ = fs::remove_dir_all(d);
    fs::create_dir(d).unwrap();
    let (m, layout, c) = (d.join("swap.sh"), d.join("layout.sh"), d.join("c"));
    fs::write(&layout, format!("#!/bin/sh\ncd {}\nrm -rf alice leak\nmkdir alice; echo mine > alice/p; touch -d @$((${{CRFUZZ_DATE:?}} - 864000)) alice/p\nchown -R 65534:65534 alice\n", d.display())).unwrap();
    fs::write(&m, format!("#!/bin/sh\ncd {}\ncase $1 in *alice/p) ln -s \"$CRFUZZ_CANARY/file\" alice/new && mv -f alice/new alice/p;; esac\n", d.display())).unwrap();
    for f in [&m, &layout] {
        fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let job = format!("cd {}; find alice -type f -mtime +7 -exec cat {{}} + > leak", d.display());
    campaign(&c, &["--seeds", "1"], &["sh", "-c", &job], &m, &layout, 3);
    let mut r = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).arg("replay").arg(c.join("findings/1/schedule")).spawn().unwrap();
    let code = r.wait().unwrap().code();
    forget(r.id());
    fs::remove_dir_all(d).unwrap();
    assert_eq!(code, Some(3));
}

/// A target that serves a file system to itself ends as invalid: our lookup there waits for a task that waits for us,
/// be it for a path or, with the root in there at the end, the probe's.
/// Needs `fuse-overlayfs`.
#[test]
#[ignore]
fn own_fuse_mount_does_not_hang() {
    let d = Path::new("/tmp/crfuzz_own_fuse");
    let umount = || Command::new("umount").arg("-ql").arg(d.join("m")).status().unwrap();
    umount();
    let _ = fs::remove_dir_all(d);
    for s in ["low/var/lib/crfuzz", "up", "work", "m"] {
        fs::create_dir_all(d.join(s)).unwrap();
    }
    fs::write(d.join("jail.c"), "#include <unistd.h>\nint main(void) { _exit(chroot(\"m\")); }\n").unwrap();
    assert!(Command::new("cc").arg("-o").arg(d.join("jail")).arg(d.join("jail.c")).status().unwrap().success(), "cc failed");
    let outs = ["ls m", "exec ./jail"].map(|last| {
        let sut = format!("cd {}; fuse-overlayfs -o lowerdir=low,upperdir=up,workdir=work m && {last}", d.display());
        let t = std::time::Instant::now();
        let mut child = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).args(["run", d.join(&last[..2]).to_str().unwrap(), "--attacker", "65534:65534", "--seeds", "1", "--", "sh", "-c", &sut]).stdout(Stdio::piped()).spawn().unwrap();
        while child.try_wait().unwrap().is_none() {
            if t.elapsed().as_secs() > 25 {
                child.kill().unwrap();
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let mut out = String::new();
        child.stdout.take().unwrap().read_to_string(&mut out).unwrap();
        forget(child.id());
        umount();
        (last, t.elapsed(), out)
    });
    fs::remove_dir_all(d).unwrap();
    assert!(outs.iter().all(|o| o.2.contains("(FUSE)")), "{outs:?}");
}

/// Campaigns of one window: exit code, runs of the target, and whether they say the guilty hold or what is wrong.
#[test]
#[ignore]
fn confirmation() {
    let d = Path::new("/tmp/crfuzz_confirm");
    let _ = fs::remove_dir_all(d);
    fs::create_dir(d).unwrap();
    let (m, layout) = (d.join("swap.sh"), d.join("layout.sh"));
    // The runs CRFUZZ_BAD fail, run CRFUZZ_SLOW outlasts `--time`. 1: names, 2: baseline, 3: discovery, 4: confirmation.
    fs::write(&layout, format!("#!/bin/sh\ncd {}\nrm -rf alice leak more\nmkdir alice; echo mine > alice/p; touch alice/q\nchown -R 65534:65534 alice\necho >> runs; n=$(wc -l < runs)\n[ $n != $CRFUZZ_SLOW ] || sleep 5\ncase $CRFUZZ_BAD in *$n*) exit 1; esac\n", d.display())).unwrap();
    fs::write(&m, format!("#!/bin/sh\ncd {}\n[ $1 = alice/p ] || exit 0\nln -s $CRFUZZ_CANARY/file alice/new && mv -f alice/new alice/p\n", d.display())).unwrap();
    for f in [&m, &layout] {
        fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
    }
    // The second copy is made once.
    let extra = "cat alice/p > leak; grep -q mine leak || { mkdir once && cp leak more; } 2>/dev/null; true";
    let deep = "f() { if [ $1 = 0 ]; then cat alice/p > leak; else (f $(($1 - 1))); true; fi; }; f 17";
    // A window above, none at the bottom.
    let half = "cat alice/p > /dev/null; f() { if [ $1 = 0 ]; then cat alice/p > /dev/null; else (f $(($1 - 1))); true; fi; }; f 17";
    let first = "mkdir ran 2>/dev/null && exit 7; cat alice/p > leak";
    let cases = [("one", "cat alice/p > leak", "0", "0"), ("extra", extra, "0", "0"), ("error", "cat alice/p > leak", "4", "0"), ("broken", "cat alice/p > leak", "456", "0"), ("time", "cat alice/p > leak", "0", "3"), ("first", first, "0", "0"), ("deep", deep, "0", "0"), ("half", half, "0", "0"), ("bare", deep, "0", "0"), ("none", "true", "0", "0"), ("idle", "cat alice/q", "0", "0")];
    let got = cases.map(|(name, cmd, bad, slow)| {
        let _ = fs::remove_file(d.join("runs"));
        // Without a mutator no window is missed.
        let opt = if name == "bare" { ("--timeout", "30") } else { ("--mutator", m.to_str().unwrap()) };
        let args = ["run", d.join(name).to_str().unwrap(), "--attacker", "65534:65534", "--seeds", "1", "--time", "4", opt.0, opt.1, "--layout", layout.to_str().unwrap(), "--", "sh", "-c", cmd].map(String::from);
        let child = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).current_dir(d).args(args).env("CRFUZZ_BAD", bad).env("CRFUZZ_SLOW", slow).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let pid = child.id();
        let r = child.wait_with_output().unwrap();
        forget(pid);
        let (out, err) = (String::from_utf8_lossy(&r.stdout), String::from_utf8_lossy(&r.stderr));
        eprintln!("== {name}\n{out}{err}");
        let told = match name {
            "first" => err.contains("names the paths, failed (exit status: 7)"),
            "deep" | "half" => (out.contains("16 generations") || err.contains("16 generations")) && out.contains(" 1 incomplete"),
            "bare" | "none" => out.contains(" 1 no windows"),
            "idle" => out.contains("window 1/1: Clean (path unchanged)") && out.contains("path unchanged: 1/1 runs"),
            "broken" => fs::read_to_string(d.join("broken/runs.tsv")).unwrap().contains("\tViolation\tinvalid\t"),
            _ => out.contains("  guilty: step "),
        };
        (name, r.status.code(), fs::read_to_string(d.join("runs")).unwrap().lines().count(), told)
    });
    fs::remove_dir_all(d).unwrap();
    assert_eq!(got, [("one", Some(3), 4, true), ("extra", Some(3), 4, true), ("error", Some(3), 5, true), ("broken", Some(4), 6, true), ("time", Some(3), 4, true), ("first", Some(3), 4, true), ("deep", Some(1), 2, true), ("half", Some(1), 3, true), ("bare", Some(0), 2, true), ("none", Some(1), 2, true), ("idle", Some(0), 3, true)]);
}

/// A run is invalid if a task outlives SIGKILL: it waits in the kernel, for a file system that is frozen.
#[test]
#[ignore]
fn unkillable_task_voids_the_run() {
    let d = Path::new("/tmp/crfuzz_frozen");
    let at = d.join("m");
    let sh = |s: &str| assert!(Command::new("sh").args(["-c", s]).stdout(Stdio::null()).status().unwrap().success(), "{s}");
    let _ = Command::new("sh").args(["-c", &format!("fsfreeze -u {0}; umount {0}", at.display())]).stderr(Stdio::null()).status();
    let _ = fs::remove_dir_all(d);
    fs::create_dir_all(&at).unwrap();
    sh(&format!("truncate -s 16M {0}/img && mkfs.ext4 -q {0}/img && mount -o loop {0}/img {0}/m && fsfreeze -f {0}/m", d.display()));
    let out = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).args(["run", d.join("c").to_str().unwrap(), "--attacker", "65534:65534", "--seeds", "1", "--timeout", "2", "--"]).args(["sh", "-c", &format!("echo > {}/f & sleep 0.1", at.display())]).output().unwrap();
    sh(&format!("fsfreeze -u {0}; for i in $(seq 50); do umount {0} && exit; sleep 0.1; done 2>/dev/null; exit 1", at.display()));
    fs::remove_dir_all(d).unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("outlived SIGKILL"), "{out:?}");
}

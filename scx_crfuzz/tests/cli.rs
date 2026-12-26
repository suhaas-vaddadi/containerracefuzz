//! The judged CLI. `missing_attacker_refused`, `usage_errors_exit_2`,
//! `private_refused` and `containerd_preflight_refused` need nothing; the
//! rest need root and a running `scx_crfuzz gated`:
//!   sudo env PATH=$PATH <test-binary> --ignored --test-threads=1 --nocapture

use std::fs;
use std::process::{Command, Output, Stdio};

/// crfuzz's output and pid (which names its canaries).
fn crfuzz(args: &[&str]) -> (Output, u32) {
    crfuzz_in(".", &[], args)
}

fn crfuzz_in(cwd: &str, env: &[(&str, &str)], args: &[&str]) -> (Output, u32) {
    let child = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).current_dir(cwd).envs(env.iter().copied()).args(args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let pid = child.id();
    (child.wait_with_output().unwrap(), pid)
}

/// Canaries crfuzz `pid` left in /var/lib/crfuzz.
fn left(pid: u32) -> Vec<String> {
    let Ok(rd) = fs::read_dir("/var/lib/crfuzz") else { return vec![] };
    rd.filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| n.starts_with(&format!("canary-{pid}-"))).collect()
}

/// No --attacker (never inferred), refused with the usage error before any
/// canary.
#[test]
fn missing_attacker_refused() {
    let (out, pid) = crfuzz(&["run", "/tmp/crfuzz_cli_none", "--seeds", "1", "--", "/bin/true"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("--attacker is required") && err.contains("usage:"), "{err}");
    assert!(left(pid).is_empty());
}

/// Bad or missing arguments: the usage on stderr, exit 2, never a panic.
/// --help and --version: stdout, exit 0.
#[test]
fn usage_errors_exit_2() {
    fn run<'a>(rest: &[&'a str]) -> Vec<&'a str> {
        [&["run", "/tmp/crfuzz_cli_none", "--attacker", "1:1"], rest].concat()
    }
    for args in [
        vec![],
        vec!["fuzz"],
        vec!["run"],
        run(&["--seeds"]),
        run(&["--seeds", "x", "--", "/bin/true"]),
        run(&["--timeout", "-1", "--seeds", "1", "--", "/bin/true"]),
        run(&["--timeout", "0", "--seeds", "1", "--", "/bin/true"]),
        run(&["--timeout", "31", "--seeds", "1", "--", "/bin/true"]),
        run(&["--seeds", "0", "--", "/bin/true"]),
        run(&["--time", "0", "--", "/bin/true"]),
        run(&["--time", "1d", "--", "/bin/true"]),
        run(&["--time"]),
        run(&["--oracle"]),
        run(&["--seeds", "1", "--bogus", "--", "/bin/true"]),
        run(&["--seeds", "1"]),
        run(&["--seeds", "1", "--"]),
        run(&["--jobs", "2", "--", "/bin/true"]),
        run(&["--jobs", "0", "--private", "/tmp", "--", "/bin/true"]),
        run(&["--time", "18446744073709551615", "--", "/bin/true"]),
        vec!["run", "/tmp/crfuzz_cli_none", "--attacker", "1", "--seeds", "1", "--", "/bin/true"],
        vec!["run", "/tmp/crfuzz_cli_none", "--attacker", "nobody:nobody", "--seeds", "1", "--", "/bin/true"],
        vec!["replay"],
        vec!["replay", "a", "b"],
        vec!["gated", "x"],
        vec!["status", "x"],
        vec!["containerd", "--bogus"],
        vec!["containerd", "--seeds", "0"],
        vec!["containerd", "--jobs"],
        vec!["containerd", "--time", "1d"],
        vec!["containerd", "--attacker", "1"],
        vec!["containerd", "--oracle"],
    ] {
        let (out, _) = crfuzz(&args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(err.contains("usage:") && !err.contains("panicked"), "{args:?}: {err}");
    }
    for (args, want) in [(&["--help"][..], "usage:"), (&["-h"], "usage:"), (&["run", "--help"], "usage:"), (&["--version"], "scx_crfuzz "), (&["-V"], "scx_crfuzz ")] {
        let (out, _) = crfuzz(args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stdout).starts_with(want), "{args:?}");
    }
}

#[test]
fn not_utf8_refused() {
    let arg = std::os::unix::ffi::OsStrExt::from_bytes(b"\xff");
    let out = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).args(["run", "/tmp/crfuzz_cli_none", "--attacker", "1:1", "--", "/bin/true"]).arg::<&std::ffi::OsStr>(arg).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.code() == Some(2) && err.starts_with(r#""\xFF": not UTF-8"#), "{err}");
}

/// `| head` that has read enough: no panic.
#[test]
fn closed_pipe_ends_it() {
    let (r, w) = std::io::pipe().unwrap();
    drop(r);
    let out = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).arg("--help").stdout(w).stderr(Stdio::piped()).output().unwrap();
    assert_eq!(std::os::unix::process::ExitStatusExt::signal(&out.status), Some(libc::SIGPIPE), "{}", String::from_utf8_lossy(&out.stderr));
}

/// A mutator that alice can't execute, or a layout that nobody can: refused before the target runs. Needs root.
#[test]
#[ignore]
fn programs_refused() {
    use std::os::unix::fs::PermissionsExt;
    let d = "/tmp/crfuzz_cli_programs";
    let _ = fs::remove_dir_all(d);
    fs::create_dir(d).unwrap();
    let p = format!("{d}/prog");
    fs::write(&p, "#!/bin/sh\n").unwrap();
    for (flag, mode) in [("--mutator", 0o700), ("--layout", 0o644), ("--oracle", 0o644)] {
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        let (out, _) = crfuzz(&["run", &format!("{d}/out"), "--seeds", "1", "--attacker", "65534:65534", flag, &p, "--", "touch", &format!("{d}/ran")]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.code() == Some(1) && err.contains(&format!("{}: FAIL: {p}: uid ", &flag[2..])), "{err}");
        assert_eq!(fs::read_dir(d).unwrap().count(), 1, "{flag}: the target ran");
    }
    fs::remove_dir_all(d).unwrap();
}

/// Else every run would be invalid: an open-ended campaign without end.
#[test]
fn wrong_date_refused() {
    for d in ["", "yesterday", "-1", "1.5"] {
        let (out, _) = crfuzz_in(".", &[("CRFUZZ_DATE", d)], &["run", "/tmp/crfuzz_cli_none", "--attacker", "1:1", "--seeds", "1", "--", "/bin/true"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains("not Unix seconds"), "{d:?}");
    }
}

/// `--private` overlapping the canaries or holding DIR, or not a directory:
/// refused before anything starts (DIR never created).
#[test]
fn private_refused() {
    let d = "/tmp/crfuzz_cli_private/out";
    for (private, why) in [("/var/lib", "where the canaries must stay shared"), ("/tmp", "holds DIR"), ("/etc/passwd", "not a directory")] {
        let (out, pid) = crfuzz(&["run", d, "--attacker", "1:1", "--jobs", "2", "--private", private, "--", "/bin/true"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{private}: {err}");
        assert!(err.contains(why), "{private}: {err}");
        assert!(left(pid).is_empty() && !std::path::Path::new(d).exists());
    }
}

/// Refused in a pid namespace, where the pids in the gate's maps are other
/// processes'.
#[test]
#[ignore]
fn pid_namespace_refused() {
    let d = "/tmp/crfuzz_cli_pidns";
    let _ = fs::remove_dir_all(d);
    let out = Command::new("unshare")
        .args(["-pf", "--mount-proc", env!("CARGO_BIN_EXE_scx_crfuzz"), "run", d, "--seeds", "1", "--attacker", "65534:65534", "--", "/bin/true"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.code() == Some(1) && err.contains("initial pid namespace"), "{}{err}", String::from_utf8_lossy(&out.stdout));
    let _ = fs::remove_dir_all(d);
}

/// containerd: its preflight's failures listed (here the image), before D
/// is touched.
#[test]
fn containerd_preflight_refused() {
    let d = "/tmp/crfuzz_cli_containerd";
    let _ = fs::remove_dir_all(d);
    let (out, _) = crfuzz(&["containerd", "--dir", d, "--image", "/nonexistent", "--seeds", "1"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("busybox image: FAIL: /nonexistent: ") && !err.contains(": ok"), "{err}");
    assert!(!std::path::Path::new(d).exists());
}

/// containerd's D, refused and untouched (it is wiped, and its scripts run
/// as root): non-empty without the marker, or it or an ancestor not root's. Needs root, the
/// target's preflight to pass (containerd, ctr, runc, /usr/bin/busybox).
#[test]
#[ignore]
fn containerd_dir_refused() {
    use std::os::unix::fs::chown;
    let d = "/tmp/crfuzz_cli_containerd_dir";
    let _ = fs::remove_dir_all(d);
    fs::create_dir(d).unwrap();
    fs::write(format!("{d}/keep"), "").unwrap();
    fs::write(format!("{d}/sut.sh"), "").unwrap();
    let refused = |why: &str| {
        let (out, _) = crfuzz(&["containerd", "--dir", d, "--seeds", "1"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains(why), "{err}");
        let mut left: Vec<String> = fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        left.sort();
        left
    };
    assert_eq!(refused("not a containerd scenario"), ["keep", "sut.sh"]);
    fs::write(format!("{d}/.crfuzz-containerd"), "").unwrap();
    chown(d, Some(65534), Some(65534)).unwrap();
    assert_eq!(refused(&format!("--dir {d}: not root-only")), [".crfuzz-containerd", "keep", "sut.sh"]);
    // An ancestor alice owns (0755): refused, nothing created in it.
    fs::remove_dir_all(d).unwrap();
    fs::create_dir(d).unwrap();
    chown(d, Some(65534), Some(65534)).unwrap();
    let (out, _) = crfuzz(&["containerd", "--dir", &format!("{d}/x"), "--seeds", "1"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains(&format!("{d} is not root-only")), "{err}");
    assert_eq!(fs::read_dir(d).unwrap().count(), 0);
    // A name that containerd or ctr can't use.
    chown(d, Some(0), Some(0)).unwrap();
    for name in ["a,b", "a\"b", "a=b", "a%20b", "a?b", "a#b", "a\nb", &"x".repeat(89 - d.len())] {
        let (out, _) = crfuzz(&["containerd", "--dir", &format!("{d}/{name}"), "--seeds", "1"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.code() == Some(1) && err.contains("pass another"), "{name:?}: {err}");
        assert_eq!(fs::read_dir(d).unwrap().count(), 0, "{name:?}");
    }
    fs::remove_dir_all(d).unwrap();
}

/// containerd's D is left alone while a campaign runs in it. Needs what `containerd_dir_refused` does.
#[test]
#[ignore]
fn containerd_in_use_refused() {
    let d = "/tmp/crfuzz_cli_containerd_in_use";
    let _ = fs::remove_dir_all(d);
    fs::create_dir_all(format!("{d}/campaign")).unwrap();
    fs::write(format!("{d}/.crfuzz-containerd"), "").unwrap();
    fs::write(format!("{d}/used"), "").unwrap();
    let config = fs::File::create(format!("{d}/campaign/config")).unwrap();
    config.lock().unwrap();
    let (out, _) = crfuzz(&["containerd", "--dir", d, "--seeds", "1", "--resume"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.code() == Some(1) && err.contains("does a campaign still run"), "{err}");
    assert!(std::path::Path::new(&format!("{d}/used")).exists());
    fs::remove_dir_all(d).unwrap();
}

/// A containerd schedule replays from another directory with another
/// environment. Needs what `containerd_dir_refused` does.
#[test]
#[ignore]
fn containerd_replays_elsewhere() {
    let d = "/tmp/crfuzz_cli_containerd_replay";
    let _ = fs::remove_dir_all(d);
    let run = |cwd: &str, tmp: &str, code: i32, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).current_dir(cwd).env("TMPDIR", tmp).env("XDG_RUNTIME_DIR", tmp).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(code), "{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    };
    run("/", "/var/tmp", 0, &["containerd", "--dir", d, "--seeds", "1"]);
    // In sticky /tmp alice could plant what containerd looks for in its directory.
    run("/tmp", "/tmp", 0, &["replay", &format!("{d}/campaign/runs/0/1.sched")]);
    fs::remove_dir_all(d).unwrap();
}

/// Preflight: as root with the gate running every check passes; as alice
/// `check` and `run` fail on root, `run` listing only the failures. Needs setpriv.
#[test]
#[ignore]
fn preflight() {
    let (out, _) = crfuzz(&["check"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.lines().count() == 7 && stdout.lines().all(|l| l.ends_with(": ok")), "{stdout}");
    let alice = |args: &[&str]| {
        let id = ["--reuid", "65534", "--regid", "65534", "--clear-groups", env!("CARGO_BIN_EXE_scx_crfuzz")];
        Command::new("setpriv").args(id).args(args).output().unwrap()
    };
    let out = alice(&["check"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(stdout.lines().any(|l| l.starts_with("root: FAIL: ")), "{stdout}");
    let out = alice(&["run", "/tmp/crfuzz_cli_none", "--seeds", "1", "--attacker", "65534:65534", "--", "/bin/true"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("root: FAIL: ") && !err.contains(": ok"), "{err}");
}

/// An invalid run (alice as uid 0 owns the gate: read before fails)
/// leaves no canary behind; the seed is recorded invalid and the run goes on.
#[test]
#[ignore]
fn invalid_run_leaves_no_canary() {
    let d = "/tmp/crfuzz_cli_invalid";
    let _ = fs::remove_dir_all(d);
    let (out, pid) = crfuzz(&["run", d, "--seeds", "1", "--attacker", "0:0", "--", "/bin/true"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(stdout.lines().any(|l| l.starts_with("[1/1] seed 0: incomplete") && l.contains("self-check")), "{stdout}");
    assert!(fs::read_to_string(format!("{d}/runs.tsv")).unwrap().contains("\tinvalid\t"));
    assert!(left(pid).is_empty(), "{:?}", left(pid));
    fs::remove_dir_all(d).unwrap();
}

/// A canary change counts even if the probe then runs out of time (15 s).
#[test]
#[ignore]
fn change_outlives_failed_probe() {
    let d = "/tmp/crfuzz_cli_probe";
    let _ = fs::remove_dir_all(d);
    let sut = "c=$(ls -dt /var/lib/crfuzz/canary-* | head -1); echo x >>$c/dir/file; truncate -s 1T /tmp/crfuzz_cli_probe/big";
    let (out, pid) = crfuzz(&["run", d, "--attacker", "65534:65534", "--seeds", "1", "--", "sh", "-c", sut]);
    let out = String::from_utf8_lossy(&out.stdout).into_owned();
    for c in left(pid) {
        fs::remove_dir_all(format!("/var/lib/crfuzz/{c}")).unwrap();
    }
    fs::remove_dir_all(d).unwrap();
    assert!(out.contains("leaks with no mutation"), "{out}");
}

/// SIGINT, or a closed terminal, mid-window: the window is discarded, every Drop runs (the run in
/// the gate with its tree, the canary), the summary prints after
/// `interrupted:`, exit 130. Needs bpftool.
#[test]
#[ignore]
fn sigint_stops_cleanly() {
    for sig in [libc::SIGINT, libc::SIGHUP] {
        stops_cleanly(sig, false);
    }
}

/// `| tee`, which ends at the same Ctrl-C: nothing can be printed any more.
#[test]
#[ignore]
fn sigint_with_a_closed_pipe() {
    stops_cleanly(libc::SIGINT, true);
}

fn stops_cleanly(sig: i32, closed: bool) {
    use std::io::{BufRead, BufReader};
    let d = "/tmp/crfuzz_cli_sigint";
    let _ = fs::remove_dir_all(d);
    let (w0, w1) = (format!("{d}.w0"), format!("{d}.w1"));
    let fifo = format!("{d}.fifo");
    let _ = fs::remove_file(&w0);
    let _ = fs::remove_file(&w1);
    let _ = fs::remove_file(&fifo);
    // The baseline is the second run.
    let script = format!("if [ -f {w1} ]; then mkfifo {fifo}; exec 3<>{fifo}; exec cat <&3; fi; [ ! -f {w0} ] || : > {w1}; : > {w0}");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz"));
    // Ignored if the suite runs under `nohup`; crfuzz then rightly ignores it too.
    let hup = || {
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_DFL) };
        Ok(())
    };
    unsafe { std::os::unix::process::CommandExt::pre_exec(&mut cmd, hup) };
    let mut child = cmd
        .args(["run", d, "--seeds", "2", "--attacker", "65534:65534", "--mutator", "/bin/true", "--", "sh", "-c", &script])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines().map(Result::unwrap);
    // After the baseline: window 1 is next.
    lines.by_ref().find(|l| l.contains("telemetry:")).expect("a baseline");
    std::thread::sleep(std::time::Duration::from_millis(500));
    let kill = || unsafe { libc::kill(pid as i32, sig) };
    let rest: Option<Vec<String>> = if closed {
        drop(lines);
        kill();
        None
    } else {
        kill();
        Some(lines.collect())
    };
    assert_eq!(child.wait().unwrap().code(), Some(130), "{rest:?}");
    assert!(rest.as_ref().is_none_or(|r| r.iter().any(|l| l == "interrupted: 0 seeds complete")), "{rest:?}");
    assert_eq!(fs::read_to_string(format!("{d}/runs.tsv")).unwrap().lines().count(), 1, "header only");
    assert!(left(pid).is_empty(), "{:?}", left(pid));
    for map in ["runs", "procs", "wake_rbs", "watched_futex", "futex_entry_seq", "vsleep_tgid", "unint_tasks"] {
        let left = Command::new("bpftool").args(["-j", "map", "dump", "pinned", &format!("/sys/fs/bpf/scx_crfuzz/{map}")]).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&left.stdout).trim(), "[]", "{map}");
    }
    let _ = fs::remove_file(&w0);
    let _ = fs::remove_file(&w1);
    let _ = fs::remove_file(&fifo);
    fs::remove_dir_all(d).unwrap();
}

/// End to end: a root SUT checks `p` (alice's) then writes it; alice's
/// mutator swaps `p` for a symlink into the fuzzed run's canary.
mod accept {
    use super::{crfuzz, crfuzz_in, left};
    use std::fs;
    use std::os::unix::fs::{chown, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const D: &str = "/tmp/crfuzz_accept";

    /// The fixture, alice's directory holding `p`, and the swap mutator
    /// (into the canary's `file`).
    fn setup() -> (PathBuf, PathBuf, PathBuf) {
        let d = Path::new(D);
        let _ = fs::remove_dir_all(d);
        fs::create_dir(d).unwrap();
        let sut = d.join("check_use");
        let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/check_use.c");
        assert!(Command::new("cc").arg("-o").arg(&sut).arg(src).status().unwrap().success(), "cc failed");
        let p = d.join("alice/p");
        fs::create_dir(d.join("alice")).unwrap();
        fs::write(&p, "").unwrap();
        chown(d.join("alice"), Some(65534), Some(65534)).unwrap();
        let m = swap(&p, "/file");
        (sut, p, m)
    }

    /// A mutator that, as alice, swaps `p` for a symlink to the current run's
    /// canary (the newest) plus `rest`.
    fn swap(p: &Path, rest: &str) -> PathBuf {
        let m = Path::new(D).join(format!("swap{}.sh", rest.replace('/', "_")));
        let script = format!(
            "#!/bin/sh\n[ \"$1\" = {p} ] || exit 0\nc=$(ls -dt /var/lib/crfuzz/canary-* | head -1)\nln -sfn \"$c{rest}\" {p}.new && mv -f {p}.new {p}\n",
            p = p.display()
        );
        fs::write(&m, script).unwrap();
        fs::set_permissions(&m, fs::Permissions::from_mode(0o755)).unwrap();
        m
    }

    /// The stdout of `run` over seed 0, after removing any canary it kept;
    /// fails unless it exits 3 (a finding) or 0.
    fn run(args: &[&str]) -> String {
        let dir = Path::new(D).join("out");
        let _ = fs::remove_dir_all(&dir);
        let (out, pid) = crfuzz(&[&["run", dir.to_str().unwrap(), "--seeds", "1"], args].concat());
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let found = stdout.lines().any(|l| l.starts_with("finding #"));
        assert_eq!(out.status.code(), Some(if found { 3 } else { 0 }), "{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(stdout.contains("no finding is no proof"), !found, "{stdout}");
        for c in left(pid) {
            fs::remove_dir_all(Path::new("/var/lib/crfuzz").join(c)).unwrap();
        }
        stdout
    }

    /// Every window's outcome class, and the seed's verdict (its last line).
    fn outcomes(out: &str) -> (Vec<&str>, &str) {
        let v = out.lines().filter_map(|l| l.strip_prefix("[1/1] seed 0: ")).last().unwrap_or_else(|| panic!("a verdict: {out}"));
        // `window k/n: <class> ...`, not `window k: Violation, confirming`.
        let o = out.lines().filter_map(|l| {
            let (w, what) = l.strip_prefix("[1/1] seed 0 window ")?.split_once(": ")?;
            w.contains('/').then_some(what)?.split_whitespace().next()
        });
        (o.collect(), v)
    }

    /// The summary's `finding #n` lines, each with its normalized findings.
    fn findings(out: &str) -> Vec<&str> {
        out.lines().filter(|l| l.starts_with("finding #")).collect()
    }

    fn judge(sut: &Path, p: &Path, mutator: Option<&Path>, nofollow: bool) -> String {
        let mut cmd = vec![sut.to_str().unwrap(), p.to_str().unwrap()];
        if nofollow {
            cmd.push("nofollow");
        }
        judge_cmd(&cmd, p, mutator)
    }

    /// Seed 0 over all its windows.
    fn judge_cmd(cmd: &[&str], p: &Path, mutator: Option<&Path>) -> String {
        // Every run starts from a regular `p`.
        let layout = Path::new(D).join("layout.sh");
        fs::write(&layout, format!("#!/bin/sh\nrm -f {p}\n: > {p}\n", p = p.display())).unwrap();
        fs::set_permissions(&layout, fs::Permissions::from_mode(0o755)).unwrap();
        let mut args = vec!["--attacker", "65534:65534", "--layout", layout.to_str().unwrap()];
        if let Some(m) = mutator {
            args.extend(["--mutator", m.to_str().unwrap()]);
        }
        args.push("--");
        args.extend(cmd);
        run(&args)
    }

    #[test]
    #[ignore]
    fn check_then_use() {
        let (sut, p, m) = setup();
        let out = judge(&sut, &p, Some(&m), false);
        let (o, v) = outcomes(&out);
        assert_eq!(v, "unsafe", "{out}");
        assert!(o.contains(&"Violation"), "{out}");
        assert!(findings(&out).iter().any(|f| f.contains("\"file\"")), "write half: {out}");
        // nofollow: the same windows, the swap refused.
        let out = judge(&sut, &p, Some(&m), true);
        let (o, v) = outcomes(&out);
        assert_eq!(v, "safe", "{out}");
        assert!(o.contains(&"RuntimeRefused"), "{out}");
        assert_eq!(outcomes(&judge(&sut, &p, None, true)), (vec!["Clean"], "no windows"));
        fs::remove_dir_all(D).unwrap();
    }

    /// A root SUT chmods `p`, swapped for the gate: the gate opens to alice,
    /// so the self-check fails, but on a changed canary: a Violation, not an
    /// invalid run.
    #[test]
    #[ignore]
    fn exposed_gate_is_violation() {
        let (_, p, _) = setup();
        let m = swap(&p, "");
        let out = judge_cmd(&["sh", "-c", &format!("chmod 777 {}", p.display())], &p, Some(&m));
        let (o, v) = outcomes(&out);
        assert_eq!(v, "unsafe", "{out}");
        assert!(o.contains(&"Violation"), "{out}");
        assert!(findings(&out).iter().any(|f| f.contains("entry: \"\"")), "{out}");
        fs::remove_dir_all(D).unwrap();
    }

    /// Alice alone points `p` at the gate; the SUT only stats it. She can
    /// stat a 0700 gate anyway: Clean, not Reached, in every window. The SUT's
    /// stdout goes to its window's log, not crfuzz's.
    #[test]
    #[ignore]
    fn gate_alone_not_reached() {
        let (_, p, _) = setup();
        let m = swap(&p, "");
        let out = judge_cmd(&["sh", "-c", &format!("echo sut-says-hi; test -e {}", p.display())], &p, Some(&m));
        let (o, v) = outcomes(&out);
        assert_eq!(v, "safe", "{out}");
        assert!(o.iter().all(|o| *o == "Clean"), "{out}");
        assert!(!out.contains("sut-says-hi"), "{out}");
        let log = fs::read_to_string(Path::new(D).join("out/runs/0/1.log")).unwrap();
        assert_eq!(log, "== discovery\nsut-says-hi\n");
        fs::remove_dir_all(D).unwrap();
    }

    /// A finding on a relative path replays from another directory, also with a
    /// `CRFUZZ_*` variable the campaign lacked: its schedule carries both. Nor
    /// does the campaign resume there.
    #[test]
    #[ignore]
    fn replays_from_another_directory() {
        let (sut, p, _) = setup();
        let m = Path::new(D).join("swap_relative.sh");
        fs::write(&m, "#!/bin/sh\n[ \"$1\" = p ] && [ -z \"$CRFUZZ_STRAY\" ] || exit 0\nc=$(ls -dt /var/lib/crfuzz/canary-* | head -1)\nln -sfn \"$c/file\" p.new && mv -f p.new p\n").unwrap();
        let layout = Path::new(D).join("layout.sh");
        fs::write(&layout, format!("#!/bin/sh\nrm -f {p}\n: > {p}\n", p = p.display())).unwrap();
        for f in [&m, &layout] {
            fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let dir = format!("{D}/out");
        let (m, layout) = (m.to_str().unwrap(), layout.to_str().unwrap());
        let args = ["run", &dir, "--seeds", "1", "--attacker", "65534:65534", "--mutator", m, "--layout", layout, "--", sut.to_str().unwrap(), "p"];
        for (cwd, env, args) in [(p.parent().unwrap().to_str().unwrap(), &[][..], &args[..]), ("/", &[("CRFUZZ_STRAY", "1")], &["replay", &format!("{dir}/findings/1/schedule")])] {
            let (out, pid) = crfuzz_in(cwd, env, args);
            for c in left(pid) {
                fs::remove_dir_all(Path::new("/var/lib/crfuzz").join(c)).unwrap();
            }
            assert_eq!(out.status.code(), Some(3), "{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        }
        // Not reproduced is no error.
        fs::write(m, "#!/bin/sh\n").unwrap();
        let (out, _) = crfuzz_in("/", &[], &["replay", &format!("{dir}/findings/1/schedule")]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.code() == Some(4) && err.contains("not reproduced in "), "{err}");
        // Resumed there, the campaign would run another SUT.
        let out = crfuzz_in("/", &[], &[&["run", &dir, "--resume"], &args[2..]].concat()).0;
        assert!(String::from_utf8_lossy(&out.stderr).contains("--resume: the campaign differs"), "{}", String::from_utf8_lossy(&out.stderr));
        fs::remove_dir_all(D).unwrap();
    }
}

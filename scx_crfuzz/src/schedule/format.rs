//! Campaign `Config` and self-contained `Schedule` text format (v6).

use super::finding::{Class, Finding};
use super::replay::Step;
use crate::name::EventId;
use anyhow::{bail, ensure, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

/// `run`'s arguments and `CRFUZZ_*` environment: `DIR/config`, and part of every schedule.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    /// `UID:GID`.
    pub attacker: String,
    pub mutator: Option<PathBuf>,
    pub layout: Option<PathBuf>,
    pub oracle: Option<PathBuf>,
    /// Seconds.
    pub timeout: u64,
    pub private: Vec<PathBuf>,
    pub scope: Vec<PathBuf>,
    pub env: BTreeMap<OsString, OsString>,
    pub cmd: Vec<String>,
}

impl Config {
    /// Parse one line's words into `self`; false: not a config line.
    fn line(&mut self, w: &[&str]) -> Result<bool> {
        match *w {
            ["attacker", a] => self.attacker = a.into(),
            ["mutator", m] => self.mutator = Some(unesc_path(m)?),
            ["layout", l] => self.layout = Some(unesc_path(l)?),
            ["oracle", o] => self.oracle = Some(unesc_path(o)?),
            ["timeout", t] => self.timeout = t.parse()?,
            ["private", p] => self.private.push(unesc_path(p)?),
            ["scope", p] => self.scope.push(unesc_path(p)?),
            // `replay` sets these: CRFUZZ_* only, nothing set_var panics on.
            ["env", k, v] => {
                let (k, v) = (unesc(k)?, unesc(v)?);
                ensure!(k.starts_with(b"CRFUZZ_") && !k.contains(&b'=') && !k.contains(&0) && !v.contains(&0), "not a CRFUZZ_* variable");
                self.env.insert(OsString::from_vec(k), OsString::from_vec(v));
            }
            ["cmd", ref args @ ..] => self.cmd = args.iter().map(|a| unesc_str(a)).collect::<Result<_>>()?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn complete(&self) -> Result<()> {
        ensure!(!self.attacker.is_empty() && !self.cmd.is_empty() && self.timeout > 0, "no attacker, cmd or timeout line");
        Ok(())
    }

    /// `--scope` then `--private`: what `name::event_path` replaces.
    pub fn dirs(&self) -> Vec<PathBuf> {
        self.scope.iter().chain(&self.private).cloned().collect()
    }
}

impl std::fmt::Display for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        writeln!(f, "attacker {}", self.attacker)?;
        if let Some(m) = &self.mutator {
            writeln!(f, "mutator {}", esc_path(m))?;
        }
        if let Some(l) = &self.layout {
            writeln!(f, "layout {}", esc_path(l))?;
        }
        if let Some(o) = &self.oracle {
            writeln!(f, "oracle {}", esc_path(o))?;
        }
        writeln!(f, "timeout {}", self.timeout)?;
        for p in &self.private {
            writeln!(f, "private {}", esc_path(p))?;
        }
        for p in &self.scope {
            writeln!(f, "scope {}", esc_path(p))?;
        }
        for (k, v) in &self.env {
            writeln!(f, "env {} {}", esc(k.as_bytes()), esc(v.as_bytes()))?;
        }
        write!(f, "cmd")?;
        self.cmd.iter().try_for_each(|a| write!(f, " {}", esc(a.as_bytes())))?;
        writeln!(f)
    }
}

/// `DIR/config`.
impl std::str::FromStr for Config {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let mut c = Config::default();
        for line in text.lines() {
            ensure!(c.line(&line.split(' ').collect::<Vec<_>>()).with_context(|| format!("{line:?}"))?, "not a config line: {line:?}");
        }
        c.complete()?;
        Ok(c)
    }
}

/// A self-contained schedule: what discovery ran and found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    pub seed: u64,
    pub cfg: Config,
    pub class: Class,
    pub deadline: bool,
    /// Normalized.
    pub findings: BTreeSet<Finding>,
    pub steps: Vec<Step>,
}

/// Bytes outside printable ASCII, space and `%` as `%XX`; "" as `%`.
pub fn esc(b: &[u8]) -> impl std::fmt::Display + '_ {
    std::fmt::from_fn(move |f| match b {
        [] => f.write_char('%'),
        _ => b.iter().try_for_each(|&c| if c.is_ascii_graphic() && c != b'%' { f.write_char(c as char) } else { write!(f, "%{c:02x}") }),
    })
}

fn unesc(s: &str) -> Result<Vec<u8>> {
    if s == "%" {
        return Ok(vec![]);
    }
    let (b, mut out, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), 0);
    while i < b.len() {
        if b[i] == b'%' {
            let h = s.get(i + 1..i + 3).with_context(|| format!("bad escape in {s:?}"))?;
            out.push(u8::from_str_radix(h, 16).with_context(|| format!("bad escape in {s:?}"))?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn esc_path(p: &Path) -> impl std::fmt::Display + '_ {
    esc(p.as_os_str().as_bytes())
}

fn unesc_path(s: &str) -> Result<PathBuf> {
    Ok(OsString::from_vec(unesc(s)?).into())
}

fn unesc_str(s: &str) -> Result<String> {
    Ok(String::from_utf8(unesc(s)?)?)
}

impl std::fmt::Display for Schedule {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "crfuzz-schedule 6\nseed {}\n{}", self.seed, self.cfg)?;
        writeln!(f, "outcome {}", self.class)?;
        if self.deadline {
            writeln!(f, "deadline")?;
        }
        for x in &self.findings {
            match x {
                Finding::Reached { entry, at } => writeln!(f, "finding Reached {} {}", esc_path(entry), esc_path(at))?,
                Finding::Copy { at } => writeln!(f, "finding Copy {}", esc_path(at))?,
                Finding::Changed { entry } => writeln!(f, "finding Changed {}", esc_path(entry))?,
                Finding::Custom { tag } => writeln!(f, "finding Custom {}", esc(tag.as_bytes()))?,
            }
        }
        for s in &self.steps {
            write!(f, "step {} {} {:016x} {} {}", s.mutate as u8, esc(s.id.process.as_bytes()), s.id.callsite, s.id.nr, s.id.n)?;
            match &s.id.path {
                Some(p) => writeln!(f, " {}", esc(p.as_bytes()))?,
                None => writeln!(f)?,
            }
        }
        Ok(())
    }
}

impl std::str::FromStr for Schedule {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let mut lines = text.lines();
        let v = lines.next().and_then(|l| l.strip_prefix("crfuzz-schedule ")).context("not a crfuzz schedule")?;
        ensure!(v == "6", "a schedule of version {v}, but this crfuzz reads version 6: run the campaign again with it");
        ensure!(text.ends_with('\n'), "cut short: its last line does not end");
        let mut s = Schedule { seed: 0, cfg: Config::default(), class: Class::Invalid, deadline: false, findings: BTreeSet::new(), steps: vec![] };
        let mut w = vec![];
        for (i, line) in lines.enumerate() {
            w.clear();
            w.extend(line.split(' '));
            let bad = || format!("line {}: {line:?}", i + 2);
            if s.cfg.line(&w).with_context(bad)? {
                continue;
            }
            match w[..] {
                ["seed", n] => s.seed = n.parse().with_context(bad)?,
                ["outcome", c] => s.class = c.parse().with_context(bad)?,
                ["deadline"] => s.deadline = true,
                ["finding", "Reached", e, a] => _ = s.findings.insert(Finding::Reached { entry: unesc_path(e)?, at: unesc_path(a)? }),
                ["finding", "Copy", a] => _ = s.findings.insert(Finding::Copy { at: unesc_path(a)? }),
                ["finding", "Changed", e] => _ = s.findings.insert(Finding::Changed { entry: unesc_path(e)? }),
                ["finding", "Custom", t] => _ = s.findings.insert(Finding::Custom { tag: unesc_str(t)? }),
                ["step", m @ ("0" | "1"), t, c, nr, n, ref path @ ..] if path.len() <= 1 => s.steps.push(Step {
                    mutate: m == "1",
                    id: EventId {
                        process: unesc_str(t)?,
                        callsite: u64::from_str_radix(c, 16).with_context(bad)?,
                        nr: nr.parse().with_context(bad)?,
                        path: path.first().map(|p| unesc(p).map(OsString::from_vec)).transpose()?,
                        n: n.parse().with_context(bad)?,
                    },
                }),
                _ => bail!("{}: not a line of a schedule", bad()),
            }
        }
        s.cfg.complete()?;
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_round_trip() {
        let id = |process: &str, path: Option<&[u8]>, n| EventId { process: process.into(), callsite: (n as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15), nr: 56, path: path.map(|p| OsString::from_vec(p.to_vec())), n };
        let cfg = Config {
            attacker: "65534:65534".into(),
            mutator: Some("/tmp/m m.sh".into()),
            layout: Some("/tmp/layout.sh".into()),
            oracle: Some("/tmp/o r.sh".into()),
            timeout: 5,
            private: vec!["/tmp/a".into(), "/run/x y".into()],
            scope: vec!["/tmp/a/rootfs".into()],
            env: [("CRFUZZ_DIR".into(), "/tmp/d d".into()), ("CRFUZZ_EMPTY".into(), "".into()), ("CRFUZZ_X".into(), OsString::from_vec(b"a%\xff\n".to_vec()))].into(),
            cmd: vec!["/bin/sh".into(), "-c".into(), "echo a%b".into(), "".into()],
        };
        assert!(cfg.to_string().contains("\noracle /tmp/o%20r.sh\n"));
        assert!(cfg.to_string().contains("\nenv CRFUZZ_DIR /tmp/d%20d\nenv CRFUZZ_EMPTY %\nenv CRFUZZ_X a%25%ff%0a\n"));
        assert_eq!(cfg.to_string().parse::<Config>().unwrap(), cfg);
        assert_eq!(cfg.dirs(), ["/tmp/a/rootfs", "/tmp/a", "/run/x y"].map(PathBuf::from));
        let s = Schedule {
            seed: 7,
            cfg,
            class: Class::Violation,
            deadline: true,
            findings: [
                Finding::Reached { entry: "".into(), at: "/proc/0/cwd".into() },
                Finding::Copy { at: "<canary>/file".into() },
                Finding::Changed { entry: "dir/sub file".into() },
                Finding::Custom { tag: "escape: 100% <canary>".into() },
            ]
            .into(),
            steps: vec![
                Step { id: id("0", Some(b"/tmp/\xff p"), 0), mutate: true },
                Step { id: id("0/1", Some(b""), 2), mutate: false },
                Step { id: id("0", None, 0), mutate: false },
            ],
        };
        assert_eq!(s.to_string().parse::<Schedule>().unwrap(), s);
        for bad in ["LD_PRELOAD /x.so", "CRFUZZ_A=B c", "CRFUZZ_N%00 v", "CRFUZZ_V a%00b", "CRFUZZ_V %4", "CRFUZZ_V %%41", "CRFUZZ_V %zz"] {
            let t = s.to_string().replacen("\ncmd ", &format!("\nenv {bad}\ncmd "), 1);
            assert!(t.parse::<Schedule>().is_err(), "{bad}");
        }
        let t = s.to_string();
        for cut in 0..t.len() - 1 {
            // At the end of a line it can't be told.
            assert!(t[..cut].ends_with('\n') || t[..cut].parse::<Schedule>().is_err(), "{}", &t[..cut]);
        }
        assert!(s.to_string().replacen("\nstep 1 ", "\nstep x ", 1).parse::<Schedule>().is_err());
        // A schedule's own lines are not a config's; every config line is needed.
        assert!(s.to_string().parse::<Config>().is_err());
        assert!("attacker 1:1\ncmd /bin/true\n".parse::<Config>().is_err(), "no timeout");
        for class in [Class::Violation, Class::RuntimeRefused, Class::RuntimeError, Class::Clean, Class::Invalid] {
            assert_eq!(class.to_string().parse::<Class>().unwrap(), class);
        }
    }

    #[test]
    fn v6_without_oracle_still_parses() {
        let cfg: Config = "attacker 1:1\ntimeout 30\ncmd /bin/true\n".parse().unwrap();
        assert_eq!(cfg.oracle, None);
        assert!(!cfg.to_string().contains("oracle "));
        let s: Schedule = "crfuzz-schedule 6\nseed 0\nattacker 1:1\ntimeout 30\ncmd /bin/true\noutcome Clean\n".parse().unwrap();
        assert_eq!(s.cfg.oracle, None);
    }

    #[test]
    fn older_schedules_refused() {
        for v in 1..6 {
            let e = format!("crfuzz-schedule {v}\nseed 0\nattacker 1:1\ntimeout 30\ncmd /bin/true\noutcome Clean\n").parse::<Schedule>().unwrap_err().to_string();
            assert!(e.contains(&format!("of version {v},")), "{e}");
        }
    }
}

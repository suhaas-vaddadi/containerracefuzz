//! Event names that are stable across runs.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

/// `(process, callsite, syscall, path, occurrence)`, the process by
/// creation-tree name. Ord is the canonical tie-break.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventId {
    pub process: String,
    pub callsite: u64,
    pub nr: i64,
    /// Raw bytes: `/x` and `/x/` are different lookups, but equal as `Path`s.
    pub path: Option<OsString>,
    pub n: u32,
}

/// The words a target's paths are made of: what an unmutated run used, or a
/// schedule names. Any other word is one run's own: random, a pid, a time.
pub type Words = HashSet<Vec<u8>>;

/// `_`: Python's random letters have it. `<>`: `<n>` in a schedule's path is a word.
fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_<>".contains(&b)
}

fn split(p: &[u8]) -> impl Iterator<Item = &[u8]> {
    p.chunk_by(|&a, &b| word(a) == word(b))
}

/// `t` without the digits it ends in.
fn stem(t: &[u8]) -> &[u8] {
    &t[..t.iter().rposition(|b| !b.is_ascii_digit()).map_or(0, |i| i + 1)]
}

/// The words of `paths`, a numbered one also as `event_path` writes it (`tmp1` as `tmp<n>`).
pub fn words<'a>(paths: impl IntoIterator<Item = &'a OsStr>) -> Words {
    let mut out = Words::new();
    for t in paths.into_iter().flat_map(|p| split(p.as_bytes())).filter(|t| word(t[0])) {
        if stem(t) != t {
            out.insert([stem(t), b"<n>"].concat());
        }
        out.insert(t.to_vec());
    }
    out
}

/// A held path with per-run and per-campaign parts replaced: the canary (and
/// its name anywhere) as `<canary>`, the i-th of `dirs` as `<dir{i}>`, and as
/// `<n>` pids, temp-file suffixes (6+ trailing digits) and whatever is not in
/// `known` (None: all is). Byte-wise.
pub fn event_path(p: &Path, canary: Option<&Path>, dirs: &[PathBuf], known: Option<&Words>) -> OsString {
    let known = |t: &[u8]| known.is_none_or(|k| k.contains(t));
    let raw = p.as_os_str().as_bytes();
    let name = canary.and_then(Path::file_name).map(OsStr::as_bytes);
    let below = |d: &Path| raw.strip_prefix(d.as_os_str().as_bytes()).filter(|r| matches!(r.first(), None | Some(b'/')));
    let mut out = Vec::with_capacity(raw.len() + 8);
    let rest = if let Some(rest) = canary.and_then(below) {
        out.extend_from_slice(b"<canary>");
        rest
    } else if let Some((i, rest)) = dirs.iter().enumerate().find_map(|(i, d)| Some((i, below(d)?))) {
        write!(out, "<dir{i}>").expect("a Vec");
        rest
    } else {
        raw
    };
    for (i, c) in rest.split(|&b| b == b'/').enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        if Some(c) == name {
            out.extend_from_slice(b"<canary>");
            continue;
        }
        let mut left = c.len();
        for t in split(c) {
            left -= t.len();
            let digits = t.len() - stem(t).len();
            let number = left == 0 && (digits == c.len() || digits >= 6);
            if !word(t[0]) || !number && known(t) {
                out.extend_from_slice(t);
                continue;
            }
            let at = out.len();
            out.extend_from_slice(stem(t));
            out.extend_from_slice(b"<n>");
            if !known(&out[at..]) {
                out.truncate(at);
                out.extend_from_slice(b"<n>");
            }
        }
    }
    OsString::from_vec(out)
}

/// `/proc/<pid>/maps`, in address order.
pub struct Maps<'a>(Vec<Map<'a>>);

pub struct Map<'a> {
    pub start: u64,
    pub end: u64,
    pub exec: bool,
    /// (file, offset); None: anonymous.
    file: Option<(&'a str, u64)>,
}

fn next_field<'a>(s: &mut &'a str) -> Option<&'a str> {
    let rest = s.trim_ascii_start();
    if rest.is_empty() {
        return None;
    }
    let len = rest.as_bytes().iter().position(u8::is_ascii_whitespace).unwrap_or(rest.len());
    *s = &rest[len..];
    Some(&rest[..len])
}

fn parse_map_line(mut rest: &str) -> Option<Map<'_>> {
    let (start, end) = next_field(&mut rest)?.split_once('-')?;
    let start = u64::from_str_radix(start, 16).ok()?;
    let end = u64::from_str_radix(end, 16).ok()?;
    if start >= end {
        return None;
    }
    let exec = next_field(&mut rest)?.as_bytes().contains(&b'x');
    let off_str = next_field(&mut rest)?;
    let _dev = next_field(&mut rest)?;
    let inode = next_field(&mut rest)?;
    let off = if off_str == "00000000" { 0 } else { u64::from_str_radix(off_str, 16).ok()? };
    let file = if inode == "0" {
        None
    } else {
        let path = rest.trim_ascii_start();
        (!path.is_empty()).then_some((path, off))
    };
    Some(Map { start, end, exec, file })
}

impl<'a> Maps<'a> {
    pub fn parse(maps: &'a str) -> Self {
        let mut out = Vec::with_capacity(maps.len() / 48);
        let mut sorted = true;
        let mut prev_end = 0u64;
        for l in maps.lines() {
            if let Some(m) = parse_map_line(l) {
                if m.start < prev_end {
                    sorted = false;
                }
                prev_end = m.end;
                out.push(m);
            }
        }
        if !sorted {
            out.sort_unstable_by_key(|m| (m.end, m.start));
        }
        Maps(out)
    }

    pub fn find(&self, ip: u64) -> Option<&Map<'a>> {
        self.0.get(self.0.partition_point(|m| m.end <= ip)).filter(|m| m.start <= ip)
    }
}

/// A hash of the user stack `ips` as `(file, offset)` pairs (ASLR-proof), up
/// to the first frame outside a file mapping, and the frames used.
pub fn callsite(ips: &[u64], maps: &Maps<'_>) -> (u64, u32) {
    let (mut h, mut frames) = (Fnv::new(0), 0u32);
    let mut last: Option<&Map<'_>> = None;
    for &ip in ips {
        let m = match last {
            Some(m) if m.start <= ip && ip < m.end => m,
            _ => {
                let Some(m) = maps.find(ip) else { break };
                last = Some(m);
                m
            }
        };
        let Some((file, off)) = m.file else { break };
        h.write(&(file.len() as u64).to_le_bytes());
        h.write(file.as_bytes());
        h.write(&ip.wrapping_sub(m.start).wrapping_add(off).to_le_bytes());
        frames += 1;
    }
    (splitmix(h.0), frames)
}

/// Seeded FNV-1a: stable across Rust releases, unlike DefaultHasher.
pub(crate) struct Fnv(pub u64);

impl Fnv {
    pub fn new(seed: u64) -> Self {
        let mut h = Fnv(0xcbf2_9ce4_8422_2325);
        h.write(&seed.to_le_bytes());
        h
    }

    pub fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ b as u64).wrapping_mul(0x100_0000_01b3);
        }
    }
}

/// Spread FNV's weak low bits.
pub(crate) fn splitmix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_path_names_per_run_dirs() {
        let canary = Path::new("/var/lib/crfuzz/canary-4242-1");
        let dirs = [PathBuf::from("/var/tmp/run123456/rootfs"), PathBuf::from("/var/tmp/run123456")];
        let e = |p: &str| event_path(Path::new(p), Some(canary), &dirs, None);
        assert_eq!(e("/var/lib/crfuzz/canary-4242-1/dir"), Path::new("<canary>/dir"));
        // Its mirror in a container's rootfs: the name, as a component.
        assert_eq!(e("/r/rootfs/var/lib/crfuzz/canary-4242-1/dir"), Path::new("/r/rootfs/var/lib/crfuzz/<canary>/dir"));
        assert_eq!(e("/r/canary-4242-10"), Path::new("/r/canary-4242-10"));
        assert_eq!(event_path(Path::new("/var/lib/crfuzz/canary-4242-1/x"), None, &dirs, None), Path::new("/var/lib/crfuzz/canary-4242-1/x"));
        // The first directory that holds it, whole components only.
        assert_eq!(e("/var/tmp/run123456/rootfs/bin/sh"), Path::new("<dir0>/bin/sh"));
        assert_eq!(e("/var/tmp/run123456/rootfs"), Path::new("<dir0>"));
        assert_eq!(e("/var/tmp/run123456/state"), Path::new("<dir1>/state"));
        assert_eq!(e("/var/tmp/run123456/rootfs2/x"), Path::new("<dir1>/rootfs2/x"));
        assert_eq!(e("rootfs/bin/sh"), Path::new("rootfs/bin/sh"), "relative: as issued");
        assert_eq!(e("/tmp/q"), Path::new("/tmp/q"));
        assert_eq!(e("/var/lib/containerd/.fsverity-check-3141592653"), Path::new("/var/lib/containerd/.fsverity-check-<n>"));
        assert_eq!(e("/proc/4242/status"), Path::new("/proc/<n>/status"));
        assert_eq!(e("/run/runc/busy/state-123456"), Path::new("/run/runc/busy/state-<n>"));
        assert_eq!(e("/var/lib/crfuzz/canary-4242-1/dir/tmp-1234567"), Path::new("<canary>/dir/tmp-<n>"));
        assert_eq!(e("/tmp/x/").as_os_str(), "/tmp/x/", "a trailing slash is kept");
        for p in ["/usr/lib64/libc.so.6", "/tmp/a12345", "/etc/sha256sum"] {
            assert_eq!(e(p), Path::new(p));
        }
        for p in ["/proc/4242/status", "/var/tmp/run123456/rootfs/bin/sh", "/var/lib/crfuzz/canary-4242-1/dir"] {
            assert_eq!(e(e(p).to_str().unwrap()), e(p), "idempotent");
        }
    }

    /// What differs from run to run gets one name, whatever letters it draws; what does not keeps its own.
    #[test]
    fn event_path_names_random_words() {
        let set = |ps: &[&str]| words(ps.iter().map(OsStr::new));
        let first = set(&[
            "/w/alice/t.Xcq0aW", "/tmp/tmpk3j2_x9a", "/tmp/ccPq81Zz.o", "/dev/shm/sem.mp-f00_barb", "/w/.git/objects/pack/tmp_obj_AbCdEf",
            "/w/x.12345", "/w/runc-process3141592653", "/r/6fa1b2c3-11aa-4bcd-8eef-0123456789ab", "/w/releases/foobar/sha256/lib64/a1", "/w/9-1",
        ]);
        let e = |p: &str, k: &Words| event_path(Path::new(p), None, &[], Some(k)).into_string().unwrap();
        for (paths, want) in [
            (["alice/t.NTeaAQ", "alice/t.foobaz", "alice/t.123456"], "alice/t.<n>"),
            (["/tmp/tmpabcdefgh", "/tmp/tmp__4_____", "/tmp/tmpab123456"], "/tmp/<n>"),
            (["/tmp/ccAAAAAA.o", "/tmp/ccabcdef.o", "/tmp/cc123456.o"], "/tmp/<n>.o"),
            (["/dev/shm/sem.V9bQny", "/dev/shm/sem.abcdef", "/dev/shm/sem.999999"], "/dev/shm/sem.<n>"),
            (["/dev/shm/sem.mp-abcdefgh", "/dev/shm/sem.mp-a_c_e_g_", "/dev/shm/sem.mp-12345678"], "/dev/shm/sem.mp-<n>"),
            (["/w/x.7", "/w/x.54321", "/w/x.4194304"], "/w/x.<n>"),
            (["/w/runc-process7", "/w/runc-process54321", "/w/runc-process1234567890"], "/w/runc-process<n>"),
            (["/r/00000000-1111-4222-8333-444444444444", "/r/abcdefab-cdef-4bbb-8ccc-dddddddddddd", "/r/12345678-9abc-4def-9012-345678901234"], "/r/<n>-<n>-<n>-<n>-<n>"),
        ] {
            for p in paths {
                assert_eq!(e(p, &first), want, "{p}");
                // A replay knows the schedule alone, and names the path alike.
                assert_eq!(e(p, &set(&[want])), want, "{p}");
            }
        }
        for p in ["/w/releases/foobar", "/w/.git/objects/pack", "/w/sha256/lib64", "/w/a1/9-1", "/w/foobar.lib64~", "../w/./x/"] {
            assert_eq!(e(p, &first), p);
            assert_eq!(e(p, &set(&[p])), p);
        }
    }

    #[test]
    fn callsite_survives_aslr_and_stops_at_unmapped() {
        let text = |base: u64| {
            format!(
                "{:x}-{:x} r-xp 00001000 fd:00 42 /usr/bin/sut\n{:x}-{:x} rw-p 00000000 00:00 0 \n{:x}-{:x} r-xp 00000000 00:00 0 [vdso]\n",
                base,
                base + 0x10000,
                base + 0x10000,
                base + 0x20000,
                base + 0x20000,
                base + 0x21000
            )
        };
        let (ta, tb) = (text(0x5550_0000_0000), text(0x7ff0_0000_0000));
        let (a, b) = (Maps::parse(&ta), Maps::parse(&tb));
        let at = |base: u64, offs: &[u64]| offs.iter().map(|o| base + o).collect::<Vec<_>>();
        let site = callsite(&at(0x5550_0000_0000, &[0x10, 0x20]), &a);
        assert_eq!(site.1, 2, "both frames");
        assert_eq!(site, callsite(&at(0x7ff0_0000_0000, &[0x10, 0x20]), &b), "same offsets, other load base");
        assert_ne!(site, callsite(&at(0x5550_0000_0000, &[0x10, 0x30]), &a), "another caller");
        assert_ne!(site, callsite(&at(0x5550_0000_0000, &[0x10]), &a), "a shallower stack");
        // Past an anonymous or vdso frame the rest is unwinder garbage.
        for junk in [0x10008, 0x20008, 0x9_0000_0000] {
            assert_eq!(site, callsite(&at(0x5550_0000_0000, &[0x10, 0x20, junk, 0x40]), &a), "{junk:x}");
        }
        assert_eq!(callsite(&[], &a), callsite(&at(0x5550_0000_0000, &[0x10008]), &a), "no stack");
        let m = a.find(0x5550_0000_0010).unwrap();
        assert!(m.exec && (m.start, m.end) == (0x5550_0000_0000, 0x5550_0001_0000));
        assert!(!a.find(0x5550_0001_0008).unwrap().exec && a.find(0x5550_0002_1000).is_none() && a.find(1).is_none());
    }

    #[test]
    fn maps_preserves_spaces_and_handles_edge_cases() {
        let raw = "\
1000-2000 r-xp 00000000 fd:00 10                         /tmp/my dir/alpha
2000-3000 r-xp 00000000 fd:00 11                         /tmp/my dir/beta
3000-4000 r-xp 00000000 fd:00 12                         /usr/bin/sut (deleted)
4000-5000 rw-p 00000000 00:00 0                          [heap]
5000-6000 r-xp 00000000 fd:00 13   
6000-6000 r-xp 00000000 fd:00 14 /usr/bin/empty
7000-6000 r-xp 00000000 fd:00 15 /usr/bin/inverted
8000-9000 rw-p NOTHEX 00:00 0
9000-a000 r-xp ffffffffffffffff fd:00 16 /usr/bin/high-off
";
        let m = Maps::parse(raw);

        // Paths containing spaces are not truncated and remain distinct.
        assert_eq!(m.find(0x1010).unwrap().file, Some(("/tmp/my dir/alpha", 0)));
        assert_eq!(m.find(0x2010).unwrap().file, Some(("/tmp/my dir/beta", 0)));
        assert_eq!(m.find(0x3010).unwrap().file, Some(("/usr/bin/sut (deleted)", 0)));
        assert_ne!(callsite(&[0x1010], &m), callsite(&[0x2010], &m));

        // Anonymous, missing-path, degenerate, inverted, and malformed-offset lines.
        assert_eq!(m.find(0x4010).unwrap().file, None);
        assert_eq!(m.find(0x5010).unwrap().file, None);
        assert!(m.find(0x6000).is_none());
        assert!(m.find(0x6800).is_none());
        assert!(m.find(0x8010).is_none());

        // Large file offset does not panic on overflow.
        assert_eq!(callsite(&[0x9010], &m).1, 1);

        // Multi-frame stack crossing same-VMA and distinct-VMA boundaries.
        let cross = callsite(&[0x1010, 0x1020, 0x2010, 0x2020, 0x1030], &m);
        assert_eq!(cross.1, 5);
        let manual = {
            let mut h = Fnv::new(0);
            for (path, off) in [
                ("/tmp/my dir/alpha", 0x10u64),
                ("/tmp/my dir/alpha", 0x20),
                ("/tmp/my dir/beta", 0x10),
                ("/tmp/my dir/beta", 0x20),
                ("/tmp/my dir/alpha", 0x30),
            ] {
                h.write(&(path.len() as u64).to_le_bytes());
                h.write(path.as_bytes());
                h.write(&off.to_le_bytes());
            }
            (splitmix(h.0), 5)
        };
        assert_eq!(cross, manual);

        // Unsorted input is still searchable via binary search.
        let unsorted = Maps::parse("2000-3000 r-xp 00000000 fd:00 2 /b\n1000-2000 r-xp 00000000 fd:00 1 /a\n");
        assert_eq!(unsorted.find(0x1010).unwrap().file, Some(("/a", 0)));
        assert_eq!(unsorted.find(0x2010).unwrap().file, Some(("/b", 0)));

        // Overlapping intervals (e.g., concurrent seq_file VMA merge) keep `m.end` monotonic.
        let same_start = Maps::parse("1000-5000 r-xp 00000000 fd:00 1 /wide\n1000-3000 r-xp 00000000 fd:00 1 /narrow\n");
        assert!(same_start.find(0x1500).is_some());
        assert_eq!(same_start.find(0x4000).unwrap().file, Some(("/wide", 0)));
        let nested = Maps::parse("1000-5000 r-xp 00000000 fd:00 1 /outer\n2000-3000 r-xp 00000000 fd:00 2 /inner\n6000-7000 r-xp 00000000 fd:00 3 /after\n");
        assert_eq!(nested.find(0x2500).unwrap().file, Some(("/inner", 0)));
        assert_eq!(nested.find(0x4000).unwrap().file, Some(("/outer", 0)));
        assert_eq!(nested.find(0x6500).unwrap().file, Some(("/after", 0)));
    }
}

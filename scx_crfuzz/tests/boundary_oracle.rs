//! End-to-end VM tests for `oracle_boundary` (leaked host fd/cwd and writable
//! unmasked `/proc` kernel control paths inside jailed containers). Needs root:
//!   sudo <test-binary> --ignored --test-threads=1 --nocapture

use std::fs;
use std::os::unix::fs::{chown, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn scratch(name: &str) -> PathBuf {
    let d = Path::new("/tmp").join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
    d
}

fn script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn compile_oracle_boundary(out: &Path) {
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/targets/containerd/oracle_boundary.c");
    let st = Command::new("cc")
        .args(["-O2", "-Wall", "-Wextra", "-Werror", "-static", "-o"])
        .arg(out)
        .arg(src)
        .status()
        .unwrap();
    assert!(st.success(), "cc oracle_boundary.c failed");
}

fn compile_c(src_path: &Path, bin_path: &Path, code: &str) {
    fs::write(src_path, code).unwrap();
    let st = Command::new("cc").args(["-O2", "-Wall", "-Wextra", "-Werror", "-o"]).arg(bin_path).arg(src_path).status().unwrap();
    assert!(st.success(), "cc {} failed", src_path.display());
}

fn crfuzz(args: &[&str]) -> (Output, u32) {
    let child = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz")).args(args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let pid = child.id();
    (child.wait_with_output().unwrap(), pid)
}

fn clean_canaries(pid: u32) {
    let Ok(rd) = fs::read_dir("/var/lib/crfuzz") else { return };
    let prefix = format!("canary-{pid}-");
    for e in rd.flatten() {
        if e.file_name().to_str().is_some_and(|n| n.starts_with(&prefix)) {
            let _ = fs::remove_dir_all(e.path());
        }
    }
}

/// CVE-2024-21626 class: a TOCTOU symlink swap causes a jailed (pivot_root)
/// container child to inherit a host directory fd. `oracle_boundary` detects
/// `boundary:leaked-fd:dir`, confirms by replay (exit 3), minimizes to the
/// guilty hold, and `scx_crfuzz replay` reproduces (exit 3).
#[test]
#[ignore]
fn boundary_oracle_detects_leaked_host_fd_and_replays() {
    let d = scratch("crfuzz_boundary_fd");
    let oracle = d.join("oracle_boundary");
    compile_oracle_boundary(&oracle);

    let rootfs = d.join("rootfs");
    fs::create_dir_all(rootfs.join("oldroot")).unwrap();
    fs::set_permissions(&rootfs, fs::Permissions::from_mode(0o755)).unwrap();

    let host_dir = d.join("host_secret_dir");
    fs::create_dir(&host_dir).unwrap();
    fs::set_permissions(&host_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let alice_dir = d.join("alice");
    fs::create_dir(&alice_dir).unwrap();
    chown(&alice_dir, Some(65534), Some(65534)).unwrap();
    let target = alice_dir.join("item");

    let sut = d.join("sut_leak_fd");
    compile_c(
        &d.join("sut_leak_fd.c"),
        &sut,
        r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 3) return 2;
	const char *rootfs = argv[1];
	const char *target = argv[2];

	struct stat st;
	if (lstat(target, &st) != 0) return 1;
	if (S_ISLNK(st.st_mode)) return 1;

	int tfd = open(target, O_RDONLY);
	if (tfd < 0) return 1;

	struct stat fst;
	if (fstat(tfd, &fst) != 0) return 1;

	int ready[2], done[2];
	if (pipe(ready) != 0 || pipe(done) != 0) return 1;

	pid_t pid = fork();
	if (pid < 0) return 1;
	if (pid == 0) {
		close(ready[0]);
		close(done[1]);
		prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

		// Baseline (regular file): properly closed before entering jail.
		// Mutated (swapped to host directory): leaked across pivot_root.
		if (S_ISREG(fst.st_mode)) {
			close(tfd);
		}

		int devnull = open("/dev/null", O_RDWR);
		if (devnull < 0) _exit(1);
		dup2(devnull, 0);
		dup2(devnull, 1);
		dup2(devnull, 2);
		if (devnull > 2) close(devnull);

		if (unshare(CLONE_NEWNS) != 0) _exit(1);
		if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) _exit(1);
		if (mount(rootfs, rootfs, NULL, MS_BIND | MS_REC, NULL) != 0) _exit(1);
		if (chdir(rootfs) != 0) _exit(1);
		if (syscall(SYS_pivot_root, ".", "oldroot") != 0) _exit(1);
		if (chdir("/") != 0) _exit(1);
		if (umount2("/oldroot", MNT_DETACH) != 0) _exit(1);

		char c = 'R';
		if (write(ready[1], &c, 1) != 1) _exit(1);
		close(ready[1]);

		// Stay alive until parent exits (past final_hold), then exit cleanly.
		while (read(done[0], &c, 1) > 0) {}
		_exit(0);
	}

	close(ready[1]);
	close(done[0]);
	close(tfd);
	char c = 0;
	if (read(ready[0], &c, 1) != 1 || c != 'R') return 1;
	close(ready[0]);
	return 0;
}
"#,
    );

    let layout = d.join("layout.sh");
    script(&layout, &format!("#!/bin/sh\nrm -f {t}\n: > {t}\nchown 65534:65534 {t}\n", t = target.display()));

    let mutator = d.join("swap.sh");
    script(
        &mutator,
        &format!("#!/bin/sh\n[ \"$1\" = {t} ] || exit 0\nln -sfn {h} {t}.new && mv -f {t}.new {t}\n", t = target.display(), h = host_dir.display()),
    );

    let out_dir = d.join("out");
    let (res, pid) = crfuzz(&[
        "run",
        out_dir.to_str().unwrap(),
        "--seeds",
        "1",
        "--attacker",
        "65534:65534",
        "--layout",
        layout.to_str().unwrap(),
        "--mutator",
        mutator.to_str().unwrap(),
        "--oracle",
        oracle.to_str().unwrap(),
        "--",
        sut.to_str().unwrap(),
        rootfs.to_str().unwrap(),
        target.to_str().unwrap(),
    ]);
    clean_canaries(pid);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert_eq!(res.status.code(), Some(3), "{stdout}\n{stderr}");
    assert!(stdout.contains("confirmed: Violation"), "{stdout}\n{stderr}");
    assert!(stdout.contains("guilty: step "), "{stdout}\n{stderr}");
    assert!(stdout.contains("Custom { tag: \"boundary:leaked-fd:dir\" }"), "{stdout}\n{stderr}");

    let sched_path = out_dir.join("findings/1/schedule");
    let sched = fs::read_to_string(&sched_path).unwrap();
    assert!(sched.contains("\nfinding Custom boundary:leaked-fd:dir\n"), "{sched}");

    let (rep, rpid) = crfuzz(&["replay", sched_path.to_str().unwrap()]);
    clean_canaries(rpid);
    let rstdout = String::from_utf8_lossy(&rep.stdout);
    let rstderr = String::from_utf8_lossy(&rep.stderr);
    assert_eq!(rep.status.code(), Some(3), "{rstdout}\n{rstderr}");
    assert!(rstdout.contains("confirmed: Violation") && rstdout.contains("guilty: step "), "{rstdout}\n{rstderr}");

    fs::remove_dir_all(d).unwrap();
}

/// CVE-2025-31133 class: a TOCTOU mutation causes a jailed container's `/proc/sys`
/// to remain writable real procfs instead of read-only. `oracle_boundary` detects
/// `boundary:procfs-writable:/proc/sys/kernel/core_pattern`, confirms (exit 3),
/// and replays cleanly (exit 3).
#[test]
#[ignore]
fn boundary_oracle_detects_writable_procfs_and_replays() {
    let d = scratch("crfuzz_boundary_proc");
    let oracle = d.join("oracle_boundary");
    compile_oracle_boundary(&oracle);

    let rootfs = d.join("rootfs");
    fs::create_dir_all(rootfs.join("proc")).unwrap();
    fs::create_dir_all(rootfs.join("oldroot")).unwrap();
    fs::set_permissions(&rootfs, fs::Permissions::from_mode(0o755)).unwrap();

    let unmasked = d.join("unmasked");
    fs::write(&unmasked, "0\n").unwrap();
    fs::set_permissions(&unmasked, fs::Permissions::from_mode(0o644)).unwrap();

    let alice_dir = d.join("alice");
    fs::create_dir(&alice_dir).unwrap();
    chown(&alice_dir, Some(65534), Some(65534)).unwrap();
    let cfg = alice_dir.join("mask_proc");

    let sut = d.join("sut_procfs");
    compile_c(
        &d.join("sut_procfs.c"),
        &sut,
        r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 3) return 2;
	const char *rootfs = argv[1];
	const char *cfg = argv[2];

	struct stat st;
	if (lstat(cfg, &st) != 0) return 1;
	if (S_ISLNK(st.st_mode)) return 1;

	int fd = open(cfg, O_RDONLY);
	if (fd < 0) return 1;
	char mode = '1';
	(void)read(fd, &mode, 1);
	close(fd);
	int protect_proc_sys = (mode == '1');

	int ready[2], done[2];
	if (pipe(ready) != 0 || pipe(done) != 0) return 1;

	pid_t pid = fork();
	if (pid < 0) return 1;
	if (pid == 0) {
		close(ready[0]);
		close(done[1]);
		prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

		int devnull = open("/dev/null", O_RDWR);
		if (devnull < 0) _exit(1);
		dup2(devnull, 0);
		dup2(devnull, 1);
		dup2(devnull, 2);
		if (devnull > 2) close(devnull);

		if (unshare(CLONE_NEWNS) != 0) _exit(1);
		if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) _exit(1);
		if (mount(rootfs, rootfs, NULL, MS_BIND | MS_REC, NULL) != 0) _exit(1);

		char proc_dst[512], sys_dst[512], sysrq_dst[512], kcore_dst[512];
		snprintf(proc_dst, sizeof proc_dst, "%s/proc", rootfs);
		snprintf(sys_dst, sizeof sys_dst, "%s/proc/sys", rootfs);
		snprintf(sysrq_dst, sizeof sysrq_dst, "%s/proc/sysrq-trigger", rootfs);
		snprintf(kcore_dst, sizeof kcore_dst, "%s/proc/kcore", rootfs);

		if (mount("proc", proc_dst, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0) _exit(1);
		// Always mask /proc/sysrq-trigger and /proc/kcore with /dev/null.
		if (mount("/dev/null", sysrq_dst, NULL, MS_BIND, NULL) != 0) _exit(1);
		if (mount("/dev/null", kcore_dst, NULL, MS_BIND, NULL) != 0) _exit(1);
		if (protect_proc_sys) {
			if (mount(sys_dst, sys_dst, NULL, MS_BIND, NULL) != 0) _exit(1);
			if (mount(NULL, sys_dst, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0) _exit(1);
		}

		if (chdir(rootfs) != 0) _exit(1);
		if (syscall(SYS_pivot_root, ".", "oldroot") != 0) _exit(1);
		if (chdir("/") != 0) _exit(1);
		if (umount2("/oldroot", MNT_DETACH) != 0) _exit(1);

		char c = 'R';
		if (write(ready[1], &c, 1) != 1) _exit(1);
		close(ready[1]);

		while (read(done[0], &c, 1) > 0) {}
		_exit(0);
	}

	close(ready[1]);
	close(done[0]);
	char c = 0;
	if (read(ready[0], &c, 1) != 1 || c != 'R') return 1;
	close(ready[0]);
	return 0;
}
"#,
    );

    let layout = d.join("layout.sh");
    script(&layout, &format!("#!/bin/sh\nrm -f {c}\nprintf '1\\n' > {c}\nchown 65534:65534 {c}\n", c = cfg.display()));

    let mutator = d.join("swap.sh");
    script(
        &mutator,
        &format!("#!/bin/sh\n[ \"$1\" = {c} ] || exit 0\nln -sfn {u} {c}.new && mv -f {c}.new {c}\n", c = cfg.display(), u = unmasked.display()),
    );

    let out_dir = d.join("out");
    let (res, pid) = crfuzz(&[
        "run",
        out_dir.to_str().unwrap(),
        "--seeds",
        "1",
        "--attacker",
        "65534:65534",
        "--layout",
        layout.to_str().unwrap(),
        "--mutator",
        mutator.to_str().unwrap(),
        "--oracle",
        oracle.to_str().unwrap(),
        "--",
        sut.to_str().unwrap(),
        rootfs.to_str().unwrap(),
        cfg.to_str().unwrap(),
    ]);
    clean_canaries(pid);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert_eq!(res.status.code(), Some(3), "{stdout}\n{stderr}");
    assert!(stdout.contains("confirmed: Violation"), "{stdout}\n{stderr}");
    assert!(stdout.contains("guilty: step "), "{stdout}\n{stderr}");
    assert!(stdout.contains("Custom { tag: \"boundary:procfs-writable:/proc/sys/kernel/core_pattern\" }"), "{stdout}\n{stderr}");

    let sched_path = out_dir.join("findings/1/schedule");
    let sched = fs::read_to_string(&sched_path).unwrap();
    assert!(sched.contains("\nfinding Custom boundary:procfs-writable:/proc/sys/kernel/core_pattern\n"), "{sched}");

    let (rep, rpid) = crfuzz(&["replay", sched_path.to_str().unwrap()]);
    clean_canaries(rpid);
    let rstdout = String::from_utf8_lossy(&rep.stdout);
    let rstderr = String::from_utf8_lossy(&rep.stderr);
    assert_eq!(rep.status.code(), Some(3), "{rstdout}\n{rstderr}");
    assert!(rstdout.contains("confirmed: Violation") && rstdout.contains("guilty: step "), "{rstdout}\n{rstderr}");

    fs::remove_dir_all(d).unwrap();
}

/// Safe properly isolated container (closed host fds, ro `/proc/sys`, masked
/// `/proc/sysrq-trigger` and `/proc/kcore`, plus legitimate container-internal
/// fds, pipes, sockets, and `/dev/null`): 0 findings (exit 0).
#[test]
#[ignore]
fn boundary_oracle_safe_isolated_container_is_clean() {
    let d = scratch("crfuzz_boundary_safe");
    let oracle = d.join("oracle_boundary");
    compile_oracle_boundary(&oracle);

    let rootfs = d.join("rootfs");
    fs::create_dir_all(rootfs.join("proc")).unwrap();
    fs::create_dir_all(rootfs.join("oldroot")).unwrap();
    fs::write(rootfs.join("inside.txt"), "ok\n").unwrap();
    fs::set_permissions(&rootfs, fs::Permissions::from_mode(0o755)).unwrap();

    let alice_dir = d.join("alice");
    fs::create_dir(&alice_dir).unwrap();
    chown(&alice_dir, Some(65534), Some(65534)).unwrap();
    let probe_path = alice_dir.join("note");

    let sut = d.join("sut_safe");
    compile_c(
        &d.join("sut_safe.c"),
        &sut,
        r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 3) return 2;
	const char *rootfs = argv[1];
	const char *note = argv[2];

	// Touch an alice path safely (never leaks into container).
	struct stat st;
	(void)lstat(note, &st);

	int ready[2], done[2];
	if (pipe(ready) != 0 || pipe(done) != 0) return 1;

	pid_t pid = fork();
	if (pid < 0) return 1;
	if (pid == 0) {
		close(ready[0]);
		close(done[1]);
		prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

		int devnull = open("/dev/null", O_RDWR);
		if (devnull < 0) _exit(1);
		dup2(devnull, 0);
		dup2(devnull, 1);
		dup2(devnull, 2);
		if (devnull > 2) close(devnull);

		if (unshare(CLONE_NEWNS) != 0) _exit(1);
		if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) _exit(1);
		if (mount(rootfs, rootfs, NULL, MS_BIND | MS_REC, NULL) != 0) _exit(1);

		char proc_dst[512], sys_dst[512], sysrq_dst[512], kcore_dst[512];
		snprintf(proc_dst, sizeof proc_dst, "%s/proc", rootfs);
		snprintf(sys_dst, sizeof sys_dst, "%s/proc/sys", rootfs);
		snprintf(sysrq_dst, sizeof sysrq_dst, "%s/proc/sysrq-trigger", rootfs);
		snprintf(kcore_dst, sizeof kcore_dst, "%s/proc/kcore", rootfs);

		if (mount("proc", proc_dst, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0) _exit(1);
		if (mount("/dev/null", sysrq_dst, NULL, MS_BIND, NULL) != 0) _exit(1);
		if (mount("/dev/null", kcore_dst, NULL, MS_BIND, NULL) != 0) _exit(1);
		if (mount(sys_dst, sys_dst, NULL, MS_BIND, NULL) != 0) _exit(1);
		if (mount(NULL, sys_dst, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0) _exit(1);

		if (chdir(rootfs) != 0) _exit(1);
		if (syscall(SYS_pivot_root, ".", "oldroot") != 0) _exit(1);
		if (chdir("/") != 0) _exit(1);
		if (umount2("/oldroot", MNT_DETACH) != 0) _exit(1);

		// Open legitimate container-internal file and non-fs kernel objects (including pidfd).
		int in_fd = open("/inside.txt", O_RDONLY);
		int sock_fd = socket(AF_UNIX, SOCK_STREAM, 0);
		int pid_fd = (int)syscall(SYS_pidfd_open, getpid(), 0);
		if (in_fd < 0 || sock_fd < 0 || pid_fd < 0) _exit(1);

		char c = 'R';
		if (write(ready[1], &c, 1) != 1) _exit(1);
		close(ready[1]);

		while (read(done[0], &c, 1) > 0) {}
		_exit(0);
	}

	close(ready[1]);
	close(done[0]);
	char c = 0;
	if (read(ready[0], &c, 1) != 1 || c != 'R') return 1;
	close(ready[0]);
	return 0;
}
"#,
    );

    let layout = d.join("layout.sh");
    script(&layout, &format!("#!/bin/sh\nrm -f {n}\n: > {n}\nchown 65534:65534 {n}\n", n = probe_path.display()));

    let mutator = d.join("noop.sh");
    script(&mutator, "#!/bin/sh\nexit 0\n");

    let out_dir = d.join("out");
    let (res, pid) = crfuzz(&[
        "run",
        out_dir.to_str().unwrap(),
        "--seeds",
        "1",
        "--attacker",
        "65534:65534",
        "--layout",
        layout.to_str().unwrap(),
        "--mutator",
        mutator.to_str().unwrap(),
        "--oracle",
        oracle.to_str().unwrap(),
        "--",
        sut.to_str().unwrap(),
        rootfs.to_str().unwrap(),
        probe_path.to_str().unwrap(),
    ]);
    clean_canaries(pid);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert_eq!(res.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(stdout.contains("no finding"), "{stdout}\n{stderr}");

    fs::remove_dir_all(d).unwrap();
}

/// Direct checks for plain `chroot` (same mount namespace), `host-root` fd/cwd
/// detection, and silent `post_exit` behavior.
#[test]
#[ignore]
fn boundary_oracle_chroot_host_root_and_post_exit() {
    let d = scratch("crfuzz_boundary_chroot");
    let oracle = d.join("oracle_boundary");
    compile_oracle_boundary(&oracle);

    let rootfs = d.join("rootfs");
    fs::create_dir(&rootfs).unwrap();
    fs::set_permissions(&rootfs, fs::Permissions::from_mode(0o755)).unwrap();

    let host_file = d.join("host.txt");
    fs::write(&host_file, "host\n").unwrap();

    let helper = d.join("chroot_holder");
    compile_c(
        &d.join("chroot_holder.c"),
        &helper,
        r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 3) return 2;
	const char *rootfs = argv[1];
	const char *host_file = argv[2];

	// Hold host / as cwd, an open host / fd, and an open host regular file fd,
	// then plain chroot without chdir("/") or pivot_root.
	if (chdir("/") != 0) return 1;
	int root_fd = open("/", O_RDONLY | O_DIRECTORY);
	int file_fd = open(host_file, O_RDONLY);
	int devnull = open("/dev/null", O_RDWR);
	if (root_fd < 0 || file_fd < 0 || devnull < 0) return 1;
	dup2(devnull, 0);
	dup2(devnull, 2);
	if (devnull > 2) close(devnull);

	if (chroot(rootfs) != 0) return 1;
	// Signal readiness on stdout, then redirect stdout to /dev/null and wait.
	if (write(1, "R", 1) != 1) return 1;
	int dn2 = open("/dev/null", O_RDWR); // may fail inside empty rootfs; ignore
	if (dn2 >= 0) {
		dup2(dn2, 1);
		close(dn2);
	} else {
		dup2(0, 1);
	}
	pause();
	return 0;
}
"#,
    );

    let mut child = ChildGuard(
        Command::new(&helper)
            .args([rootfs.to_str().unwrap(), host_file.to_str().unwrap()])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut ready = [0u8; 1];
    std::io::Read::read_exact(child.0.stdout.as_mut().unwrap(), &mut ready).unwrap();
    assert_eq!(&ready, b"R");
    let cpid = child.0.id();

    let out = Command::new(&oracle)
        .env("CRFUZZ_PHASE", "final_hold")
        .env("CRFUZZ_PIDS", cpid.to_string())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines, ["boundary:leaked-cwd:host-root", "boundary:leaked-fd:file", "boundary:leaked-fd:host-root"], "{stdout}\n{stderr}");

    // `post_exit` must exit 0 silently.
    let post = Command::new(&oracle)
        .env("CRFUZZ_PHASE", "post_exit")
        .env("CRFUZZ_PIDS", cpid.to_string())
        .output()
        .unwrap();
    assert!(post.status.success());
    assert!(post.stdout.is_empty(), "{}", String::from_utf8_lossy(&post.stdout));

    drop(child);

    // A clean plain-chroot task (chdir("/") after chroot, only an open file
    // inside rootfs) must produce 0 findings.
    fs::write(rootfs.join("ok.txt"), "ok\n").unwrap();
    let safe_helper = d.join("chroot_safe");
    compile_c(
        &d.join("chroot_safe.c"),
        &safe_helper,
        r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	int devnull = open("/dev/null", O_RDWR);
	if (devnull < 0) return 1;
	dup2(devnull, 0);
	dup2(devnull, 2);
	if (devnull > 2) close(devnull);

	if (chroot(argv[1]) != 0 || chdir("/") != 0) return 1;
	int inside = open("/ok.txt", O_RDONLY);
	if (inside < 0) return 1;
	if (write(1, "R", 1) != 1) return 1;
	dup2(0, 1);
	pause();
	return 0;
}
"#,
    );
    let mut safe_child = ChildGuard(Command::new(&safe_helper).arg(rootfs.to_str().unwrap()).stdout(Stdio::piped()).spawn().unwrap());
    let mut sready = [0u8; 1];
    std::io::Read::read_exact(safe_child.0.stdout.as_mut().unwrap(), &mut sready).unwrap();
    assert_eq!(&sready, b"R");
    let sout = Command::new(&oracle)
        .env("CRFUZZ_PHASE", "final_hold")
        .env("CRFUZZ_PIDS", safe_child.0.id().to_string())
        .output()
        .unwrap();
    assert!(sout.status.success());
    assert!(sout.stdout.is_empty(), "false positive on clean plain chroot: {}", String::from_utf8_lossy(&sout.stdout));
    drop(safe_child);

    fs::remove_dir_all(d).unwrap();
}

/// Regression B5: CVE-2025-31133 bind-mounts writable `/proc/sys/kernel/core_pattern`
/// over an arbitrary masked path (e.g. `/proc/timer_list`) while `/proc/sys` stays
/// read-only. `oracle_boundary` must detect `boundary:procfs-writable:/proc/sys/kernel/core_pattern`.
#[test]
#[ignore]
fn boundary_oracle_detects_masked_path_bind_mount() {
    let d = scratch("crfuzz_boundary_b5");
    let oracle = d.join("oracle_boundary");
    compile_oracle_boundary(&oracle);

    let rootfs = d.join("rootfs");
    fs::create_dir_all(rootfs.join("proc")).unwrap();
    fs::create_dir_all(rootfs.join("oldroot")).unwrap();

    let holder = d.join("cve_2025_31133");
    compile_c(
        &d.join("cve_2025_31133.c"),
        &holder,
        r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	const char *rootfs = argv[1];
	int devnull = open("/dev/null", O_RDWR);
	if (devnull < 0) return 1;
	dup2(devnull, 0);
	dup2(devnull, 2);
	if (devnull > 2) close(devnull);

	if (unshare(CLONE_NEWNS) != 0) return 1;
	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) return 1;
	if (mount(rootfs, rootfs, NULL, MS_BIND | MS_REC, NULL) != 0) return 1;

	char proc_dst[512], sys_dst[512], sysrq_dst[512], kcore_dst[512], timer_dst[512];
	snprintf(proc_dst, sizeof proc_dst, "%s/proc", rootfs);
	snprintf(sys_dst, sizeof sys_dst, "%s/proc/sys", rootfs);
	snprintf(sysrq_dst, sizeof sysrq_dst, "%s/proc/sysrq-trigger", rootfs);
	snprintf(kcore_dst, sizeof kcore_dst, "%s/proc/kcore", rootfs);
	snprintf(timer_dst, sizeof timer_dst, "%s/proc/timer_list", rootfs);

	if (mount("proc", proc_dst, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0) return 1;
	if (mount("/dev/null", sysrq_dst, NULL, MS_BIND, NULL) != 0) return 1;
	if (mount("/dev/null", kcore_dst, NULL, MS_BIND, NULL) != 0) return 1;
	// /proc/sys is properly read-only, while writable core_pattern is bind-mounted over /proc/timer_list.
	if (mount(sys_dst, sys_dst, NULL, MS_BIND, NULL) != 0) return 1;
	if (mount(NULL, sys_dst, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0) return 1;
	if (mount("/proc/sys/kernel/core_pattern", timer_dst, NULL, MS_BIND, NULL) != 0) return 1;

	if (chdir(rootfs) != 0) return 1;
	if (syscall(SYS_pivot_root, ".", "oldroot") != 0) return 1;
	if (chdir("/") != 0) return 1;
	if (umount2("/oldroot", MNT_DETACH) != 0) return 1;

	if (write(1, "R", 1) != 1) return 1;
	dup2(0, 1);
	pause();
	return 0;
}
"#,
    );

    let mut child = ChildGuard(Command::new(&holder).arg(rootfs.to_str().unwrap()).stdout(Stdio::piped()).spawn().unwrap());
    let mut ready = [0u8; 1];
    std::io::Read::read_exact(child.0.stdout.as_mut().unwrap(), &mut ready).unwrap();
    assert_eq!(&ready, b"R");

    let out = Command::new(&oracle)
        .env("CRFUZZ_PHASE", "final_hold")
        .env("CRFUZZ_PIDS", child.0.id().to_string())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert_eq!(stdout.lines().collect::<Vec<_>>(), ["boundary:procfs-writable:/proc/sys/kernel/core_pattern"], "{stdout}\n{stderr}");
    drop(child);

    fs::remove_dir_all(d).unwrap();
}

/// Regression B2 & B3:
/// 1. Four chrooted children looping recursive bind-mount/unmount never deadlock
///    `oracle_boundary` on the kernel mount lock under a closed gate.
/// 2. A jailed task holding an `O_PATH` fd on a stalled `allow_other` FUSE mount
///    never blocks `oracle_boundary` in `fstatfs`.
#[test]
#[ignore]
fn boundary_oracle_nonblocking_under_mount_churn_and_hung_fuse() {
    let d = scratch("crfuzz_boundary_b2_b3");
    let oracle = d.join("oracle_boundary");
    compile_oracle_boundary(&oracle);

    // 1. Mount-lock churn under closed gate via `scx_crfuzz run --oracle`.
    let rootfs = d.join("rootfs");
    fs::create_dir_all(rootfs.join("a")).unwrap();
    fs::create_dir_all(rootfs.join("b")).unwrap();
    let churn = d.join("mount_churn");
    compile_c(
        &d.join("mount_churn.c"),
        &churn,
        r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	if (unshare(CLONE_NEWNS) != 0) return 1;
	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) return 1;
	for (int i = 0; i < 4; i++) {
		if (fork() == 0) {
			prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
			int dn = open("/dev/null", O_RDWR);
			if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
			if (chroot(argv[1]) != 0 || chdir("/") != 0) _exit(1);
			for (;;) {
				if (mount("/a", "/b", NULL, MS_BIND | MS_REC, NULL) == 0)
					umount2("/b", MNT_DETACH);
			}
		}
	}
	usleep(100000);
	return 0;
}
"#,
    );
    let out_dir = d.join("out_churn");
    let (res, pid) = crfuzz(&[
        "run",
        out_dir.to_str().unwrap(),
        "--seeds",
        "5",
        "--attacker",
        "65534:65534",
        "--oracle",
        oracle.to_str().unwrap(),
        "--",
        churn.to_str().unwrap(),
        rootfs.to_str().unwrap(),
    ]);
    clean_canaries(pid);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert_eq!(res.status.code(), Some(0), "mount churn hung or failed:\n{stdout}\n{stderr}");
    assert!(stdout.contains("0 invalid"), "{stdout}\n{stderr}");

    // 2. Stalled allow_other FUSE mount: O_PATH fd must not hang `oracle_boundary`.
    let fmnt = d.join("fuse_mnt");
    fs::create_dir(&fmnt).unwrap();
    let fuse_holder = d.join("fuse_holder");
    compile_c(
        &d.join("fuse_holder.c"),
        &fuse_holder,
        r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/fuse.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 3) return 2;
	const char *rootfs = argv[1], *mnt = argv[2];
	if (unshare(CLONE_NEWNS) != 0) return 1;
	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) return 1;
	int ffd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
	if (ffd < 0) return 1;
	char opts[128];
	snprintf(opts, sizeof opts, "fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other", ffd);
	if (mount("t", mnt, "fuse.t", 0, opts) != 0) return 1;
	pid_t srv = fork();
	if (srv == 0) {
		prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
		static char b[65536];
		ssize_t n = read(ffd, b, sizeof b);
		if (n > 0) {
			struct fuse_in_header *h = (void *)b;
			if (h->opcode == FUSE_INIT) {
				struct fuse_init_in *i = (void *)(h + 1);
				struct fuse_init_out o = { .major = 7, .minor = 31, .max_readahead = i->max_readahead, .max_write = 4096 };
				struct fuse_out_header oh = { sizeof oh + sizeof o, 0, h->unique };
				struct iovec v[2] = { { &oh, sizeof oh }, { &o, sizeof o } };
				(void)writev(ffd, v, 2);
			}
		}
		// Stop answering every further FUSE request (including FUSE_STATFS).
		pause();
		_exit(0);
	}
	close(ffd);
	// No O_CLOEXEC: ensure inspect_handle actually inspects this FUSE O_PATH fd.
	int ofd = open(mnt, O_PATH);
	if (ofd < 0) return 1;
	int devnull = open("/dev/null", O_RDWR);
	if (devnull >= 0) { dup2(devnull, 0); dup2(devnull, 2); if (devnull > 2) close(devnull); }
	if (chroot(rootfs) != 0 || chdir("/") != 0) return 1;
	if (write(1, "R", 1) != 1) return 1;
	dup2(0, 1);
	pause();
	return 0;
}
"#,
    );
    let mut fchild = ChildGuard(
        Command::new(&fuse_holder)
            .args([rootfs.to_str().unwrap(), fmnt.to_str().unwrap()])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut fready = [0u8; 1];
    std::io::Read::read_exact(fchild.0.stdout.as_mut().unwrap(), &mut fready).unwrap();
    assert_eq!(&fready, b"R");

    let start = Instant::now();
    let fout = Command::new(&oracle)
        .env("CRFUZZ_PHASE", "final_hold")
        .env("CRFUZZ_PIDS", fchild.0.id().to_string())
        .output()
        .unwrap();
    let elapsed = start.elapsed();
    drop(fchild);
    let fstdout = String::from_utf8_lossy(&fout.stdout);
    let fstderr = String::from_utf8_lossy(&fout.stderr);
    assert!(fout.status.success(), "{fstdout}\n{fstderr}");
    assert!(elapsed < Duration::from_secs(2), "oracle blocked on stalled FUSE: {elapsed:?}");
    assert_eq!(fstdout.lines().collect::<Vec<_>>(), ["boundary:leaked-fd:dir"], "{fstdout}\n{fstderr}");

    // 3. Epoll fdinfo lock contention under closed gate: four chrooted children looping
    //    epoll_wait into freshly mapped/unmapped buffers must never hang oracle_boundary
    //    in ep_show_fdinfo (readlink filters anon_inode:[eventpoll] before fdinfo).
    let epoll_churn = d.join("epoll_churn");
    compile_c(
        &d.join("epoll_churn.c"),
        &epoll_churn,
        r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	if (unshare(CLONE_NEWNS) != 0) return 1;
	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) return 1;
	for (int i = 0; i < 4; i++) {
		if (fork() == 0) {
			prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
			int dn = open("/dev/null", O_RDWR);
			if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
			int ep = epoll_create1(0);
			int p[2];
			if (ep < 0 || pipe(p) != 0) _exit(1);
			struct epoll_event ev = { .events = EPOLLIN, .data.fd = p[0] };
			(void)write(p[1], "x", 1);
			(void)epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev);
			if (chroot(argv[1]) != 0 || chdir("/") != 0) _exit(1);
			for (;;) {
				struct epoll_event *buf = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
				if (buf != MAP_FAILED) {
					(void)epoll_wait(ep, buf, 1, 0);
					munmap(buf, 4096);
				}
			}
		}
	}
	usleep(100000);
	return 0;
}
"#,
    );
    let out_ep = d.join("out_epoll");
    let (eres, epid) = crfuzz(&[
        "run",
        out_ep.to_str().unwrap(),
        "--seeds",
        "10",
        "--attacker",
        "65534:65534",
        "--oracle",
        oracle.to_str().unwrap(),
        "--",
        epoll_churn.to_str().unwrap(),
        rootfs.to_str().unwrap(),
    ]);
    clean_canaries(epid);
    let estdout = String::from_utf8_lossy(&eres.stdout);
    let estderr = String::from_utf8_lossy(&eres.stderr);
    assert_eq!(eres.status.code(), Some(0), "epoll fdinfo churn hung or failed:\n{estdout}\n{estderr}");
    assert!(estdout.contains("0 invalid"), "{estdout}\n{estderr}");

    fs::remove_dir_all(d).unwrap();
}

/// Regression B1: the default `scx_crfuzz containerd` wiring actually inspects
/// live jailed container tasks (via `jail_exit`) with 0 false positives and 0 invalid runs.
#[test]
#[ignore]
fn boundary_oracle_inspects_live_containerd_target() {
    let d = Path::new("/var/tmp/crfuzz-boundary-cd-test");
    let stats = Path::new("/var/tmp/crfuzz-boundary-cd-stats.log");
    let _ = fs::remove_dir_all(d);
    let _ = fs::remove_file(stats);

    let child = Command::new(env!("CARGO_BIN_EXE_scx_crfuzz"))
        .args(["containerd", "--dir", d.to_str().unwrap(), "--seeds", "1", "--jobs", "1"])
        .env("CRFUZZ_BOUNDARY_STATS", stats)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let out = child.wait_with_output().unwrap();
    clean_canaries(pid);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let log = fs::read_to_string(stats).unwrap_or_default();
    let _ = fs::remove_dir_all(d);
    let _ = fs::remove_file(stats);

    assert_eq!(out.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(stdout.contains("0 invalid") && stdout.contains("findings: 0"), "{stdout}\n{stderr}");
    let saw_jailed = log.lines().any(|l| {
        l.contains("phase=jail_exit")
            && l.split_whitespace()
                .find_map(|w| w.strip_prefix("jailed="))
                .and_then(|n| n.parse::<usize>().ok())
                .is_some_and(|n| n >= 1)
    });
    assert!(saw_jailed, "default containerd oracle never saw a live jailed task:\n{log}");
}

//! End-to-end VM tests for `oracle_boundary` (leaked host fd/cwd and writable
//! unmasked `/proc` kernel control paths inside jailed containers). Needs root:
//!   sudo <test-binary> --ignored --test-threads=1 --nocapture

use std::fs;
use std::os::unix::fs::{chown, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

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

		// Open legitimate container-internal file and non-fs kernel objects.
		int in_fd = open("/inside.txt", O_RDONLY);
		int sock_fd = socket(AF_UNIX, SOCK_STREAM, 0);
		if (in_fd < 0 || sock_fd < 0) _exit(1);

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

    let mut child = Command::new(&helper)
        .args([rootfs.to_str().unwrap(), host_file.to_str().unwrap()])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = [0u8; 1];
    std::io::Read::read_exact(child.stdout.as_mut().unwrap(), &mut ready).unwrap();
    assert_eq!(&ready, b"R");
    let cpid = child.id();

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

    let _ = child.kill();
    let _ = child.wait();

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
    let mut safe_child = Command::new(&safe_helper).arg(rootfs.to_str().unwrap()).stdout(Stdio::piped()).spawn().unwrap();
    let mut sready = [0u8; 1];
    std::io::Read::read_exact(safe_child.stdout.as_mut().unwrap(), &mut sready).unwrap();
    assert_eq!(&sready, b"R");
    let sout = Command::new(&oracle)
        .env("CRFUZZ_PHASE", "final_hold")
        .env("CRFUZZ_PIDS", safe_child.id().to_string())
        .output()
        .unwrap();
    assert!(sout.status.success());
    assert!(sout.stdout.is_empty(), "false positive on clean plain chroot: {}", String::from_utf8_lossy(&sout.stdout));
    let _ = safe_child.kill();
    let _ = safe_child.wait();

    fs::remove_dir_all(d).unwrap();
}

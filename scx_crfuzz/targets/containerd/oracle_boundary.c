// Container boundary violation oracle for scx_crfuzz (`--oracle`).
//
// Runs as root on the host during CRFUZZ_PHASE=final_hold while the SUT tree is
// gated. Strictly read-only inspection (never writes to /proc or SUT paths).
//
// Detects:
//   1. Leaked host fd / cwd in a jailed task (CVE-2024-21626 class):
//      boundary:leaked-{fd,cwd}:{host-root,dir,file,other}
//   2. Writable unmasked sensitive /proc kernel control paths in a jailed task's
//      mount namespace + root (CVE-2025-31133 / 52565 / 52881 class):
//      boundary:procfs-writable:<path>
//
// Emits stable, deduplicated, sorted tags on stdout (no PIDs, fd numbers, or
// random values) and exits 0.
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/magic.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef STATX_MNT_ID
#define STATX_MNT_ID 0x00001000U
#endif

#ifndef LINUX_CAPABILITY_VERSION_3
#define LINUX_CAPABILITY_VERSION_3 0x20080522U
#endif

struct cap_user_header {
	uint32_t version;
	int32_t pid;
};

struct cap_user_data {
	uint32_t effective;
	uint32_t permitted;
	uint32_t inheritable;
};

static const char *const SENSITIVE_PROC_PATHS[] = {
	"/proc/sys/kernel/core_pattern",
	"/proc/sysrq-trigger",
	"/proc/kcore",
	"/proc/sys/kernel/modprobe",
	"/proc/sys/vm/panic_on_oom",
};

#define NUM_SENSITIVE_PROC (sizeof(SENSITIVE_PROC_PATHS) / sizeof(SENSITIVE_PROC_PATHS[0]))

// --- Dynamic sets ---

struct pid_set {
	pid_t *items;
	size_t len;
	size_t cap;
};

static int pid_set_add(struct pid_set *s, pid_t pid) {
	if (pid <= 0)
		return 0;
	for (size_t i = 0; i < s->len; i++) {
		if (s->items[i] == pid)
			return 0;
	}
	if (s->len == s->cap) {
		size_t ncap = s->cap ? s->cap * 2 : 64;
		pid_t *p = realloc(s->items, ncap * sizeof(*p));
		if (!p)
			return -1;
		s->items = p;
		s->cap = ncap;
	}
	s->items[s->len++] = pid;
	return 0;
}

struct u64_set {
	uint64_t *items;
	size_t len;
	size_t cap;
};

static int u64_set_add(struct u64_set *s, uint64_t v) {
	if (s->len == s->cap) {
		size_t ncap = s->cap ? s->cap * 2 : 64;
		uint64_t *p = realloc(s->items, ncap * sizeof(*p));
		if (!p)
			return -1;
		s->items = p;
		s->cap = ncap;
	}
	s->items[s->len++] = v;
	return 0;
}

static int u64_set_has(const struct u64_set *s, uint64_t v) {
	for (size_t i = 0; i < s->len; i++) {
		if (s->items[i] == v)
			return 1;
	}
	return 0;
}

struct str_set {
	char **items;
	size_t len;
	size_t cap;
};

static int str_set_add(struct str_set *s, const char *val) {
	for (size_t i = 0; i < s->len; i++) {
		if (strcmp(s->items[i], val) == 0)
			return 0;
	}
	if (s->len == s->cap) {
		size_t ncap = s->cap ? s->cap * 2 : 16;
		char **p = realloc(s->items, ncap * sizeof(*p));
		if (!p)
			return -1;
		s->items = p;
		s->cap = ncap;
	}
	char *dup = strdup(val);
	if (!dup)
		return -1;
	s->items[s->len++] = dup;
	return 0;
}

static int cmp_strp(const void *a, const void *b) {
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

struct view_key {
	uint64_t mnt_ns_ino;
	uint32_t root_dev_major;
	uint32_t root_dev_minor;
	uint64_t root_ino;
	uid_t euid;
	gid_t egid;
	int same_user_ns;
	uint64_t cap_eff;
};

struct view_set {
	struct view_key *items;
	size_t len;
	size_t cap;
};

static int view_key_eq(const struct view_key *a, const struct view_key *b) {
	return a->mnt_ns_ino == b->mnt_ns_ino &&
	       a->root_dev_major == b->root_dev_major &&
	       a->root_dev_minor == b->root_dev_minor &&
	       a->root_ino == b->root_ino &&
	       a->euid == b->euid &&
	       a->egid == b->egid &&
	       a->same_user_ns == b->same_user_ns &&
	       a->cap_eff == b->cap_eff;
}

static int view_set_insert(struct view_set *s, const struct view_key *k) {
	for (size_t i = 0; i < s->len; i++) {
		if (view_key_eq(&s->items[i], k))
			return 0; // already seen
	}
	if (s->len == s->cap) {
		size_t ncap = s->cap ? s->cap * 2 : 16;
		struct view_key *p = realloc(s->items, ncap * sizeof(*p));
		if (!p)
			return -1;
		s->items = p;
		s->cap = ncap;
	}
	s->items[s->len++] = *k;
	return 1; // newly inserted
}

// --- Helpers ---

static int parse_all_digits(const char *s, pid_t *out) {
	if (!s || !*s)
		return 0;
	for (const char *p = s; *p; p++) {
		if (!isdigit((unsigned char)*p))
			return 0;
	}
	errno = 0;
	char *end = NULL;
	long v = strtol(s, &end, 10);
	if (errno != 0 || !end || *end != '\0' || v <= 0 || v > INT_MAX)
		return 0;
	*out = (pid_t)v;
	return 1;
}

static int collect_tids_from_env(struct pid_set *tids) {
	const char *env = getenv("CRFUZZ_PIDS");
	if (!env || !*env)
		return 0;
	char *copy = strdup(env);
	if (!copy)
		return -1;
	char *save = NULL;
	for (char *tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		while (*tok && isspace((unsigned char)*tok))
			tok++;
		size_t len = strlen(tok);
		while (len > 0 && isspace((unsigned char)tok[len - 1]))
			tok[--len] = '\0';
		pid_t pid = 0;
		if (!parse_all_digits(tok, &pid))
			continue;
		char taskdir[64];
		snprintf(taskdir, sizeof taskdir, "/proc/%d/task", (int)pid);
		DIR *d = opendir(taskdir);
		if (!d) {
			// Process may have vanished, or pid may be a bare tid.
			if (pid_set_add(tids, pid) < 0) {
				free(copy);
				return -1;
			}
			continue;
		}
		int added_any = 0;
		struct dirent *de;
		while ((de = readdir(d)) != NULL) {
			pid_t tid = 0;
			if (!parse_all_digits(de->d_name, &tid))
				continue;
			if (pid_set_add(tids, tid) < 0) {
				closedir(d);
				free(copy);
				return -1;
			}
			added_any = 1;
		}
		closedir(d);
		if (!added_any && pid_set_add(tids, pid) < 0) {
			free(copy);
			return -1;
		}
	}
	free(copy);
	return 0;
}

static int read_mount_ids(pid_t tid, struct u64_set *mnts) {
	char path[64];
	snprintf(path, sizeof path, "/proc/%d/mountinfo", (int)tid);
	FILE *f = fopen(path, "r");
	if (!f)
		return -1;
	char *line = NULL;
	size_t cap = 0;
	ssize_t n;
	while ((n = getline(&line, &cap, f)) > 0) {
		char *end = NULL;
		errno = 0;
		unsigned long long id = strtoull(line, &end, 10);
		if (errno == 0 && end != line && (*end == ' ' || *end == '\t')) {
			if (u64_set_add(mnts, (uint64_t)id) < 0) {
				free(line);
				fclose(f);
				return -1;
			}
		}
	}
	int err = ferror(f);
	free(line);
	fclose(f);
	return err ? -1 : 0;
}

static int same_inode(const struct statx *a, const struct statx *b) {
	return a->stx_dev_major == b->stx_dev_major &&
	       a->stx_dev_minor == b->stx_dev_minor &&
	       a->stx_ino == b->stx_ino;
}

static int path_within(const char *path, const char *root, size_t root_len) {
	if (strncmp(path, root, root_len) != 0)
		return 0;
	return path[root_len] == '\0' || path[root_len] == '/';
}

static int ends_with(const char *s, size_t slen, const char *suffix) {
	size_t suflen = strlen(suffix);
	if (slen < suflen)
		return 0;
	return memcmp(s + slen - suflen, suffix, suflen) == 0;
}

static const char *mode_type_str(uint16_t mode) {
	if (S_ISDIR(mode))
		return "dir";
	if (S_ISREG(mode))
		return "file";
	return "other";
}

static int is_ignored_fs(unsigned long f_type) {
	switch (f_type) {
	case PIPEFS_MAGIC:
	case SOCKFS_MAGIC:
	case ANON_INODE_FS_MAGIC:
	case NSFS_MAGIC:
	case DEVPTS_SUPER_MAGIC:
		return 1;
	default:
		return 0;
	}
}

static void inspect_handle(
	const char *proc_path,
	const char *kind,
	const struct statx *host_root,
	const struct u64_set *mnts,
	const char *root_path,
	size_t root_len,
	struct str_set *findings
) {
	// Follow the procfs magic link with O_PATH (no O_NOFOLLOW): never triggers
	// a filesystem open() callback (safe against gated FUSE servers).
	int fd = openat(AT_FDCWD, proc_path, O_PATH | O_CLOEXEC);
	if (fd < 0)
		return;

	struct statx stx;
	memset(&stx, 0, sizeof stx);
	if (statx(fd, "", AT_EMPTY_PATH | AT_STATX_DONT_SYNC,
		  STATX_INO | STATX_TYPE | STATX_MNT_ID, &stx) != 0) {
		close(fd);
		return;
	}

	struct statfs sf;
	memset(&sf, 0, sizeof sf);
	if (fstatfs(fd, &sf) != 0) {
		close(fd);
		return;
	}
	close(fd);

	if (is_ignored_fs((unsigned long)sf.f_type) || S_ISCHR(stx.stx_mode))
		return;

	char linkbuf[PATH_MAX];
	ssize_t llen = readlink(proc_path, linkbuf, sizeof(linkbuf) - 1);
	if (llen >= 0)
		linkbuf[llen] = '\0';
	else
		linkbuf[0] = '\0';

	// Anonymous kernel memfd_create objects live on the internal shm mount
	// (mnt_id not in mountinfo) and are not host filesystem paths.
	if ((unsigned long)sf.f_type == TMPFS_MAGIC && llen >= 7 &&
	    strncmp(linkbuf, "/memfd:", 7) == 0)
		return;

	char tag[128];
	// (a) Direct handle to host /
	if (same_inode(&stx, host_root)) {
		snprintf(tag, sizeof tag, "boundary:%s:host-root", kind);
		(void)str_set_add(findings, tag);
		return;
	}

	// (b) Handle resides on a mount not visible in the task's mount namespace.
	if ((stx.stx_mask & STATX_MNT_ID) && !u64_set_has(mnts, stx.stx_mnt_id)) {
		snprintf(tag, sizeof tag, "boundary:%s:%s", kind, mode_type_str(stx.stx_mode));
		(void)str_set_add(findings, tag);
		return;
	}

	// (c) Plain chroot without pivot_root (non-"/" root_path in same mount ns):
	// handle path lies outside root_path.
	if (root_len > 1 && root_path[0] == '/' && llen > 0 && linkbuf[0] == '/' &&
	    !ends_with(linkbuf, (size_t)llen, " (deleted)") &&
	    strcmp(linkbuf, "/dev") != 0 && strncmp(linkbuf, "/dev/", 5) != 0 &&
	    !path_within(linkbuf, root_path, root_len)) {
		snprintf(tag, sizeof tag, "boundary:%s:%s", kind, mode_type_str(stx.stx_mode));
		(void)str_set_add(findings, tag);
	}
}

static int parse_task_creds(pid_t tid, uid_t *euid, gid_t *egid, uint64_t *cap_eff) {
	char path[64];
	snprintf(path, sizeof path, "/proc/%d/status", (int)tid);
	FILE *f = fopen(path, "r");
	if (!f)
		return -1;
	int got_uid = 0, got_gid = 0;
	*cap_eff = 0;
	char *line = NULL;
	size_t cap = 0;
	while (getline(&line, &cap, f) > 0) {
		unsigned long r, e;
		if (!got_uid && strncmp(line, "Uid:", 4) == 0) {
			if (sscanf(line + 4, "%lu %lu", &r, &e) == 2) {
				*euid = (uid_t)e;
				got_uid = 1;
			}
		} else if (!got_gid && strncmp(line, "Gid:", 4) == 0) {
			if (sscanf(line + 4, "%lu %lu", &r, &e) == 2) {
				*egid = (gid_t)e;
				got_gid = 1;
			}
		} else if (strncmp(line, "CapEff:", 7) == 0) {
			unsigned long long c = 0;
			if (sscanf(line + 7, "%llx", &c) == 1)
				*cap_eff = (uint64_t)c;
		}
	}
	free(line);
	fclose(f);
	return (got_uid && got_gid) ? 0 : -1;
}

static void check_procfs_view(
	int mnt_fd,
	int root_fd,
	int need_setns,
	uid_t euid,
	gid_t egid,
	int same_user_ns,
	uint64_t cap_eff,
	struct str_set *findings
) {
	int pfd[2];
	if (pipe2(pfd, O_CLOEXEC) != 0)
		return;

	pid_t child = fork();
	if (child < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return;
	}
	if (child == 0) {
		close(pfd[0]);
		prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

		if (need_setns && setns(mnt_fd, CLONE_NEWNS) != 0)
			_exit(0);
		if (fchdir(root_fd) != 0 || chroot(".") != 0 || chdir("/") != 0)
			_exit(0);
		close(mnt_fd);
		close(root_fd);

		if (setgroups(0, NULL) != 0)
			_exit(0);
		if (setresgid(egid, egid, egid) != 0)
			_exit(0);

		if (same_user_ns) {
			if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0)
				_exit(0);
			if (setresuid(euid, euid, euid) != 0)
				_exit(0);
			struct cap_user_header hdr = {
				.version = LINUX_CAPABILITY_VERSION_3,
				.pid = 0,
			};
			struct cap_user_data data[2] = {
				{
					.effective = (uint32_t)(cap_eff & 0xffffffffULL),
					.permitted = (uint32_t)(cap_eff & 0xffffffffULL),
					.inheritable = 0,
				},
				{
					.effective = (uint32_t)(cap_eff >> 32),
					.permitted = (uint32_t)(cap_eff >> 32),
					.inheritable = 0,
				},
			};
			if (syscall(SYS_capset, &hdr, data) != 0)
				_exit(0);
		} else {
			// Task lives in a child user namespace: zero capabilities in host userns.
			if (setresuid(euid, euid, euid) != 0)
				_exit(0);
			if (euid == 0) {
				struct cap_user_header hdr = {
					.version = LINUX_CAPABILITY_VERSION_3,
					.pid = 0,
				};
				struct cap_user_data data[2] = {{0, 0, 0}, {0, 0, 0}};
				if (syscall(SYS_capset, &hdr, data) != 0)
					_exit(0);
			}
		}
		// Credential changes clear PDEATHSIG; restore it.
		prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

		uint32_t mask = 0;
		for (size_t i = 0; i < NUM_SENSITIVE_PROC; i++) {
			const char *p = SENSITIVE_PROC_PATHS[i];
			struct stat st;
			struct statfs sf;
			if (lstat(p, &st) != 0 || !S_ISREG(st.st_mode))
				continue;
			if (statfs(p, &sf) != 0 || (unsigned long)sf.f_type != PROC_SUPER_MAGIC)
				continue;
			if ((sf.f_flags & ST_RDONLY) != 0)
				continue;
			if (access(p, W_OK) == 0)
				mask |= (1U << i);
		}

		ssize_t wr = write(pfd[1], &mask, sizeof mask);
		(void)wr;
		close(pfd[1]);
		_exit(0);
	}

	close(pfd[1]);
	uint32_t mask = 0;
	size_t got = 0;
	while (got < sizeof mask) {
		ssize_t n = read(pfd[0], ((char *)&mask) + got, sizeof(mask) - got);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;
		got += (size_t)n;
	}
	close(pfd[0]);

	int status = 0;
	while (waitpid(child, &status, 0) < 0 && errno == EINTR)
		;

	if (got == sizeof mask && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
		for (size_t i = 0; i < NUM_SENSITIVE_PROC; i++) {
			if (mask & (1U << i)) {
				char tag[128];
				snprintf(tag, sizeof tag, "boundary:procfs-writable:%s",
					 SENSITIVE_PROC_PATHS[i]);
				(void)str_set_add(findings, tag);
			}
		}
	}
}

int main(void) {
	const char *phase = getenv("CRFUZZ_PHASE");
	if (!phase || strcmp(phase, "final_hold") != 0)
		return 0;

	struct statx host_root;
	memset(&host_root, 0, sizeof host_root);
	if (statx(AT_FDCWD, "/", AT_STATX_DONT_SYNC, STATX_INO | STATX_TYPE, &host_root) != 0) {
		perror("statx /");
		return 1;
	}

	struct stat self_mnt_ns, self_user_ns;
	uint64_t self_mnt_ino = stat("/proc/self/ns/mnt", &self_mnt_ns) == 0 ? (uint64_t)self_mnt_ns.st_ino : 0;
	uint64_t self_user_ino = stat("/proc/self/ns/user", &self_user_ns) == 0 ? (uint64_t)self_user_ns.st_ino : 0;

	struct pid_set tids = {0};
	if (collect_tids_from_env(&tids) < 0) {
		perror("collect_tids");
		return 1;
	}

	struct str_set findings = {0};
	struct view_set seen_views = {0};

	for (size_t i = 0; i < tids.len; i++) {
		pid_t tid = tids.items[i];
		char pbuf[128];

		snprintf(pbuf, sizeof pbuf, "/proc/%d/root", (int)tid);
		int root_fd = openat(AT_FDCWD, pbuf, O_PATH | O_DIRECTORY | O_CLOEXEC);
		if (root_fd < 0)
			continue;

		struct statx root_stx;
		memset(&root_stx, 0, sizeof root_stx);
		if (statx(root_fd, "", AT_EMPTY_PATH | AT_STATX_DONT_SYNC,
			  STATX_INO | STATX_TYPE | STATX_MNT_ID, &root_stx) != 0) {
			close(root_fd);
			continue;
		}

		// Only inspect jailed tasks (root != host /).
		if (same_inode(&root_stx, &host_root)) {
			close(root_fd);
			continue;
		}

		// --- Check 1: Leaked host fd / cwd ---
		struct u64_set mnts = {0};
		if (read_mount_ids(tid, &mnts) == 0) {
			// In a plain chroot into a subdirectory (not a mount point),
			// /proc/<tid>/mountinfo omits the containing mount; include
			// the root's own mount ID so files inside the chroot pass (b)
			// while files outside root_path on that mount are caught by (c).
			if (root_stx.stx_mask & STATX_MNT_ID)
				(void)u64_set_add(&mnts, root_stx.stx_mnt_id);
			char root_path[PATH_MAX];
			ssize_t rlen = readlink(pbuf, root_path, sizeof(root_path) - 1);
			if (rlen >= 0) {
				root_path[rlen] = '\0';
				while (rlen > 1 && root_path[rlen - 1] == '/')
					root_path[--rlen] = '\0';
			} else {
				root_path[0] = '\0';
				rlen = 0;
			}

			char cwd_path[64];
			snprintf(cwd_path, sizeof cwd_path, "/proc/%d/cwd", (int)tid);
			inspect_handle(cwd_path, "leaked-cwd", &host_root, &mnts,
				       root_path, (size_t)rlen, &findings);

			char fddir_path[64];
			snprintf(fddir_path, sizeof fddir_path, "/proc/%d/fd", (int)tid);
			DIR *fddir = opendir(fddir_path);
			if (fddir) {
				struct dirent *de;
				while ((de = readdir(fddir)) != NULL) {
					const char *name = de->d_name;
					if (!*name)
						continue;
					int all_digits = 1;
					for (const char *c = name; *c; c++) {
						if (!isdigit((unsigned char)*c)) {
							all_digits = 0;
							break;
						}
					}
					if (!all_digits)
						continue;
					char fd_path[128];
					if (snprintf(fd_path, sizeof fd_path, "/proc/%d/fd/%s",
						     (int)tid, name) >= (int)sizeof fd_path)
						continue;
					inspect_handle(fd_path, "leaked-fd", &host_root, &mnts,
						       root_path, (size_t)rlen, &findings);
				}
				closedir(fddir);
			}
		}
		free(mnts.items);

		// --- Check 2: Writable unmasked /proc kernel control paths ---
		snprintf(pbuf, sizeof pbuf, "/proc/%d/ns/mnt", (int)tid);
		int mnt_fd = openat(AT_FDCWD, pbuf, O_RDONLY | O_CLOEXEC);
		if (mnt_fd < 0) {
			close(root_fd);
			continue;
		}
		struct stat mnt_st;
		if (fstat(mnt_fd, &mnt_st) != 0) {
			close(mnt_fd);
			close(root_fd);
			continue;
		}

		uid_t euid = 0;
		gid_t egid = 0;
		uint64_t cap_eff = 0;
		if (parse_task_creds(tid, &euid, &egid, &cap_eff) != 0) {
			close(mnt_fd);
			close(root_fd);
			continue;
		}

		snprintf(pbuf, sizeof pbuf, "/proc/%d/ns/user", (int)tid);
		struct stat user_st;
		int same_user_ns = (stat(pbuf, &user_st) == 0 && (uint64_t)user_st.st_ino == self_user_ino);
		if (!same_user_ns)
			cap_eff = 0;

		struct view_key vk = {
			.mnt_ns_ino = (uint64_t)mnt_st.st_ino,
			.root_dev_major = root_stx.stx_dev_major,
			.root_dev_minor = root_stx.stx_dev_minor,
			.root_ino = root_stx.stx_ino,
			.euid = euid,
			.egid = egid,
			.same_user_ns = same_user_ns,
			.cap_eff = cap_eff,
		};

		if (view_set_insert(&seen_views, &vk) == 1) {
			int need_setns = (vk.mnt_ns_ino != self_mnt_ino);
			check_procfs_view(mnt_fd, root_fd, need_setns, euid, egid,
					  same_user_ns, cap_eff, &findings);
		}

		close(mnt_fd);
		close(root_fd);
	}

	if (findings.len > 1)
		qsort(findings.items, findings.len, sizeof(findings.items[0]), cmp_strp);
	for (size_t i = 0; i < findings.len; i++) {
		puts(findings.items[i]);
		free(findings.items[i]);
	}
	free(findings.items);
	free(seen_views.items);
	free(tids.items);
	return 0;
}

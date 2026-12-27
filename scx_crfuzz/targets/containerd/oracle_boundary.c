// Container boundary violation oracle for scx_crfuzz (`--oracle`).
//
// Runs as root on the host during CRFUZZ_PHASE=jail_exit or final_hold while
// the SUT tree is gated. Strictly read-only inspection (never writes to /proc
// or SUT paths) and lock/FUSE-safe (uses pre-gate CRFUZZ_MOUNTINFO snapshots
// and O_PATH + AT_STATX_DONT_SYNC, never calling fstatfs on untrusted handles).
//
// Detects:
//   1. Leaked host fd / cwd in a jailed task (CVE-2024-21626 class):
//      boundary:leaked-{fd,cwd}:{host-root,dir,file,other}
//   2. Writable or unmasked sensitive /proc kernel control paths in a jailed
//      task's mount namespace + root, including writable procfs bind-mounts
//      over arbitrary masked paths such as /proc/timer_list (CVE-2025-31133 /
//      CVE-2025-52565 class):
//      boundary:procfs-writable:<path>
//      boundary:procfs-unmasked:/proc/kcore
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
#include <linux/openat2.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef STATX_MNT_ID
#define STATX_MNT_ID 0x00001000U
#endif

#ifndef AT_EACCESS
#define AT_EACCESS 0x200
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

enum proc_kind {
	PROC_WRITABLE = 0,
	PROC_UNMASKED = 1,
};

struct sensitive_spec {
	const char *proc_root; // path relative to procfs root (field 4 in mountinfo)
	const char *full_path; // canonical /proc/... path
	enum proc_kind kind;
};

static const struct sensitive_spec SENSITIVE_PROCS[] = {
	{"/sys/kernel/core_pattern", "/proc/sys/kernel/core_pattern", PROC_WRITABLE},
	{"/sysrq-trigger", "/proc/sysrq-trigger", PROC_WRITABLE},
	{"/sys/kernel/modprobe", "/proc/sys/kernel/modprobe", PROC_WRITABLE},
	{"/sys/vm/panic_on_oom", "/proc/sys/vm/panic_on_oom", PROC_WRITABLE},
	{"/kcore", "/proc/kcore", PROC_UNMASKED},
};

#define NUM_SENSITIVE_PROCS (sizeof(SENSITIVE_PROCS) / sizeof(SENSITIVE_PROCS[0]))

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
	return 1;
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
			return 0;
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
	return 1;
}

// --- Pre-gate mountinfo tables ---

struct mnt_entry {
	uint64_t mnt_id;
	uint64_t parent_id;
	char *root;
	char *mountpoint;
	int ro;
	int is_proc;
};

struct ns_table {
	uint64_t ns_ino;
	struct mnt_entry *entries;
	size_t len;
	size_t cap;
};

struct ns_snapshot {
	struct ns_table *tables;
	size_t len;
	size_t cap;
	int from_env;
};

static void ns_table_free(struct ns_table *t) {
	for (size_t i = 0; i < t->len; i++) {
		free(t->entries[i].root);
		free(t->entries[i].mountpoint);
	}
	free(t->entries);
}

static void ns_snapshot_free(struct ns_snapshot *snap) {
	for (size_t i = 0; i < snap->len; i++)
		ns_table_free(&snap->tables[i]);
	free(snap->tables);
}

static int ns_table_push(struct ns_table *t, const struct mnt_entry *e) {
	if (t->len == t->cap) {
		size_t ncap = t->cap ? t->cap * 2 : 64;
		struct mnt_entry *p = realloc(t->entries, ncap * sizeof(*p));
		if (!p)
			return -1;
		t->entries = p;
		t->cap = ncap;
	}
	t->entries[t->len++] = *e;
	return 0;
}

static struct ns_table *ns_snapshot_find(struct ns_snapshot *snap, uint64_t ns_ino) {
	for (size_t i = 0; i < snap->len; i++) {
		if (snap->tables[i].ns_ino == ns_ino)
			return &snap->tables[i];
	}
	return NULL;
}

static struct ns_table *ns_snapshot_add(struct ns_snapshot *snap, uint64_t ns_ino) {
	if (snap->len == snap->cap) {
		size_t ncap = snap->cap ? snap->cap * 2 : 8;
		struct ns_table *p = realloc(snap->tables, ncap * sizeof(*p));
		if (!p)
			return NULL;
		snap->tables = p;
		snap->cap = ncap;
	}
	struct ns_table *t = &snap->tables[snap->len++];
	memset(t, 0, sizeof(*t));
	t->ns_ino = ns_ino;
	return t;
}

static char *unescape_mountinfo(const char *s, size_t len) {
	char *out = malloc(len + 1);
	if (!out)
		return NULL;
	size_t j = 0;
	for (size_t i = 0; i < len; ) {
		if (s[i] == '\\' && i + 3 < len &&
		    s[i + 1] >= '0' && s[i + 1] <= '3' &&
		    s[i + 2] >= '0' && s[i + 2] <= '7' &&
		    s[i + 3] >= '0' && s[i + 3] <= '7') {
			out[j++] = (char)(((s[i + 1] - '0') << 6) | ((s[i + 2] - '0') << 3) | (s[i + 3] - '0'));
			i += 4;
		} else {
			out[j++] = s[i++];
		}
	}
	out[j] = '\0';
	return out;
}

static int has_mount_opt(const char *opts, size_t len, const char *want) {
	size_t wlen = strlen(want);
	size_t i = 0;
	while (i < len) {
		size_t start = i;
		while (i < len && opts[i] != ',')
			i++;
		if (i - start == wlen && memcmp(opts + start, want, wlen) == 0)
			return 1;
		if (i < len)
			i++;
	}
	return 0;
}

static int next_field(const char **p, const char **start, size_t *len) {
	const char *s = *p;
	while (*s == ' ' || *s == '\t')
		s++;
	if (!*s || *s == '\n' || *s == '\r')
		return 0;
	*start = s;
	while (*s && *s != ' ' && *s != '\t' && *s != '\n' && *s != '\r')
		s++;
	*len = (size_t)(s - *start);
	*p = s;
	return 1;
}

// Read a single-space-delimited field (mountinfo escapes internal spaces as \040,
// while mount source after "-" may be empty, producing two consecutive spaces).
static int next_space_field(const char **p, const char **start, size_t *len, int allow_empty) {
	const char *s = *p;
	if (*s != ' ')
		return 0;
	s++;
	*start = s;
	while (*s && *s != ' ' && *s != '\n' && *s != '\r')
		s++;
	*len = (size_t)(s - *start);
	if (!allow_empty && *len == 0)
		return 0;
	*p = s;
	return 1;
}

// Parse one /proc/<tid>/mountinfo line into `t`. Returns 0 on ok/blank, -1 on malformed/OOM.
static int parse_mountinfo_line(struct ns_table *t, const char *line) {
	const char *p = line;
	while (*p == ' ' || *p == '\t')
		p++;
	if (!*p || *p == '\n' || *p == '\r')
		return 0;

	const char *f_id, *f_par, *f_dev, *f_root, *f_mp, *f_mopts;
	size_t l_id, l_par, l_dev, l_root, l_mp, l_mopts;
	if (!next_field(&p, &f_id, &l_id) ||
	    !next_field(&p, &f_par, &l_par) ||
	    !next_field(&p, &f_dev, &l_dev) ||
	    !next_field(&p, &f_root, &l_root) ||
	    !next_field(&p, &f_mp, &l_mp) ||
	    !next_field(&p, &f_mopts, &l_mopts)) {
		fprintf(stderr, "oracle_boundary: malformed mountinfo prefix\n");
		return -1;
	}

	char *end = NULL;
	errno = 0;
	unsigned long long mnt_id = strtoull(f_id, &end, 10);
	if (errno != 0 || end != f_id + l_id) {
		fprintf(stderr, "oracle_boundary: malformed mountinfo id\n");
		return -1;
	}
	end = NULL;
	errno = 0;
	unsigned long long parent_id = strtoull(f_par, &end, 10);
	if (errno != 0 || end != f_par + l_par) {
		fprintf(stderr, "oracle_boundary: malformed mountinfo parent_id\n");
		return -1;
	}

	// Skip optional tagged fields until "-".
	const char *tok;
	size_t l_tok;
	int found_sep = 0;
	while (next_field(&p, &tok, &l_tok)) {
		if (l_tok == 1 && tok[0] == '-') {
			found_sep = 1;
			break;
		}
	}
	if (!found_sep) {
		fprintf(stderr, "oracle_boundary: malformed mountinfo missing separator\n");
		return -1;
	}

	const char *f_type, *f_src, *f_sopts;
	size_t l_type, l_src, l_sopts;
	if (!next_space_field(&p, &f_type, &l_type, 0) ||
	    !next_space_field(&p, &f_src, &l_src, 1) ||
	    !next_space_field(&p, &f_sopts, &l_sopts, 0)) {
		fprintf(stderr, "oracle_boundary: malformed mountinfo tail\n");
		return -1;
	}

	char *root = unescape_mountinfo(f_root, l_root);
	char *mp = unescape_mountinfo(f_mp, l_mp);
	if (!root || !mp) {
		free(root);
		free(mp);
		return -1;
	}
	struct mnt_entry e = {
		.mnt_id = (uint64_t)mnt_id,
		.parent_id = (uint64_t)parent_id,
		.root = root,
		.mountpoint = mp,
		.ro = has_mount_opt(f_mopts, l_mopts, "ro") || has_mount_opt(f_sopts, l_sopts, "ro"),
		.is_proc = (l_type == 4 && memcmp(f_type, "proc", 4) == 0),
	};
	if (ns_table_push(t, &e) < 0) {
		free(root);
		free(mp);
		return -1;
	}
	return 0;
}

static int load_mountinfo_snapshot(struct ns_snapshot *snap) {
	const char *path = getenv("CRFUZZ_MOUNTINFO");
	if (!path || !*path)
		return 0;
	snap->from_env = 1;
	FILE *f = fopen(path, "r");
	if (!f)
		return -1;
	struct ns_table *cur = NULL;
	char *line = NULL;
	size_t cap = 0;
	ssize_t n;
	while ((n = getline(&line, &cap, f)) > 0) {
		if (strncmp(line, "NS ", 3) == 0) {
			unsigned long long ino = 0;
			if (sscanf(line + 3, "%llu", &ino) == 1) {
				cur = ns_snapshot_find(snap, (uint64_t)ino);
				if (!cur) {
					cur = ns_snapshot_add(snap, (uint64_t)ino);
					if (!cur) {
						free(line);
						fclose(f);
						return -1;
					}
				}
			} else {
				cur = NULL;
			}
			continue;
		}
		if (strcmp(line, "END\n") == 0 || strcmp(line, "END") == 0) {
			cur = NULL;
			continue;
		}
		if (cur && parse_mountinfo_line(cur, line) < 0) {
			free(line);
			fclose(f);
			return -1;
		}
	}
	int err = ferror(f);
	free(line);
	fclose(f);
	return err ? -1 : 0;
}

// Standalone fallback (only when CRFUZZ_MOUNTINFO is unset, i.e. outside scx_crfuzz).
static int load_mountinfo_direct(struct ns_snapshot *snap, pid_t tid, uint64_t ns_ino, struct ns_table **out) {
	struct ns_table *t = ns_snapshot_find(snap, ns_ino);
	if (t) {
		*out = t;
		return 0;
	}
	char path[64];
	snprintf(path, sizeof path, "/proc/%d/mountinfo", (int)tid);
	FILE *f = fopen(path, "r");
	if (!f)
		return (errno == ENOENT || errno == ESRCH) ? 1 : -1;
	t = ns_snapshot_add(snap, ns_ino);
	if (!t) {
		fclose(f);
		return -1;
	}
	char *line = NULL;
	size_t cap = 0;
	while (getline(&line, &cap, f) > 0) {
		if (parse_mountinfo_line(t, line) < 0) {
			free(line);
			fclose(f);
			return -1;
		}
	}
	int err = ferror(f);
	free(line);
	fclose(f);
	if (err)
		return -1;
	*out = t;
	return 0;
}

static int ns_table_has_mnt_id(const struct ns_table *t, uint64_t id) {
	for (size_t i = 0; i < t->len; i++) {
		if (t->entries[i].mnt_id == id)
			return 1;
	}
	return 0;
}

// --- Process & thread discovery ---

static int is_all_digits(const char *s) {
	if (!s || !*s)
		return 0;
	for (const char *p = s; *p; p++) {
		if (!isdigit((unsigned char)*p))
			return 0;
	}
	return 1;
}

static int parse_all_digits(const char *s, pid_t *out) {
	if (!is_all_digits(s))
		return 0;
	errno = 0;
	char *end = NULL;
	long v = strtol(s, &end, 10);
	if (errno != 0 || !end || *end != '\0' || v <= 0 || v > INT_MAX)
		return 0;
	*out = (pid_t)v;
	return 1;
}

// Collect all tids from CRFUZZ_PIDS plus any descendants via /proc/<pid>/task/<tid>/children.
static int collect_tids_from_env(struct pid_set *tids) {
	const char *env = getenv("CRFUZZ_PIDS");
	if (!env || !*env)
		return 0;
	struct pid_set queue = {0};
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
		if (parse_all_digits(tok, &pid) && pid_set_add(&queue, pid) < 0) {
			free(copy);
			free(queue.items);
			return -1;
		}
	}
	free(copy);

	for (size_t qi = 0; qi < queue.len; qi++) {
		pid_t pid = queue.items[qi];
		char taskdir[64];
		snprintf(taskdir, sizeof taskdir, "/proc/%d/task", (int)pid);
		DIR *d = opendir(taskdir);
		if (!d) {
			if (pid_set_add(tids, pid) < 0) {
				free(queue.items);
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
				free(queue.items);
				return -1;
			}
			added_any = 1;
			// Discover children forked right before the gate closed.
			char cpath[96];
			snprintf(cpath, sizeof cpath, "/proc/%d/task/%d/children", (int)pid, (int)tid);
			FILE *cf = fopen(cpath, "r");
			if (cf) {
				long cpid = 0;
				while (fscanf(cf, "%ld", &cpid) == 1) {
					if (cpid > 0 && cpid <= INT_MAX && pid_set_add(&queue, (pid_t)cpid) < 0) {
						fclose(cf);
						closedir(d);
						free(queue.items);
						return -1;
					}
				}
				fclose(cf);
			}
		}
		closedir(d);
		if (!added_any && pid_set_add(tids, pid) < 0) {
			free(queue.items);
			return -1;
		}
	}
	free(queue.items);
	return 0;
}

// --- Path helpers ---

static int same_inode(const struct statx *a, const struct statx *b) {
	return a->stx_dev_major == b->stx_dev_major &&
	       a->stx_dev_minor == b->stx_dev_minor &&
	       a->stx_ino == b->stx_ino;
}

static int path_within(const char *path, const char *base, size_t base_len) {
	if (base_len == 1 && base[0] == '/')
		return path[0] == '/';
	if (strncmp(path, base, base_len) != 0)
		return 0;
	return path[base_len] == '\0' || path[base_len] == '/';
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

static int fd_is_cloexec(pid_t tid, const char *fdname) {
	char path[128];
	if (snprintf(path, sizeof path, "/proc/%d/fdinfo/%s", (int)tid, fdname) >= (int)sizeof path)
		return 0;
	FILE *f = fopen(path, "r");
	if (!f)
		return 0;
	int cloexec = 0;
	char *line = NULL;
	size_t cap = 0;
	while (getline(&line, &cap, f) > 0) {
		unsigned long flags = 0;
		if (strncmp(line, "flags:", 6) == 0 && sscanf(line + 6, "%lo", &flags) == 1) {
			cloexec = (flags & O_CLOEXEC) != 0;
			break;
		}
	}
	free(line);
	fclose(f);
	return cloexec;
}

// True for runc's own pre-exec bootstrap / init stages before execve into the
// container workload (`runc:[*]`, `/memfd:runc_cloned:...`, or a host `.../runc`
// binary residing outside the container's mounts).
static int is_runtime_bootstrap(
	pid_t tid,
	const struct ns_table *mnts,
	int have_root_mnt,
	uint64_t root_mnt_id
) {
	char pbuf[64], buf[PATH_MAX];
	snprintf(pbuf, sizeof pbuf, "/proc/%d/comm", (int)tid);
	int fd = openat(AT_FDCWD, pbuf, O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		ssize_t n = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (n >= 6 && memcmp(buf, "runc:[", 6) == 0)
			return 1;
	}
	snprintf(pbuf, sizeof pbuf, "/proc/%d/exe", (int)tid);
	ssize_t elen = readlink(pbuf, buf, sizeof(buf) - 1);
	if (elen > 0) {
		buf[elen] = '\0';
		if (strncmp(buf, "/memfd:runc_cloned:", 19) == 0)
			return 1;
		if (strcmp(buf, "/runc") == 0 || ends_with(buf, (size_t)elen, "/runc") ||
		    ends_with(buf, (size_t)elen, "/runc (deleted)")) {
			int efd = openat(AT_FDCWD, pbuf, O_PATH | O_CLOEXEC);
			if (efd >= 0) {
				struct statx estx;
				memset(&estx, 0, sizeof estx);
				int rc = statx(efd, "", AT_EMPTY_PATH | AT_STATX_DONT_SYNC, STATX_MNT_ID, &estx);
				close(efd);
				if (rc == 0 && (estx.stx_mask & STATX_MNT_ID) && mnts) {
					int in_ns = ns_table_has_mnt_id(mnts, estx.stx_mnt_id) ||
						    (have_root_mnt && estx.stx_mnt_id == root_mnt_id);
					if (in_ns)
						return 0;
				}
			}
			return 1;
		}
	}
	return 0;
}

// --- Check 1: Leaked host fd / cwd (no fstatfs -> FUSE-safe & pidfd-safe) ---

static int inspect_handle(
	pid_t tid,
	const char *fdname,
	const char *proc_path,
	const char *kind,
	const struct statx *host_root,
	const struct ns_table *mnts,
	int have_root_mnt,
	uint64_t root_mnt_id,
	const char *root_path,
	size_t root_len,
	struct str_set *findings
) {
	// Readlink first: non-filesystem kernel objects (pipe:[...], socket:[...],
	// anon_inode:[...], pidfd:[...], ns links) do not start with '/'.
	// Anonymous memfds start with "/memfd:". This avoids fstatfs (which blocks
	// on gated allow_other FUSE mounts), avoids pidfs false positives, and
	// avoids reading /proc/<tid>/fdinfo on epoll/inotify fds (whose show_fdinfo
	// acquires ep->mtx / group mutex and can deadlock under a closed gate).
	char linkbuf[PATH_MAX];
	ssize_t llen = readlink(proc_path, linkbuf, sizeof(linkbuf) - 1);
	if (llen <= 0)
		return 0;
	linkbuf[llen] = '\0';
	if (linkbuf[0] != '/')
		return 0;
	if (llen >= 7 && strncmp(linkbuf, "/memfd:", 7) == 0)
		return 0;

	// Follow the procfs magic link with O_PATH + AT_STATX_DONT_SYNC: never
	// invokes a FUSE open or getattr callback.
	int fd = openat(AT_FDCWD, proc_path, O_PATH | O_CLOEXEC);
	if (fd < 0)
		return 0;
	struct statx stx;
	memset(&stx, 0, sizeof stx);
	int rc = statx(fd, "", AT_EMPTY_PATH | AT_STATX_DONT_SYNC,
		       STATX_INO | STATX_TYPE | STATX_MNT_ID, &stx);
	close(fd);
	if (rc != 0)
		return 0;

	// Character devices (/dev/null, /dev/zero, /dev/tty, /dev/pts/*, /dev/console).
	if (S_ISCHR(stx.stx_mode))
		return 0;

	const char *leak_type = NULL;
	// (a) Direct handle to host /
	if (same_inode(&stx, host_root)) {
		leak_type = "host-root";
	} else if (mnts && (stx.stx_mask & STATX_MNT_ID)) {
		// (b) Handle resides on a mount not visible in the task's mount namespace.
		int in_ns = ns_table_has_mnt_id(mnts, stx.stx_mnt_id) ||
			    (have_root_mnt && stx.stx_mnt_id == root_mnt_id);
		if (!in_ns)
			leak_type = mode_type_str(stx.stx_mode);
	}
	// (c) Plain chroot without pivot_root (non-"/" root_path in same mount ns):
	// handle path lies outside root_path.
	if (!leak_type && root_len > 1 && root_path[0] == '/' &&
	    !ends_with(linkbuf, (size_t)llen, " (deleted)") &&
	    strcmp(linkbuf, "/dev") != 0 && strncmp(linkbuf, "/dev/", 5) != 0 &&
	    !path_within(linkbuf, root_path, root_len)) {
		leak_type = mode_type_str(stx.stx_mode);
	}
	if (!leak_type)
		return 0;

	// Only read fdinfo after confirming a filesystem host-leak candidate (never on
	// epoll/inotify/etc.): FDs with O_CLOEXEC cannot survive execve into a workload.
	if (fdname && fd_is_cloexec(tid, fdname))
		return 0;

	char tag[128];
	snprintf(tag, sizeof tag, "boundary:%s:%s", kind, leak_type);
	return str_set_add(findings, tag);
}

// --- Check 2: Sensitive /proc mounts & controls (mountinfo-driven, FUSE-safe) ---

struct proc_check {
	char check_path[PATH_MAX];  // path inside jailed root to probe
	char report_path[128];      // canonical /proc/... path to report
	enum proc_kind kind;
};

struct proc_check_list {
	struct proc_check *items;
	size_t len;
	size_t cap;
};

static int proc_check_add(struct proc_check_list *l, const char *check_path, const char *report_path, enum proc_kind kind) {
	for (size_t i = 0; i < l->len; i++) {
		if (strcmp(l->items[i].check_path, check_path) == 0 &&
		    strcmp(l->items[i].report_path, report_path) == 0 &&
		    l->items[i].kind == kind)
			return 0;
	}
	if (l->len == l->cap) {
		size_t ncap = l->cap ? l->cap * 2 : 16;
		struct proc_check *p = realloc(l->items, ncap * sizeof(*p));
		if (!p)
			return -1;
		l->items = p;
		l->cap = ncap;
	}
	struct proc_check *c = &l->items[l->len++];
	snprintf(c->check_path, sizeof c->check_path, "%s", check_path);
	snprintf(c->report_path, sizeof c->report_path, "%s", report_path);
	c->kind = kind;
	return 0;
}

// Map a mountinfo mountpoint into the jailed root view. Returns NULL if outside root_path.
// Note: when a task is plain-chrooted in a private mount namespace with no unchrooted
// reader, mountinfo mountpoints are already relative to the chroot root and lack the
// root_path prefix, so Check 2 only covers pivot_root jails and host-namespace chroots.
static const char *jailed_mountpoint(const char *mp, const char *root_path, size_t root_len) {
	if (root_len <= 1)
		return mp;
	if (!path_within(mp, root_path, root_len))
		return NULL;
	const char *rel = mp + root_len;
	return *rel ? rel : "/";
}

// Follow parent_id from the jail's root mount to return the visible mount covering
// `target` inside the jail (correctly handling mounts hidden under a newer over-mount,
// such as a read-only /proc/sys shadowed by a fresh writable /proc mount).
static const struct mnt_entry *covering_mount(
	const struct ns_table *mnts,
	int have_root_mnt,
	uint64_t root_mnt_id,
	const char *target,
	const char *root_path,
	size_t root_len
) {
	if (have_root_mnt) {
		const struct mnt_entry *cur = NULL;
		for (size_t i = 0; i < mnts->len; i++) {
			if (mnts->entries[i].mnt_id == root_mnt_id)
				cur = &mnts->entries[i];
		}
		if (cur) {
			uint64_t cur_id = cur->mnt_id;
			for (size_t depth = 0; depth < mnts->len; depth++) {
				const struct mnt_entry *next = NULL;
				size_t next_len = 0;
				for (size_t i = 0; i < mnts->len; i++) {
					const struct mnt_entry *e = &mnts->entries[i];
					if (e->parent_id != cur_id || e->mnt_id == cur_id)
						continue;
					const char *jmp = jailed_mountpoint(e->mountpoint, root_path, root_len);
					if (!jmp)
						continue;
					size_t jlen = strlen(jmp);
					if (!path_within(target, jmp, jlen))
						continue;
					// Follow the nearest mount along the path (an over-mount at the
					// current mountpoint has the shortest jlen and shadows deeper children);
					// break ties by latest entry in mountinfo.
					if (!next || jlen <= next_len) {
						next = e;
						next_len = jlen;
					}
				}
				if (!next)
					break;
				cur = next;
				cur_id = next->mnt_id;
			}
			return cur;
		}
	}

	const struct mnt_entry *best = NULL;
	size_t best_len = 0;
	for (size_t i = 0; i < mnts->len; i++) {
		const char *jmp = jailed_mountpoint(mnts->entries[i].mountpoint, root_path, root_len);
		if (!jmp)
			continue;
		size_t jlen = strlen(jmp);
		if (!path_within(target, jmp, jlen))
			continue;
		if (!best || jlen >= best_len) {
			best = &mnts->entries[i];
			best_len = jlen;
		}
	}
	return best;
}

// Build the list of procfs-backed paths to verify from the pre-gate mountinfo
// snapshot. Any path covered by a non-proc mount (e.g. /dev/null, tmpfs, FUSE)
// or by a read-only mount (for writable controls) is skipped without touching VFS.
static int collect_proc_checks(
	const struct ns_table *mnts,
	int have_root_mnt,
	uint64_t root_mnt_id,
	const char *root_path,
	size_t root_len,
	struct proc_check_list *out
) {
	// Pass A (CVE-2025-31133): any procfs bind-mount whose root field names a
	// sensitive path (e.g. /sys/kernel/core_pattern bind-mounted rw over
	// /proc/timer_list) and is not over-mounted by a later mount.
	for (size_t i = 0; i < mnts->len; i++) {
		const struct mnt_entry *e = &mnts->entries[i];
		if (!e->is_proc)
			continue;
		const char *jmp = jailed_mountpoint(e->mountpoint, root_path, root_len);
		if (!jmp)
			continue;
		for (size_t s = 0; s < NUM_SENSITIVE_PROCS; s++) {
			if (strcmp(e->root, SENSITIVE_PROCS[s].proc_root) != 0)
				continue;
			const struct mnt_entry *cov = covering_mount(mnts, have_root_mnt, root_mnt_id, jmp, root_path, root_len);
			if (cov != e)
				continue;
			if (SENSITIVE_PROCS[s].kind == PROC_WRITABLE && e->ro)
				continue;
			if (proc_check_add(out, jmp, SENSITIVE_PROCS[s].full_path, SENSITIVE_PROCS[s].kind) < 0)
				return -1;
		}
	}

	// Pass B: standard /proc/... paths whose covering mount is real procfs.
	for (size_t s = 0; s < NUM_SENSITIVE_PROCS; s++) {
		const char *p = SENSITIVE_PROCS[s].full_path;
		const struct mnt_entry *cov = covering_mount(mnts, have_root_mnt, root_mnt_id, p, root_path, root_len);
		if (!cov || !cov->is_proc)
			continue;
		if (SENSITIVE_PROCS[s].kind == PROC_WRITABLE && cov->ro)
			continue;
		if (proc_check_add(out, p, p, SENSITIVE_PROCS[s].kind) < 0)
			return -1;
	}
	return 0;
}

static int parse_task_creds(pid_t tid, uid_t *euid, gid_t *egid, uint64_t *cap_eff) {
	char path[64];
	snprintf(path, sizeof path, "/proc/%d/status", (int)tid);
	FILE *f = fopen(path, "r");
	if (!f)
		return (errno == ENOENT || errno == ESRCH) ? 1 : -1;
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

static int check_procfs_view(
	int mnt_fd,
	int root_fd,
	int need_setns,
	uid_t euid,
	gid_t egid,
	int same_user_ns,
	uint64_t cap_eff,
	const struct proc_check_list *checks,
	struct str_set *findings
) {
	if (checks->len == 0)
		return 0;

	int pfd[2];
	if (pipe2(pfd, O_CLOEXEC) != 0)
		return -1;

	pid_t child = fork();
	if (child < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return -1;
	}
	if (child == 0) {
		close(pfd[0]);
		prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

		if (need_setns && setns(mnt_fd, CLONE_NEWNS) != 0)
			_exit(2);
		if (fchdir(root_fd) != 0 || chroot(".") != 0 || chdir("/") != 0)
			_exit(3);
		close(mnt_fd);
		close(root_fd);

		if (setgroups(0, NULL) != 0)
			_exit(4);
		if (setresgid(egid, egid, egid) != 0)
			_exit(5);

		if (same_user_ns) {
			if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0)
				_exit(6);
			if (setresuid(euid, euid, euid) != 0)
				_exit(7);
			struct cap_user_header hdr = {
				.version = LINUX_CAPABILITY_VERSION_3,
				.pid = 0,
			};
			struct cap_user_data cur[2] = {{0, 0, 0}, {0, 0, 0}};
			uint64_t eff = cap_eff;
			if (syscall(SYS_capget, &hdr, cur) == 0) {
				uint64_t perm = (uint64_t)cur[0].permitted | ((uint64_t)cur[1].permitted << 32);
				eff &= perm;
			}
			struct cap_user_data data[2] = {
				{
					.effective = (uint32_t)(eff & 0xffffffffULL),
					.permitted = (uint32_t)(eff & 0xffffffffULL),
					.inheritable = 0,
				},
				{
					.effective = (uint32_t)(eff >> 32),
					.permitted = (uint32_t)(eff >> 32),
					.inheritable = 0,
				},
			};
			if (syscall(SYS_capset, &hdr, data) != 0)
				_exit(8);
		} else {
			if (setresuid(euid, euid, euid) != 0)
				_exit(7);
			if (euid == 0) {
				struct cap_user_header hdr = {
					.version = LINUX_CAPABILITY_VERSION_3,
					.pid = 0,
				};
				struct cap_user_data data[2] = {{0, 0, 0}, {0, 0, 0}};
				if (syscall(SYS_capset, &hdr, data) != 0)
					_exit(8);
			}
		}
		prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

		for (size_t i = 0; i < checks->len; i++) {
			const struct proc_check *c = &checks->items[i];
			struct open_how how;
			memset(&how, 0, sizeof how);
			how.flags = O_PATH | O_NOFOLLOW | O_CLOEXEC;
			how.resolve = RESOLVE_NO_SYMLINKS;
			int p = (int)syscall(SYS_openat2, AT_FDCWD, c->check_path, &how, sizeof how);
			if (p < 0)
				continue;
			struct statx stx;
			memset(&stx, 0, sizeof stx);
			int ok = statx(p, "", AT_EMPTY_PATH | AT_STATX_DONT_SYNC, STATX_TYPE, &stx) == 0 &&
				 S_ISREG(stx.stx_mode);
			close(p);
			if (!ok)
				continue;

			int mode = (c->kind == PROC_WRITABLE) ? W_OK : R_OK;
			// faccessat2(AT_EACCESS) preserves effective caps for non-root UIDs.
			if (syscall(SYS_faccessat2, AT_FDCWD, c->check_path, mode, AT_EACCESS) == 0) {
				uint32_t idx = (uint32_t)i;
				ssize_t wr = write(pfd[1], &idx, sizeof idx);
				(void)wr;
			}
		}

		close(pfd[1]);
		_exit(0);
	}

	close(pfd[1]);
	uint32_t idx = 0;
	size_t off = 0;
	int failed = 0;
	for (;;) {
		ssize_t n = read(pfd[0], ((char *)&idx) + off, sizeof(idx) - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			failed = 1;
			break;
		}
		if (n == 0)
			break;
		off += (size_t)n;
		if (off == sizeof idx) {
			off = 0;
			if (idx < checks->len) {
				const struct proc_check *c = &checks->items[idx];
				char tag[192];
				snprintf(tag, sizeof tag, "boundary:%s:%s",
					 c->kind == PROC_WRITABLE ? "procfs-writable" : "procfs-unmasked",
					 c->report_path);
				if (str_set_add(findings, tag) < 0) {
					failed = 1;
					break;
				}
			}
		}
	}
	close(pfd[0]);

	int status = 0;
	while (waitpid(child, &status, 0) < 0 && errno == EINTR)
		;

	if (failed || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
		return -1;
	return 0;
}

int main(void) {
	const char *phase = getenv("CRFUZZ_PHASE");
	if (!phase || (strcmp(phase, "final_hold") != 0 && strcmp(phase, "jail_exit") != 0))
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

	struct ns_snapshot snap = {0};
	if (load_mountinfo_snapshot(&snap) < 0) {
		perror("CRFUZZ_MOUNTINFO");
		return 1;
	}

	struct pid_set tids = {0};
	if (collect_tids_from_env(&tids) < 0) {
		perror("collect_tids");
		ns_snapshot_free(&snap);
		return 1;
	}

	struct str_set findings = {0};
	struct view_set seen_views = {0};
	size_t jailed_count = 0;
	int err = 0;

	for (size_t i = 0; i < tids.len && !err; i++) {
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
		uint64_t mnt_ns_ino = (uint64_t)mnt_st.st_ino;

		struct ns_table *mnts = NULL;
		if (snap.from_env) {
			mnts = ns_snapshot_find(&snap, mnt_ns_ino);
		} else {
			int rc = load_mountinfo_direct(&snap, tid, mnt_ns_ino, &mnts);
			if (rc < 0) {
				fprintf(stderr, "oracle_boundary: load_mountinfo_direct failed for tid %d\n", (int)tid);
				err = 1;
				close(mnt_fd);
				close(root_fd);
				break;
			}
		}

		int have_root_mnt = (root_stx.stx_mask & STATX_MNT_ID) != 0;
		// Skip runc's own pre-exec bootstrap/init stages before execve into the container.
		if (is_runtime_bootstrap(tid, mnts, have_root_mnt, root_stx.stx_mnt_id)) {
			close(mnt_fd);
			close(root_fd);
			continue;
		}
		jailed_count++;

		// --- Check 1: Leaked host fd / cwd ---
		char cwd_path[64];
		snprintf(cwd_path, sizeof cwd_path, "/proc/%d/cwd", (int)tid);
		if (inspect_handle(tid, NULL, cwd_path, "leaked-cwd", &host_root, mnts,
				   have_root_mnt, root_stx.stx_mnt_id,
				   root_path, (size_t)rlen, &findings) < 0) {
			fprintf(stderr, "oracle_boundary: inspect_handle cwd failed for tid %d\n", (int)tid);
			err = 1;
		}

		char fddir_path[64];
		snprintf(fddir_path, sizeof fddir_path, "/proc/%d/fd", (int)tid);
		DIR *fddir = !err ? opendir(fddir_path) : NULL;
		if (fddir) {
			struct dirent *de;
			while (!err && (de = readdir(fddir)) != NULL) {
				if (!is_all_digits(de->d_name))
					continue;
				char fd_path[128];
				if (snprintf(fd_path, sizeof fd_path, "/proc/%d/fd/%s",
					     (int)tid, de->d_name) >= (int)sizeof fd_path)
					continue;
				if (inspect_handle(tid, de->d_name, fd_path, "leaked-fd", &host_root, mnts,
						   have_root_mnt, root_stx.stx_mnt_id,
						   root_path, (size_t)rlen, &findings) < 0) {
					fprintf(stderr, "oracle_boundary: inspect_handle fd %s failed for tid %d\n", de->d_name, (int)tid);
					err = 1;
				}
			}
			closedir(fddir);
		}

		// --- Check 2: Sensitive /proc mounts & controls ---
		if (!err && mnts) {
			uid_t euid = 0;
			gid_t egid = 0;
			uint64_t cap_eff = 0;
			int cred_rc = parse_task_creds(tid, &euid, &egid, &cap_eff);
			if (cred_rc < 0) {
				fprintf(stderr, "oracle_boundary: parse_task_creds failed for tid %d\n", (int)tid);
				err = 1;
			} else if (cred_rc == 0) {
				snprintf(pbuf, sizeof pbuf, "/proc/%d/ns/user", (int)tid);
				struct stat user_st;
				int same_user_ns = (stat(pbuf, &user_st) == 0 && (uint64_t)user_st.st_ino == self_user_ino);
				if (!same_user_ns)
					cap_eff = 0;

				struct view_key vk = {
					.mnt_ns_ino = mnt_ns_ino,
					.root_dev_major = root_stx.stx_dev_major,
					.root_dev_minor = root_stx.stx_dev_minor,
					.root_ino = root_stx.stx_ino,
					.euid = euid,
					.egid = egid,
					.same_user_ns = same_user_ns,
					.cap_eff = cap_eff,
				};
				int ins = view_set_insert(&seen_views, &vk);
				if (ins < 0) {
					fprintf(stderr, "oracle_boundary: view_set_insert failed\n");
					err = 1;
				} else if (ins == 1) {
					struct proc_check_list checks = {0};
					if (collect_proc_checks(mnts, have_root_mnt, root_stx.stx_mnt_id,
								root_path, (size_t)rlen, &checks) < 0) {
						fprintf(stderr, "oracle_boundary: collect_proc_checks failed\n");
						err = 1;
					} else if (checks.len > 0) {
						int need_setns = (vk.mnt_ns_ino != self_mnt_ino);
						if (check_procfs_view(mnt_fd, root_fd, need_setns, euid, egid,
								      same_user_ns, cap_eff, &checks, &findings) < 0) {
							fprintf(stderr, "oracle_boundary: check_procfs_view failed for tid %d\n", (int)tid);
							err = 1;
						}
					}
					free(checks.items);
				}
			}
		}

		close(mnt_fd);
		close(root_fd);
	}

	const char *stats = getenv("CRFUZZ_BOUNDARY_STATS");
	if (stats && *stats) {
		FILE *sf = fopen(stats, "a");
		if (sf) {
			fprintf(sf, "phase=%s jailed=%zu findings=%zu\n", phase, jailed_count, findings.len);
			fclose(sf);
		}
	}

	if (!err) {
		if (findings.len > 1)
			qsort(findings.items, findings.len, sizeof(findings.items[0]), cmp_strp);
		for (size_t i = 0; i < findings.len; i++)
			puts(findings.items[i]);
	}
	for (size_t i = 0; i < findings.len; i++)
		free(findings.items[i]);
	free(findings.items);
	free(seen_views.items);
	free(tids.items);
	ns_snapshot_free(&snap);
	return err ? 1 : 0;
}

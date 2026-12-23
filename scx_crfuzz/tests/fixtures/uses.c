// A check, then one use in the directory `v[2]`, each a race alice wins only at the use.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int dir(const char *p) { struct stat s; return !lstat(p, &s) && S_ISDIR(s.st_mode); }
static int put(const char *p) { int fd = open(p, O_CREAT | O_WRONLY, 0644); return fd < 0 || write(fd, "x", 1) != 1; }

int main(int c, char **v) {
	char p[64];
	if (c < 3 || chdir(v[2]) || !dir("alice/d")) return 1;
	if (!strcmp(v[1], "chdir")) return chdir("alice/d") || put("new");
	if (!strcmp(v[1], "rename")) return rename("x", "alice/d/new");
	snprintf(p, sizeof p, "/proc/self/fd/%d/d/new", open("alice", O_PATH));
	return put(p);
}

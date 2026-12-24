/* fuse MNT FILE [N]: the root mounts a FUSE file system on MNT, forks its server and reads MNT/f N times (default: for ever).
 * Each read makes the server compute 20 ms and open FILE. Lookups need no path syscall, so crfuzz's own walk gets its answers. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/fuse.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>
static int fd;
static void reply(uint64_t id, int err, void *p, size_t n) {
	struct fuse_out_header h = { sizeof h + n, err, id }; struct iovec v[2] = { { &h, sizeof h }, { p, n } };
	if (writev(fd, v, n ? 2 : 1) < 0) perror("reply");
}
static void serve(const char *file) {
	static char b[1 << 20]; int n;
	while ((n = read(fd, b, sizeof b)) > 0) {
		struct fuse_in_header *h = (void *)b; void *a = h + 1;
		struct fuse_attr at = { .ino = h->nodeid, .size = 1 << 30, .mode = h->nodeid == 1 ? S_IFDIR | 0755 : S_IFREG | 0644, .nlink = 1, .blksize = 4096 };
		switch (h->opcode) {
		case FUSE_INIT: { struct fuse_init_in *i = a; struct fuse_init_out o = { .major = 7, .minor = 31, .max_readahead = i->max_readahead, .max_write = 4096 }; reply(h->unique, 0, &o, sizeof o); break; }
		case FUSE_LOOKUP: { at.ino = 2; at.mode = S_IFREG | 0644; struct fuse_entry_out o = { .nodeid = 2, .entry_valid = 9999, .attr_valid = 9999, .attr = at }; if (strcmp(a, "f")) reply(h->unique, -2, 0, 0); else reply(h->unique, 0, &o, sizeof o); break; }
		case FUSE_GETATTR: { struct fuse_attr_out o = { .attr_valid = 9999, .attr = at }; reply(h->unique, 0, &o, sizeof o); break; }
		case FUSE_OPEN: { struct fuse_open_out o = { .open_flags = FOPEN_DIRECT_IO }; reply(h->unique, 0, &o, sizeof o); break; }
		case FUSE_READ: for (volatile long i = 0; i < 20000000; i++) ; close(open(file, O_RDONLY)); reply(h->unique, 0, "x", 1); break;
		case FUSE_FORGET: case FUSE_BATCH_FORGET: case FUSE_INTERRUPT: break;
		default: reply(h->unique, h->opcode == FUSE_RELEASE || h->opcode == FUSE_FLUSH ? 0 : -38, 0, 0);
		}
	}
}
int main(int c, char **v) {
	char o[99], p[300], ch; long n = c > 3 ? atol(v[3]) : -1;
	if ((fd = open("/dev/fuse", O_RDWR | O_CLOEXEC)) < 0) { perror("/dev/fuse"); return 1; }
	snprintf(o, sizeof o, "fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other", fd);
	if (mount("t", v[1], "fuse.t", 0, o)) { perror("mount"); return 1; }
	if (!fork()) { serve(v[2]); _exit(0); }
	close(fd);
	snprintf(p, sizeof p, "%s/f", v[1]);
	int f = open(p, O_RDONLY); if (f < 0) { perror(p); return 1; }
	while (n < 0 || n--) if (read(f, &ch, 1) != 1) { perror("read"); return 1; }
	close(f); umount2(v[1], MNT_DETACH); return 0;
}

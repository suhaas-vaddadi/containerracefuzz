/* thread_leak ns|fd DIR MNT: a child whose second thread mounts DIR on MNT in a
 * mount namespace of its own, or has DIR open as nobody after the main thread
 * has ended; the root exits, the child a second later. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <unistd.h>
static char **v;
static int up[2];
static void *second(void *a) {
	if (!strcmp(v[1], "ns")) {
		if (unshare(CLONE_NEWNS) || mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) || mount(v[2], v[3], 0, MS_BIND, 0))
			_exit(1);
	} else {
		usleep(50000);
	}
	write(up[1], "", 1);
	sleep(1);
	_exit(0);
}
int main(int c, char **argv) {
	pthread_t t;
	char b;
	v = argv;
	pipe(up);
	dup2(up[0], 10), dup2(up[1], 11), close(up[0]), close(up[1]);
	up[0] = 10, up[1] = 11;
	if (!fork()) {
		if (!strcmp(v[1], "fd") && (dup2(open(v[2], O_RDONLY), 3) != 3 || setgid(65534) || setuid(65534)))
			_exit(1);
		pthread_create(&t, 0, second, 0);
		if (!strcmp(v[1], "fd"))
			syscall(SYS_exit, 0);
		for (;;)
			pause();
	}
	return read(up[0], &b, 1) != 1;
}

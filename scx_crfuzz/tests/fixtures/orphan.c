/* orphan PATH: a daemon with its own ids and namespaces, which forks once crfuzz is
 * dead; a spinner; and a root that stats PATH. */
#define _GNU_SOURCE
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct pollfd crfuzz = { .fd = syscall(SYS_pidfd_open, getppid(), 0), .events = POLLIN };
	struct stat st;

	if (fork() == 0) {
		setsid();
		if (fork() || unshare(CLONE_NEWNS | CLONE_NEWPID) || setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534))
			_exit(1);
		poll(&crfuzz, 1, -1);
		fork();
		for (;;)
			pause();
	}
	if (fork() == 0)
		for (;;)
			;
	return stat(argv[1], &st);
}

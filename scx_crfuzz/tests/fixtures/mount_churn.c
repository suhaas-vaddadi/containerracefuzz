/* Four children make and drop mount namespaces for ever; the root exits. */
#define _GNU_SOURCE
#include <sched.h>
#include <unistd.h>
int main(void) {
	for (int i = 0; i < 4; i++)
		if (!fork())
			for (;;)
				unshare(CLONE_NEWNS);
	usleep(300000);
	return 0;
}

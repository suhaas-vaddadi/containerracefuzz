/* cgroup_churn A/cgroup.procs B/cgroup.procs F: eight children move themselves between two cgroups for ever, as a
 * runtime does with a container; the root opens F every 10 ms, 40 times. */
#include <fcntl.h>
#include <unistd.h>
int main(int c, char **v) {
	int a = open(v[1], O_WRONLY), b = open(v[2], O_WRONLY);
	if (a < 0 || b < 0)
		return 1;
	for (int i = 0; i < 8; i++)
		if (!fork()) {
			while (write(a, "0", 1) == 1 && write(b, "0", 1) == 1)
				;
			_exit(1);
		}
	for (int i = 0; i < 40; i++) {
		close(open(v[3], O_RDONLY));
		usleep(10000);
	}
	return 0;
}

/* Copies its input to /f below the current directory: openat2(AT_FDCWD, "/f", RESOLVE_IN_ROOT). */
#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(void) {
	struct open_how how = { .flags = O_WRONLY | O_CREAT, .mode = 0644, .resolve = RESOLVE_IN_ROOT };
	int f = syscall(SYS_openat2, AT_FDCWD, "/f", &how, sizeof how);
	char b[4096];
	int n = read(0, b, sizeof b);
	return write(f, b, n) != n;
}

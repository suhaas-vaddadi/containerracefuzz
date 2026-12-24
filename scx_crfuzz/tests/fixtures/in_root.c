/* Opens /f below the current directory: openat2(AT_FDCWD, "/f", RESOLVE_IN_ROOT). */
#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(void) {
	struct open_how how = { .flags = O_RDONLY, .resolve = RESOLVE_IN_ROOT };
	return syscall(SYS_openat2, AT_FDCWD, "/f", &how, sizeof how) < 0;
}

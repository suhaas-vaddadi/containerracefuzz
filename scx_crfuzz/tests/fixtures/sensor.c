// Fixture for tests/sensor.rs: start helper threads in mode argv[1], then the
// main thread opens argv[2] (the watched checkpoint) and pauses forever.
//   block     one thread in pthread_cond_wait (futex) forever
//   spin      one thread spinning in user code
//   renice    one thread changing its priority all the time
//   tick N    one thread in a nanosleep(N us) loop
//   disk F    one thread reading file F, never from the page cache
//   pingpong  two threads bouncing a byte over pipes (always one running)
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int ping[2], pong[2], file;

static void *block(void *arg)
{
	pthread_mutex_lock(&mu);
	for (;;)
		pthread_cond_wait(&cv, &mu);
}

static void *spin(void *arg)
{
	for (volatile unsigned long i = 0;; i++)
		;
}

static void *renice(void *arg)
{
	for (int i = 0;; i ^= 1)
		setpriority(PRIO_PROCESS, 0, i);
}

static void *tick(void *arg)
{
	long us = atol(arg);
	struct timespec ts = { us / 1000000, us % 1000000 * 1000 };

	for (;;)
		nanosleep(&ts, 0);
}

static void *disk(void *arg)
{
	static char buf[1 << 20];

	for (off_t at = 0;; at += sizeof(buf))
		if (pread(file, buf, sizeof(buf), at) <= 0) {
			posix_fadvise(file, 0, 0, POSIX_FADV_DONTNEED);
			at = -(off_t)sizeof(buf);
		}
}

static void *pinger(void *arg)
{
	char c = 0;

	for (;;) {
		write(ping[1], &c, 1);
		read(pong[0], &c, 1);
	}
}

static void *ponger(void *arg)
{
	char c;

	for (;;) {
		read(ping[0], &c, 1);
		write(pong[1], &c, 1);
	}
}

int main(int argc, char **argv)
{
	const char *m = argv[1];
	pthread_t t;

	if (!strcmp(m, "pingpong")) {
		pipe(ping);
		pipe(pong);
		pthread_create(&t, 0, ponger, 0);
		pthread_create(&t, 0, pinger, 0);
	} else if (!strcmp(m, "disk")) {
		file = open(argv[3], O_RDONLY);
		pthread_create(&t, 0, disk, 0);
	} else if (!strcmp(m, "renice")) {
		pthread_create(&t, 0, renice, 0);
	} else {
		pthread_create(&t, 0, !strcmp(m, "block") ? block : !strcmp(m, "spin") ? spin : tick,
			       argv[3]);
	}
	close(open(argv[2], O_RDONLY));
	pause();
}

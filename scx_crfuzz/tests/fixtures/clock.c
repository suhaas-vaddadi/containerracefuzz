#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint64_t mono_ns(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) _exit(10);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t real_ns(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) _exit(11);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int mode_basic(void) {
    if (getauxval(AT_SYSINFO_EHDR) != 0) {
        fprintf(stderr, "AT_SYSINFO_EHDR not stripped\n");
        return 1;
    }
    uint64_t m0 = mono_ns();
    uint64_t r0 = real_ns();
    /* Busy work should not advance frozen virtual clock. */
    volatile uint64_t acc = 0;
    for (int i = 0; i < 200000; i++) acc += (uint64_t)i;
    uint64_t m1 = mono_ns();
    if (m0 != 1000000000000ULL || m1 != m0 || r0 != 1700000000000000000ULL) {
        fprintf(stderr, "unexpected epochs m0=%llu m1=%llu r0=%llu\n",
                (unsigned long long)m0, (unsigned long long)m1, (unsigned long long)r0);
        return 2;
    }
    /* gettimeofday */
    struct timeval tv = {0, 0};
    if (gettimeofday(&tv, NULL) != 0 || tv.tv_sec != 1700000000 || tv.tv_usec != 0) {
        fprintf(stderr, "gettimeofday failed: %ld.%06ld\n", (long)tv.tv_sec, (long)tv.tv_usec);
        return 5;
    }
    struct timespec ts = {5, 0};
    if (nanosleep(&ts, NULL) != 0) {
        perror("nanosleep");
        return 3;
    }
    uint64_t m2 = mono_ns();
    if (m2 - m0 != 5000000000ULL) {
        fprintf(stderr, "expected +5s, got %llu\n", (unsigned long long)(m2 - m0));
        return 4;
    }
    /* clock_nanosleep(TIMER_ABSTIME) on CLOCK_MONOTONIC (+2s -> 1007s). */
    struct timespec abs_ts = {1007, 0};
    if (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &abs_ts, NULL) != 0) {
        perror("clock_nanosleep");
        return 7;
    }
    uint64_t m3 = mono_ns();
    if (m3 != 1007000000000ULL) {
        fprintf(stderr, "expected 1007s, got %llu\n", (unsigned long long)m3);
        return 8;
    }
    return 0;
}

/* What each clock says after a sleep of 1.25 s, and that its errors stay. */
static int mode_clocks(void) {
    static const struct { int id; uint64_t s; } c[] = {
        {CLOCK_MONOTONIC, 1000}, {CLOCK_MONOTONIC_RAW, 1000}, {CLOCK_MONOTONIC_COARSE, 1000}, {CLOCK_BOOTTIME, 1000},
        {CLOCK_REALTIME, 1700000000}, {CLOCK_REALTIME_COARSE, 1700000000}, {CLOCK_TAI, 1700000000},
        {CLOCK_PROCESS_CPUTIME_ID, 0}, {CLOCK_THREAD_CPUTIME_ID, 0},
    };
    struct timespec ts = {1, 250000000};
    struct timeval tv = {0, 0};
    nanosleep(&ts, NULL);
    for (unsigned i = 0; i < sizeof c / sizeof *c; i++) {
        int r = clock_gettime(c[i].id, &ts);
        if (r != 0 || (uint64_t)ts.tv_sec != c[i].s + 1 || ts.tv_nsec != 250000000) {
            fprintf(stderr, "clock %d: r=%d %ld.%09ld\n", c[i].id, r, (long)ts.tv_sec, (long)ts.tv_nsec);
            return 1;
        }
    }
    if (gettimeofday(&tv, NULL) != 0 || tv.tv_sec != 1700000001 || tv.tv_usec != 250000) return 2;
    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, NULL) != -1 || errno != EFAULT) return 3;
    if (syscall(SYS_clock_gettime, 99, &ts) != -1 || errno != EINVAL) return 4;
    return 0;
}

/* Its own filter refuses clock reads, or kills the thread that tries. */
static void *denied(void *ret) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clock_gettime, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, (uintptr_t)ret),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = {4, f};
    struct timespec ts;
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p) != 0) return ret;
    return clock_gettime(CLOCK_MONOTONIC, &ts) != -1 || errno != EPERM ? ret : NULL;
}

static int mode_denied(unsigned ret) {
    pthread_t th;
    void *bad;
    if (pthread_create(&th, NULL, denied, (void *)(uintptr_t)ret) != 0) return 1;
    pthread_join(th, &bad);
    return bad != NULL;
}

struct pipe_arg { int wfd; };
static void *pipe_writer(void *arg) {
    struct pipe_arg *a = arg;
    volatile uint64_t x = 0;
    for (int i = 0; i < 500000; i++) x += (uint64_t)i;
    char b = 'x';
    if (write(a->wfd, &b, 1) != 1) _exit(20);
    return NULL;
}

static int mode_epoll(int do_write) {
    int pfd[2];
    if (pipe(pfd) != 0) return 1;
    int ep = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = pfd[0] };
    if (epoll_ctl(ep, EPOLL_CTL_ADD, pfd[0], &ev) != 0) return 2;
    pthread_t th;
    struct pipe_arg arg = { .wfd = pfd[1] };
    if (do_write && pthread_create(&th, NULL, pipe_writer, &arg) != 0) return 3;
    uint64_t t0 = mono_ns();
    struct epoll_event out;
    int n = epoll_pwait(ep, &out, 1, 5000, NULL);
    uint64_t t1 = mono_ns();
    if (do_write) {
        pthread_join(th, NULL);
        if (n != 1 || t1 != t0) {
            fprintf(stderr, "epoll_io: n=%d dt=%llu\n", n, (unsigned long long)(t1 - t0));
            return 4;
        }
    } else {
        if (n != 0 || t1 - t0 != 5000000000ULL) {
            fprintf(stderr, "epoll_timeout: n=%d dt=%llu\n", n, (unsigned long long)(t1 - t0));
            return 5;
        }
    }
    return 0;
}

static int mode_ppoll(void) {
    /* 1. POLLNVAL must be returned immediately without waiting for timeout. */
    struct pollfd bad = { .fd = 9999, .events = POLLIN, .revents = 0 };
    struct timespec tmo = {5, 0};
    uint64_t t0 = mono_ns();
    int n = ppoll(&bad, 1, &tmo, NULL);
    uint64_t t1 = mono_ns();
    if (n != 1 || (bad.revents & POLLNVAL) == 0 || t1 != t0) {
        fprintf(stderr, "ppoll nval: n=%d revents=%d dt=%llu\n", n, bad.revents, (unsigned long long)(t1 - t0));
        return 1;
    }

    /* 2. Readiness wake without advancing virtual time. */
    int pfd[2];
    if (pipe(pfd) != 0) return 2;
    pthread_t th;
    struct pipe_arg arg = { .wfd = pfd[1] };
    if (pthread_create(&th, NULL, pipe_writer, &arg) != 0) return 3;
    struct pollfd p = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
    t0 = mono_ns();
    n = ppoll(&p, 1, &tmo, NULL);
    t1 = mono_ns();
    pthread_join(th, NULL);
    if (n != 1 || (p.revents & POLLIN) == 0 || t1 != t0) {
        fprintf(stderr, "ppoll io: n=%d revents=%d dt=%llu\n", n, p.revents, (unsigned long long)(t1 - t0));
        return 4;
    }
    char c;
    if (read(pfd[0], &c, 1) != 1) return 5;

    /* 3. Timeout must advance +5s and zero revents. */
    p.revents = POLLIN;
    t0 = mono_ns();
    n = ppoll(&p, 1, &tmo, NULL);
    t1 = mono_ns();
    if (n != 0 || p.revents != 0 || t1 - t0 != 5000000000ULL) {
        fprintf(stderr, "ppoll timeout: n=%d revents=%d dt=%llu\n", n, p.revents, (unsigned long long)(t1 - t0));
        return 6;
    }
    return 0;
}

/* A file and an fd twice in one poll, then select: an answer, a timeout, the rest of it, a bad fd, an end of file. */
static int mode_fds(void) {
    int pfd[2], file = open("/proc/self/exe", O_RDONLY);
    if (pipe(pfd) != 0) return 1;
    struct pollfd p[3] = {{pfd[0], POLLIN, 0}, {file, POLLIN, 0}, {-1, POLLIN, 1}};
    if (poll(p, 3, 5000) != 1 || p[0].revents != 0 || p[1].revents != POLLIN || p[2].revents != 0) return 2;
    pthread_t th;
    struct pipe_arg arg = { .wfd = pfd[1] };
    if (pthread_create(&th, NULL, pipe_writer, &arg) != 0) return 3;
    p[1] = p[0];
    if (poll(p, 2, 5000) != 2 || p[0].revents != POLLIN || p[1].revents != POLLIN) return 4;
    pthread_join(th, NULL);

    fd_set in, out, ex;
    struct timeval tv = {5, 0};
    FD_ZERO(&in); FD_ZERO(&out); FD_ZERO(&ex);
    FD_SET(pfd[0], &in); FD_SET(pfd[1], &out); FD_SET(pfd[0], &ex);
    if (select(pfd[1] + 1, &in, &out, &ex, &tv) != 2 || !FD_ISSET(pfd[0], &in) || !FD_ISSET(pfd[1], &out) || FD_ISSET(pfd[0], &ex) || tv.tv_sec != 5) return 5;
    char c;
    if (read(pfd[0], &c, 1) != 1 || pthread_create(&th, NULL, pipe_writer, &arg) != 0) return 6;
    if (select(pfd[0] + 1, &in, NULL, NULL, &tv) != 1 || !FD_ISSET(pfd[0], &in) || read(pfd[0], &c, 1) != 1) return 7;
    pthread_join(th, NULL);
    uint64_t t0 = mono_ns();
    tv.tv_sec = 5;
    if (select(pfd[0] + 1, &in, NULL, NULL, &tv) != 0 || FD_ISSET(pfd[0], &in) || tv.tv_sec != 0 || mono_ns() - t0 < 5000000000ULL) return 8;
    close(pfd[1]);
    tv.tv_sec = 5;
    FD_SET(pfd[0], &in);
    if (select(pfd[0] + 1, &in, NULL, &ex, &tv) != 1 || !FD_ISSET(pfd[0], &in)) return 9;
    FD_SET(200, &in);
    if (select(201, &in, NULL, NULL, &tv) != -1 || errno != EBADF) return 10;
    return 0;
}

/* What a killed process polled is closed with it: its port is free again. */
static int mode_port(void) {
    for (int i = 0; i < 2; i++) {
        struct sockaddr_in a = {AF_INET, htons(18098), {htonl(INADDR_LOOPBACK)}, {0}};
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (bind(s, (void *)&a, sizeof a) != 0 || listen(s, 1) != 0) {
            perror("bind");
            return 1 + i;
        }
        pid_t child = fork();
        if (child == 0) {
            struct pollfd p = {s, POLLIN, 0};
            _exit(poll(&p, 1, 100000) != 0);
        }
        close(s);
        usleep(100000);
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
    }
    return 0;
}

static _Atomic uint32_t g_futex = 0;
static void *futex_waker(void *arg) {
    (void)arg;
    volatile uint64_t x = 0;
    for (int i = 0; i < 500000; i++) x += (uint64_t)i;
    atomic_store(&g_futex, 1);
    syscall(SYS_futex, &g_futex, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0);
    return NULL;
}

static int mode_futex(int do_wake) {
    atomic_store(&g_futex, 0);
    pthread_t th;
    if (do_wake && pthread_create(&th, NULL, futex_waker, NULL) != 0) return 1;
    uint64_t t0 = mono_ns();
    struct timespec ts = {5, 0};
    long r = syscall(SYS_futex, &g_futex, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 0, &ts, NULL, 0);
    int err = errno;
    uint64_t t1 = mono_ns();
    if (do_wake) {
        pthread_join(th, NULL);
        if (!((r == 0) || (r == -1 && err == EAGAIN)) || t1 != t0) {
            fprintf(stderr, "futex_wake: r=%ld err=%d dt=%llu\n", r, err, (unsigned long long)(t1 - t0));
            return 2;
        }
    } else {
        if (r != -1 || err != ETIMEDOUT || t1 - t0 != 5000000000ULL) {
            fprintf(stderr, "futex_timeout: r=%ld err=%d dt=%llu\n", r, err, (unsigned long long)(t1 - t0));
            return 3;
        }
        /* Also check FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME (+2s absolute). */
        uint64_t r0 = real_ns();
        struct timespec abs_rt = { (time_t)((r0 / 1000000000ULL) + 2), 0 };
        r = syscall(SYS_futex, &g_futex, FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME,
                    0, &abs_rt, NULL, FUTEX_BITSET_MATCH_ANY);
        err = errno;
        uint64_t r1 = real_ns();
        if (r != -1 || err != ETIMEDOUT || r1 - r0 != 2000000000ULL) {
            fprintf(stderr, "futex_bitset_rt: r=%ld err=%d dr=%llu\n", r, err, (unsigned long long)(r1 - r0));
            return 4;
        }
    }
    return 0;
}

static void *nap_a_second(void *arg) {
    sleep(1);
    return arg;
}

/* A semaphore in shared memory that a child posts, and a join with a timeout. */
static int mode_shared(void) {
    sem_t *sem = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    struct timespec ts;
    pthread_t th;
    uint64_t t0 = mono_ns();
    sem_init(sem, 1, 0);
    if (fork() == 0) {
        sleep(1);
        sem_post(sem);
        _exit(0);
    }
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 5;
    if (sem_timedwait(sem, &ts) != 0 || mono_ns() - t0 > 2000000000ULL) return 1;
    if (pthread_create(&th, NULL, nap_a_second, NULL) != 0 || pthread_timedjoin_np(th, NULL, &ts) != 0) return 2;
    if (sem_timedwait(sem, &ts) != -1 || errno != ETIMEDOUT || mono_ns() - t0 < 4900000000ULL) return 3;
    return 0;
}

/* The futex is in the file on stdin, and woken from outside the tree. */
static int mode_shared_outside(void) {
    uint32_t *f = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, 0, 0);
    struct timespec ts = {10, 0};
    __atomic_store_n(&f[1], 1, __ATOMIC_SEQ_CST);
    long r = syscall(SYS_futex, f, FUTEX_WAIT, 0, &ts, NULL, 0);
    return r != 0 && errno == ETIMEDOUT;
}

static volatile sig_atomic_t g_sig = 0;
static void on_usr1(int sig) { g_sig = sig; }

static void *sig_sender(void *arg) {
    (void)arg;
    volatile uint64_t x = 0;
    for (int i = 0; i < 500000; i++) x += (uint64_t)i;
    kill(getpid(), SIGUSR1);
    return NULL;
}

static int mode_signal(void) {
    struct sigaction sa = {0};
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);
    pthread_t th;
    if (pthread_create(&th, NULL, sig_sender, NULL) != 0) return 1;
    struct timespec ts = {10, 0}, rem = {0, 0};
    int r = nanosleep(&ts, &rem);
    int err = errno;
    pthread_join(th, NULL);
    if (r != -1 || err != EINTR || g_sig != SIGUSR1 || rem.tv_sec != 10) {
        fprintf(stderr, "signal: r=%d err=%d sig=%d rem=%ld.%09ld\n",
                r, err, (int)g_sig, (long)rem.tv_sec, (long)rem.tv_nsec);
        return 2;
    }
    return 0;
}

static uint64_t since(uint64_t t) { return (mono_ns() - t) / 1000000000ULL; }

static void *other_sleeper(void *arg) {
    uint64_t t0 = mono_ns();
    struct timespec ts = {2, 0};
    return nanosleep(&ts, NULL) == 0 && since(t0) == 2 ? NULL : arg;
}

/* The signals a wait lets in end it, pending before or sent during it; only the thread that takes one is interrupted. */
static int mode_masks(void) {
    struct sigaction sa = {0};
    struct timespec ts = {3, 0};
    struct epoll_event ev;
    sigset_t none, usr1, old;
    pthread_t th;
    void *bad;
    int ep = epoll_create1(0);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);
    sigemptyset(&none);
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    sigprocmask(SIG_BLOCK, &usr1, &old);
    for (int i = 0; i < 6; i++) {
        uint64_t t0 = mono_ns();
        g_sig = 0;
        if (i % 2 == 0) raise(SIGUSR1);
        else if (pthread_create(&th, NULL, sig_sender, NULL) != 0) return 1;
        int r = i < 2 ? ppoll(NULL, 0, &ts, &none) : i < 4 ? pselect(0, NULL, NULL, NULL, &ts, &none) : epoll_pwait(ep, &ev, 1, 3000, &none);
        if (r != -1 || errno != EINTR || g_sig != SIGUSR1 || since(t0) != 0) {
            fprintf(stderr, "mask %d: r=%d err=%d sig=%d after %llu s\n", i, r, errno, (int)g_sig, (unsigned long long)since(t0));
            return 2;
        }
        if (i % 2) pthread_join(th, NULL);
    }
    /* One that stays blocked does not end the wait. */
    uint64_t t0 = mono_ns();
    raise(SIGUSR1);
    if (ppoll(NULL, 0, &ts, &usr1) != 0 || since(t0) != 3) return 3;
    siginfo_t si;
    if (sigtimedwait(&usr1, &si, &ts) != SIGUSR1 || since(t0) != 3) return 4;
    if (sigtimedwait(&usr1, &si, &ts) != -1 || errno != EAGAIN || since(t0) != 6) return 5;
    pthread_create(&th, NULL, sig_sender, NULL);
    if (sigtimedwait(&usr1, &si, &ts) != SIGUSR1 || since(t0) != 6) return 6;
    pthread_join(th, NULL);
    /* The second has its whole timeout, not what the first left. */
    sigset_t chld;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chld, NULL);
    for (int i = 0; i < 2; i++) {
        t0 = mono_ns();
        if (fork() == 0) { usleep(2000000); _exit(0); }
        if (sigtimedwait(&chld, &si, &ts) != SIGCHLD || since(t0) != 2) return 8;
        wait(NULL);
    }

    sigprocmask(SIG_SETMASK, &old, NULL);
    pthread_create(&th, NULL, other_sleeper, &th);
    usleep(500000);
    kill(getpid(), SIGUSR1);
    pthread_join(th, &bad);
    return bad ? 7 : 0;
}

static int sleep_two(void) {
    struct timespec ts = {2, 0};
    uint64_t t0 = mono_ns();
    _exit(nanosleep(&ts, NULL) != 0 || since(t0) != 2);
}

/* A process with two sleepers stops at once, and goes on with its sleeps. */
static int mode_stop(void) {
    int st;
    pthread_t th;
    pid_t child = fork();
    if (child == 0) {
        pthread_create(&th, NULL, other_sleeper, NULL);
        return sleep_two();
    }
    usleep(500000);
    uint64_t t0 = mono_ns();
    kill(child, SIGSTOP);
    if (waitpid(child, &st, WUNTRACED) != child || !WIFSTOPPED(st) || since(t0) != 0) return 1;
    usleep(500000);
    kill(child, SIGCONT);
    if (waitpid(child, &st, 0) != child || st != 0 || mono_ns() - t0 > 1600000000ULL) return 2;
    return 0;
}

/* The kernel's timers and the virtual sleeps end in their order. */
static int mode_timers(void) {
    struct sigaction sa = {0};
    struct timespec ts = {3, 0};
    uint64_t t0 = mono_ns(), n;
    sa.sa_handler = on_usr1;
    sigaction(SIGALRM, &sa, NULL);
    alarm(1);
    if (nanosleep(&ts, NULL) != -1 || errno != EINTR || g_sig != SIGALRM || since(t0) != 1) return 1;

    int fd = timerfd_create(CLOCK_MONOTONIC, 0);
    struct pollfd p = {fd, POLLIN, 0};
    t0 = mono_ns();
    struct itimerspec it = {{0, 0}, {(time_t)(t0 / 1000000000) + 1, (long)(t0 % 1000000000)}};
    timerfd_settime(fd, TFD_TIMER_ABSTIME, &it, NULL);
    if (poll(&p, 1, 5000) != 1 || since(t0) != 1 || read(fd, &n, sizeof n) != sizeof n) return 2;
    /* The next deadline is worked out in the same struct, or the struct can't be written, as systemd's. */
    static const struct itimerspec never = {{0, 0}, {9000000000, 0}};
    it.it_value.tv_sec++;
    timerfd_settime(fd, TFD_TIMER_ABSTIME, &it, NULL);
    if (poll(&p, 1, 5000) != 1 || since(t0) != 2 || read(fd, &n, sizeof n) != sizeof n) return 5;
    if (timerfd_settime(fd, TFD_TIMER_ABSTIME, &never, &it) != 0 || it.it_value.tv_sec != 0) return 6;

    /* One that is due after the sleep, or gone, holds nothing up. */
    timer_t id;
    timer_create(CLOCK_REALTIME, NULL, &id);
    it = (struct itimerspec){{0, 0}, {8, 0}};
    timer_settime(id, 0, &it, NULL);
    if (nanosleep(&ts, NULL) != 0) return 3;
    timer_delete(id);
    timerfd_settime(fd, 0, &it, NULL);
    close(fd);
    ts.tv_sec = 10;
    return nanosleep(&ts, NULL) != 0 ? 4 : 0;
}

static int put(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    int bad = fd < 0 || write(fd, s, strlen(s)) < 0;
    close(fd);
    return bad;
}

/* A cgroup freezes although a process in it sleeps; the sleep then goes on. */
static int mode_freeze(void) {
#define CG "/sys/fs/cgroup/crfuzz-clock-test"
    char b[64];
    int st, i;
    mkdir(CG, 0755);
    pid_t child = fork();
    if (child == 0) return put(CG "/cgroup.procs", "0") ? 3 : sleep_two();
    usleep(500000);
    uint64_t t0 = mono_ns();
    if (put(CG "/cgroup.freeze", "1")) return 1;
    for (i = 0; i < 50; i++) {
        int fd = open(CG "/cgroup.events", O_RDONLY);
        ssize_t n = read(fd, b, sizeof b - 1);
        close(fd);
        b[n > 0 ? n : 0] = 0;
        if (strstr(b, "frozen 1")) break;
        usleep(10000);
    }
    usleep(500000);
    if (waitpid(child, &st, WNOHANG) != 0) return 2;
    put(CG "/cgroup.freeze", "0");
    waitpid(child, &st, 0);
    uint64_t dt = mono_ns() - t0;
    rmdir(CG);
    if (i == 50 || st != 0 || dt > 1600000000ULL) {
        fprintf(stderr, "freeze: %d tries, status %d, %llu ms\n", i, st, (unsigned long long)dt / 1000000);
        return 4;
    }
    return 0;
}

static _Atomic int g_done;

/* 0.5 s of CPU: past the 200 ms the engine waits for a frontier. */
static void *compute(void *arg) {
    (void)arg;
    struct rusage u;
    do getrusage(RUSAGE_THREAD, &u);
    while (u.ru_utime.tv_sec * 1000000 + u.ru_utime.tv_usec + u.ru_stime.tv_sec * 1000000 + u.ru_stime.tv_usec < 500000);
    atomic_store(&g_futex, 1);
    syscall(SYS_futex, &g_futex, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0);
    return NULL;
}

/* A timeout longer than the work it bounds must not fire. */
static int mode_compute(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, compute, NULL) != 0) return 1;
    struct timespec ts = {15, 0};
    long r = syscall(SYS_futex, &g_futex, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 0, &ts, NULL, 0);
    int err = errno;
    pthread_join(th, NULL);
    if (r == -1 && err == ETIMEDOUT) {
        fprintf(stderr, "compute: 15 s passed during 0.5 s of work\n");
        return 2;
    }
    return 0;
}

static void *sleeper(void *arg) {
    (void)arg;
    struct timespec ts = {1, 0};
    nanosleep(&ts, NULL);
    atomic_store(&g_done, 1);
    return NULL;
}

/* The sleep must end although a thread never stops running. */
static int mode_spin(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, sleeper, NULL) != 0) return 1;
    while (!atomic_load(&g_done));
    pthread_join(th, NULL);
    return 0;
}

static void *napper(void *arg) {
    usleep(100);
    atomic_store(&g_done, 1);
    return arg;
}

static void *spinner(void *arg) {
    while (!atomic_load(&g_done));
    return arg;
}

/* A thread spins until another's short sleep is over; this one has its opens held meanwhile. */
static int mode_nap(void) {
    pthread_t a, b;
    if (pthread_create(&a, NULL, napper, NULL) != 0 || pthread_create(&b, NULL, spinner, NULL) != 0) return 1;
    for (int i = 0; i < 20; i++) close(open("/dev/null", O_RDONLY));
    pthread_join(a, NULL);
    pthread_join(b, NULL);
    return 0;
}

static void *poll_clock(void *arg) {
    (void)arg;
    for (uint64_t end = mono_ns() + 1000000000ULL; mono_ns() < end;);
    return NULL;
}

/* `n` threads wait for a second by reading the clock; nobody sleeps. */
static int mode_poll_clock(int n) {
    pthread_t th[32];
    for (int i = 0; i < n; i++)
        if (pthread_create(&th[i], NULL, poll_clock, NULL) != 0) return 1;
    for (int i = 0; i < n; i++) pthread_join(th[i], NULL);
    return 0;
}

/* stdin is written from outside the tree. */
static int mode_outside(int ms) {
    struct pollfd p = { .fd = 0, .events = POLLIN };
    return poll(&p, 1, ms) != 1;
}

static void *ticker(void *arg) {
    struct itimerspec s = {{0, 50000000}, {0, 50000000}};
    uint64_t n;
    int fd = timerfd_create(CLOCK_MONOTONIC, 0);
    timerfd_settime(fd, 0, &s, NULL);
    while (read(fd, &n, sizeof n) > 0);
    return arg;
}

static int mode_ticker(void) {
    pthread_t th;
    struct timespec ts = {3, 0};
    if (pthread_create(&th, NULL, ticker, NULL) != 0) return 1;
    return nanosleep(&ts, NULL);
}

static void *last(void *arg) {
    (void)arg;
    int fd[2];
    if (pipe(fd) != 0) _exit(1);
    usleep(20000);
    struct pollfd p = { .fd = fd[0], .events = POLLIN };
    _exit(poll(&p, 1, 500) != 0);
}

static int mode_leader(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, last, NULL) != 0) return 1;
    syscall(SYS_exit, 0);
    return 1;
}

static int mode_past_deadline(void) {
    struct timespec ts = {60, 0};
    nanosleep(&ts, NULL);
    return 0;
}

static void *opener(void *arg) {
    open("/dev/null", O_RDONLY);
    return NULL;
}

static int mode_ppoll_many(void) {
    pthread_t th;
    pthread_create(&th, NULL, opener, NULL);
    for (volatile int i = 0; i < 50000000; i++);  // trap after the opener
    struct timespec ts = {1, 0};
    static struct pollfd p[1025];
    ppoll(p, 1025, &ts, NULL);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 99;
    if (strcmp(argv[1], "basic") == 0) return mode_basic();
    if (strcmp(argv[1], "clocks") == 0) return mode_clocks();
    if (strcmp(argv[1], "denied") == 0) return mode_denied(SECCOMP_RET_ERRNO | EPERM);
    if (strcmp(argv[1], "missed") == 0) return mode_denied(SECCOMP_RET_KILL_THREAD);
    if (strcmp(argv[1], "epoll_io") == 0) return mode_epoll(1);
    if (strcmp(argv[1], "epoll_timeout") == 0) return mode_epoll(0);
    if (strcmp(argv[1], "ppoll") == 0) return mode_ppoll();
    if (strcmp(argv[1], "fds") == 0) return mode_fds();
    if (strcmp(argv[1], "port") == 0) return mode_port();
    if (strcmp(argv[1], "futex_wake") == 0) return mode_futex(1);
    if (strcmp(argv[1], "futex_timeout") == 0) return mode_futex(0);
    if (strcmp(argv[1], "compute") == 0) return mode_compute();
    if (strcmp(argv[1], "spin") == 0) return mode_spin();
    if (strcmp(argv[1], "nap") == 0) return mode_nap();
    if (strcmp(argv[1], "poll_clock") == 0) return mode_poll_clock(1);
    if (strcmp(argv[1], "poll_clock_many") == 0) return mode_poll_clock(32);
    if (strcmp(argv[1], "outside") == 0) return mode_outside(atoi(argv[2]));
    if (strcmp(argv[1], "ticker") == 0) return mode_ticker();
    if (strcmp(argv[1], "leader") == 0) return mode_leader();
    if (strcmp(argv[1], "signal") == 0) return mode_signal();
    if (strcmp(argv[1], "past_deadline") == 0) return mode_past_deadline();
    if (strcmp(argv[1], "ppoll_many") == 0) return mode_ppoll_many();
    if (strcmp(argv[1], "masks") == 0) return mode_masks();
    if (strcmp(argv[1], "freeze") == 0) return mode_freeze();
    if (strcmp(argv[1], "timers") == 0) return mode_timers();
    if (strcmp(argv[1], "shared") == 0) return mode_shared();
    if (strcmp(argv[1], "shared_outside") == 0) return mode_shared_outside();
    if (strcmp(argv[1], "stop") == 0) return mode_stop();
    return 98;
}
